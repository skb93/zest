//! zest-rpctest: end-to-end test of the user JSON-RPC (`rpc/eth.zig`) over
//! HTTP on EEST `blockchain_tests_engine` chains.
//!
//!   zest-rpctest [--fork Osaka|Prague] [--threads N] [--port-base 48800]
//!                [--estimates N] [--verbose] <dir-or-file>...
//!
//! Per case: a fresh `engine.Node` on the case's genesis + pre-state imports
//! every payload in process (newPayloadV4 + forkchoiceUpdatedV3 on each VALID
//! one), then a fresh user-RPC server (no JWT) on 127.0.0.1:(port-base +
//! worker, ≤ 48899; the user port's body / batch / depth limits, batches split
//! at 100) answers, over HTTP:
//!   * state: for every `postState` account `eth_getBalance` /
//!     `eth_getTransactionCount` / `eth_getCode` / `eth_getStorageAt` (every
//!     listed slot) at `latest` (one batch per account); every `pre` account
//!     missing from `postState` must read as empty at `latest` (balance, nonce,
//!     code, its pre slots zero); every `pre` account must read as in `pre` at
//!     `earliest` (the genesis, re-executed from the tree's base snapshot);
//!   * every canonical block: `eth_getBlockByNumber(n, true)` (hash, every tx's
//!     hash / from / nonce / index), `eth_getBlockReceipts(n)`: re-encoded
//!     (type, status, cumulative gas, logsBloom, logs) their trie root must be
//!     the header's `receiptsRoot` (sealed by EEST), each `logsBloom` must be
//!     the bloom of its logs and their OR the header's bloom, the last
//!     cumulative gas the header's `gasUsed`; and status / gas used / logs must
//!     equal an independent re-execution (a fresh State from `pre`, system calls
//!     + `evm.transaction.applyWithLogs` per tx, without the importer's receipt
//!     sink); `eth_getTransactionByHash` / `eth_getTransactionReceipt` for every
//!     tx agree with the block objects;
//!   * `eth_getLogs` over the whole chain returns exactly the receipts' logs (and
//!     an address filter exactly that address's logs);
//!   * `eth_estimateGas` for the first `--estimates` txs of the chain (from, to,
//!     value, input, access list, blob hashes, authorizations; no fee fields)
//!     at the tx's parent block; when it answers a number E: E ≥ intrinsic gas,
//!     `eth_call` with gas E succeeds, and with E − 1 fails (counted; any
//!     success at E − 1 is reported as non-monotone, not a failure: execution
//!     that depends on the gas limit, e.g. a GAS opcode or 63/64 forwarding);
//!   * proofs + traces (the `debug` namespace on; `--no-debug` skips them):
//!     `eth_getProof` at `latest` for every `postState` account with all its
//!     listed slots (keys as the fixture spells them) and for every `pre`
//!     account missing from `postState` — each verified with
//!     `proof.verifyAccount` against the head's state root, values equal to
//!     `postState` (code hash = keccak(code)), keys echoed; the first `pre`
//!     account at `earliest` against the genesis root. Every tx:
//!     `debug_traceTransaction(callTracer, withLog)` = the in-process reference
//!     (`chain.trace.traceTx` from the parent state, as `zest-blocktest
//!     --trace` replays it), its top frame's gasUsed / error = the receipt's;
//!     every block: `debug_traceBlockByNumber` (same config) = `[{txHash,
//!     result}]` with each result = that tx's traceTransaction; the first tx of
//!     the case under the struct logger (gas / failed = the receipt, or -32005
//!     past the size cap) and the prestateTracer (diffMode); for the
//!     `--estimates` txs `debug_traceCall(callTracer)` at the parent: its
//!     `output` = eth_call's result when both succeed;
//!   * finally (in process) the node's state is still the head's (state root,
//!     `tree.at == head`): no query left anything behind.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const evm_tx = zest.evm.transaction;
const srv = zest.rpc.server;
const rpc = zest.rpc.jsonrpc;
const Node = zest.rpc.engine.Node;
const json = std.json;
const Allocator = std.mem.Allocator;
const fx = @import("fixture.zig");
const Stats = fx.Stats;

const Counter = std.atomic.Value(usize);

const Ctx = struct {
    io: std.Io,
    files: []const []const u8,
    next: Counter = .init(0),
    fork: []const u8,
    fork_id: zest.evm.interpreter.Fork,
    verbose: bool,
    port_base: u16,
    workers: usize,
    estimates: usize,
    per_file: []Stats,
    printed: Counter = .init(0),
    n_requests: Counter = .init(0),
    n_servers: Counter = .init(0),
    n_accounts: Counter = .init(0),
    n_slots: Counter = .init(0),
    n_earliest: Counter = .init(0),
    n_blocks: Counter = .init(0),
    n_txs: Counter = .init(0),
    n_receipts: Counter = .init(0),
    n_logs: Counter = .init(0),
    n_est: Counter = .init(0),
    n_est_err: Counter = .init(0),
    n_call_ok: Counter = .init(0),
    n_minus1_fail: Counter = .init(0),
    n_nonmono: Counter = .init(0),
    debug: bool = true,
    n_proofs: Counter = .init(0),
    n_proof_slots: Counter = .init(0),
    n_traced: Counter = .init(0),
    n_block_traces: Counter = .init(0),
    n_struct: Counter = .init(0),
    n_struct_cap: Counter = .init(0),
    n_prestate: Counter = .init(0),
    n_trace_calls: Counter = .init(0),
    n_trace_cap: Counter = .init(0),
    n_trace_cap_bytes: Counter = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Osaka";
    var verbose = false;
    var threads_n: ?usize = null;
    var port_base: u16 = 48800;
    var estimates: usize = 4;
    var no_debug = false;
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
        } else if (std.mem.eql(u8, a, "--port-base")) {
            i += 1;
            port_base = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, a, "--no-debug")) {
            no_debug = true;
        } else if (std.mem.eql(u8, a, "--estimates")) {
            i += 1;
            estimates = try std.fmt.parseInt(usize, args[i], 10);
        } else try fx.collect(io, arena, a, &files);
    }
    fx.sortPaths(files.items);
    const fork_id = try fx.parseFork(fork);
    const n = @min(threads_n orelse (std.Thread.getCpuCount() catch 2), 48);
    if (port_base < 1024 or @as(usize, port_base) + 100 > 65536 or n > 100) {
        std.debug.print("ports port-base..port-base+99 (base {d}, {d} workers)\n", .{ port_base, n });
        std.process.exit(2);
    }
    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = io, .files = files.items, .fork = fork, .fork_id = fork_id, .verbose = verbose, .port_base = port_base, .workers = n, .estimates = estimates, .per_file = per_file, .debug = !no_debug };
    const threads = try arena.alloc(std.Thread, n);
    for (threads, 0..) |*t, w| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{ &ctx, w });
    for (threads) |t| t.join();
    std.debug.print("http: {d} requests, {d} server start/stops; accounts {d} (+{d} slots) at latest, {d} pre accounts at earliest; blocks {d}, txs {d}, receipts {d} (vs receiptsRoot + re-execution), logs {d}; estimateGas {d} answered ({d} errors), eth_call at estimate ok {d}, at estimate-1 failing {d}, non-monotone {d}\n", .{
        ctx.n_requests.raw, ctx.n_servers.raw, ctx.n_accounts.raw, ctx.n_slots.raw, ctx.n_earliest.raw, ctx.n_blocks.raw, ctx.n_txs.raw, ctx.n_receipts.raw, ctx.n_logs.raw, ctx.n_est.raw, ctx.n_est_err.raw, ctx.n_call_ok.raw, ctx.n_minus1_fail.raw, ctx.n_nonmono.raw,
    });
    if (ctx.debug) std.debug.print("eth_getProof: {d} accounts (+{d} slots) verified against the head root; debug_traceTransaction (callTracer) {d} txs = in-process traceTx + receipts; debug_traceBlockByNumber {d} blocks = per-tx traces; struct logger {d} (+{d} over the size cap: -32005); prestateTracer {d}; debug_traceCall {d}; blocks over the trace size cap {d} (-32005; largest reference trace {d} bytes)\n", .{
        ctx.n_proofs.raw, ctx.n_proof_slots.raw, ctx.n_traced.raw, ctx.n_block_traces.raw, ctx.n_struct.raw, ctx.n_struct_cap.raw, ctx.n_prestate.raw, ctx.n_trace_calls.raw, ctx.n_trace_cap.raw, ctx.n_trace_cap_bytes.raw,
    });
    try fx.report(io, arena, files.items, per_file, "blockchain_tests_engine/", fork, verbose);
}

fn worker(ctx: *Ctx, w: usize) void {
    var ports_buf: [100]u16 = undefined;
    var np: usize = 0;
    var p: usize = ctx.port_base + w;
    while (p < @as(usize, ctx.port_base) + 100) : (p += ctx.workers) {
        ports_buf[np] = @intCast(p);
        np += 1;
    }
    while (true) {
        const idx = ctx.next.fetchAdd(1, .monotonic);
        if (idx >= ctx.files.len) return;
        ctx.per_file[idx] = runFile(ctx, ctx.files[idx], ports_buf[0..np]) catch |e| blk2: {
            std.debug.print("{s}: error {t}\n", .{ ctx.files[idx], e });
            break :blk2 .{ .fail = 1 };
        };
    }
}

fn runFile(ctx: *Ctx, path: []const u8, ports: []const u16) !Stats {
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
        const reason = runCase(ctx, case_arena.allocator(), t, spec, ports) catch |e| try std.fmt.allocPrint(case_arena.allocator(), "error {t}", .{e});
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

fn fail(ar: Allocator, comptime f: []const u8, args: anytype) ![]const u8 {
    return std.fmt.allocPrint(ar, f, args);
}

/// One keep-alive HTTP client (no auth).
const Rpc = struct {
    ctx: *Ctx,
    client: *srv.Client,
    ar: Allocator,
    id: usize = 0,

    fn post(r: *Rpc, body: []const u8) !json.Value {
        _ = r.ctx.n_requests.fetchAdd(1, .monotonic);
        const resp = try r.client.post(r.ar, null, body);
        if (resp.status != 200) return error.HttpStatusNot200;
        return json.parseFromSliceLeaky(json.Value, r.ar, resp.body, .{});
    }

    fn call(r: *Rpc, method: []const u8, params: []const u8) !json.Value {
        r.id += 1;
        const v = try r.post(try std.fmt.allocPrint(r.ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ r.id, method, params }));
        if (v != .object) return error.ResponseNotObject;
        const id = v.object.get("id") orelse return error.ResponseWithoutId;
        if (id != .integer or id.integer != r.id) return error.ResponseIdMismatch;
        return v;
    }

    /// `calls` = (method, params) pairs; the responses in order (ids checked),
    /// sent in batches of at most `eth.user_limits.max_batch`.
    fn batch(r: *Rpc, calls: []const [2][]const u8) ![]json.Value {
        const max = zest.rpc.eth.user_limits.max_batch;
        if (calls.len <= max) return r.batchOne(calls);
        var out: std.ArrayList(json.Value) = .empty;
        var i: usize = 0;
        while (i < calls.len) : (i += max) try out.appendSlice(r.ar, try r.batchOne(calls[i..@min(calls.len, i + max)]));
        return out.items;
    }

    fn batchOne(r: *Rpc, calls: []const [2][]const u8) ![]json.Value {
        var body: std.ArrayList(u8) = .empty;
        try body.append(r.ar, '[');
        for (calls, 0..) |c, k| {
            if (k > 0) try body.append(r.ar, ',');
            try body.print(r.ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ k, c[0], c[1] });
        }
        try body.append(r.ar, ']');
        const v = try r.post(body.items);
        if (v != .array or v.array.items.len != calls.len) return error.BadBatchResponse;
        for (v.array.items, 0..) |x, k| {
            const id = x.object.get("id") orelse return error.ResponseWithoutId;
            if (id != .integer or id.integer != @as(i64, @intCast(k))) return error.ResponseIdMismatch;
        }
        return v.array.items;
    }
};

fn result(v: json.Value) ?json.Value {
    return v.object.get("result");
}

fn str(v: ?json.Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn num(v: ?json.Value) !u256 {
    return fx.hexU256(str(v) orelse return error.NotAString);
}

fn runCase(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, spec: zest.chain.spec.ChainSpec, ports: []const u16) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var st = State.init(gpa);
    defer st.deinit();
    const genesis = fx.loadEngineCase(gpa, ar, t, &st) catch |e| return try fail(ar, "case setup: {t}", .{e});
    const node = try Node.create(gpa, ctx.io, spec, &st, genesis);
    defer node.destroy();
    node.user_opts.max_logs = 1 << 30;

    // Import in process (zest-rpcreplay checks the Engine API answers themselves).
    const eh = node.handler();
    const genesis_hex = try std.fmt.allocPrint(ar, "0x{x}", .{&genesis.hash});
    for (t.get("engineNewPayloads").?.array.items, 0..) |pj, pi| {
        const p = pj.object;
        const body = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV{s}\",\"params\":{f}}}", .{ p.get("newPayloadVersion").?.string, json.fmt(p.get("params").?, .{}) });
        if (p.get("errorCode") != null or p.get("validationError") != null) {
            _ = try rpc.handle(ar, body, eh);
            continue;
        }
        const got = (try rpc.handle(ar, body, eh)).?;
        if (std.mem.indexOf(u8, got, "\"VALID\"") == null) return try fail(ar, "payload {d} not VALID: {s}", .{ pi, got });
        const bh = p.get("params").?.array.items[0].object.get("blockHash").?.string;
        const fcu = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_forkchoiceUpdatedV3\",\"params\":[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]}}", .{ bh, genesis_hex, genesis_hex });
        _ = try rpc.handle(ar, fcu, eh);
    }
    if (!std.ascii.eqlIgnoreCase(try std.fmt.allocPrint(ar, "0x{x}", .{&node.tree.head}), t.get("lastblockhash").?.string)) return "head != lastblockhash after import";

    if (ctx.debug) node.user_opts.apis.debug = true;
    node.user_opts.max_proof_keys = 1 << 20; // fixture accounts may list thousands of slots (one proof call each)
    // The user RPC server for this case.
    var address: std.Io.net.IpAddress = undefined;
    const server = for (ports) |port| {
        address = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
        break srv.Server.start(gpa, ctx.io, .{ .address = address, .secret = null, .max_body = zest.rpc.eth.user_max_body, .limits = zest.rpc.eth.user_limits }, zest.rpc.eth.handler(node)) catch |e| switch (e) {
            error.AddressInUse => continue,
            else => return e,
        };
    } else return error.AddressInUse;
    var server_up = true;
    defer if (server_up) server.stop();
    _ = ctx.n_servers.fetchAdd(1, .monotonic);
    const client = try srv.Client.connect(gpa, ctx.io, address);
    defer client.close();
    var r: Rpc = .{ .ctx = ctx, .client = client, .ar = ar };

    const pre = t.get("pre").?.object;
    const post = t.get("postState").?.object;
    if (try checkAccounts(ctx, &r, ar, post, "latest", .{ .counter = &ctx.n_accounts })) |why| return why;
    {
        // Accounts that existed before and are gone now read as empty.
        var gone: json.ObjectMap = .empty;
        var it = pre.iterator();
        while (it.next()) |kv| if (post.get(kv.key_ptr.*) == null) try gone.put(ar, kv.key_ptr.*, kv.value_ptr.*);
        if (try checkAccounts(ctx, &r, ar, gone, "latest", .{ .counter = &ctx.n_accounts, .empty = true })) |why| return why;
    }
    if (try checkAccounts(ctx, &r, ar, pre, "earliest", .{ .counter = &ctx.n_earliest })) |why| return why;

    if (try checkBlocks(ctx, &r, ar, node, pre)) |why| return why;
    if (try checkEstimates(ctx, &r, ar, node)) |why| return why;
    if (ctx.debug) {
        if (try checkProofs(ctx, &r, ar, node, pre, post)) |why| return why;
        if (try checkTraces(ctx, &r, ar, node)) |why| return why;
    }

    server.stop();
    server_up = false;
    // Nothing the queries did is left in the state.
    if (!std.mem.eql(u8, &node.tree.at, &node.tree.head)) return "state not at the head after the queries";
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &node.tree.header(node.tree.head).?.state_root)) return "state root != head state root after the queries";
    return null;
}

const AcctOpts = struct { counter: *Counter, empty: bool = false };

/// Balance, nonce, code and every listed slot of each account of `alloc`, in one batch per account.
fn checkAccounts(ctx: *Ctx, r: *Rpc, ar: Allocator, alloc: json.ObjectMap, tag: []const u8, o: AcctOpts) !?[]const u8 {
    var it = alloc.iterator();
    while (it.next()) |kv| {
        const addr = kv.key_ptr.*;
        const a = kv.value_ptr.object;
        var calls: std.ArrayList([2][]const u8) = .empty;
        const ap = try std.fmt.allocPrint(ar, "[\"{s}\",\"{s}\"]", .{ addr, tag });
        try calls.append(ar, .{ "eth_getBalance", ap });
        try calls.append(ar, .{ "eth_getTransactionCount", ap });
        try calls.append(ar, .{ "eth_getCode", ap });
        const storage = a.get("storage").?.object;
        var keys: std.ArrayList(u256) = .empty;
        var sit = storage.iterator();
        while (sit.next()) |s| {
            const k = try fx.hexU256(s.key_ptr.*);
            try keys.append(ar, k);
            try calls.append(ar, .{ "eth_getStorageAt", try std.fmt.allocPrint(ar, "[\"{s}\",\"0x{x}\",\"{s}\"]", .{ addr, &P.u256ToBytes(k), tag }) });
        }
        const resp = try r.batch(calls.items);
        for (resp, 0..) |x, k| if (result(x) == null) return try fail(ar, "{s}({s}): {f}", .{ calls.items[k][0], calls.items[k][1], json.fmt(x, .{}) });
        const want_bal: u256 = if (o.empty) 0 else try fx.hexU256(a.get("balance").?.string);
        const want_nonce: u256 = if (o.empty) 0 else try fx.hexU256(a.get("nonce").?.string);
        const want_code = if (o.empty) "" else try fx.hexBytes(ar, a.get("code").?.string);
        if (try num(result(resp[0])) != want_bal) return try fail(ar, "balance of {s} at {s}: {s}, want 0x{x}", .{ addr, tag, str(result(resp[0])).?, want_bal });
        if (try num(result(resp[1])) != want_nonce) return try fail(ar, "nonce of {s} at {s}: {s}, want 0x{x}", .{ addr, tag, str(result(resp[1])).?, want_nonce });
        const got_code = try fx.hexBytes(ar, str(result(resp[2])) orelse return "code not a string");
        if (!std.mem.eql(u8, got_code, want_code)) return try fail(ar, "code of {s} at {s} differs ({d} vs {d} bytes)", .{ addr, tag, got_code.len, want_code.len });
        var si: usize = 3;
        sit = storage.iterator();
        while (sit.next()) |s| : (si += 1) {
            const want: u256 = if (o.empty) 0 else try fx.hexU256(s.value_ptr.string);
            const got_s = str(result(resp[si])) orelse return "storage not a string";
            if (got_s.len != 66) return "storage value not 32 bytes";
            if (try fx.hexU256(got_s) != want) return try fail(ar, "slot {s} of {s} at {s}: {s}, want 0x{x}", .{ s.key_ptr.*, addr, tag, got_s, want });
        }
        _ = o.counter.fetchAdd(1, .monotonic);
        if (!o.empty or tag[0] == 'l') _ = ctx.n_slots.fetchAdd(keys.items.len, .monotonic);
    }
    return null;
}

/// Canonical blocks oldest first (without the base).
fn canonicalBlocks(ar: Allocator, node: *Node) ![]const *const zest.chain.tree.Node {
    var list: std.ArrayList(*const zest.chain.tree.Node) = .empty;
    var cur = node.tree.head;
    while (node.tree.get(cur)) |n| {
        if (n.block == null) break;
        try list.append(ar, n);
        cur = n.header.parent_hash;
    }
    std.mem.reverse(*const zest.chain.tree.Node, list.items);
    return list.items;
}

const ReTx = struct { status: bool, gas_used: u64, logs: []const zest.evm.state.Log };

/// Independent re-execution of the canonical chain from `pre` (no receipt sink):
/// per-tx status, gas used and logs.
fn reexecute(ar: Allocator, node: *Node, blocks: []const *const zest.chain.tree.Node, pre: json.ObjectMap) ![]const []const ReTx {
    const gpa = std.heap.smp_allocator;
    var st = State.init(gpa);
    defer st.deinit();
    try fx.loadAlloc(gpa, ar, &st, pre);
    const out = try ar.alloc([]const ReTx, blocks.len);
    for (blocks, out) |n, *o| {
        const h = &n.header;
        const cfg = node.spec.configAt(h.timestamp) orelse return error.UnsupportedFork;
        const anc = try node.tree.ancestry(ar, h.parent_hash);
        const env = blk.blockEnv(&cfg, h, anc.hashes, anc.base);
        if (cfg.fork.atLeast(.cancun)) _ = try blk.systemCall(gpa, ar, &st, env, blk.beacon_roots_address, &h.parent_beacon_block_root);
        const prague = cfg.fork.atLeast(.prague);
        if (prague) _ = try blk.systemCall(gpa, ar, &st, env, blk.history_storage_address, &h.parent_hash);
        const b = &n.block.?;
        const txs = try ar.alloc(ReTx, b.txs.len);
        for (b.txs, txs) |*d, *x| {
            var logs: std.ArrayList(zest.evm.state.Log) = .empty;
            const res = try evm_tx.applyWithLogs(gpa, &st, env, &d.tx, &logs, ar);
            const rc = switch (res) {
                .ok => |rc| rc,
                .invalid => return error.ReexecutionInvalidTx,
            };
            for (logs.items) |*l| l.* = .{ .address = l.address, .topics = try ar.dupe(P.Hash, l.topics), .data = try ar.dupe(u8, l.data) };
            x.* = .{ .status = rc.status, .gas_used = rc.gas_used, .logs = logs.items };
        }
        for (b.withdrawals) |w| try st.addBalance(w.address, @as(u256, w.amount_gwei) * 1_000_000_000);
        st.endTx();
        if (prague) {
            _ = try blk.systemCall(gpa, ar, &st, env, blk.withdrawal_request_address, "");
            _ = try blk.systemCall(gpa, ar, &st, env, blk.consolidation_request_address, "");
        }
        o.* = txs;
    }
    return out;
}

fn checkBlocks(ctx: *Ctx, r: *Rpc, ar: Allocator, node: *Node, pre: json.ObjectMap) !?[]const u8 {
    const blocks = try canonicalBlocks(ar, node);
    const re = try reexecute(ar, node, blocks, pre);
    var total_logs: usize = 0;
    var first_addr: ?[]const u8 = null;
    var first_addr_logs: usize = 0;
    for (blocks, re) |n, rex| {
        const h = &n.header;
        const b = &n.block.?;
        const np = try std.fmt.allocPrint(ar, "[\"0x{x}\",true]", .{h.number});
        const bv = result(try r.call("eth_getBlockByNumber", np)) orelse return "eth_getBlockByNumber: error";
        if (bv != .object) return try fail(ar, "block {d}: null", .{h.number});
        if (!std.mem.eql(u8, &try fx.hexHash(str(bv.object.get("hash")).?), &h.hash)) return try fail(ar, "block {d}: hash differs", .{h.number});
        const txv = bv.object.get("transactions").?.array.items;
        if (txv.len != b.txs.len) return try fail(ar, "block {d}: {d} txs, want {d}", .{ h.number, txv.len, b.txs.len });
        for (txv, b.txs, 0..) |x, *d, i| {
            const o = x.object;
            if (!std.mem.eql(u8, &try fx.hexHash(str(o.get("hash")).?), &d.hash)) return try fail(ar, "block {d} tx {d}: hash", .{ h.number, i });
            if (!std.mem.eql(u8, &try fx.hexAddr(str(o.get("from")).?), &d.tx.sender)) return try fail(ar, "block {d} tx {d}: from", .{ h.number, i });
            if (try num(o.get("nonce")) != d.tx.nonce or try num(o.get("transactionIndex")) != i or try num(o.get("gas")) != d.tx.gas_limit) return try fail(ar, "block {d} tx {d}: nonce/index/gas", .{ h.number, i });
        }

        const rv = result(try r.call("eth_getBlockReceipts", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{h.number}))) orelse return "eth_getBlockReceipts: error";
        if (rv != .array or rv.array.items.len != b.txs.len) return try fail(ar, "block {d}: receipts count", .{h.number});
        const encs = try ar.alloc([]const u8, b.txs.len);
        var bloom_or: blk.Bloom = @splat(0);
        var prev_cum: u64 = 0;
        var log_index: usize = 0;
        for (rv.array.items, b.txs, encs, rex, 0..) |x, *d, *enc, want, i| {
            const o = x.object;
            const cum: u64 = @intCast(try num(o.get("cumulativeGasUsed")));
            const used: u64 = @intCast(try num(o.get("gasUsed")));
            const ok = try num(o.get("status")) == 1;
            const ty: u8 = @intCast(try num(o.get("type")));
            if (ty != d.tx_type) return try fail(ar, "block {d} receipt {d}: type", .{ h.number, i });
            if (cum - prev_cum != used) return try fail(ar, "block {d} receipt {d}: gasUsed != cumulative difference", .{ h.number, i });
            prev_cum = cum;
            const bloom = try fx.hexFixed(256, str(o.get("logsBloom")).?);
            const lv = o.get("logs").?.array.items;
            const logs = try ar.alloc(zest.evm.state.Log, lv.len);
            var lb: blk.Bloom = @splat(0);
            for (lv, logs) |l, *dst| {
                const lo = l.object;
                const tv = lo.get("topics").?.array.items;
                const topics = try ar.alloc(P.Hash, tv.len);
                for (tv, topics) |tt, *th| th.* = try fx.hexHash(tt.string);
                dst.* = .{ .address = try fx.hexAddr(str(lo.get("address")).?), .topics = topics, .data = try fx.hexBytes(ar, str(lo.get("data")).?) };
                blk.addToBloom(&lb, &dst.address);
                for (topics) |th| blk.addToBloom(&lb, &th);
                if (try num(lo.get("logIndex")) != log_index or try num(lo.get("transactionIndex")) != i or try num(lo.get("blockNumber")) != h.number) return try fail(ar, "block {d} receipt {d}: log position", .{ h.number, i });
                if (!std.mem.eql(u8, &try fx.hexHash(str(lo.get("transactionHash")).?), &d.hash)) return try fail(ar, "block {d} receipt {d}: log tx hash", .{ h.number, i });
                log_index += 1;
            }
            if (!std.mem.eql(u8, &lb, &bloom)) return try fail(ar, "block {d} receipt {d}: logsBloom != bloom of its logs", .{ h.number, i });
            for (&bloom_or, bloom) |*a, c| a.* |= c;
            enc.* = try blk.encodeReceipt(ar, ty, ok, cum, &bloom, logs);
            // vs the independent re-execution.
            if (ok != want.status or used != want.gas_used) return try fail(ar, "block {d} receipt {d}: status/gas {any}/{d}, re-execution {any}/{d}", .{ h.number, i, ok, used, want.status, want.gas_used });
            if (logs.len != want.logs.len) return try fail(ar, "block {d} receipt {d}: {d} logs, re-execution {d}", .{ h.number, i, logs.len, want.logs.len });
            for (logs, want.logs) |a, c| {
                if (!std.mem.eql(u8, &a.address, &c.address) or !std.mem.eql(u8, a.data, c.data) or a.topics.len != c.topics.len) return try fail(ar, "block {d} receipt {d}: log differs from re-execution", .{ h.number, i });
                for (a.topics, c.topics) |x1, x2| if (!std.mem.eql(u8, &x1, &x2)) return try fail(ar, "block {d} receipt {d}: log topic differs from re-execution", .{ h.number, i });
            }
            if (first_addr == null and logs.len > 0) first_addr = str(lv[0].object.get("address")).?;
            if (first_addr) |fa| for (lv) |l| {
                if (std.ascii.eqlIgnoreCase(str(l.object.get("address")).?, fa)) first_addr_logs += 1;
            };
            _ = ctx.n_receipts.fetchAdd(1, .monotonic);

            // By-hash lookups agree with the block objects.
            const hp = try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{&d.hash});
            const tv = result(try r.call("eth_getTransactionByHash", hp)) orelse return "eth_getTransactionByHash: error";
            if (tv != .object or try num(tv.object.get("blockNumber")) != h.number or try num(tv.object.get("transactionIndex")) != i) return try fail(ar, "block {d} tx {d}: eth_getTransactionByHash position", .{ h.number, i });
            const rr = result(try r.call("eth_getTransactionReceipt", hp)) orelse return "eth_getTransactionReceipt: error";
            const a1 = try json.Stringify.valueAlloc(ar, rr, .{});
            const a2 = try json.Stringify.valueAlloc(ar, x, .{});
            if (!std.mem.eql(u8, a1, a2)) return try fail(ar, "block {d} tx {d}: eth_getTransactionReceipt != eth_getBlockReceipts entry", .{ h.number, i });
            _ = ctx.n_txs.fetchAdd(1, .monotonic);
        }
        total_logs += log_index;
        if (prev_cum != h.gas_used) return try fail(ar, "block {d}: last cumulativeGasUsed != gasUsed", .{h.number});
        if (!std.mem.eql(u8, &bloom_or, &h.logs_bloom)) return try fail(ar, "block {d}: receipts' blooms != header bloom", .{h.number});
        if (!std.mem.eql(u8, &(try zest.trie.orderedRoot(ar, encs)), &h.receipts_root)) return try fail(ar, "block {d}: receipts root from RPC receipts != header receiptsRoot", .{h.number});
        _ = ctx.n_blocks.fetchAdd(1, .monotonic);
    }
    const lv = result(try r.call("eth_getLogs", "[{\"fromBlock\":\"earliest\",\"toBlock\":\"latest\"}]")) orelse return "eth_getLogs: error";
    if (lv.array.items.len != total_logs) return try fail(ar, "eth_getLogs over the chain: {d} logs, receipts hold {d}", .{ lv.array.items.len, total_logs });
    if (first_addr) |fa| {
        const fv = result(try r.call("eth_getLogs", try std.fmt.allocPrint(ar, "[{{\"fromBlock\":\"0x0\",\"address\":\"{s}\"}}]", .{fa}))) orelse return "eth_getLogs(address): error";
        if (fv.array.items.len != first_addr_logs) return try fail(ar, "eth_getLogs(address {s}): {d}, want {d}", .{ fa, fv.array.items.len, first_addr_logs });
    }
    _ = ctx.n_logs.fetchAdd(total_logs, .monotonic);
    return null;
}

fn writeCallObject(ar: Allocator, d: *const zest.chain.tx.Decoded, gas: ?u64) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(ar);
    const w = &out.writer;
    const t = &d.tx;
    try w.print("{{\"from\":\"0x{x}\",\"value\":\"0x{x}\",\"input\":\"0x{x}\"", .{ &t.sender, t.value, t.data });
    if (t.to) |to| try w.print(",\"to\":\"0x{x}\"", .{&to});
    if (gas) |g| try w.print(",\"gas\":\"0x{x}\"", .{g});
    if (t.access_list.len > 0) {
        try w.writeAll(",\"accessList\":[");
        for (t.access_list, 0..) |e, i| {
            try w.print("{s}{{\"address\":\"0x{x}\",\"storageKeys\":[", .{ if (i == 0) "" else ",", &e.address });
            for (e.keys, 0..) |k, j| try w.print("{s}\"0x{x}\"", .{ if (j == 0) "" else ",", &P.u256ToBytes(k) });
            try w.writeAll("]}");
        }
        try w.writeByte(']');
    }
    if (t.blob_hashes) |hs| {
        try w.print(",\"maxFeePerBlobGas\":\"0x{x}\",\"blobVersionedHashes\":[", .{t.max_fee_per_blob_gas});
        for (hs, 0..) |bh, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &bh });
        try w.writeByte(']');
    }
    if (t.authorizations) |auths| {
        try w.writeAll(",\"authorizationList\":[");
        for (auths, 0..) |a, i| try w.print("{s}{{\"chainId\":\"0x{x}\",\"address\":\"0x{x}\",\"nonce\":\"0x{x}\",\"yParity\":\"0x{x}\",\"r\":\"0x{x}\",\"s\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", a.chain_id, &a.address, a.nonce, a.y_parity, a.r, a.s });
        try w.writeByte(']');
    }
    try w.writeByte('}');
    return out.written();
}

fn checkEstimates(ctx: *Ctx, r: *Rpc, ar: Allocator, node: *Node) !?[]const u8 {
    const blocks = try canonicalBlocks(ar, node);
    var done: usize = 0;
    for (blocks) |n| {
        for (n.block.?.txs) |*d| {
            if (done >= ctx.estimates) return null;
            done += 1;
            const at = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{n.header.number - 1});
            const ev = try r.call("eth_estimateGas", try std.fmt.allocPrint(ar, "[{s},{s}]", .{ try writeCallObject(ar, d, null), at }));
            const est_v = result(ev) orelse {
                const code = ev.object.get("error").?.object.get("code").?.integer;
                if (code != 3 and code != -32000) return try fail(ar, "eth_estimateGas: unexpected error code {d}", .{code});
                _ = ctx.n_est_err.fetchAdd(1, .monotonic);
                continue;
            };
            _ = ctx.n_est.fetchAdd(1, .monotonic);
            const est: u64 = @intCast(try num(est_v));
            const ig = evm_tx.intrinsicGas(&d.tx);
            const prague = (node.spec.configAt(n.header.timestamp) orelse return "fork").fork.atLeast(.prague);
            if (est < ig.gas or (prague and est < ig.floor)) return try fail(ar, "estimate {d} below intrinsic gas {d}/{d}", .{ est, ig.gas, ig.floor });
            const cv = try r.call("eth_call", try std.fmt.allocPrint(ar, "[{s},{s}]", .{ try writeCallObject(ar, d, est), at }));
            if (result(cv) == null) return try fail(ar, "eth_call with the estimate {d} failed: {f}", .{ est, json.fmt(cv, .{}) });
            _ = ctx.n_call_ok.fetchAdd(1, .monotonic);
            const cv1 = try r.call("eth_call", try std.fmt.allocPrint(ar, "[{s},{s}]", .{ try writeCallObject(ar, d, est - 1), at }));
            if (result(cv1) == null) {
                _ = ctx.n_minus1_fail.fetchAdd(1, .monotonic);
            } else {
                _ = ctx.n_nonmono.fetchAdd(1, .monotonic);
                if (ctx.verbose) std.debug.print("non-monotone: block {d} tx 0x{x}: estimate {d}, eth_call succeeds with {d}\n", .{ n.header.number, &d.hash, est, est - 1 });
            }
        }
    }
    return null;
}

// ---------------------------------------------------------------------------
// eth_getProof + debug_trace*

fn hexList(ar: Allocator, v: json.Value) ![]const []const u8 {
    if (v != .array) return error.NotAnArray;
    const out = try ar.alloc([]const u8, v.array.items.len);
    for (v.array.items, out) |x, *o| o.* = try fx.hexBytes(ar, x.string);
    return out;
}

/// The RPC's proof object back into a `proof.AccountProof`.
fn parseProof(ar: Allocator, v: json.Value) !zest.proof.AccountProof {
    const o = v.object;
    var r: zest.proof.AccountProof = .{
        .address = try fx.hexAddr(str(o.get("address")).?),
        .account_proof = try hexList(ar, o.get("accountProof").?),
        .balance = try num(o.get("balance")),
        .code_hash = try fx.hexHash(str(o.get("codeHash")).?),
        .nonce = @intCast(try num(o.get("nonce"))),
        .storage_hash = try fx.hexHash(str(o.get("storageHash")).?),
    };
    const sp = o.get("storageProof").?.array.items;
    const out = try ar.alloc(zest.proof.StorageProof, sp.len);
    for (sp, out) |x, *d| {
        d.* = .{ .key = P.u256ToBytes(try fx.hexU256(str(x.object.get("key")).?)), .value = try num(x.object.get("value")), .proof = try hexList(ar, x.object.get("proof").?) };
    }
    r.storage_proof = out;
    return r;
}

fn checkProofs(ctx: *Ctx, r: *Rpc, ar: Allocator, node: *Node, pre: json.ObjectMap, post: json.ObjectMap) !?[]const u8 {
    const root = node.tree.header(node.tree.head).?.state_root;
    const Acct = struct { addr: []const u8, a: ?json.ObjectMap };
    var accts: std.ArrayList(Acct) = .empty;
    var it = post.iterator();
    while (it.next()) |kv| try accts.append(ar, .{ .addr = kv.key_ptr.*, .a = kv.value_ptr.object });
    var pit = pre.iterator();
    while (pit.next()) |kv| if (post.get(kv.key_ptr.*) == null) try accts.append(ar, .{ .addr = kv.key_ptr.*, .a = null });
    var i: usize = 0;
    while (i < accts.items.len) : (i += 16) {
        const chunk = accts.items[i..@min(accts.items.len, i + 16)];
        var calls: std.ArrayList([2][]const u8) = .empty;
        for (chunk) |c| {
            var keys: std.ArrayList(u8) = .empty;
            try keys.append(ar, '[');
            if (c.a) |a| {
                var sit = a.get("storage").?.object.iterator();
                var k: usize = 0;
                while (sit.next()) |kv| : (k += 1) try keys.print(ar, "{s}\"{s}\"", .{ if (k == 0) "" else ",", kv.key_ptr.* });
            }
            try keys.append(ar, ']');
            try calls.append(ar, .{ "eth_getProof", try std.fmt.allocPrint(ar, "[\"{s}\",{s},\"latest\"]", .{ c.addr, keys.items }) });
        }
        const resp = try r.batch(calls.items);
        for (resp, chunk, 0..) |x, c, k| {
            const v = result(x) orelse return try fail(ar, "eth_getProof({s}): {f}", .{ calls.items[k][1], json.fmt(x, .{}) });
            const pr = try parseProof(ar, v);
            zest.proof.verifyAccount(root, &pr) catch |e| return try fail(ar, "eth_getProof {s}: {t} against the head root", .{ c.addr, e });
            if (!std.mem.eql(u8, &pr.address, &try fx.hexAddr(c.addr))) return try fail(ar, "eth_getProof {s}: address", .{c.addr});
            if (c.a) |a| {
                if (pr.balance != try fx.hexU256(a.get("balance").?.string) or pr.nonce != try fx.hexU256(a.get("nonce").?.string)) return try fail(ar, "eth_getProof {s}: balance / nonce != postState", .{c.addr});
                const code = try fx.hexBytes(ar, a.get("code").?.string);
                if (!std.mem.eql(u8, &pr.code_hash, &P.keccak(code))) return try fail(ar, "eth_getProof {s}: codeHash != keccak(postState code)", .{c.addr});
                const sv = v.object.get("storageProof").?.array.items;
                var sit = a.get("storage").?.object.iterator();
                var si: usize = 0;
                while (sit.next()) |kv| : (si += 1) {
                    if (!std.mem.eql(u8, sv[si].object.get("key").?.string, kv.key_ptr.*)) return try fail(ar, "eth_getProof {s}: key {s} not echoed as spelled", .{ c.addr, kv.key_ptr.* });
                    if (pr.storage_proof[si].value != try fx.hexU256(kv.value_ptr.string)) return try fail(ar, "eth_getProof {s}: slot {s} != postState", .{ c.addr, kv.key_ptr.* });
                }
                _ = ctx.n_proof_slots.fetchAdd(si, .monotonic);
            } else if (pr.balance != 0 or pr.nonce != 0 or !std.mem.eql(u8, &pr.code_hash, &P.empty_code_hash)) return try fail(ar, "eth_getProof {s}: deleted account not empty", .{c.addr});
            _ = ctx.n_proofs.fetchAdd(1, .monotonic);
        }
    }
    // One historical proof: the first pre account at the genesis.
    var first = pre.iterator();
    if (first.next()) |kv| {
        const v = result(try r.call("eth_getProof", try std.fmt.allocPrint(ar, "[\"{s}\",[],\"earliest\"]", .{kv.key_ptr.*}))) orelse return "eth_getProof at earliest: error";
        const pr = try parseProof(ar, v);
        const groot = node.tree.header(node.tree.base).?.state_root;
        zest.proof.verifyAccount(groot, &pr) catch |e| return try fail(ar, "eth_getProof {s} at earliest: {t}", .{ kv.key_ptr.*, e });
        if (pr.balance != try fx.hexU256(kv.value_ptr.object.get("balance").?.string)) return "eth_getProof at earliest: balance != pre";
        _ = ctx.n_proofs.fetchAdd(1, .monotonic);
    }
    return null;
}

/// Parse + re-serialize (key order kept): a canonical text for comparisons.
fn canon(ar: Allocator, text: []const u8) ![]const u8 {
    return json.Stringify.valueAlloc(ar, try json.parseFromSliceLeaky(json.Value, ar, text, .{}), .{});
}

/// In-process reference: tx `index` of `n` from its parent state under the callTracer (withLog).
fn referenceCallTrace(ar: Allocator, node: *Node, n: *const zest.chain.tree.Node, index: usize) ![]const u8 {
    node.enter();
    defer node.leave();
    const cfg = node.spec.configAt(n.header.timestamp) orelse return error.UnsupportedFork;
    try node.tree.checkout(n.header.parent_hash);
    defer node.tree.checkout(node.tree.head) catch {};
    const anc = try node.tree.ancestry(ar, n.header.parent_hash);
    var ct: zest.evm.tracer.CallTracer = .{ .ar = ar, .cfg = .{ .with_log = true } };
    const t = ct.tracer();
    const o = zest.chain.trace.traceTx(std.heap.smp_allocator, ar, &cfg, node.st, &n.block.?, anc.hashes, anc.base, index, &t, &ct.log_base);
    try node.st.rollbackBlock();
    _ = try o;
    var out: std.Io.Writer.Allocating = .init(ar);
    try ct.writeJson(&out.writer);
    return out.written();
}

const GasOk = struct { gas: u64, ok: bool };

/// A -32005 "trace too large" for block `n` is acceptable when the in-process
/// reference traces of its txs (callTracer JSON) total ≥ a quarter of the cap.
fn capOk(ctx: *Ctx, ar: Allocator, node: *Node, n: *const zest.chain.tree.Node, v: json.Value, ntx: usize) !bool {
    const e = v.object.get("error") orelse return false;
    if (e.object.get("code").?.integer != zest.rpc.jsonrpc.limit_exceeded) return false;
    var total: usize = 0;
    for (0..ntx) |i| total += (try referenceCallTrace(ar, node, n, i)).len;
    if (ctx.verbose) std.debug.print("trace cap: block {d}, reference callTracer JSON {d} bytes (cap {d})\n", .{ n.header.number, total, node.user_opts.trace_max_bytes });
    if (total < node.user_opts.trace_max_bytes / 4) return false;
    _ = ctx.n_trace_cap.fetchAdd(1, .monotonic);
    _ = ctx.n_trace_cap_bytes.fetchMax(total, .monotonic);
    return true;
}

fn receiptGas(ar: Allocator, node: *Node, n: *const zest.chain.tree.Node) ![]const GasOk {
    const encs = try node.chain.receipts(ar, n.header.hash) orelse return error.NoReceipts;
    const out = try ar.alloc(GasOk, encs.len);
    var prev: u64 = 0;
    for (encs, out) |e, *o| {
        const rc = try zest.rpc.chaindata.decodeReceipt(ar, e);
        o.* = .{ .gas = rc.cumulative_gas - prev, .ok = rc.status };
        prev = rc.cumulative_gas;
    }
    return out;
}

fn checkTraces(ctx: *Ctx, r: *Rpc, ar: Allocator, node: *Node) !?[]const u8 {
    const blocks = try canonicalBlocks(ar, node);
    const cfg_call = "{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true}}";
    var first_tx = true;
    for (blocks) |n| {
        const b = &n.block.?;
        const rg = try receiptGas(ar, node, n);
        const bv = try r.call("debug_traceBlockByNumber", try std.fmt.allocPrint(ar, "[\"0x{x}\",{s}]", .{ n.header.number, cfg_call }));
        const bres = result(bv) orelse {
            // Over the per-request size cap: allowed only when the real trace is large (the
            // guard's estimate may be pessimistic, but within 4x of the in-process JSON).
            if (try capOk(ctx, ar, node, n, bv, b.txs.len)) continue;
            return try fail(ar, "debug_traceBlockByNumber {d}: {f}", .{ n.header.number, json.fmt(bv, .{}) });
        };
        if (bres != .array or bres.array.items.len != b.txs.len) return try fail(ar, "debug_traceBlockByNumber {d}: {d} results, {d} txs", .{ n.header.number, if (bres == .array) bres.array.items.len else 0, b.txs.len });
        for (b.txs, 0..) |*d, i| {
            const hp = try std.fmt.allocPrint(ar, "[\"0x{x}\",{s}]", .{ &d.hash, cfg_call });
            const tv = try r.call("debug_traceTransaction", hp);
            const tres = result(tv) orelse return try fail(ar, "debug_traceTransaction 0x{x}: {f}", .{ &d.hash, json.fmt(tv, .{}) }); // (a block under the cap: each tx is too)
            const got = try json.Stringify.valueAlloc(ar, tres, .{});
            const want = try canon(ar, try referenceCallTrace(ar, node, n, i));
            if (!std.mem.eql(u8, got, want)) return try fail(ar, "block {d} tx {d}: debug_traceTransaction != in-process traceTx\n     rpc: {s}\n     ref: {s}", .{ n.header.number, i, got, want });
            // vs the receipt.
            const top = tres.object;
            const gas: u64 = @intCast(try num(top.get("gasUsed")));
            if (gas != rg[i].gas) return try fail(ar, "block {d} tx {d}: callTracer gasUsed {d}, receipt {d}", .{ n.header.number, i, gas, rg[i].gas });
            if ((top.get("error") == null) != rg[i].ok) return try fail(ar, "block {d} tx {d}: callTracer error vs receipt status {any}", .{ n.header.number, i, rg[i].ok });
            // The block trace entry.
            const e = bres.array.items[i].object;
            if (!std.mem.eql(u8, &try fx.hexHash(str(e.get("txHash")).?), &d.hash)) return try fail(ar, "block {d} trace {d}: txHash", .{ n.header.number, i });
            if (!std.mem.eql(u8, try json.Stringify.valueAlloc(ar, e.get("result").?, .{}), got)) return try fail(ar, "block {d} tx {d}: traceBlockByNumber entry != traceTransaction", .{ n.header.number, i });
            _ = ctx.n_traced.fetchAdd(1, .monotonic);

            if (first_tx) {
                first_tx = false;
                const sv = try r.call("debug_traceTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{&d.hash}));
                if (result(sv)) |sr| {
                    const so = sr.object;
                    if (so.get("gas").?.integer != rg[i].gas) return try fail(ar, "block {d} tx {d}: struct logger gas {d}, receipt {d}", .{ n.header.number, i, so.get("gas").?.integer, rg[i].gas });
                    if (so.get("failed").?.bool == rg[i].ok) return try fail(ar, "block {d} tx {d}: struct logger failed vs status", .{ n.header.number, i });
                    _ = ctx.n_struct.fetchAdd(1, .monotonic);
                } else {
                    const code = sv.object.get("error").?.object.get("code").?.integer;
                    if (code != zest.rpc.jsonrpc.limit_exceeded) return try fail(ar, "struct logger: {f}", .{json.fmt(sv, .{})});
                    _ = ctx.n_struct_cap.fetchAdd(1, .monotonic);
                }
                const pv = try r.call("debug_traceTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\",{{\"tracer\":\"prestateTracer\",\"tracerConfig\":{{\"diffMode\":true}}}}]", .{&d.hash}));
                const pres = result(pv) orelse return try fail(ar, "prestateTracer: {f}", .{json.fmt(pv, .{})});
                if (pres.object.get("pre") == null or pres.object.get("post") == null) return "prestateTracer diffMode: no pre/post";
                _ = ctx.n_prestate.fetchAdd(1, .monotonic);
            }
        }
        _ = ctx.n_block_traces.fetchAdd(1, .monotonic);
    }
    // debug_traceCall = eth_call for the first `--estimates` txs.
    var done: usize = 0;
    for (blocks) |n| for (n.block.?.txs) |*d| {
        if (done >= ctx.estimates) return null;
        done += 1;
        const at = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{n.header.number - 1});
        const obj = try writeCallObject(ar, d, d.tx.gas_limit);
        const tv = try r.call("debug_traceCall", try std.fmt.allocPrint(ar, "[{s},{s},{{\"tracer\":\"callTracer\"}}]", .{ obj, at }));
        const cv = try r.call("eth_call", try std.fmt.allocPrint(ar, "[{s},{s}]", .{ obj, at }));
        const tres = result(tv) orelse {
            // Same refusal as eth_call (invalid message), else a failure.
            const capped = if (tv.object.get("error")) |e| e.object.get("code").?.integer == zest.rpc.jsonrpc.limit_exceeded else false;
            if (result(cv) != null and !capped) return try fail(ar, "debug_traceCall failed where eth_call succeeded: {f}", .{json.fmt(tv, .{})});
            continue;
        };
        if (result(cv)) |c| if (tres.object.get("error") == null) {
            const out = str(tres.object.get("output")) orelse "0x";
            if (!std.ascii.eqlIgnoreCase(out, c.string)) return try fail(ar, "debug_traceCall output {s} != eth_call {s}", .{ out, c.string });
        };
        _ = ctx.n_trace_calls.fetchAdd(1, .monotonic);
    };
    return null;
}
