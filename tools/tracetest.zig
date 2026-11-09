//! zest-tracetest: go-ethereum's tracer golden fixtures
//! (`eth/tracers/internal/tracetest/testdata/{call_tracer*,prestate_tracer*}/`).
//!
//!   zest-tracetest [--verbose] [--all] <dir-or-file>...
//!
//! Each case = genesis (config + alloc), block context, one signed tx, the
//! tracer's config and geth's result. Like geth's test it executes the tx on
//! the alloc (`transaction.applyTraced`, no system calls) under the tracer
//! named by the directory (`call_tracer*` → callTracer, `prestate_tracer*` →
//! prestateTracer) and compares the JSON (semantically: key order free, hex
//! strings case-insensitive).
//!
//! `--rpc`: the same cases through the node's JSON-RPC instead of the tracer
//! API: a `engine.Node` whose genesis is the alloc (number = context − 1,
//! the context's gas limit and base fee, gas used = target so the child keeps
//! the base fee, no blob gas), the tx sent with `eth_sendRawTransaction` over
//! HTTP (a sidecar-less blob tx through the pool's test switch), one block
//! built on the genesis with the context's timestamp / prevRandao /
//! coinbase (`chain.builder`, in process: the Engine API builds Prague+ only)
//! and imported with `engine_newPayloadV2/3/4`, then
//! `debug_traceTransaction(hash, {tracer, tracerConfig})` over HTTP on the
//! user port (127.0.0.1, ephemeral port) — i.e. from the block's parent
//! state with the block-start system calls, as for any mined tx. Prague
//! allocs without the 7002 / 7251 contracts get their code (needed to build;
//! never touched by the traced tx).
//!
//! Applicability: zest implements Shanghai … Osaka. A case is *native* when
//! its genesis config activates Shanghai (or later) at the context's
//! timestamp: it runs under that fork and must match exactly. The others
//! (Frontier … London rules) run under Shanghai with `--all` and are counted
//! separately: their gas and balances follow other rules, so only the
//! structure is meaningful there (reported, not a gate).

const std = @import("std");
const zest = @import("zest");
const fx = @import("fixture.zig");
const P = zest.primitives;
const rlp = zest.rlp;
const txdec = zest.chain.tx;
const tx_mod = zest.evm.transaction;
const interp = zest.evm.interpreter;
const tr = zest.evm.tracer;
const State = zest.evm.State;
const Fork = interp.Fork;
const json = std.json;
const Allocator = std.mem.Allocator;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var verbose = false;
    var all = false;
    var files: std.ArrayList([]const u8) = .empty;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
        } else if (std.mem.eql(u8, a, "--all")) {
            all = true;
        } else if (std.mem.eql(u8, a, "--ignore-gas")) {
            ignore_gas = true;
        } else if (std.mem.eql(u8, a, "--rpc")) {
            via_rpc = true;
        } else try fx.collect(init.io, arena, a, &files);
    }
    fx.sortPaths(files.items);
    var native: struct { pass: usize = 0, fail: usize = 0 } = .{};
    var other: struct { pass: usize = 0, fail: usize = 0, skipped: usize = 0 } = .{};
    for (files.items) |path| {
        var arena_state = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        const r = runFile(init.io, ar, path, all) catch |e| Outcome{ .native = true, .fail = try std.fmt.allocPrint(ar, "error {t}", .{e}) };
        if (r.skipped) {
            other.skipped += 1;
            if (verbose) std.debug.print("SKIP {s} (pre-Shanghai)\n", .{path});
            continue;
        }
        const tag = if (r.native) "" else " [pre-Shanghai rules, run as Shanghai]";
        if (r.fail) |why| {
            if (r.native) native.fail += 1 else other.fail += 1;
            if (r.native or verbose) std.debug.print("FAIL {s}{s}\n     {s}\n", .{ path, tag, why });
        } else {
            if (r.native) native.pass += 1 else other.pass += 1;
            if (verbose) std.debug.print("PASS {s} ({s}){s}\n", .{ path, r.fork, tag });
        }
    }
    std.debug.print("native (Shanghai+ fixtures, exact{s}): {d} / {d} passed\n", .{ if (via_rpc) ", through debug_traceTransaction over HTTP" else "", native.pass, native.pass + native.fail });
    if (all) {
        std.debug.print("pre-Shanghai fixtures run as Shanghai (not a gate): {d} / {d} match{s}\n", .{ other.pass, other.pass + other.fail, if (ignore_gas) " ignoring gas/gasUsed/balance" else " exactly" });
    } else std.debug.print("pre-Shanghai fixtures not applicable: {d} (--all runs them as Shanghai)\n", .{other.skipped});
    std.debug.print("TOTAL {d} / {d}\n", .{ native.pass, native.pass + native.fail });
    if (native.fail != 0) std.process.exit(1);
}

/// `--ignore-gas` (with `--all`, for the pre-Shanghai fixtures): skip the
/// gas-dependent fields (`gas`, `gasUsed`, `balance`) when comparing.
var ignore_gas = false;
/// `--rpc`: through debug_traceTransaction over HTTP (see the file comment).
var via_rpc = false;

fn gasKey(k: []const u8) bool {
    return std.mem.eql(u8, k, "gas") or std.mem.eql(u8, k, "gasUsed") or std.mem.eql(u8, k, "balance");
}

/// geth's harness re-marshals the expected result through its `callLog`
/// struct, so an older fixture's log without `index`/`position` means 0x0.
fn zeroDefault(k: []const u8, v: json.Value) bool {
    if (!std.mem.eql(u8, k, "index") and !std.mem.eql(u8, k, "position")) return false;
    return v == .string and std.mem.eql(u8, v.string, "0x0");
}

const Outcome = struct { native: bool, skipped: bool = false, fork: []const u8 = "", fail: ?[]const u8 = null };

fn num(v: json.Value) !u256 {
    return switch (v) {
        .integer => |i| @intCast(i),
        .number_string, .string => |s| if (std.mem.startsWith(u8, s, "0x")) fx.hexU256(s) else std.fmt.parseInt(u256, s, 10),
        else => error.BadNumber,
    };
}

fn optNum(o: json.ObjectMap, k: []const u8) !?u256 {
    const v = o.get(k) orelse return null;
    if (v == .null) return null;
    return try num(v);
}

fn activeAt(cfg: json.ObjectMap, key: []const u8, time: u64) !bool {
    const t = try optNum(cfg, key) orelse return false;
    return time >= t;
}

fn runFile(io: std.Io, ar: Allocator, path: []const u8, all: bool) !Outcome {
    const gpa = std.heap.smp_allocator;
    const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(64 << 20));
    const root = (try json.parseFromSliceLeaky(json.Value, ar, src, .{})).object;
    const genesis = root.get("genesis").?.object;
    const cfg = genesis.get("config").?.object;
    const ctx = root.get("context").?.object;
    const time: u64 = @intCast(try num(ctx.get("timestamp").?));
    const number: u64 = @intCast(try num(ctx.get("number").?));

    var fork: Fork = .shanghai;
    var native = true;
    if (try activeAt(cfg, "osakaTime", time)) {
        fork = .osaka;
    } else if (try activeAt(cfg, "pragueTime", time)) {
        fork = .prague;
    } else if (try activeAt(cfg, "cancunTime", time)) {
        fork = .cancun;
    } else if (!try activeAt(cfg, "shanghaiTime", time)) native = false;
    if (!native and !all) return .{ .native = false, .skipped = true };

    // Pre-state.
    var st = State.init(gpa);
    defer st.deinit();
    var ait = genesis.get("alloc").?.object.iterator();
    while (ait.next()) |kv| {
        const a = kv.value_ptr.object;
        const acct = try st.getOrCreate(try fx.hexAddr(kv.key_ptr.*));
        acct.nonce = if (try optNum(a, "nonce")) |n| @intCast(n) else 0;
        acct.balance = try optNum(a, "balance") orelse 0;
        if (a.get("code")) |c| {
            const code = try fx.hexBytes(ar, c.string);
            if (code.len > 0) {
                acct.code = code;
                acct.code_hash = P.keccak(code);
            }
        }
        if (a.get("storage")) |s| {
            var sit = s.object.iterator();
            while (sit.next()) |e| {
                const v = try fx.hexU256(e.value_ptr.string);
                if (v != 0) try acct.storage.put(gpa, try fx.hexU256(e.key_ptr.*), v);
            }
        }
    }
    st.endTx();

    // Block context (geth tracetest `toBlockContext`).
    const chain_id = try optNum(cfg, "chainId") orelse 1;
    const merged = if (try optNum(cfg, "terminalTotalDifficulty")) |t| t == 0 else false;
    var prevrandao: P.Hash = P.u256ToBytes(try optNum(ctx, "difficulty") orelse 0);
    if (merged) prevrandao = if (genesis.get("mixHash")) |m| try fx.hexHash(m.string) else P.zero_hash;
    const london = if (try optNum(cfg, "londonBlock")) |l| number >= l else false;
    var env: interp.BlockEnv = .{
        .fork = fork,
        .coinbase = try fx.hexAddr(ctx.get("miner").?.string),
        .number = number,
        .timestamp = time,
        .gas_limit = @intCast(try num(ctx.get("gasLimit").?)),
        .prevrandao = prevrandao,
        .base_fee = if (london) try optNum(ctx, "baseFeePerGas") orelse 0 else 0,
        // geth's harness: the excess computed from an empty parent → the minimum fee.
        .blob_base_fee = if (genesis.get("excessBlobGas") != null) 1 else 0,
        .chain_id = chain_id,
    };
    if (cfg.get("blobSchedule")) |bs| {
        const name = switch (fork) {
            .osaka => "osaka",
            .prague => "prague",
            else => "cancun",
        };
        if (bs.object.get(name)) |s| env.max_blobs_per_block = @intCast(try num(s.object.get("max").?));
    }

    // The transaction.
    const raw = try fx.hexBytes(ar, root.get("input").?.string);
    const item: rlp.Item = if (raw[0] >= 0xc0) try rlp.validate(raw) else .{ .kind = .bytes, .payload = raw, .raw = raw };
    const d = try txdec.decode(ar, item, chain_id);

    const dir = std.fs.path.basename(std.fs.path.dirname(path) orelse "");
    const tcfg: ?json.ObjectMap = if (root.get("tracerConfig")) |c| (if (c == .object) c.object else null) else null;
    const flag = struct {
        fn f(o: ?json.ObjectMap, k: []const u8) bool {
            const m = o orelse return false;
            const v = m.get(k) orelse return false;
            return v == .bool and v.bool;
        }
    }.f;
    var out: std.Io.Writer.Allocating = .init(ar);
    var gas_used: ?u64 = null;
    if (via_rpc) {
        const name: []const u8 = if (std.mem.startsWith(u8, dir, "call_tracer")) "callTracer" else if (std.mem.startsWith(u8, dir, "prestate_tracer")) "prestateTracer" else return error.UnknownTracerDir;
        const tcfg_json = if (root.get("tracerConfig")) |c| try json.Stringify.valueAlloc(ar, c, .{}) else "null";
        const cfg_json = try std.fmt.allocPrint(ar, "{{\"tracer\":\"{s}\",\"tracerConfig\":{s}}}", .{ name, tcfg_json });
        var sched: zest.chain.block.BlobSchedule = switch (fork) {
            .cancun => .{ .target = 3, .max = 6, .update_fraction = 3_338_477 },
            .shanghai => .{ .target = 0, .max = 0, .update_fraction = 0 },
            else => .{ .target = 6, .max = 9, .update_fraction = 5_007_716 },
        };
        if (cfg.get("blobSchedule")) |bs| if (bs.object.get(@tagName(fork))) |x| {
            sched = .{ .target = @intCast(try num(x.object.get("target").?)), .max = @intCast(try num(x.object.get("max").?)), .update_fraction = @intCast(try num(x.object.get("baseFeeUpdateFraction").?)) };
        };
        const res = traceViaRpc(io, ar, &st, fork, env, chain_id, sched, raw, &d, cfg_json) catch |e| return .{ .native = native, .fork = @tagName(fork), .fail = try std.fmt.allocPrint(ar, "rpc path: {t}", .{e}) };
        try out.writer.writeAll(res);
    } else if (std.mem.startsWith(u8, dir, "call_tracer")) {
        var ct: tr.CallTracer = .{ .ar = ar, .cfg = .{ .only_top_call = flag(tcfg, "onlyTopCall"), .with_log = flag(tcfg, "withLog") } };
        const t = ct.tracer();
        switch (try tx_mod.applyTraced(gpa, &st, env, &d.tx, &t)) {
            .ok => |rc| gas_used = rc.gas_used,
            .invalid => |why| return .{ .native = native, .fail = try std.fmt.allocPrint(ar, "tx invalid: {t}", .{why}) },
        }
        try ct.writeJson(&out.writer);
        if (ct.root) |r| if (r.gas_used != gas_used.?) return .{ .native = native, .fail = "top call gasUsed != receipt gas used" };
    } else if (std.mem.startsWith(u8, dir, "prestate_tracer")) {
        var pt: tr.PrestateTracer = .{ .ar = ar, .cfg = .{
            .diff_mode = flag(tcfg, "diffMode"),
            .disable_code = flag(tcfg, "disableCode"),
            .disable_storage = flag(tcfg, "disableStorage"),
            .include_empty = flag(tcfg, "includeEmpty"),
        } };
        const t = pt.tracer();
        switch (try tx_mod.applyTraced(gpa, &st, env, &d.tx, &t)) {
            .ok => {},
            .invalid => |why| return .{ .native = native, .fail = try std.fmt.allocPrint(ar, "tx invalid: {t}", .{why}) },
        }
        try pt.writeJson(&out.writer);
    } else return error.UnknownTracerDir;

    const got = try json.parseFromSliceLeaky(json.Value, ar, out.written(), .{});
    const want = root.get("result").?;
    var why: std.Io.Writer.Allocating = .init(ar);
    if (!try same(&why.writer, "result", got, want)) {
        try why.writer.print("\n     ours: {s}", .{out.written()});
        return .{ .native = native, .fork = @tagName(fork), .fail = why.written() };
    }
    return .{ .native = native, .fork = @tagName(fork) };
}

/// The `--rpc` path (file comment): returns debug_traceTransaction's result text.
fn traceViaRpc(io: std.Io, ar: Allocator, st: *State, fork: Fork, env: interp.BlockEnv, chain_id: u256, sched: zest.chain.block.BlobSchedule, raw: []const u8, d: *const txdec.Decoded, cfg_json: []const u8) ![]const u8 {
    const gpa = std.heap.smp_allocator;
    const blk = zest.chain.block;
    const builder = zest.chain.builder;
    const prague = fork.atLeast(.prague);
    const cancun = fork.atLeast(.cancun);
    if (prague) for (builder.system_contract_code) |k| {
        if (!std.mem.eql(u8, &k.a, &blk.withdrawal_request_address) and !std.mem.eql(u8, &k.a, &blk.consolidation_request_address)) continue;
        if (st.code(k.a).len != 0) continue;
        const a = try st.getOrCreate(k.a);
        const code = try fx.hexBytes(ar, k.hex);
        a.code = code;
        a.code_hash = P.keccak(code);
        a.nonce = 1;
    };
    st.endTx();
    var g = std.mem.zeroes(blk.Header);
    g.ommers_hash = blk.empty_ommers_hash;
    g.state_root = try st.stateRoot(gpa);
    g.transactions_root = zest.trie.empty_root;
    g.receipts_root = zest.trie.empty_root;
    g.withdrawals_root = zest.trie.empty_root;
    g.number = env.number - 1;
    g.timestamp = env.timestamp - 1;
    g.gas_limit = env.gas_limit;
    g.gas_used = env.gas_limit / 2; // = the target: the child keeps the base fee
    g.base_fee = env.base_fee;
    g.extra_data = "";
    g.no_blob_fields = !cancun;
    g.no_requests_hash = !prague;
    var empty_req = std.crypto.hash.sha2.Sha256.init(.{});
    g.requests_hash = empty_req.finalResult();
    g.hash = P.keccak(try blk.encodeHeader(ar, &g));
    const acts = [_]zest.chain.spec.Activation{.{ .name = @tagName(fork), .time = 0, .rules = fork, .blobs = sched }};
    const node = try zest.rpc.engine.Node.create(gpa, io, .{ .chain_id = chain_id, .forks = &acts }, st, g);
    defer node.destroy();
    node.pool.opts.accept_blobs_without_sidecar = true;
    node.build_opts.gas_limit_target = env.gas_limit;
    node.user_opts.apis.debug = true;

    const srv = zest.rpc.server;
    const server = try srv.Server.start(gpa, io, .{ .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) }, .secret = null, .max_body = zest.rpc.eth.user_max_body, .limits = zest.rpc.eth.user_limits }, zest.rpc.eth.handler(node));
    defer server.stop();
    const client = try srv.Client.connect(gpa, io, .{ .ip4 = std.Io.net.Ip4Address.loopback(server.port) });
    defer client.close();
    const post = struct {
        fn f(c: *srv.Client, a: Allocator, method: []const u8, params: []const u8) !json.Value {
            const r = try c.post(a, null, try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params }));
            const v = try json.parseFromSliceLeaky(json.Value, a, r.body, .{});
            return v.object.get("result") orelse {
                std.debug.print("{s}: {s}\n", .{ method, r.body });
                return error.RpcError;
            };
        }
    }.f;
    _ = try post(client, ar, "eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{raw}));

    // Build on the genesis (in process) and import through the Engine API handler.
    const payload_json = blk2: {
        node.enter();
        defer node.leave();
        const cfg = node.spec.configAt(env.timestamp) orelse return error.UnsupportedFork;
        try node.tree.checkout(g.hash);
        const anc = try node.tree.ancestry(ar, g.hash);
        var it = try node.pool.iterator(ar, st, blk.baseFee(&g));
        const attrs: builder.Attributes = .{ .timestamp = env.timestamp, .prev_randao = env.prevrandao, .fee_recipient = env.coinbase, .withdrawals = &.{}, .parent_beacon_block_root = @splat(0) };
        const built = try builder.build(gpa, ar, &cfg, st, &g, &attrs, node.build_opts, anc.hashes, anc.base, &it);
        if (built.block.txs.len != 1) return error.BuilderSkippedTheTx;
        var w: std.Io.Writer.Allocating = .init(ar);
        try zest.rpc.engine.Node.writePayload(&w.writer, &built);
        break :blk2 w.written();
    };
    const gp = try json.parseFromSliceLeaky(json.Value, ar, payload_json, .{});
    var ep = gp.object.get("executionPayload").?;
    var vh: std.ArrayList(u8) = .empty;
    try vh.append(ar, '[');
    if (d.tx.blob_hashes) |hs| for (hs, 0..) |h, i| try vh.print(ar, "{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &h });
    try vh.append(ar, ']');
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const np = if (prague)
        try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV4\",\"params\":[{f},{s},\"{s}\",{f}]}}", .{ json.fmt(ep, .{}), vh.items, z, json.fmt(gp.object.get("executionRequests").?, .{}) })
    else if (cancun)
        try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV3\",\"params\":[{f},{s},\"{s}\"]}}", .{ json.fmt(ep, .{}), vh.items, z })
    else blk2: {
        _ = ep.object.orderedRemove("blobGasUsed");
        _ = ep.object.orderedRemove("excessBlobGas");
        break :blk2 try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV2\",\"params\":[{f}]}}", .{json.fmt(ep, .{})});
    };
    const eh = node.handler();
    const st_resp = (try zest.rpc.jsonrpc.handle(ar, np, eh)).?;
    if (std.mem.indexOf(u8, st_resp, "\"VALID\"") == null) {
        std.debug.print("newPayload: {s}\n", .{st_resp});
        return error.PayloadNotValid;
    }
    const bh = ep.object.get("blockHash").?.string;
    _ = (try zest.rpc.jsonrpc.handle(ar, try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_forkchoiceUpdatedV3\",\"params\":[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]}}", .{ bh, z, z }), eh)).?;

    const res = try post(client, ar, "debug_traceTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\",{s}]", .{ &d.hash, cfg_json }));
    return json.Stringify.valueAlloc(ar, res, .{});
}

/// Semantic JSON equality (key order free, "0x…" strings case-insensitive);
/// describes the first difference.
fn same(w: *std.Io.Writer, path: []const u8, a: json.Value, b: json.Value) !bool {
    switch (b) {
        .object => |bo| {
            if (a != .object) return diff(w, path, a, b);
            const ao = a.object;
            var it = bo.iterator();
            while (it.next()) |kv| {
                if (ignore_gas and gasKey(kv.key_ptr.*)) continue;
                const sub = try std.fmt.allocPrint(std.heap.page_allocator, "{s}.{s}", .{ path, kv.key_ptr.* });
                const av = ao.get(kv.key_ptr.*) orelse {
                    try w.print("{s}: missing in ours (want {f})", .{ sub, std.json.fmt(kv.value_ptr.*, .{}) });
                    return false;
                };
                if (!try same(w, sub, av, kv.value_ptr.*)) return false;
            }
            var ait = ao.iterator();
            while (ait.next()) |kv| if (bo.get(kv.key_ptr.*) == null and !(ignore_gas and gasKey(kv.key_ptr.*)) and !zeroDefault(kv.key_ptr.*, kv.value_ptr.*)) {
                try w.print("{s}.{s}: extra in ours ({f})", .{ path, kv.key_ptr.*, std.json.fmt(kv.value_ptr.*, .{}) });
                return false;
            };
            return true;
        },
        .array => |barr| {
            if (a != .array) return diff(w, path, a, b);
            if (a.array.items.len != barr.items.len) {
                try w.print("{s}: {d} elements, want {d}", .{ path, a.array.items.len, barr.items.len });
                return false;
            }
            for (a.array.items, barr.items, 0..) |x, y, i| {
                const sub = try std.fmt.allocPrint(std.heap.page_allocator, "{s}[{d}]", .{ path, i });
                if (!try same(w, sub, x, y)) return false;
            }
            return true;
        },
        .string => |bs| {
            if (a != .string) return diff(w, path, a, b);
            if (std.mem.startsWith(u8, bs, "0x") and std.ascii.eqlIgnoreCase(a.string, bs)) return true;
            if (std.mem.eql(u8, a.string, bs)) return true;
            return diff(w, path, a, b);
        },
        .integer => |bi| {
            if (a == .integer and a.integer == bi) return true;
            return diff(w, path, a, b);
        },
        .bool => |bb| {
            if (a == .bool and a.bool == bb) return true;
            return diff(w, path, a, b);
        },
        .null => {
            if (a == .null) return true;
            return diff(w, path, a, b);
        },
        else => {
            if (std.meta.activeTag(a) == std.meta.activeTag(b)) return true;
            return diff(w, path, a, b);
        },
    }
}

fn diff(w: *std.Io.Writer, path: []const u8, a: json.Value, b: json.Value) !bool {
    try w.print("{s}: ours {f}, want {f}", .{ path, std.json.fmt(a, .{}), std.json.fmt(b, .{}) });
    return false;
}
