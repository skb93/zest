//! zest-rpcreplay: end-to-end test of the Engine API server. Replays EEST
//! `blockchain_tests_engine` fixtures over HTTP + JWT against a real
//! `rpc.server.Server` on 127.0.0.1 and checks every answer.
//!
//!   zest-rpcreplay [--fork Osaka|Prague] [--threads N] [--port-base 0|48600]
//!                  [--verbose] [--node <zest-engine> --node-cases N --scratch <dir>]
//!                  <dir-or-file>...
//!
//! Each worker thread serves one case at a time: a fresh `engine.Node` on the
//! case's genesis + pre-state behind a fresh server on 127.0.0.1 — an ephemeral
//! port by default (`--port-base 0`: bind port 0, read the bound port back; no
//! fixed range to collide with other runs on the host), or (port-base +
//! worker, < 48650) — so every case also exercises a clean start and stop. Per case:
//!   * every `engineNewPayloads` entry is sent as `engine_newPayloadV4`:
//!     `errorCode` → that JSON-RPC error; `validationError` → INVALID with a
//!     `validationError` and `latestValidHash` null or the parent; otherwise
//!     VALID with `latestValidHash` = blockHash, followed by
//!     `engine_forkchoiceUpdatedV3` (head = the payload, safe = finalized =
//!     genesis) which must be VALID with `payloadId: null`;
//!   * `eth_getBlockByNumber("latest")` must be the fixture's `lastblockhash`
//!     (`eth_blockNumber` agreeing) — only forkchoiceUpdated moves the head;
//!   * forkchoice edge cases: unknown head → SYNCING; unknown finalized →
//!     -38002; missing safeBlockHash → -32602; payloadAttributes with
//!     timestamp ≤ head → -38003, malformed → -38003, valid → VALID with a
//!     payloadId whose getPayload (V5 for Osaka, V4 for Prague; the other
//!     version -38005) builds on the head — or -32000 with a reason when the
//!     chain cannot carry a block (counted as unbuildable); a newPayloadV4 with
//!     3 params → -32602; then the head is unchanged (building leaves the
//!     state at the head);
//!   * in-process: the node's state at the head has the head's state root
//!     (from scratch), and the fixture's postState hashes to it.
//! The first case of every worker also checks authentication (no token, wrong
//! secret, stale `iat`, `alg: none` → HTTP 401; a valid token → 200) and the
//! JSON-RPC framing (malformed JSON → -32700, empty batch → -32600, a batch
//! with an unknown method), `engine_exchangeCapabilities`,
//! `engine_getClientVersionV1`, `engine_getBlobsV1/V2`.
//!
//! `--node`: additionally runs the first N runnable cases against the real
//! `zest-engine` binary (spawned per case with `--port 0`: it binds an ephemeral port and
//! logs it, the replay reads it from the child's stderr log; with a fixed `--port-base` a free
//! port of 127.0.0.1:48650-48689; JWT secret written to `--scratch`), stopped through stdin
//! EOF; it must exit 0.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const jwt = zest.rpc.jwt;
const srv = zest.rpc.server;
const Node = zest.rpc.engine.Node;
const json = std.json;
const Allocator = std.mem.Allocator;
const fx = @import("fixture.zig");
const Stats = fx.Stats;

const secret: jwt.Secret = P.hexBytes(32, "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90");
const wrong_secret: jwt.Secret = P.hexBytes(32, "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f91");
const zero_hex = "0x0000000000000000000000000000000000000000000000000000000000000000";

const Ctx = struct {
    io: std.Io,
    files: []const []const u8,
    next: std.atomic.Value(usize) = .init(0),
    next_log: std.atomic.Value(usize) = .init(0),
    fork: []const u8,
    fork_id: zest.evm.interpreter.Fork,
    verbose: bool,
    port_base: u16,
    per_file: []Stats,
    printed: std.atomic.Value(usize) = .init(0),
    // Totals over all cases (HTTP calls checked).
    n_valid: std.atomic.Value(usize) = .init(0),
    n_invalid: std.atomic.Value(usize) = .init(0),
    n_error: std.atomic.Value(usize) = .init(0),
    n_fcu: std.atomic.Value(usize) = .init(0),
    n_edge: std.atomic.Value(usize) = .init(0),
    /// fcU with valid attributes: payload built + fetched, or -32000 (unbuildable).
    n_built: std.atomic.Value(usize) = .init(0),
    n_unbuildable: std.atomic.Value(usize) = .init(0),
    n_auth: std.atomic.Value(usize) = .init(0),
    n_framing: std.atomic.Value(usize) = .init(0),
    n_requests: std.atomic.Value(usize) = .init(0),
    n_servers: std.atomic.Value(usize) = .init(0),
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Osaka";
    var verbose = false;
    var threads_n: ?usize = null;
    var port_base: u16 = 0;
    var node_bin: ?[]const u8 = null;
    var node_cases: usize = 0;
    var scratch: ?[]const u8 = null;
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
        } else if (std.mem.eql(u8, a, "--node")) {
            i += 1;
            node_bin = args[i];
        } else if (std.mem.eql(u8, a, "--node-cases")) {
            i += 1;
            node_cases = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--scratch")) {
            i += 1;
            scratch = args[i];
        } else try fx.collect(io, arena, a, &files);
    }
    fx.sortPaths(files.items);
    const fork_id = try fx.parseFork(fork);
    const n = @min(threads_n orelse (std.Thread.getCpuCount() catch 2), 48);
    if (port_base != 0 and (port_base < 48600 or port_base + n > 48650)) {
        std.debug.print("ports must stay in 48600..48649 (base {d}, {d} workers), or --port-base 0 (default: ephemeral ports)\n", .{ port_base, n });
        std.process.exit(2);
    }

    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    var ctx: Ctx = .{ .io = io, .files = files.items, .fork = fork, .fork_id = fork_id, .verbose = verbose, .port_base = port_base, .per_file = per_file };
    const threads = try arena.alloc(std.Thread, n);
    for (threads, 0..) |*t, w| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{ &ctx, w, n });
    for (threads) |t| t.join();

    std.debug.print("http: {d} requests, {d} server start/stops; newPayload valid {d} invalid {d} rpc-error {d}; forkchoiceUpdated {d}; edge checks {d}; payloads built {d}, unbuildable {d}; auth checks {d}; framing checks {d}\n", .{
        ctx.n_requests.raw, ctx.n_servers.raw, ctx.n_valid.raw, ctx.n_invalid.raw, ctx.n_error.raw, ctx.n_fcu.raw, ctx.n_edge.raw, ctx.n_built.raw, ctx.n_unbuildable.raw, ctx.n_auth.raw, ctx.n_framing.raw,
    });

    var node_fail = false;
    if (node_bin) |bin| {
        const dir = scratch orelse {
            std.debug.print("--node needs --scratch <dir>\n", .{});
            std.process.exit(2);
        };
        node_fail = !(try runNodeCases(&ctx, arena, bin, dir, node_cases));
    }
    try reportNoExit(&ctx, arena, files.items, per_file, node_fail);
}

fn reportNoExit(ctx: *Ctx, arena: Allocator, files: []const []const u8, per_file: []const Stats, node_fail: bool) !void {
    if (node_fail) {
        // fx.report exits non-zero itself on failures; make sure a node failure does too.
        var total: Stats = .{};
        for (per_file) |s| total.add(s);
        std.debug.print("TOTAL ({s}): pass {d}  fail {d}  unsupported {d}  (+ zest-engine binary run FAILED)\n", .{ ctx.fork, total.pass, total.fail, total.unsupported });
        std.process.exit(1);
    }
    try fx.report(ctx.io, arena, files, per_file, "blockchain_tests_engine/", ctx.fork, ctx.verbose);
}

fn worker(ctx: *Ctx, w: usize, n: usize) void {
    var first = true;
    var ports_buf: [50]u16 = undefined;
    var np: usize = 0;
    var p: usize = ctx.port_base + w;
    if (ctx.port_base == 0) {
        ports_buf[0] = 0; // ephemeral: the kernel picks a free port, read back from the server
        np = 1;
    } else while (p < 48650) : (p += n) {
        ports_buf[np] = @intCast(p);
        np += 1;
    }
    const ports = ports_buf[0..np];
    while (true) {
        const idx = ctx.next.fetchAdd(1, .monotonic);
        if (idx >= ctx.files.len) return;
        ctx.per_file[idx] = runFile(ctx, ctx.files[idx], ports, &first) catch |e| blk2: {
            std.debug.print("{s}: error {t}\n", .{ ctx.files[idx], e });
            break :blk2 .{ .fail = 1 };
        };
    }
}

fn unsupportedVersion(t: json.ObjectMap) bool {
    for (t.get("engineNewPayloads").?.array.items) |p| {
        if (!std.mem.eql(u8, p.object.get("newPayloadVersion").?.string, "4")) return true;
        if (!std.mem.eql(u8, p.object.get("forkchoiceUpdatedVersion").?.string, "3")) return true;
    }
    return false;
}

fn runFile(ctx: *Ctx, path: []const u8, ports: []const u16, first: *bool) !Stats {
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
        const reason = try runCase(ctx, case_arena.allocator(), t, spec, ports, first.*);
        first.* = false;
        if (reason) |r| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, r });
        } else stats.pass += 1;
    }
    return stats;
}

fn nowSecs(io: std.Io) i64 {
    return @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
}

/// One keep-alive client with a valid token per request.
const Rpc = struct {
    ctx: *Ctx,
    client: *srv.Client,
    ar: Allocator,
    id: usize = 0,

    fn bearer(r: *Rpc) ![]const u8 {
        var buf: [256]u8 = undefined;
        const tok = try jwt.sign(&buf, &secret, nowSecs(r.ctx.io));
        return std.fmt.allocPrint(r.ar, "Bearer {s}", .{tok});
    }

    /// Raw body → parsed response (HTTP 200 required).
    fn raw(r: *Rpc, body: []const u8) !json.Value {
        _ = r.ctx.n_requests.fetchAdd(1, .monotonic);
        const resp = try r.client.post(r.ar, try r.bearer(), body);
        if (resp.status != 200) return error.HttpStatusNot200;
        return json.parseFromSliceLeaky(json.Value, r.ar, resp.body, .{});
    }

    fn call(r: *Rpc, method: []const u8, params_json: []const u8) !json.Value {
        r.id += 1;
        const body = try std.fmt.allocPrint(r.ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ r.id, method, params_json });
        const v = try r.raw(body);
        if (v != .object) return error.ResponseNotObject;
        const id = v.object.get("id") orelse return error.ResponseWithoutId;
        if (id != .integer or id.integer != r.id) return error.ResponseIdMismatch;
        return v;
    }
};

fn errCode(v: json.Value) ?i64 {
    const e = v.object.get("error") orelse return null;
    const c = e.object.get("code") orelse return null;
    return if (c == .integer) c.integer else null;
}

fn result(v: json.Value) ?json.Value {
    return v.object.get("result");
}

fn str(v: ?json.Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn eqlStr(a: ?[]const u8, b: []const u8) bool {
    return if (a) |x| std.ascii.eqlIgnoreCase(x, b) else false;
}

fn isNull(v: ?json.Value) bool {
    return if (v) |x| x == .null else false;
}

fn fail(ar: Allocator, comptime fmt: []const u8, args: anytype) ![]const u8 {
    return std.fmt.allocPrint(ar, fmt, args);
}

fn runCase(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, spec: zest.chain.spec.ChainSpec, ports: []const u16, first: bool) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var st = State.init(gpa);
    defer st.deinit();
    const genesis = fx.loadEngineCase(gpa, ar, t, &st) catch |e| return try fail(ar, "case setup: {t}", .{e});
    const node = try Node.create(gpa, ctx.io, spec, &st, genesis);
    defer node.destroy();

    // The worker's ports (base + w, base + w + n, ... < 48650): a port can be held by one of this
    // host's outgoing connections (the ephemeral range covers 486xx), so try the next on AddressInUse.
    var address: std.Io.net.IpAddress = undefined;
    const server = for (ports) |port| {
        address = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
        break srv.Server.start(gpa, ctx.io, .{ .address = address, .secret = secret }, node.handler()) catch |e| switch (e) {
            error.AddressInUse => continue,
            else => return e,
        };
    } else return error.AddressInUse;
    address = .{ .ip4 = std.Io.net.Ip4Address.loopback(server.port) }; // port 0: the bound one
    // Stopped before the client closes (below), so the TIME_WAIT side is the server's
    // SO_REUSEADDR socket and the port can be bound again right away.
    var server_up = true;
    defer if (server_up) server.stop();
    _ = ctx.n_servers.fetchAdd(1, .monotonic);

    if (first) if (try authChecks(ctx, ar, address)) |why| return why;
    const client = try srv.Client.connect(gpa, ctx.io, address);
    defer client.close();
    var r: Rpc = .{ .ctx = ctx, .client = client, .ar = ar };
    if (first) if (try framingChecks(ctx, &r, spec)) |why| return why;

    if (try replay(ctx, &r, ar, t, genesis)) |why| return why;
    server.stop();
    server_up = false;

    // In-process: the node's state at the head is exactly the head's state.
    try node.checkoutHead();
    const head = node.tree.header(node.tree.head).?.*;
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &head.state_root)) return "node state at the head != head state root";
    var post = State.init(gpa);
    defer post.deinit();
    try fx.loadAlloc(gpa, ar, &post, t.get("postState").?.object);
    if (!std.mem.eql(u8, &(try post.stateRoot(gpa)), &head.state_root)) return "fixture postState root != head state root";
    return null;
}

/// The fixture's payloads over HTTP, then the head and the forkchoice edge cases.
fn replay(ctx: *Ctx, r: *Rpc, ar: Allocator, t: json.ObjectMap, genesis: blk.Header) !?[]const u8 {
    const genesis_hex = try std.fmt.allocPrint(ar, "0x{x}", .{&genesis.hash});
    var head_hex: []const u8 = genesis_hex;
    var head_ts: u64 = genesis.timestamp;
    for (t.get("engineNewPayloads").?.array.items, 0..) |pj, pi| {
        const p = pj.object;
        const expect_code: ?i64 = if (p.get("errorCode")) |c| try std.fmt.parseInt(i64, c.string, 10) else null;
        const expect_invalid = p.get("validationError") != null;
        const params = try json.Stringify.valueAlloc(ar, p.get("params").?, .{});
        const v = try r.call("engine_newPayloadV4", params);
        const pobj = p.get("params").?.array.items[0].object;
        const block_hash = str(pobj.get("blockHash")) orelse return "fixture payload without blockHash";
        const parent_hash = str(pobj.get("parentHash")) orelse return "fixture payload without parentHash";

        if (expect_code) |c| {
            if (errCode(v) != c) return try fail(ar, "payload {d}: expected JSON-RPC error {d}, got {s}", .{ pi, c, try json.Stringify.valueAlloc(ar, v, .{}) });
            _ = ctx.n_error.fetchAdd(1, .monotonic);
            continue;
        }
        const res = result(v) orelse return try fail(ar, "payload {d}: error {s}", .{ pi, try json.Stringify.valueAlloc(ar, v, .{}) });
        if (res != .object) return try fail(ar, "payload {d}: result not an object", .{pi});
        const status = str(res.object.get("status"));
        const lvh = res.object.get("latestValidHash");
        if (expect_invalid) {
            if (!eqlStr(status, "INVALID")) return try fail(ar, "payload {d}: expected INVALID ({s}), got {s}", .{ pi, p.get("validationError").?.string, status orelse "?" });
            if (str(res.object.get("validationError")) == null) return try fail(ar, "payload {d}: INVALID without validationError", .{pi});
            if (!isNull(lvh) and !eqlStr(str(lvh), parent_hash)) return try fail(ar, "payload {d}: INVALID latestValidHash {s} is neither null nor the parent", .{ pi, str(lvh) orelse "?" });
            _ = ctx.n_invalid.fetchAdd(1, .monotonic);
            continue;
        }
        if (!eqlStr(status, "VALID")) return try fail(ar, "payload {d}: expected VALID, got {s} ({s})", .{ pi, status orelse "?", str(res.object.get("validationError")) orelse "" });
        if (!eqlStr(str(lvh), block_hash)) return try fail(ar, "payload {d}: VALID latestValidHash != blockHash", .{pi});
        _ = ctx.n_valid.fetchAdd(1, .monotonic);

        // The fixture's next payload builds on this one: make it the head.
        const fv = try r.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ block_hash, genesis_hex, genesis_hex }));
        const fres = result(fv) orelse return try fail(ar, "payload {d}: forkchoiceUpdated error {s}", .{ pi, try json.Stringify.valueAlloc(ar, fv, .{}) });
        const ps = fres.object.get("payloadStatus") orelse return "forkchoiceUpdated without payloadStatus";
        if (!eqlStr(str(ps.object.get("status")), "VALID")) return try fail(ar, "payload {d}: forkchoiceUpdated status {s}", .{ pi, str(ps.object.get("status")) orelse "?" });
        if (!eqlStr(str(ps.object.get("latestValidHash")), block_hash)) return try fail(ar, "payload {d}: forkchoiceUpdated latestValidHash != head", .{pi});
        if (!isNull(fres.object.get("payloadId"))) return try fail(ar, "payload {d}: forkchoiceUpdated payloadId not null", .{pi});
        _ = ctx.n_fcu.fetchAdd(1, .monotonic);
        head_hex = block_hash;
        head_ts = try fx.hexU64(str(pobj.get("timestamp")).?);
    }

    const last = t.get("lastblockhash").?.string;
    if (!eqlStr(head_hex, last)) return "the fixture's last VALID payload != lastblockhash";
    if (try checkLatest(r, ar, last)) |why| return why;

    // Forkchoice / params edge cases; none may move the head.
    const fcs = struct {
        fn f(a: Allocator, head: []const u8, safe: []const u8, fin: []const u8, attrs: []const u8) ![]const u8 {
            return std.fmt.allocPrint(a, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},{s}]", .{ head, safe, fin, attrs });
        }
    }.f;
    const unknown = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const attrs = struct {
        fn f(a: Allocator, ts: u64) ![]const u8 {
            return std.fmt.allocPrint(a, "{{\"timestamp\":\"0x{x}\",\"prevRandao\":\"" ++ zero_hex ++ "\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"" ++ zero_hex ++ "\"}}", .{ts});
        }
    }.f;
    {
        const v = try r.call("engine_forkchoiceUpdatedV3", try fcs(ar, unknown, zero_hex, zero_hex, "null"));
        const res = result(v) orelse return "fcu(unknown head): error";
        const ps = res.object.get("payloadStatus").?;
        if (!eqlStr(str(ps.object.get("status")), "SYNCING") or !isNull(ps.object.get("latestValidHash"))) return "fcu(unknown head): not SYNCING/null";
    }
    if (errCode(try r.call("engine_forkchoiceUpdatedV3", try fcs(ar, last, zero_hex, unknown, "null"))) != -38002) return "fcu(unknown finalized): not -38002";
    if (errCode(try r.call("engine_forkchoiceUpdatedV3", try fcs(ar, last, unknown, zero_hex, "null"))) != -38002) return "fcu(unknown safe): not -38002";
    if (errCode(try r.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ last, zero_hex }))) != -32602) return "fcu(no safeBlockHash): not -32602";
    if (errCode(try r.call("engine_forkchoiceUpdatedV3", try fcs(ar, last, zero_hex, zero_hex, try attrs(ar, head_ts)))) != -38003) return "fcu(attributes, timestamp = head): not -38003";
    if (errCode(try r.call("engine_forkchoiceUpdatedV3", try fcs(ar, last, zero_hex, zero_hex, "{\"timestamp\":\"0x1\"}"))) != -38003) return "fcu(malformed attributes): not -38003";
    {
        // (A head at timestamp 2^64-1 has no valid successor timestamp: skip.)
        const next_ts = std.math.add(u64, head_ts, 1) catch std.math.maxInt(u64);
        const v = try r.call("engine_forkchoiceUpdatedV3", try fcs(ar, last, genesis_hex, genesis_hex, try attrs(ar, next_ts)));
        if (next_ts == head_ts) {
            if (errCode(v) != -38003) return "fcu(attributes, timestamp = head = 2^64-1): not -38003";
        } else if (result(v)) |res| {
            // A payload is built on the head: fetch it with the version of its fork.
            const ps = res.object.get("payloadStatus") orelse return "fcu(valid attributes): no payloadStatus";
            if (!eqlStr(str(ps.object.get("status")), "VALID")) return "fcu(valid attributes): not VALID";
            const id = str(res.object.get("payloadId")) orelse return "fcu(valid attributes): no payloadId";
            if (id.len != 18) return "fcu(valid attributes): payloadId is not 8 bytes";
            const idp = try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id});
            const v5 = try r.call("engine_getPayloadV5", idp);
            const v4 = try r.call("engine_getPayloadV4", idp);
            const got = result(v5) orelse result(v4) orelse return "getPayload: neither V4 nor V5 answered";
            if (result(v5) != null and errCode(v4) != -38005) return "getPayload: V5 answered but V4 not -38005";
            if (result(v4) != null and errCode(v5) != -38005) return "getPayload: V4 answered but V5 not -38005";
            const ep = got.object.get("executionPayload") orelse return "getPayload: no executionPayload";
            if (!eqlStr(str(ep.object.get("parentHash")), last)) return "getPayload: parentHash != head";
            if (got.object.get("shouldOverrideBuilder") == null or got.object.get("blockValue") == null or
                got.object.get("blobsBundle") == null or got.object.get("executionRequests") == null) return "getPayload: missing field";
            _ = ctx.n_built.fetchAdd(1, .monotonic);
        } else {
            // Unbuildable on this chain (e.g. a test's broken system contract): -32000 with the reason.
            if (errCode(v) != -32000) return "fcu(valid attributes): neither a payloadId nor -32000";
            const data = v.object.get("error").?.object.get("data") orelse return "fcu(valid attributes): no data";
            if (data != .object or str(data.object.get("err")) == null) return "fcu(valid attributes): no data.err";
            _ = ctx.n_unbuildable.fetchAdd(1, .monotonic);
        }
    }
    if (errCode(try r.call("engine_newPayloadV4", "[{},[],\"" ++ zero_hex ++ "\"]")) != -32602) return "newPayloadV4 with 3 params: not -32602";
    if (errCode(try r.call("engine_getPayloadV5", "[\"0x0000000000000001\"]")) != -38001) return "getPayloadV5: not -38001";
    _ = ctx.n_edge.fetchAdd(9, .monotonic);
    return try checkLatest(r, ar, last);
}

fn checkLatest(r: *Rpc, ar: Allocator, want: []const u8) !?[]const u8 {
    const v = try r.call("eth_getBlockByNumber", "[\"latest\",false]");
    const b = result(v) orelse return "eth_getBlockByNumber: error";
    if (b != .object) return "eth_getBlockByNumber(latest): null";
    if (!eqlStr(str(b.object.get("hash")), want)) return try fail(ar, "head {s} != {s}", .{ str(b.object.get("hash")) orelse "?", want });
    const bn = try r.call("eth_blockNumber", "[]");
    if (!eqlStr(str(result(bn)), str(b.object.get("number")) orelse "")) return "eth_blockNumber != latest block number";
    const byhash = try r.call("eth_getBlockByHash", try std.fmt.allocPrint(ar, "[\"{s}\",true]", .{want}));
    const bh = result(byhash) orelse return "eth_getBlockByHash: error";
    if (bh != .object or !eqlStr(str(bh.object.get("hash")), want)) return "eth_getBlockByHash(head) mismatch";
    return null;
}

/// HTTP 401 for every bad token, 200 for a good one (fresh connection each:
/// the server closes the connection after a 401).
fn authChecks(ctx: *Ctx, ar: Allocator, address: std.Io.net.IpAddress) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}";
    const now = nowSecs(ctx.io);
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;
    var b4: [256]u8 = undefined;
    var b5: [256]u8 = undefined;
    const Case = struct { name: []const u8, auth: ?[]const u8, want: u16 };
    const cases = [_]Case{
        .{ .name = "no Authorization header", .auth = null, .want = 401 },
        .{ .name = "wrong secret", .auth = try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&b1, &wrong_secret, now)}), .want = 401 },
        .{ .name = "iat 120 s old", .auth = try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&b2, &secret, now - 120)}), .want = 401 },
        .{ .name = "iat 120 s ahead", .auth = try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&b3, &secret, now + 120)}), .want = 401 },
        .{ .name = "alg none", .auth = try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.signRaw(&b4, &secret, "{\"alg\":\"none\"}", try std.fmt.allocPrint(ar, "{{\"iat\":{d}}}", .{now}))}), .want = 401 },
        .{ .name = "garbage token", .auth = "Bearer not.a.jwt", .want = 401 },
        .{ .name = "valid token", .auth = try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&b5, &secret, now)}), .want = 200 },
    };
    for (cases) |c| {
        const client = try srv.Client.connect(gpa, ctx.io, address);
        defer client.close();
        _ = ctx.n_requests.fetchAdd(1, .monotonic);
        const resp = try client.post(ar, c.auth, body);
        if (resp.status != c.want) return try fail(ar, "auth ({s}): HTTP {d}, expected {d}", .{ c.name, resp.status, c.want });
        if (c.want == 401 and std.mem.indexOf(u8, resp.body, "\"result\"") != null) return try fail(ar, "auth ({s}): 401 with a result", .{c.name});
        _ = ctx.n_auth.fetchAdd(1, .monotonic);
    }
    return null;
}

fn framingChecks(ctx: *Ctx, r: *Rpc, spec: zest.chain.spec.ChainSpec) !?[]const u8 {
    const ar = r.ar;
    {
        const v = try r.raw("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":");
        if (errCode(v) != -32700 or !isNull(v.object.get("id"))) return "malformed JSON: not -32700 with id null";
    }
    if (errCode(try r.raw("[]")) != -32600) return "empty batch: not -32600";
    if (errCode(try r.raw("{\"jsonrpc\":\"2.0\",\"id\":5,\"params\":[]}")) != -32600) return "request without method: not -32600";
    {
        const v = try r.raw("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"engine_bogusV9\",\"params\":[]},{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_blockNumber\",\"params\":[]}]");
        if (v != .array or v.array.items.len != 3) return "batch: not 3 responses";
        const want_chain = try std.fmt.allocPrint(ar, "0x{x}", .{spec.chain_id});
        if (!eqlStr(str(result(v.array.items[0])), want_chain)) return "batch: eth_chainId wrong";
        if (errCode(v.array.items[1]) != -32601) return "batch: unknown method not -32601";
        if (!eqlStr(str(result(v.array.items[2])), "0x0")) return "batch: eth_blockNumber at genesis != 0x0";
    }
    {
        const v = try r.call("engine_exchangeCapabilities", "[[\"engine_newPayloadV4\",\"engine_forkchoiceUpdatedV3\",\"engine_getPayloadV5\"]]");
        const caps = result(v) orelse return "exchangeCapabilities: error";
        var has_np = false;
        for (caps.array.items) |c| {
            if (eqlStr(str(c), "engine_newPayloadV4")) has_np = true;
            if (eqlStr(str(c), "engine_exchangeCapabilities")) return "exchangeCapabilities lists itself";
        }
        if (!has_np) return "exchangeCapabilities: no engine_newPayloadV4";
    }
    {
        const v = try r.call("engine_getClientVersionV1", "[{\"code\":\"LH\",\"name\":\"Lighthouse\",\"version\":\"v8\",\"commit\":\"0x01020304\"}]");
        const cv = result(v) orelse return "getClientVersionV1: error";
        if (cv != .array or cv.array.items.len != 1 or !eqlStr(str(cv.array.items[0].object.get("name")), "zest")) return "getClientVersionV1: wrong";
    }
    {
        var many: std.ArrayList(u8) = .empty;
        try many.appendSlice(ar, "[[");
        for (0..129) |k| try many.print(ar, "{s}\"" ++ zero_hex ++ "\"", .{if (k == 0) "" else ","});
        try many.appendSlice(ar, "]]");
        if (errCode(try r.call("engine_getBlobsV2", many.items)) != -38004) return "getBlobsV2(129): not -38004";
        if (!isNull(result(try r.call("engine_getBlobsV2", "[[\"" ++ zero_hex ++ "\"]]")))) return "getBlobsV2: not null";
    }
    _ = ctx.n_framing.fetchAdd(8, .monotonic);
    return null;
}

// --- the real binary ---------------------------------------------------------

fn runNodeCases(ctx: *Ctx, arena: Allocator, bin: []const u8, scratch: []const u8, max_cases: usize) !bool {
    const io = ctx.io;
    const gpa = std.heap.smp_allocator;
    const secret_path = try std.fs.path.join(arena, &.{ scratch, "rpcreplay-jwt.hex" });
    var hex: [64]u8 = undefined;
    _ = std.fmt.bufPrint(&hex, "{x}", .{&secret}) catch unreachable;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = secret_path, .data = &hex });

    var done: usize = 0;
    var ok: usize = 0;
    files: for (ctx.files) |path| {
        if (done >= max_cases) break;
        var fa = std.heap.ArenaAllocator.init(gpa);
        defer fa.deinit();
        const ar = fa.allocator();
        const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 30));
        const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});
        var it = root.object.iterator();
        while (it.next()) |kv| {
            const t = kv.value_ptr.object;
            switch (try fx.caseSpec(ar, t, ctx.fork, ctx.fork_id)) {
                .run => {},
                else => continue,
            }
            if (unsupportedVersion(t)) continue;
            // A free port of 48650..48689 (48690+ are the unit tests'): nothing may answer on it
            // before the child starts, or the replay would talk to someone else's server.
            // The child may still find the port taken by an outgoing connection: retry on the next.
            var attempt: usize = 0;
            const why = while (true) : (attempt += 1) {
                const port: u16 = if (ctx.port_base == 0) 0 else p: for (0..40) |k| {
                    const cand: u16 = @intCast(48650 + (done + attempt + k) % 40);
                    const probe = srv.Client.connect(gpa, io, .{ .ip4 = std.Io.net.Ip4Address.loopback(cand) }) catch break :p cand;
                    probe.close();
                } else return error.NoFreePort;
                break runNodeCase(ctx, ar, bin, secret_path, path, kv.key_ptr.*, t, port) catch |e| switch (e) {
                    error.ChildAddressInUse => if (attempt < 5) continue else return e,
                    else => return e,
                };
            };
            done += 1;
            if (why) |w| {
                std.debug.print("FAIL (zest-engine) {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, w });
            } else ok += 1;
            continue :files; // one case per file
        }
    }
    std.debug.print("zest-engine binary: {d} / {d} cases pass\n", .{ ok, done });
    return ok == done and done > 0;
}

fn runNodeCase(ctx: *Ctx, ar: Allocator, bin: []const u8, secret_path: []const u8, path: []const u8, name: []const u8, t: json.ObjectMap, port: u16) !?[]const u8 {
    const io = ctx.io;
    const gpa = std.heap.smp_allocator;
    var port_buf: [8]u8 = undefined;
    const port_s = try std.fmt.bufPrint(&port_buf, "{d}", .{port});
    // The child's stderr goes to <scratch>/zest-engine-<port>.log (quoted on failure; port 0:
    // the child binds an ephemeral port and logs it, `listening on 127.0.0.1:N`).
    const log_path = try std.fmt.allocPrint(ar, "{s}/zest-engine-{d}-{d}.log", .{ std.fs.path.dirname(secret_path).?, port, ctx.next_log.fetchAdd(1, .monotonic) });
    const log_file = try std.Io.Dir.cwd().createFile(io, log_path, .{});
    defer log_file.close(io);
    var child = try std.process.spawn(io, .{
        .argv = &.{ bin, "--jwt-secret", secret_path, "--fixture", path, "--case", name, "--addr", "127.0.0.1", "--port", port_s, "--exit-on-stdin-eof" },
        .stdin = .pipe,
        .stdout = .ignore,
        .stderr = .{ .file = log_file },
    });
    var waited = false;
    defer if (!waited) {
        child.kill(io);
    };

    var bound = port;
    if (port == 0) {
        // Wait for the child's "listening on" line (it parses the whole fixture file first).
        const marker = "zest-engine: listening on 127.0.0.1:";
        for (0..1000) |_| {
            const log = std.Io.Dir.cwd().readFileAlloc(io, log_path, ar, .limited(1 << 16)) catch "";
            if (std.mem.indexOf(u8, log, marker)) |at| {
                const rest = log[at + marker.len ..];
                const end = std.mem.indexOfScalar(u8, rest, '\n') orelse rest.len;
                bound = std.fmt.parseInt(u16, rest[0..end], 10) catch 0;
                if (bound != 0) break;
            }
            if (std.mem.indexOf(u8, log, "cannot listen") != null) break;
            io.sleep(.fromNanoseconds(20 * std.time.ns_per_ms), .awake) catch {};
        }
        if (bound == 0) {
            const log = std.Io.Dir.cwd().readFileAlloc(io, log_path, ar, .limited(4096)) catch "";
            return try fail(ar, "zest-engine did not report its port; its stderr:\n{s}", .{log});
        }
    }
    const address: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(bound) };
    // Wait for the listener (the binary parses the whole fixture file first).
    var client: ?*srv.Client = null;
    var last_err: anyerror = error.None;
    for (0..1000) |_| {
        client = srv.Client.connect(gpa, io, address) catch |e| {
            last_err = e;
            io.sleep(.fromNanoseconds(20 * std.time.ns_per_ms), .awake) catch {};
            continue;
        };
        break;
    }
    const c = client orelse {
        const log = std.Io.Dir.cwd().readFileAlloc(io, log_path, ar, .limited(4096)) catch "";
        if (std.mem.indexOf(u8, log, "AddressInUse") != null) return error.ChildAddressInUse;
        return try fail(ar, "zest-engine did not start listening on {d} (last connect: {t}); its stderr:\n{s}", .{ port, last_err, log });
    };
    var r: Rpc = .{ .ctx = ctx, .client = c, .ar = ar };
    const genesis = try fx.genesisHeader(ar, t.get("genesisBlockHeader").?.object);
    defer c.close(); // after the child is gone (server-side TIME_WAIT, see runCase)
    const why = try replay(ctx, &r, ar, t, genesis);
    if (why != null) return why;

    // Clean stop: EOF on stdin → exit 0 with every thread joined.
    child.stdin.?.close(io);
    child.stdin = null;
    const term = try child.wait(io);
    waited = true;
    switch (term) {
        .exited => |code| if (code != 0) return try fail(ar, "zest-engine exited with {d}", .{code}),
        else => return "zest-engine did not exit normally",
    }
    return null;
}
