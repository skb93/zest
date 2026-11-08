//! zest-buildtest: block building against EEST `blockchain_tests_engine` fixtures.
//!
//!   zest-buildtest [--fork Osaka|Prague] [--verbose] [--http [--port-base 48700]] <dir-or-file>...
//!
//! Per case, two nodes (`rpc.engine.Node`) start from the fixture genesis:
//! A (the proposer) and B (a fresh validator). For every VALID fixture payload:
//!   1. its transactions go to A's pool via `eth_sendRawTransaction`;
//!   2. A gets `engine_forkchoiceUpdatedV3` on the parent with the payload's
//!      attributes (timestamp, prevRandao, feeRecipient, withdrawals,
//!      parentBeaconBlockRoot) and A's builder options set to the payload's gas
//!      limit (as the target) and extra data, then `engine_getPayloadV5`
//!      (Osaka) / `V4` (Prague) — the other version must answer -38005;
//!   3. the built payload is compared with the fixture's (reproduction stats:
//!      byte-identical = same blockHash; otherwise the first differing item);
//!   4. **round trip**: the built payload goes to B as `engine_newPayloadV4`
//!      and must be VALID (else the case fails);
//!   5. the fixture payload is imported into A and B (newPayloadV4 + fcU).
//! INVALID / error fixture payloads are skipped (nothing to build). A's pool
//! accepts blob txs without sidecars here (`accept_blobs_without_sidecar`, the
//! fixtures have no blobs) and has no per-sender/total caps; B's versioned
//! hashes come from the built transactions.
//! `--http`: both nodes behind real servers (HTTP + JWT) on 127.0.0.1, ports
//! 48700–48799 only, started and stopped per case.
//! `--synthetic-blobs`: the fixtures carry blob versioned hashes but no blobs,
//! and their senders' keys are not recoverable (none is an EEST `eoa_by_index`
//! key: TestPrivateKey + i, i ≠ 1; TestPrivateKey2 for i = 1; i < 1024 — counted
//! as "sender key unknown"). So once per case, at the first VALID payload of a
//! blob fork whose parent state funds one of those keys (≥ 2^64 wei, no code),
//! two synthetic blob txs from that key (1 blob, then min(per-tx cap, per-block
//! max − 1) blobs; real blobs with commitments and proofs, cell proofs from
//! Osaka) go in network form to a fresh pool on A's parent state; a block is
//! built from that pool alone (a side block on the fixture's parent), its
//! `blobsBundle` must verify against the block's versioned hashes, getBlobsV1/V2
//! must serve every blob, and B must answer the payload (newPayloadV4 with the
//! bundle's versioned hashes) VALID; then the same payload with one versioned
//! hash's last byte flipped, and with one hash missing, must be INVALID. The
//! side block is never made canonical; the fixture chain continues as usual.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const rpc = zest.rpc.jsonrpc;
const jwt = zest.rpc.jwt;
const srv = zest.rpc.server;
const Node = zest.rpc.engine.Node;
const json = std.json;
const Allocator = std.mem.Allocator;
const fx = @import("fixture.zig");
const blobtx = zest.chain.blobtx;
const Stats = fx.Stats;

const secret: jwt.Secret = P.hexBytes(32, "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0");
const zero_hex = "0x0000000000000000000000000000000000000000000000000000000000000000";
const port_min = 48700;
const port_end = 48800;

/// Why a built block differs from the fixture's (first item that differs).
const Diff = enum {
    identical,
    pool_rejected_tx,
    tx_order,
    tx_set,
    gas_limit,
    gas_used,
    receipts_root,
    state_root,
    requests,
    logs_bloom,
    other_header,
};

const Ctx = struct {
    io: std.Io,
    files: []const []const u8,
    next: std.atomic.Value(usize) = .init(0),
    fork: []const u8,
    fork_id: zest.evm.interpreter.Fork,
    verbose: bool,
    http: bool = false,
    port_base: u16 = port_min,
    workers: usize = 1,
    per_file: []Stats,
    printed: std.atomic.Value(usize) = .init(0),
    mu: std.Io.Mutex = .init,
    diffs: [std.enums.values(Diff).len]usize = @splat(0),
    /// Field-level agreement over all built blocks.
    same_state_root: usize = 0,
    same_receipts_root: usize = 0,
    same_gas_used: usize = 0,
    same_requests: usize = 0,
    built: usize = 0,
    round_trip_valid: usize = 0,
    txs_built: usize = 0,
    txs_fixture: usize = 0,
    pool_rejects: std.StringArrayHashMapUnmanaged(usize) = .empty,
    requests: std.atomic.Value(usize) = .init(0),
    servers: std.atomic.Value(usize) = .init(0),
    synthetic: bool = false,
    syn: Syn = .{},
};

/// `--synthetic-blobs` totals (under `Ctx.mu`).
const Syn = struct {
    fixture_blob_txs: usize = 0,
    no_key: usize = 0,
    funded_key_blocks: usize = 0,
    made: usize = 0,
    pool_rejected: usize = 0,
    included: usize = 0,
    blobs: usize = 0,
    blocks: usize = 0,
    valid: usize = 0,
    bad_hash_invalid: usize = 0,
    missing_hash_invalid: usize = 0,
    get_blobs_ok: usize = 0,
};

/// EEST pre-funded keys (execution-spec-tests `eoa_by_index`).
const eest_key0: u256 = 0x45a915e4d060149eb4365960e6a7a45f334393093061116b197e3240065ff2d8;
const eest_key2: u256 = 0x9e7645d0cfd9c3a04eb7a9db59a4eb7d359f2e75c9164a9d6b9a7d54e1b6a36f;
const n_eest_keys = 1024;
var eest_keys: [n_eest_keys][32]u8 = undefined;
var eest_addrs: [n_eest_keys]P.Address = undefined;
/// Synthetic blobs: v0 (proof) and v1 (128 cell proofs) sidecars of `n_syn_blobs` distinct blobs.
const n_syn_blobs = 64;
var syn_v0: blobtx.Sidecar = undefined;
var syn_v1: blobtx.Sidecar = undefined;

fn initSynthetic(ar: Allocator) !void {
    for (&eest_keys, &eest_addrs, 0..) |*k, *a, i| {
        const v: u256 = if (i == 1) eest_key2 else eest_key0 + i;
        std.mem.writeInt(u256, k, v, .big);
        a.* = try zest.chain.pool.testAddress(k);
    }
    const blobs = try ar.alloc(zest.crypto.kzg.Blob, n_syn_blobs);
    for (blobs, 0..) |*b, i| blobtx.testBlob(b, 0x5eed_0000 + i);
    syn_v0 = try blobtx.makeSidecar(ar, blobs, 0);
    syn_v1 = try blobtx.toCellProofs(ar, &syn_v0);
}

fn eestKey(a: *const P.Address) ?*const [32]u8 {
    for (&eest_addrs, &eest_keys) |*x, *k| if (std.mem.eql(u8, x, a)) return k;
    return null;
}

/// Blobs `off .. off+n` (mod the table) of a sidecar, in `ar`.
fn synSlice(ar: Allocator, src: *const blobtx.Sidecar, off: usize, n: usize) !blobtx.Sidecar {
    const per = src.proofsPerBlob();
    const blobs = try ar.alloc(zest.crypto.kzg.Blob, n);
    const coms = try ar.alloc(zest.crypto.kzg.Bytes48, n);
    const proofs = try ar.alloc(zest.crypto.kzg.Bytes48, n * per);
    for (0..n) |j| {
        const k = (off + j) % n_syn_blobs;
        blobs[j] = src.blobs[k];
        coms[j] = src.commitments[k];
        @memcpy(proofs[j * per ..][0..per], src.proofs[k * per ..][0..per]);
    }
    return .{ .version = src.version, .blobs = blobs, .commitments = coms, .proofs = proofs };
}

/// `--synthetic-blobs` for one fixture payload (see the file comment). A is at the parent.
fn syntheticBlobs(ctx: *Ctx, ar: Allocator, node_a: *Node, b: *Conn, spec: zest.chain.spec.ChainSpec, params: []const json.Value, once: *bool) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    const np = try zest.chain.payload.fromJson(ar, 4, params);
    const cfg = spec.configAt(np.payload.timestamp) orelse return null;
    if (!cfg.fork.atLeast(.cancun)) return null;
    var syn: Syn = .{};
    defer {
        ctx.mu.lockUncancelable(ctx.io);
        defer ctx.mu.unlock(ctx.io);
        inline for (@typeInfo(Syn).@"struct".field_names) |f| @field(ctx.syn, f) += @field(syn, f);
    }
    var sp = zest.chain.pool.Pool.init(gpa, .{});
    defer sp.deinit();
    var built: zest.chain.builder.Built = undefined;
    var parent: zest.chain.block.Header = undefined;
    {
        node_a.mutex.lockUncancelable(ctx.io);
        defer node_a.mutex.unlock(ctx.io);
        try node_a.tree.checkout(np.payload.parent_hash);
        parent = node_a.tree.header(np.payload.parent_hash).?.*;
        var off: usize = 0;
        for (np.payload.transactions) |raw| {
            if (raw.len == 0 or raw[0] != 0x03) continue;
            syn.fixture_blob_txs += 1;
            const d = try zest.chain.pool.decodeRaw(ar, raw, spec.chain_id);
            const key = eestKey(&d.tx.sender) orelse {
                syn.no_key += 1;
                continue;
            };
            const n = d.tx.blob_hashes.?.len;
            const sc = try synSlice(ar, if (cfg.fork.atLeast(.osaka)) &syn_v1 else &syn_v0, off, n);
            off += n;
            const hs = try ar.alloc(P.Hash, n);
            for (hs, sc.commitments) |*h, *c| h.* = blobtx.versionedHash(c);
            const env = try blobtx.signBlobTx(ar, key, spec.chain_id, d.tx.nonce, d.tx.max_priority_fee, d.tx.max_fee, d.tx.gas_limit, d.tx.to.?, 0, d.tx.max_fee_per_blob_gas, hs);
            syn.made += 1;
            _ = sp.add(node_a.st, &cfg, &parent, try blobtx.encode(ar, env, &sc)) catch |e| {
                syn.pool_rejected += 1;
                if (ctx.verbose) std.debug.print("synthetic blob tx rejected: {s}\n", .{zest.chain.pool.reason(e)});
                continue;
            };
        }
        if (sp.blobs.count == 0 and !once.*) {
            // No fixture blob tx from a known key: once per case, two synthetic blob txs
            // (1 blob, then up to the per-block max − 1, ≤ 6 under Osaka) from any funded
            // EEST key in the parent state.
            for (&eest_keys, &eest_addrs) |*key, *addr| {
                if (node_a.st.balance(addr.*) < (1 << 64) or node_a.st.code(addr.*).len != 0) continue;
                syn.funded_key_blocks += 1;
                const bf = zest.chain.block.baseFee(&parent);
                const bbf = zest.evm.transaction.blobBaseFee(zest.chain.block.excessBlobGas(&cfg, &parent), cfg.blobs.update_fraction);
                const per_tx: usize = if (cfg.fork.atLeast(.osaka)) zest.evm.transaction.max_blobs_per_tx_osaka else cfg.blobs.max;
                const counts = [2]usize{ 1, @min(per_tx, cfg.blobs.max - 1) };
                var nonce = node_a.st.nonce(addr.*);
                for (counts) |n| {
                    if (n == 0) continue;
                    const sc = try synSlice(ar, if (cfg.fork.atLeast(.osaka)) &syn_v1 else &syn_v0, off, n);
                    off += n;
                    const hs = try ar.alloc(P.Hash, n);
                    for (hs, sc.commitments) |*h, *c| h.* = blobtx.versionedHash(c);
                    const env = try blobtx.signBlobTx(ar, key, spec.chain_id, nonce, 1_000_000_000, 2 * bf + 1_000_000_000, 21000, @splat(0x77), 0, 2 * bbf + 1, hs);
                    syn.made += 1;
                    _ = sp.add(node_a.st, &cfg, &parent, try blobtx.encode(ar, env, &sc)) catch |e| {
                        syn.pool_rejected += 1;
                        if (ctx.verbose) std.debug.print("synthetic blob tx rejected: {s}\n", .{zest.chain.pool.reason(e)});
                        break;
                    };
                    nonce += 1;
                }
                break;
            }
        }
        if (sp.blobs.count == 0) return null;
        once.* = true;
        const anc = try node_a.tree.ancestry(ar, np.payload.parent_hash);
        const attrs: zest.chain.builder.Attributes = .{
            .timestamp = np.payload.timestamp,
            .prev_randao = np.payload.prev_randao,
            .fee_recipient = np.payload.fee_recipient,
            .withdrawals = np.payload.withdrawals orelse &.{},
            .parent_beacon_block_root = np.parent_beacon_block_root.?,
        };
        var it = try sp.iterator(ar, node_a.st, zest.chain.block.baseFee(&parent));
        built = zest.chain.builder.build(gpa, ar, &cfg, node_a.st, &parent, &attrs, node_a.build_opts, anc.hashes, anc.base, &it) catch |e|
            return try fail(ar, "synthetic blobs: build: {t}", .{e});
    }
    const bb = &built.blobs;
    var vhs: std.ArrayList(P.Hash) = .empty;
    for (built.block.txs) |*d| if (d.tx.blob_hashes) |hs| {
        try vhs.appendSlice(ar, hs);
        syn.included += 1;
    };
    syn.blobs += vhs.items.len;
    syn.blocks += 1;
    if (syn.included != sp.blobs.count) return try fail(ar, "synthetic blobs: {d} of {d} pooled blob txs included", .{ syn.included, sp.blobs.count });
    if (bb.missing != 0 or bb.version != @as(u8, if (cfg.fork.atLeast(.osaka)) 2 else 1)) return "synthetic blobs: bundle version / missing sidecars";
    const sc: blobtx.Sidecar = .{ .version = bb.version - 1, .blobs = bb.blobs, .commitments = bb.commitments, .proofs = bb.proofs };
    blobtx.verify(gpa, &sc, vhs.items) catch |e| return try fail(ar, "synthetic blobs: bundle does not verify: {t}", .{e});
    // getBlobs from the pool (V1 before Osaka, V2 from Osaka), by the block's hashes.
    if (cfg.fork.atLeast(.osaka)) {
        const r = (try sp.blobs.getBlobsV2(ar, vhs.items)) orelse return "synthetic blobs: getBlobsV2 null";
        for (r, bb.blobs) |x, *blob| if (!std.mem.eql(u8, x.blob, blob)) return "synthetic blobs: getBlobsV2 blob differs";
    } else {
        const r = try sp.blobs.getBlobsV1(ar, vhs.items);
        for (r, bb.blobs, bb.proofs) |x, *blob, *pf| {
            const y = x orelse return "synthetic blobs: getBlobsV1 null";
            if (!std.mem.eql(u8, y.blob, blob) or !std.mem.eql(u8, y.proof, pf)) return "synthetic blobs: getBlobsV1 differs";
        }
    }
    syn.get_blobs_ok += 1;

    // B: newPayloadV4 with the bundle's versioned hashes → VALID; mutated hashes → INVALID.
    var out: std.Io.Writer.Allocating = .init(ar);
    Node.writePayload(&out.writer, &built) catch return error.OutOfMemory;
    const gp = try json.parseFromSliceLeaky(json.Value, ar, out.written(), .{});
    const bp = gp.object.get("executionPayload").?;
    const reqs = try jsonText(ar, gp.object.get("executionRequests").?);
    const beacon = try jsonText(ar, params[2]);
    for (0..3) |m| {
        var vh: std.ArrayList(u8) = .empty;
        try vh.append(ar, '[');
        const n = if (m == 2) vhs.items.len - 1 else vhs.items.len;
        for (bb.commitments[0..n], 0..) |*c, i| {
            var h = blobtx.versionedHash(c);
            if (m == 1 and i == 0) h[31] ^= 1;
            try vh.print(ar, "{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &h });
        }
        try vh.append(ar, ']');
        const v = try b.call("engine_newPayloadV4", try std.fmt.allocPrint(ar, "[{f},{s},{s},{s}]", .{ json.fmt(bp, .{}), vh.items, beacon, reqs }));
        const r = result(v) orelse return try fail(ar, "synthetic blobs: newPayload error {d}", .{errCode(v) orelse 0});
        const status = str(r.object.get("status")) orelse "";
        switch (m) {
            0 => if (std.mem.eql(u8, status, "VALID")) {
                syn.valid += 1;
            } else return try fail(ar, "synthetic blobs: built block {s} ({s})", .{ status, str(r.object.get("validationError")) orelse "-" }),
            1 => if (std.mem.eql(u8, status, "INVALID")) {
                syn.bad_hash_invalid += 1;
            } else return try fail(ar, "synthetic blobs: wrong versioned hash answered {s}", .{status}),
            else => if (std.mem.eql(u8, status, "INVALID")) {
                syn.missing_hash_invalid += 1;
            } else return try fail(ar, "synthetic blobs: missing versioned hash answered {s}", .{status}),
        }
    }
    sp.removeIncluded(&built.block);
    if (sp.blobs.count != 0) return "synthetic blobs: pool not empty after inclusion";
    return null;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var fork: []const u8 = "Osaka";
    var verbose = false;
    var http = false;
    var synthetic = false;
    var port_base: u16 = port_min;
    var files: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--fork")) {
            i += 1;
            fork = args[i];
        } else if (std.mem.eql(u8, args[i], "--verbose")) {
            verbose = true;
        } else if (std.mem.eql(u8, args[i], "--http")) {
            http = true;
        } else if (std.mem.eql(u8, args[i], "--synthetic-blobs")) {
            synthetic = true;
        } else if (std.mem.eql(u8, args[i], "--port-base")) {
            i += 1;
            port_base = try std.fmt.parseInt(u16, args[i], 10);
        } else try fx.collect(init.io, arena, args[i], &files);
    }
    fx.sortPaths(files.items);
    const fork_id = try fx.parseFork(fork);
    const per_file = try arena.alloc(Stats, files.items.len);
    @memset(per_file, .{});
    const n = @min(std.Thread.getCpuCount() catch 4, 32);
    if (http and (port_base < port_min or port_base + 2 * n > port_end)) {
        std.debug.print("ports must stay in {d}..{d} (base {d}, {d} workers × 2)\n", .{ port_min, port_end - 1, port_base, n });
        std.process.exit(2);
    }
    if (synthetic) try initSynthetic(arena);
    var ctx: Ctx = .{ .io = init.io, .files = files.items, .fork = fork, .fork_id = fork_id, .verbose = verbose, .http = http, .port_base = port_base, .workers = n, .per_file = per_file, .synthetic = synthetic };
    const threads = try arena.alloc(std.Thread, n);
    for (threads, 0..) |*t, w| t.* = try std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{ &ctx, w });
    for (threads) |t| t.join();

    std.debug.print("built {d} blocks ({d} txs; fixture blocks {d} txs); round trip VALID on a fresh node {d} / {d}\n", .{ ctx.built, ctx.txs_built, ctx.txs_fixture, ctx.round_trip_valid, ctx.built });
    std.debug.print("reproduction: byte-identical (blockHash) {d} / {d}; stateRoot {d}, receiptsRoot {d}, gasUsed {d}, requests {d} equal\n", .{ ctx.diffs[0], ctx.built, ctx.same_state_root, ctx.same_receipts_root, ctx.same_gas_used, ctx.same_requests });
    for (ctx.diffs, 0..) |c, k| if (k > 0 and c > 0) std.debug.print("  differs first in {t}: {d}\n", .{ @as(Diff, @enumFromInt(k)), c });
    for (ctx.pool_rejects.keys(), ctx.pool_rejects.values()) |k, v| std.debug.print("  pool rejected ({s}): {d} txs\n", .{ k, v });
    if (http) std.debug.print("http: {d} requests, {d} server start/stops\n", .{ ctx.requests.raw, ctx.servers.raw });
    if (synthetic) {
        const y = ctx.syn;
        std.debug.print("synthetic blobs: fixture blob txs {d} (sender key unknown {d}); blocks from a funded EEST key {d}; synthetic txs {d}, pool rejected {d}, included {d} ({d} blobs) in {d} blocks; " ++
            "bundle verified + getBlobs served {d}; newPayload VALID {d} / {d}; wrong versioned hash INVALID {d}, missing hash INVALID {d}\n", .{ y.fixture_blob_txs, y.no_key, y.funded_key_blocks, y.made, y.pool_rejected, y.included, y.blobs, y.blocks, y.get_blobs_ok, y.valid, y.blocks, y.bad_hash_invalid, y.missing_hash_invalid });
    }
    try fx.report(init.io, arena, files.items, per_file, "blockchain_tests_engine/", fork, verbose);
}

fn worker(ctx: *Ctx, w: usize) void {
    while (true) {
        const idx = ctx.next.fetchAdd(1, .monotonic);
        if (idx >= ctx.files.len) return;
        ctx.per_file[idx] = runFile(ctx, ctx.files[idx], w) catch |e| blk2: {
            std.debug.print("{s}: error {t}\n", .{ ctx.files[idx], e });
            break :blk2 .{ .fail = 1 };
        };
    }
}

fn unsupportedVersion(t: json.ObjectMap) bool {
    for (t.get("engineNewPayloads").?.array.items) |p| {
        if (!std.mem.eql(u8, p.object.get("newPayloadVersion").?.string, "4")) return true;
    }
    return false;
}

fn runFile(ctx: *Ctx, path: []const u8, w: usize) !Stats {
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
        if (try runCase(ctx, case_arena.allocator(), t, spec, w, kv.key_ptr.*)) |reason| {
            stats.fail += 1;
            if (ctx.verbose or ctx.printed.fetchAdd(1, .monotonic) < 40)
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, reason });
        } else stats.pass += 1;
    }
    return stats;
}

fn nowSecs(io: std.Io) i64 {
    return @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
}

/// JSON-RPC to one node: in process (`rpc.handle`) or over HTTP + JWT.
const Conn = struct {
    ctx: *Ctx,
    ar: Allocator,
    handler: rpc.Handler,
    client: ?*srv.Client = null,
    id: usize = 0,

    fn call(c: *Conn, method: []const u8, params: []const u8) !json.Value {
        c.id += 1;
        const body = try std.fmt.allocPrint(c.ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ c.id, method, params });
        const resp = if (c.client) |cl| r: {
            _ = c.ctx.requests.fetchAdd(1, .monotonic);
            var buf: [256]u8 = undefined;
            const tok = try jwt.sign(&buf, &secret, nowSecs(c.ctx.io));
            const res = try cl.post(c.ar, try std.fmt.allocPrint(c.ar, "Bearer {s}", .{tok}), body);
            if (res.status != 200) return error.HttpStatusNot200;
            break :r res.body;
        } else (try rpc.handle(c.ar, body, c.handler)).?;
        const v = try json.parseFromSliceLeaky(json.Value, c.ar, resp, .{});
        if (v != .object) return error.ResponseNotObject;
        const id = v.object.get("id") orelse return error.ResponseWithoutId;
        if (id != .integer or id.integer != c.id) return error.ResponseIdMismatch;
        return v;
    }
};

fn result(v: json.Value) ?json.Value {
    return v.object.get("result");
}

fn errCode(v: json.Value) ?i64 {
    const e = v.object.get("error") orelse return null;
    const c = e.object.get("code") orelse return null;
    return if (c == .integer) c.integer else null;
}

fn errDetail(v: json.Value) []const u8 {
    const e = v.object.get("error") orelse return "?";
    const d = e.object.get("data") orelse return e.object.get("message").?.string;
    if (d != .object) return "?";
    const s = d.object.get("err") orelse return "?";
    return if (s == .string) s.string else "?";
}

fn str(v: ?json.Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn eqlField(a: json.Value, b: json.Value, name: []const u8) bool {
    const x = str(a.object.get(name)) orelse return false;
    const y = str(b.object.get(name)) orelse return false;
    return std.mem.eql(u8, x, y);
}

fn jsonText(ar: Allocator, v: json.Value) ![]const u8 {
    return std.fmt.allocPrint(ar, "{f}", .{json.fmt(v, .{})});
}

fn fail(ar: Allocator, comptime fmt: []const u8, args: anytype) ![]const u8 {
    return std.fmt.allocPrint(ar, fmt, args);
}

const Endpoint = struct {
    node: *Node,
    server: ?*srv.Server = null,
    client: ?*srv.Client = null,

    fn stop(e: *Endpoint) void {
        // Server first, so TIME_WAIT lands on its SO_REUSEADDR socket.
        if (e.server) |s| s.stop();
        if (e.client) |c| c.close();
        e.server = null;
        e.client = null;
    }
};

fn serve(ctx: *Ctx, e: *Endpoint, w: usize, k: usize) !void {
    const gpa = std.heap.smp_allocator;
    var port: usize = ctx.port_base + 2 * w + k;
    while (port < port_end) : (port += 2 * ctx.workers) {
        const address: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(@intCast(port)) };
        e.server = srv.Server.start(gpa, ctx.io, .{ .address = address, .secret = secret }, e.node.handler()) catch |err| switch (err) {
            error.AddressInUse => continue,
            else => return err,
        };
        _ = ctx.servers.fetchAdd(1, .monotonic);
        e.client = try srv.Client.connect(gpa, ctx.io, address);
        return;
    }
    return error.AddressInUse;
}

fn runCase(ctx: *Ctx, ar: Allocator, t: json.ObjectMap, spec: zest.chain.spec.ChainSpec, w: usize, name: []const u8) !?[]const u8 {
    const gpa = std.heap.smp_allocator;
    var st_a = State.init(gpa);
    defer st_a.deinit();
    var st_b = State.init(gpa);
    defer st_b.deinit();
    const genesis = fx.loadEngineCase(gpa, ar, t, &st_a) catch |e| return try fail(ar, "case setup: {t}", .{e});
    _ = try fx.loadEngineCase(gpa, ar, t, &st_b);
    const node_a = try Node.create(gpa, ctx.io, spec, &st_a, genesis);
    defer node_a.destroy();
    const node_b = try Node.create(gpa, ctx.io, spec, &st_b, genesis);
    defer node_b.destroy();
    node_a.pool.opts = .{ .max_per_sender = 1 << 20, .max_total = 1 << 20, .accept_blobs_without_sidecar = true };

    var ea: Endpoint = .{ .node = node_a };
    var eb: Endpoint = .{ .node = node_b };
    defer ea.stop();
    defer eb.stop();
    if (ctx.http) {
        try serve(ctx, &ea, w, 0);
        try serve(ctx, &eb, w, 1);
    }
    var a: Conn = .{ .ctx = ctx, .ar = ar, .handler = node_a.handler(), .client = ea.client };
    var b: Conn = .{ .ctx = ctx, .ar = ar, .handler = node_b.handler(), .client = eb.client };

    var head_hex = try std.fmt.allocPrint(ar, "0x{x}", .{&genesis.hash});
    var syn_once = false;
    for (t.get("engineNewPayloads").?.array.items, 0..) |pj, pi| {
        const p = pj.object;
        if (p.get("errorCode") != null or p.get("validationError") != null) continue;
        const params = p.get("params").?.array.items;
        const fp = params[0];
        const fo = fp.object;
        const ts = try fx.hexU64(str(fo.get("timestamp")).?);
        const cfg = spec.configAt(ts) orelse return "no fork at a payload timestamp";
        if (!eqlStrs(str(fo.get("parentHash")).?, head_hex)) return try fail(ar, "payload {d}: parent is not the head (side chain)", .{pi});

        // 1. Transactions → A's pool.
        var rejected: ?[]const u8 = null;
        const ftxs = fo.get("transactions").?.array.items;
        for (ftxs) |tx| {
            const v = try a.call("eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{tx.string}));
            if (result(v) == null) {
                const why = errDetail(v);
                if (rejected == null) rejected = why;
                ctx.mu.lockUncancelable(ctx.io);
                defer ctx.mu.unlock(ctx.io);
                const gop = try ctx.pool_rejects.getOrPut(std.heap.smp_allocator, why);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try std.heap.smp_allocator.dupe(u8, why);
                    gop.value_ptr.* = 0;
                }
                gop.value_ptr.* += 1;
            }
        }

        // 2. Build with the fixture's attributes.
        {
            node_a.mutex.lockUncancelable(ctx.io);
            defer node_a.mutex.unlock(ctx.io);
            node_a.build_opts = .{
                .gas_limit_target = try fx.hexU64(str(fo.get("gasLimit")).?),
                .extra_data = try fx.hexBytes(ar, str(fo.get("extraData")).?),
            };
        }
        const attrs = try std.fmt.allocPrint(ar, "{{\"timestamp\":{f},\"prevRandao\":{f},\"suggestedFeeRecipient\":{f},\"withdrawals\":{f},\"parentBeaconBlockRoot\":{f}}}", .{
            json.fmt(fo.get("timestamp").?, .{}), json.fmt(fo.get("prevRandao").?, .{}), json.fmt(fo.get("feeRecipient").?, .{}), json.fmt(fo.get("withdrawals").?, .{}), json.fmt(params[2], .{}),
        });
        const fcu = try a.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ zero_hex ++ "\",\"finalizedBlockHash\":\"" ++ zero_hex ++ "\"}},{s}]", .{ head_hex, attrs }));
        const fres = result(fcu) orelse return try fail(ar, "payload {d}: fcU with attributes: error {d} {s}", .{ pi, errCode(fcu) orelse 0, errDetail(fcu) });
        const id = str(fres.object.get("payloadId")) orelse return try fail(ar, "payload {d}: no payloadId", .{pi});
        const osaka = cfg.fork.atLeast(.osaka);
        const idp = try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id});
        const wrong = try a.call(if (osaka) "engine_getPayloadV4" else "engine_getPayloadV5", idp);
        if (errCode(wrong) != -38005) return try fail(ar, "payload {d}: getPayload with the other fork's version: not -38005", .{pi});
        const gp = try a.call(if (osaka) "engine_getPayloadV5" else "engine_getPayloadV4", idp);
        const gres = result(gp) orelse return try fail(ar, "payload {d}: getPayload error {d} {s}", .{ pi, errCode(gp) orelse 0, errDetail(gp) });
        const bp = gres.object.get("executionPayload").?;
        const breqs = gres.object.get("executionRequests").?;
        const btxs = bp.object.get("transactions").?.array.items;

        // 3. Compare with the fixture payload.
        const freqs_text = try jsonText(ar, params[3]);
        const breqs_text = try jsonText(ar, breqs);
        const diff: Diff = d: {
            if (eqlField(bp, fp, "blockHash")) break :d .identical;
            if (rejected != null) break :d .pool_rejected_tx;
            if (btxs.len == ftxs.len) {
                var same_order = true;
                for (btxs, ftxs) |x, y| same_order = same_order and std.mem.eql(u8, x.string, y.string);
                if (!same_order) {
                    var same_set = true;
                    for (btxs) |x| {
                        var found = false;
                        for (ftxs) |y| found = found or std.mem.eql(u8, x.string, y.string);
                        same_set = same_set and found;
                    }
                    break :d if (same_set) .tx_order else .tx_set;
                }
            } else break :d .tx_set;
            if (!eqlField(bp, fp, "gasLimit")) break :d .gas_limit;
            if (!eqlField(bp, fp, "gasUsed")) break :d .gas_used;
            if (!eqlField(bp, fp, "receiptsRoot")) break :d .receipts_root;
            if (!eqlField(bp, fp, "stateRoot")) break :d .state_root;
            if (!std.mem.eql(u8, freqs_text, breqs_text)) break :d .requests;
            if (!eqlField(bp, fp, "logsBloom")) break :d .logs_bloom;
            break :d .other_header;
        };
        if (diff != .identical and ctx.verbose)
            std.debug.print("DIFF {s} payload {d}: {t} (built {d} txs, fixture {d}{s}{s})\n", .{ name, pi, diff, btxs.len, ftxs.len, if (rejected != null) "; pool: " else "", rejected orelse "" });

        // 4. Round trip: the built block on a fresh node.
        var vh: std.ArrayList(u8) = .empty;
        try vh.append(ar, '[');
        var nvh: usize = 0;
        for (btxs) |x| {
            const raw = try fx.hexBytes(ar, x.string);
            const d = try zest.chain.pool.decodeRaw(ar, raw, spec.chain_id);
            if (d.tx.blob_hashes) |hs| for (hs) |hh| {
                try vh.print(ar, "{s}\"0x{x}\"", .{ if (nvh == 0) "" else ",", &hh });
                nvh += 1;
            };
        }
        try vh.append(ar, ']');
        const np_b = try b.call("engine_newPayloadV4", try std.fmt.allocPrint(ar, "[{f},{s},{f},{s}]", .{ json.fmt(bp, .{}), vh.items, json.fmt(params[2], .{}), breqs_text }));
        const sres = result(np_b) orelse return try fail(ar, "payload {d}: round trip: newPayload error {d}", .{ pi, errCode(np_b) orelse 0 });
        if (!std.mem.eql(u8, str(sres.object.get("status")) orelse "", "VALID"))
            return try fail(ar, "payload {d}: round trip: built block {s} on a fresh node ({s})", .{ pi, str(sres.object.get("status")) orelse "?", str(sres.object.get("validationError")) orelse "-" });

        {
            ctx.mu.lockUncancelable(ctx.io);
            defer ctx.mu.unlock(ctx.io);
            ctx.diffs[@intFromEnum(diff)] += 1;
            ctx.built += 1;
            ctx.round_trip_valid += 1;
            ctx.txs_built += btxs.len;
            ctx.txs_fixture += ftxs.len;
            if (eqlField(bp, fp, "stateRoot")) ctx.same_state_root += 1;
            if (eqlField(bp, fp, "receiptsRoot")) ctx.same_receipts_root += 1;
            if (eqlField(bp, fp, "gasUsed")) ctx.same_gas_used += 1;
            if (std.mem.eql(u8, freqs_text, breqs_text)) ctx.same_requests += 1;
        }

        // 4b. Synthetic blob txs with real sidecars (--synthetic-blobs).
        if (ctx.synthetic) if (try syntheticBlobs(ctx, ar, node_a, &b, spec, params, &syn_once)) |why| return try fail(ar, "payload {d}: {s}", .{ pi, why });

        // 5. The fixture block, on both nodes.
        const fparams = try jsonText(ar, p.get("params").?);
        const fh = str(fo.get("blockHash")).?;
        for ([_]*Conn{ &a, &b }) |c| {
            const v = try c.call("engine_newPayloadV4", fparams);
            const r = result(v) orelse return try fail(ar, "payload {d}: fixture newPayload error", .{pi});
            if (!std.mem.eql(u8, str(r.object.get("status")) orelse "", "VALID")) return try fail(ar, "payload {d}: fixture payload not VALID", .{pi});
            const fv = try c.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ zero_hex ++ "\",\"finalizedBlockHash\":\"" ++ zero_hex ++ "\"}},null]", .{fh}));
            if (result(fv) == null) return try fail(ar, "payload {d}: fcU to the fixture block failed", .{pi});
        }
        head_hex = try ar.dupe(u8, fh);
    }
    if (!eqlStrs(head_hex, t.get("lastblockhash").?.string)) return "final head != lastblockhash";
    if (node_a.pool.count != 0) {
        // Every fixture tx was included by a fixture block, so nothing may be left behind.
        return try fail(ar, "{d} txs left in the pool after the chain", .{node_a.pool.count});
    }
    return null;
}

fn eqlStrs(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}
