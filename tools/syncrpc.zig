//! zest-sync-rpc: execute a chain from its genesis with blocks fetched over a
//! public JSON-RPC endpoint (first target: the Hoodi testnet).
//!
//!   zest-sync-rpc --db <dir> [--genesis genesis.json] [--cache <dir>] [--rpc <url>]
//!                 [--to N] [--rate R] [--offline] [--verbose]
//!
//! 1. genesis.json (geth format) → chain spec + alloc state in a fresh disk
//!    store (`--db`, deleted first) + the genesis header; its hash must equal
//!    the built-in one when the chain id is known (Hoodi), and the spec must
//!    equal the built-in schedule.
//! 2. For n = 1..N: `eth_getBlockByNumber(n, true)` from the cache
//!    (`<cache>/<n>.json`, the raw response) or the endpoint (one keep-alive
//!    connection, at most `--rate` requests per second, ≤ 5; cached only after
//!    it parsed as block n). The block RLP is rebuilt from the JSON: every
//!    transaction re-encoded and checked against its `hash`, the header encoded
//!    and checked against the block `hash`; then the same decode (sender
//!    recovery), `validateHeader` and `execute` as every other import path:
//!    state root, receipts root, logs bloom, gas used, withdrawals root, …
//!    are all checked. Stops at the first failing block.
//!
//! The JSON is untrusted: every field is parsed strictly, and nothing in it is
//! believed until the hashes match.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const zest = @import("zest");
const P = zest.primitives;
const rlp = zest.rlp;
const blk = zest.chain.block;
const genesis_mod = zest.chain.genesis;
const spec_mod = zest.chain.spec;
const State = zest.evm.State;
const statedb = zest.db.statedb;
const Hash = P.Hash;

const default_rpc = "https://rpc.hoodi.ethpandaops.io";
const default_genesis = "/home/eth/zest-vectors/hoodi/genesis.json";
const default_cache = "/home/eth/zest-vectors/hoodi/blocks";
const max_rate: f64 = 5;

const Fetcher = struct {
    io: std.Io,
    client: std.http.Client,
    url: []const u8,
    interval_ns: i96,
    last: ?std.Io.Timestamp = null,
    requests: usize = 0,
    offline: bool,

    /// One JSON-RPC call; the response body (owned by `ar`). Waits so that
    /// requests start at least `interval_ns` apart (counting retries).
    fn call(f: *Fetcher, ar: Allocator, body: []const u8) ![]u8 {
        if (f.offline) return error.OfflineCacheMiss;
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            if (f.last) |l| {
                const elapsed = l.durationTo(std.Io.Clock.awake.now(f.io)).nanoseconds;
                if (elapsed < f.interval_ns) try f.io.sleep(.fromNanoseconds(f.interval_ns - elapsed), .awake);
            }
            f.last = std.Io.Clock.awake.now(f.io);
            f.requests += 1;
            var out: std.Io.Writer.Allocating = .init(ar);
            const res = f.client.fetch(.{
                .location = .{ .url = f.url },
                .method = .POST,
                .payload = body,
                .headers = .{ .content_type = .{ .override = "application/json" }, .user_agent = .{ .override = "zest-sync-rpc" } },
                .response_writer = &out.writer,
            }) catch |e| {
                if (attempt >= 3) return e;
                std.debug.print("request failed ({t}), retrying\n", .{e});
                try f.io.sleep(.fromSeconds(@intCast(2 * (attempt + 1))), .awake);
                continue;
            };
            if (res.status == .ok) return out.written();
            if (attempt >= 3) return error.HttpStatus;
            std.debug.print("HTTP {d}, retrying\n", .{@intFromEnum(res.status)});
            try f.io.sleep(.fromSeconds(@intCast(5 * (attempt + 1))), .awake);
        }
    }
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(arena);
    var db_dir: ?[]const u8 = null;
    var genesis_path: []const u8 = default_genesis;
    var cache_dir: []const u8 = default_cache;
    var url: []const u8 = default_rpc;
    var to: u64 = 1000;
    var rate: f64 = 4;
    var offline = false;
    var verbose = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--offline")) {
            offline = true;
            continue;
        }
        if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
            continue;
        }
        i += 1;
        if (i >= args.len) return usage();
        const v = args[i];
        if (std.mem.eql(u8, a, "--db")) db_dir = v else if (std.mem.eql(u8, a, "--genesis")) genesis_path = v else if (std.mem.eql(u8, a, "--cache")) cache_dir = v else if (std.mem.eql(u8, a, "--rpc")) url = v else if (std.mem.eql(u8, a, "--to")) to = try std.fmt.parseInt(u64, v, 10) else if (std.mem.eql(u8, a, "--rate")) rate = try std.fmt.parseFloat(f64, v) else return usage();
    }
    const db_base = db_dir orelse return usage();
    if (!(rate > 0 and rate <= max_rate)) {
        std.debug.print("--rate must be in (0, {d}] requests/s\n", .{max_rate});
        return error.InvalidArgs;
    }

    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), io, &buf);
    const out = &w.interface;

    // --- genesis ---
    const cwd = std.Io.Dir.cwd();
    const gsrc = try cwd.readFileAlloc(io, genesis_path, arena, .limited(256 << 20));
    const g = try genesis_mod.parse(arena, gsrc);
    const spec = g.spec;
    const db_path = try std.fmt.allocPrintSentinel(arena, "{s}", .{db_base}, 0);
    cwd.deleteTree(io, db_path) catch {};
    try cwd.createDirPath(io, db_path);
    var db = try statedb.Db.open(gpa, db_path, .{ .lmdb = .{ .no_sync = true, .map_size = 1 << 36 } });
    defer db.close();
    var st = State.init(gpa);
    defer st.deinit();
    st.attach(&db);
    try st.enableTracking();
    try genesis_mod.loadAlloc(gpa, arena, &st, g.alloc);
    const genesis_root = try st.commitRoot();
    try st.finalizeBlock();
    const genesis = try genesis_mod.header(arena, &g, genesis_root);
    try out.print("genesis: chain id {d}, {d} accounts, state root 0x{x}, hash 0x{x}\n", .{ spec.chain_id, g.alloc.count(), &genesis_root, &genesis.hash });
    if (spec.chain_id == spec_mod.hoodi.chain_id) {
        if (!std.mem.eql(u8, &genesis.hash, &spec_mod.hoodi.genesis_hash.?)) {
            try out.print("FAIL genesis hash != built-in Hoodi genesis hash 0x{x}\n", .{&spec_mod.hoodi.genesis_hash.?});
            try out.flush();
            std.process.exit(1);
        }
        if (!sameSchedule(&spec, &spec_mod.hoodi)) {
            try out.print("FAIL genesis.json fork schedule != built-in Hoodi schedule\n", .{});
            try out.flush();
            std.process.exit(1);
        }
        try out.print("genesis hash = built-in Hoodi genesis hash; fork schedule = built-in Hoodi schedule\n", .{});
    }
    try out.flush();

    // --- blocks ---
    try cwd.createDirPath(io, cache_dir);
    var fetcher: Fetcher = .{
        .io = io,
        .client = .{ .allocator = gpa, .io = io },
        .url = url,
        .interval_ns = @intFromFloat(@as(f64, std.time.ns_per_s) / rate),
        .offline = offline,
    };
    defer fetcher.client.deinit();

    var hashes: std.ArrayList(Hash) = .empty;
    try hashes.append(gpa, genesis.hash);
    defer hashes.deinit(gpa);
    var parent = genesis;
    var block_arena = std.heap.ArenaAllocator.init(gpa);
    defer block_arena.deinit();
    var exec_ns: u64 = 0;
    var gas_total: u64 = 0;
    var txs_total: usize = 0;
    var cached: usize = 0;
    var fetched: usize = 0;
    const t_start = std.Io.Clock.awake.now(io);
    var n: u64 = 1;
    var failed = false;
    while (n <= to) : (n += 1) {
        _ = block_arena.reset(.retain_capacity);
        const ar = block_arena.allocator();
        const name = try std.fmt.allocPrint(ar, "{s}/{d}.json", .{ cache_dir, n });
        const from_cache = if (cwd.readFileAlloc(io, name, ar, .limited(64 << 20))) |b| b else |_| null;
        const body = if (from_cache) |b| b else try fetchBlock(&fetcher, ar, n);
        const bj = parseResponse(ar, body, n) catch |e| {
            try out.print("FAIL block {d}: bad RPC response ({t}){s}\n", .{ n, e, if (from_cache != null) " in cache" else "" });
            failed = true;
            break;
        };
        if (from_cache == null) {
            fetched += 1;
            const tmp = try std.fmt.allocPrint(ar, "{s}.tmp", .{name});
            try cwd.writeFile(io, .{ .sub_path = tmp, .data = body });
            try cwd.rename(tmp, cwd, name, io);
        } else cached += 1;

        const built = buildBlock(ar, bj, spec.chain_id) catch |e| {
            try out.print("FAIL block {d}: rebuilding the block from JSON: {t}\n", .{ n, e });
            failed = true;
            break;
        };
        const block = &built.block;
        const cfg = spec.configAt(block.header.timestamp) orelse {
            try out.print("FAIL block {d}: no implemented fork at timestamp {d}\n", .{ n, block.header.timestamp });
            failed = true;
            break;
        };
        blk.validateHeader(&cfg, &block.header, &parent) catch |e| {
            try out.print("FAIL block {d}: header rejected: {t}\n", .{ n, e });
            failed = true;
            break;
        };
        const t0 = std.Io.Clock.awake.now(io);
        blk.execute(gpa, ar, &cfg, &st, block, hashes.items, 0, built.rlp_len) catch |e| {
            try out.print("FAIL block {d} (0x{x}, {d} txs, gas {d}, fork {t}): execution rejected: {t}\n", .{ n, &block.header.hash, block.txs.len, block.header.gas_used, cfg.fork, e });
            failed = true;
            break;
        };
        try st.finalizeBlock();
        exec_ns += @intCast(t0.durationTo(std.Io.Clock.awake.now(io)).nanoseconds);
        gas_total += block.header.gas_used;
        txs_total += block.txs.len;
        try hashes.append(gpa, block.header.hash);
        parent = block.header;
        parent.extra_data = try arena.dupe(u8, block.header.extra_data);
        if (verbose or n % 500 == 0) {
            try out.print("block {d}: ok ({d} txs, {d} gas, {t}) state root 0x{x}\n", .{ n, block.txs.len, block.header.gas_used, cfg.fork, &block.header.state_root });
            try out.flush();
        }
    }
    const wall_s = @as(f64, @floatFromInt(t_start.durationTo(std.Io.Clock.awake.now(io)).nanoseconds)) / 1e9;
    const exec_s = @as(f64, @floatFromInt(exec_ns)) / 1e9;
    const done = n - 1;
    try out.print("TOTAL: {d} blocks ok (1..{d}){s}, {d} txs, {d} gas ({d:.1} Mgas/s exec+roots, {d:.2} s), {d} cached + {d} fetched blocks, {d} RPC requests, wall {d:.1} s\n", .{
        done,                                                     done,                                                    if (failed) ", then FAIL" else "", txs_total, gas_total,
        if (exec_s > 0) @as(f64, @floatFromInt(gas_total)) / 1e6 / exec_s else 0, exec_s, cached, fetched, fetcher.requests, wall_s,
    });
    try out.flush();
    if (failed) std.process.exit(1);
}

fn usage() error{InvalidArgs} {
    std.debug.print("usage: zest-sync-rpc --db <dir> [--genesis genesis.json] [--cache <dir>] [--rpc <url>] [--to N] [--rate R (≤ 5/s)] [--offline] [--verbose]\n", .{});
    return error.InvalidArgs;
}

fn sameSchedule(a: *const spec_mod.ChainSpec, b: *const spec_mod.ChainSpec) bool {
    if (a.chain_id != b.chain_id or a.forks.len != b.forks.len) return false;
    for (a.forks, b.forks) |x, y| {
        if (x.time != y.time or x.rules != y.rules or !std.meta.eql(x.blobs, y.blobs)) return false;
    }
    return true;
}

fn fetchBlock(f: *Fetcher, ar: Allocator, n: u64) ![]u8 {
    const req = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x{x}\",true]}}", .{ n, n });
    return f.call(ar, req);
}

/// The `result` object of an `eth_getBlockByNumber` response for block `n`.
fn parseResponse(ar: Allocator, body: []const u8, n: u64) !json.ObjectMap {
    const v = try json.parseFromSliceLeaky(json.Value, ar, body, .{ .duplicate_field_behavior = .@"error" });
    const o = try obj(v);
    if (o.get("error") != null) return error.RpcError;
    const r = try obj(o.get("result") orelse return error.MissingResult);
    if (try quantity(u64, try field(r, "number")) != n) return error.WrongBlockNumber;
    return r;
}

// --- JSON → block RLP ----------------------------------------------------------

const Built = struct { block: blk.Block, rlp_len: usize };

fn obj(v: json.Value) !json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => error.InvalidJson,
    };
}

fn arr(v: json.Value) ![]const json.Value {
    return switch (v) {
        .array => |a| a.items,
        else => error.InvalidJson,
    };
}

fn str(v: json.Value) ![]const u8 {
    return switch (v) {
        .string => |s| s,
        else => error.InvalidJson,
    };
}

fn field(o: json.ObjectMap, name: []const u8) !json.Value {
    return o.get(name) orelse {
        std.debug.print("missing JSON field \"{s}\"\n", .{name});
        return error.MissingField;
    };
}

/// QUANTITY: 0x-hex, no leading zeros (as the Execution API spec requires).
fn quantity(comptime T: type, v: json.Value) !T {
    const s = try str(v);
    if (s.len < 3 or s[0] != '0' or s[1] != 'x') return error.InvalidQuantity;
    const h = s[2..];
    if (h.len > 1 and h[0] == '0') return error.InvalidQuantity;
    return std.fmt.parseInt(T, h, 16) catch error.InvalidQuantity;
}

fn data(ar: Allocator, v: json.Value) ![]u8 {
    const s = try str(v);
    if (s.len < 2 or s[0] != '0' or s[1] != 'x' or s.len % 2 != 0) return error.InvalidData;
    const o = try ar.alloc(u8, (s.len - 2) / 2);
    _ = std.fmt.hexToBytes(o, s[2..]) catch return error.InvalidData;
    return o;
}

fn fixed(comptime n: usize, v: json.Value) ![n]u8 {
    const s = try str(v);
    if (s.len != 2 + 2 * n or s[0] != '0' or s[1] != 'x') return error.InvalidData;
    var o: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&o, s[2..]) catch return error.InvalidData;
    return o;
}

fn headerOf(ar: Allocator, b: json.ObjectMap) !blk.Header {
    var h: blk.Header = .{
        .parent_hash = try fixed(32, try field(b, "parentHash")),
        .ommers_hash = try fixed(32, try field(b, "sha3Uncles")),
        .coinbase = try fixed(20, try field(b, "miner")),
        .state_root = try fixed(32, try field(b, "stateRoot")),
        .transactions_root = try fixed(32, try field(b, "transactionsRoot")),
        .receipts_root = try fixed(32, try field(b, "receiptsRoot")),
        .logs_bloom = try fixed(256, try field(b, "logsBloom")),
        .difficulty = try quantity(u256, try field(b, "difficulty")),
        .number = try quantity(u64, try field(b, "number")),
        .gas_limit = try quantity(u64, try field(b, "gasLimit")),
        .gas_used = try quantity(u64, try field(b, "gasUsed")),
        .timestamp = try quantity(u64, try field(b, "timestamp")),
        .extra_data = try data(ar, try field(b, "extraData")),
        .prev_randao = try fixed(32, try field(b, "mixHash")),
        .nonce = try fixed(8, try field(b, "nonce")),
        .base_fee = try quantity(u256, try field(b, "baseFeePerGas")),
        .withdrawals_root = try fixed(32, try field(b, "withdrawalsRoot")),
        .blob_gas_used = try quantity(u64, try field(b, "blobGasUsed")),
        .excess_blob_gas = try quantity(u64, try field(b, "excessBlobGas")),
        .parent_beacon_block_root = try fixed(32, try field(b, "parentBeaconBlockRoot")),
        .requests_hash = if (b.get("requestsHash")) |v| try fixed(32, v) else @splat(0),
        .hash = undefined,
        .no_requests_hash = b.get("requestsHash") == null,
    };
    h.hash = P.keccak(try blk.encodeHeader(ar, &h));
    return h;
}

fn appendAccessList(out: *std.ArrayList(u8), ar: Allocator, v: json.Value) !void {
    const m = try rlp.beginList(out, ar);
    for (try arr(v)) |e| {
        const eo = try obj(e);
        const em = try rlp.beginList(out, ar);
        try rlp.appendBytes(out, ar, &(try fixed(20, try field(eo, "address"))));
        const km = try rlp.beginList(out, ar);
        for (try arr(try field(eo, "storageKeys"))) |k| try rlp.appendBytes(out, ar, &(try fixed(32, k)));
        rlp.endList(out, km);
        rlp.endList(out, em);
    }
    rlp.endList(out, m);
}

fn appendTo(out: *std.ArrayList(u8), ar: Allocator, t: json.ObjectMap) !void {
    const to = t.get("to") orelse .null;
    if (to == .null) return rlp.appendBytes(out, ar, "");
    try rlp.appendBytes(out, ar, &(try fixed(20, to)));
}

fn yParity(t: json.ObjectMap) !u256 {
    return quantity(u256, t.get("yParity") orelse try field(t, "v"));
}

/// The canonical encoding of one transaction object (legacy: the RLP list;
/// typed: `type ‖ rlp(fields)`); its keccak must be the object's `hash`.
fn encodeTx(ar: Allocator, t: json.ObjectMap) ![]const u8 {
    const ty = try quantity(u8, try field(t, "type"));
    var out: std.ArrayList(u8) = .empty;
    if (ty != 0) try out.append(ar, ty);
    const m = try rlp.beginList(&out, ar);
    switch (ty) {
        0 => {
            try rlp.appendUint(&out, ar, try quantity(u64, try field(t, "nonce")));
            try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "gasPrice")));
            try rlp.appendUint(&out, ar, try quantity(u64, try field(t, "gas")));
            try appendTo(&out, ar, t);
            try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "value")));
            try rlp.appendBytes(&out, ar, try data(ar, try field(t, "input")));
            try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "v")));
        },
        1, 2, 3, 4 => {
            try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "chainId")));
            try rlp.appendUint(&out, ar, try quantity(u64, try field(t, "nonce")));
            if (ty == 1) {
                try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "gasPrice")));
            } else {
                try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "maxPriorityFeePerGas")));
                try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "maxFeePerGas")));
            }
            try rlp.appendUint(&out, ar, try quantity(u64, try field(t, "gas")));
            try appendTo(&out, ar, t);
            try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "value")));
            try rlp.appendBytes(&out, ar, try data(ar, try field(t, "input")));
            try appendAccessList(&out, ar, try field(t, "accessList"));
            if (ty == 3) {
                try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "maxFeePerBlobGas")));
                const hm = try rlp.beginList(&out, ar);
                for (try arr(try field(t, "blobVersionedHashes"))) |h| try rlp.appendBytes(&out, ar, &(try fixed(32, h)));
                rlp.endList(&out, hm);
            }
            if (ty == 4) {
                const am = try rlp.beginList(&out, ar);
                for (try arr(try field(t, "authorizationList"))) |av| {
                    const a = try obj(av);
                    const one = try rlp.beginList(&out, ar);
                    try rlp.appendUint(&out, ar, try quantity(u256, try field(a, "chainId")));
                    try rlp.appendBytes(&out, ar, &(try fixed(20, try field(a, "address"))));
                    try rlp.appendUint(&out, ar, try quantity(u64, try field(a, "nonce")));
                    try rlp.appendUint(&out, ar, try quantity(u256, a.get("yParity") orelse try field(a, "v")));
                    try rlp.appendUint(&out, ar, try quantity(u256, try field(a, "r")));
                    try rlp.appendUint(&out, ar, try quantity(u256, try field(a, "s")));
                    rlp.endList(&out, one);
                }
                rlp.endList(&out, am);
            }
            try rlp.appendUint(&out, ar, try yParity(t));
        },
        else => return error.UnknownTxType,
    }
    try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "r")));
    try rlp.appendUint(&out, ar, try quantity(u256, try field(t, "s")));
    rlp.endList(&out, m);
    return out.items;
}

/// Rebuild the RLP block from an `eth_getBlockByNumber(n, true)` result,
/// check every transaction hash and the block hash, and decode it (senders
/// recovered) exactly like a block received as RLP.
fn buildBlock(ar: Allocator, b: json.ObjectMap, chain_id: u256) !Built {
    const h = try headerOf(ar, b);
    if (!std.mem.eql(u8, &h.hash, &(try fixed(32, try field(b, "hash"))))) return error.BlockHashMismatch;
    if ((try arr(try field(b, "uncles"))).len != 0) return error.UnexpectedUncles;

    var out: std.ArrayList(u8) = .empty;
    const top = try rlp.beginList(&out, ar);
    try out.appendSlice(ar, try blk.encodeHeader(ar, &h));
    const tm = try rlp.beginList(&out, ar);
    for (try arr(try field(b, "transactions"))) |tv| {
        const t = try obj(tv);
        const enc = try encodeTx(ar, t);
        if (!std.mem.eql(u8, &P.keccak(enc), &(try fixed(32, try field(t, "hash"))))) return error.TxHashMismatch;
        if (enc[0] >= 0xc0) try out.appendSlice(ar, enc) else try rlp.appendBytes(&out, ar, enc);
    }
    rlp.endList(&out, tm);
    const um = try rlp.beginList(&out, ar);
    rlp.endList(&out, um);
    const wm = try rlp.beginList(&out, ar);
    for (try arr(try field(b, "withdrawals"))) |wv| {
        const wo = try obj(wv);
        const one = try rlp.beginList(&out, ar);
        try rlp.appendUint(&out, ar, try quantity(u64, try field(wo, "index")));
        try rlp.appendUint(&out, ar, try quantity(u64, try field(wo, "validatorIndex")));
        try rlp.appendBytes(&out, ar, &(try fixed(20, try field(wo, "address"))));
        try rlp.appendUint(&out, ar, try quantity(u64, try field(wo, "amount")));
        rlp.endList(&out, one);
    }
    rlp.endList(&out, wm);
    rlp.endList(&out, top);

    const block = try blk.decodeBlock(ar, out.items, chain_id);
    if (!std.mem.eql(u8, &block.header.hash, &h.hash)) return error.BlockHashMismatch;
    return .{ .block = block, .rlp_len = out.items.len };
}
