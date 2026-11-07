//! Engine API methods over the in-memory chain (`chain.tree` + one `State`).
//!
//! A `Node` starts from a genesis block whose post-state the caller supplies
//! (an EEST fixture's pre-state, for now: mainnet needs state sync). Every
//! method runs under one mutex, so calls are processed strictly in arrival
//! order (common.md: forkchoiceUpdated calls MUST be processed in order).
//!
//! Methods and their edge cases:
//!  * `engine_newPayloadV4` (Prague / Osaka; Osaka has no V5): params → -32602,
//!    timestamp not in an implemented fork ≥ Prague → -38005, then the
//!    `chain.payload` path. blockHash / transaction decoding / blob versioned
//!    hashes failing → INVALID with `latestValidHash: null`; header or
//!    execution failing on a known parent → INVALID with `latestValidHash` =
//!    the parent (every block in the tree is valid); a parent that was itself
//!    INVALID → INVALID with that block's `latestValidHash`; an unknown parent →
//!    SYNCING (nothing is fetched or kept); an already imported block → VALID.
//!    A payload extending any known block (side chain) is fully validated, so
//!    ACCEPTED is never returned. Does not move the head.
//!  * `engine_forkchoiceUpdatedV3`: forkchoiceState malformed → -32602;
//!    payloadAttributes malformed → -38003, its timestamp not in an implemented
//!    fork → -38005 (both before anything changes). Unknown head → SYNCING
//!    (or INVALID if it is a known-invalid payload); known head → safe and
//!    finalized must each be zero or a known block on the head's chain (else
//!    -38002), then head/safe/finalized are updated together and the answer is
//!    VALID with `payloadId: null`. With payloadAttributes, after the update:
//!    timestamp ≤ head's → -38003; otherwise -32000 with
//!    `data.err = "payload building not supported"`: zest does not build
//!    blocks, and an error (not `payloadId: null`) tells a proposing CL so
//!    instead of letting it wait for a payload that never comes.
//!  * `engine_getPayloadV4` / `V5`: -38001 (no build process ever exists).
//!  * `engine_getBlobsV1`: > 128 hashes → -38004; Osaka active at the head →
//!    -38005 (osaka.md); else one `null` per hash (no blob pool).
//!  * `engine_getBlobsV2`: > 128 → -38004; else `null` (cannot serve blobs).
//!  * `engine_exchangeCapabilities`, `engine_getClientVersionV1`.
//!  * `eth_chainId`, `eth_blockNumber` (head), `eth_getBlockByNumber`
//!    (`latest`/`pending` = head, `safe`, `finalized`, `earliest`, or a number on
//!    the canonical chain; null if unknown), `eth_getBlockByHash` (any known
//!    block, side chains included). Block objects carry the header fields, `size`,
//!    `withdrawals` and the transaction hashes (full objects: hash, from, nonce,
//!    to, value, gas, input, type, block position).

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("../chain/block.zig");
const pl = @import("../chain/payload.zig");
const spec_mod = @import("../chain/spec.zig");
const tree_mod = @import("../chain/tree.zig");
const State = @import("../evm/state.zig").State;
const rpc = @import("jsonrpc.zig");
const Hash = P.Hash;
const Outcome = rpc.Outcome;

const zero_hash: Hash = @splat(0);

pub const ClientVersion = struct {
    /// Two-letter client code (not registered in execution-apis: "ZS").
    code: []const u8 = "ZS",
    name: []const u8 = "zest",
    version: []const u8 = "0.5.0",
    /// First 4 bytes of the commit.
    commit: [4]u8 = .{ 0, 0, 0, 0 },
};

/// The methods `engine_exchangeCapabilities` reports (only fully served ones:
/// not getPayload, which always fails).
pub const capabilities = [_][]const u8{
    "engine_newPayloadV4",
    "engine_forkchoiceUpdatedV3",
    "engine_getBlobsV1",
    "engine_getBlobsV2",
    "engine_getClientVersionV1",
};

pub const max_blob_request = 128;

pub const Node = struct {
    gpa: Allocator,
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    spec: spec_mod.ChainSpec,
    st: *State,
    tree: tree_mod.Tree,
    safe: Hash = zero_hash,
    finalized: Hash = zero_hash,
    /// Payloads found INVALID after their blockHash was verified → their latestValidHash.
    invalid: std.AutoHashMapUnmanaged(Hash, Hash) = .empty,
    /// One arena per imported block (the tree keeps slices into it).
    block_arenas: std.ArrayList(*std.heap.ArenaAllocator) = .empty,
    client: ClientVersion = .{},
    /// Diagnostics.
    stats: struct { new_payload: usize = 0, fcu: usize = 0, valid: usize = 0, invalid: usize = 0, syncing: usize = 0 } = .{},

    /// `st` holds the post-state of `genesis` (it is switched to tracking
    /// mode here) and must outlive the node; `spec` is copied. Heap-allocated:
    /// the tree points at `st` and the handler at the node.
    pub fn create(gpa: Allocator, io: std.Io, spec: spec_mod.ChainSpec, st: *State, genesis: blk.Header) !*Node {
        const n = try gpa.create(Node);
        errdefer gpa.destroy(n);
        if (!st.tracking) try st.enableTracking();
        n.* = .{ .gpa = gpa, .io = io, .spec = spec, .st = st, .tree = undefined };
        n.tree = try tree_mod.Tree.init(gpa, &n.spec, st, genesis, 32);
        return n;
    }

    pub fn destroy(n: *Node) void {
        n.tree.deinit();
        n.invalid.deinit(n.gpa);
        for (n.block_arenas.items) |a| {
            a.deinit();
            n.gpa.destroy(a);
        }
        n.block_arenas.deinit(n.gpa);
        n.gpa.destroy(n);
    }

    pub fn handler(n: *Node) rpc.Handler {
        return .{ .ctx = n, .call = call };
    }

    /// Move the working state to the head (e.g. to inspect it after a replay).
    pub fn checkoutHead(n: *Node) !void {
        n.mutex.lockUncancelable(n.io);
        defer n.mutex.unlock(n.io);
        try n.tree.checkout(n.tree.head);
    }

    fn call(ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) Outcome {
        const n: *Node = @ptrCast(@alignCast(ctx));
        n.mutex.lockUncancelable(n.io);
        defer n.mutex.unlock(n.io);
        return n.dispatch(ar, method, params) catch |e| switch (e) {
            error.OutOfMemory => .fail(rpc.internal_error),
            else => .{ .err = .{ .code = rpc.internal_error, .detail = @errorName(e) } },
        };
    }

    const Method = enum {
        engine_newPayloadV4,
        engine_forkchoiceUpdatedV3,
        engine_getPayloadV4,
        engine_getPayloadV5,
        engine_getBlobsV1,
        engine_getBlobsV2,
        engine_exchangeCapabilities,
        engine_getClientVersionV1,
        eth_chainId,
        eth_blockNumber,
        eth_getBlockByNumber,
        eth_getBlockByHash,
    };

    fn dispatch(n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) !Outcome {
        const m = std.meta.stringToEnum(Method, method) orelse return .fail(rpc.method_not_found);
        return switch (m) {
            .engine_newPayloadV4 => n.newPayloadV4(ar, params),
            .engine_forkchoiceUpdatedV3 => n.forkchoiceUpdatedV3(ar, params),
            .engine_getPayloadV4, .engine_getPayloadV5 => blk2: {
                if (params.len != 1) break :blk2 .fail(rpc.invalid_params);
                _ = pl.fixedData(8, params[0]) catch break :blk2 .fail(rpc.invalid_params);
                break :blk2 .fail(rpc.unknown_payload);
            },
            .engine_getBlobsV1 => n.getBlobs(ar, params, 1),
            .engine_getBlobsV2 => n.getBlobs(ar, params, 2),
            .engine_exchangeCapabilities => exchangeCapabilities(ar, params),
            .engine_getClientVersionV1 => n.getClientVersion(ar, params),
            .eth_chainId => if (params.len != 0) .fail(rpc.invalid_params) else .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{n.spec.chain_id}) },
            .eth_blockNumber => if (params.len != 0) .fail(rpc.invalid_params) else .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{n.tree.header(n.tree.head).?.number}) },
            .eth_getBlockByNumber => n.getBlockByNumber(ar, params),
            .eth_getBlockByHash => n.getBlockByHash(ar, params),
        };
    }

    // --- engine_newPayloadV4 ------------------------------------------------

    fn newPayloadV4(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        n.stats.new_payload += 1;
        // The block's own arena: kept with the block if it is imported.
        const bar = try n.gpa.create(std.heap.ArenaAllocator);
        bar.* = .init(n.gpa);
        var keep = false;
        defer if (!keep) {
            bar.deinit();
            n.gpa.destroy(bar);
        };
        const ba = bar.allocator();

        const np = pl.fromJson(ba, 4, params) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .fail(rpc.invalid_params),
        };
        pl.checkParams(&np) catch return .fail(rpc.invalid_params);
        const cfg = n.spec.configAt(np.payload.timestamp) orelse return .fail(rpc.unsupported_fork);
        if (!cfg.fork.atLeast(.prague)) return .fail(rpc.unsupported_fork);

        const hash = np.payload.block_hash;
        const parent_hash = np.payload.parent_hash;
        const known = n.tree.get(hash) != null;
        if (known or n.invalid.contains(hash) or n.tree.get(parent_hash) == null) {
            // Not executed here: still verify blockHash / transactions / blob hashes (even while syncing).
            _ = pl.toBlock(ar, &np, cfg.chain_id) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return n.status(ar, .invalid, null, e),
            };
            if (known) return n.status(ar, .valid, hash, null);
            if (n.invalid.get(hash)) |lvh| return n.status(ar, .invalid, lvh, error.KnownInvalidPayload);
            if (n.invalid.get(parent_hash)) |lvh| {
                try n.invalid.put(n.gpa, hash, lvh);
                return n.status(ar, .invalid, lvh, error.InvalidAncestor);
            }
            return n.status(ar, .syncing, null, null);
        }

        // Known parent: move the state there (side chain or not) and import.
        try n.tree.checkout(parent_hash);
        const parent = n.tree.header(parent_hash).?.*;
        const anc = try n.tree.ancestry(ar, parent_hash);
        const r = try pl.newPayloadIn(n.gpa, ba, ar, &cfg, n.st, &parent, &np, anc.hashes, anc.base);
        switch (r.status) {
            .valid => {
                try n.st.finalizeBlock();
                const b = try ba.create(blk.Block);
                b.* = r.block.?;
                try n.block_arenas.append(n.gpa, bar);
                keep = true;
                try n.tree.add(b, r.rlp_len);
                return n.status(ar, .valid, hash, null);
            },
            .invalid => {
                if (!r.on_parent) return n.status(ar, .invalid, null, r.err);
                try n.invalid.put(n.gpa, hash, parent_hash);
                return n.status(ar, .invalid, parent_hash, r.err);
            },
            .syncing => return n.status(ar, .syncing, null, null),
            .invalid_params => return .fail(rpc.invalid_params),
            .unsupported_fork => return .fail(rpc.unsupported_fork),
        }
    }

    const PStatus = enum { valid, invalid, syncing };

    fn writeStatus(w: *std.Io.Writer, s: PStatus, lvh: ?Hash, err: ?anyerror) std.Io.Writer.Error!void {
        try w.print("{{\"status\":\"{s}\",\"latestValidHash\":", .{switch (s) {
            .valid => "VALID",
            .invalid => "INVALID",
            .syncing => "SYNCING",
        }});
        if (lvh) |h| try w.print("\"0x{x}\"", .{&h}) else try w.writeAll("null");
        if (err) |e| try w.print(",\"validationError\":\"{s}\"}}", .{@errorName(e)}) else try w.writeAll(",\"validationError\":null}");
    }

    fn status(n: *Node, ar: Allocator, s: PStatus, lvh: ?Hash, err: ?anyerror) !Outcome {
        switch (s) {
            .valid => n.stats.valid += 1,
            .invalid => n.stats.invalid += 1,
            .syncing => n.stats.syncing += 1,
        }
        var out: std.Io.Writer.Allocating = .init(ar);
        writeStatus(&out.writer, s, lvh, err) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    // --- engine_forkchoiceUpdatedV3 ------------------------------------------

    fn fcuResult(ar: Allocator, s: PStatus, lvh: ?Hash) !Outcome {
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        (struct {
            fn f(w_: *std.Io.Writer, s_: PStatus, l: ?Hash) std.Io.Writer.Error!void {
                try w_.writeAll("{\"payloadStatus\":");
                try writeStatus(w_, s_, l, null);
                try w_.writeAll(",\"payloadId\":null}");
            }
        }).f(w, s, lvh) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    /// Is `anc` the block `desc` or one of its ancestors (both known)?
    fn isAncestor(n: *const Node, anc: Hash, desc: Hash) bool {
        const a = n.tree.get(anc) orelse return false;
        var cur = desc;
        while (true) {
            if (std.mem.eql(u8, &cur, &anc)) return true;
            const node = n.tree.get(cur) orelse return false;
            if (node.block == null or node.header.number <= a.header.number) return false;
            cur = node.header.parent_hash;
        }
    }

    fn forkchoiceUpdatedV3(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        n.stats.fcu += 1;
        if (params.len < 1 or params.len > 2) return .fail(rpc.invalid_params);
        const fcs = switch (params[0]) {
            .object => |o| o,
            else => return .fail(rpc.invalid_params),
        };
        const fieldHash = struct {
            fn f(o: json.ObjectMap, name: []const u8) ?Hash {
                return pl.fixedData(32, o.get(name) orelse return null) catch null;
            }
        }.f;
        const head = fieldHash(fcs, "headBlockHash") orelse return .fail(rpc.invalid_params);
        const safe = fieldHash(fcs, "safeBlockHash") orelse return .fail(rpc.invalid_params);
        const fin = fieldHash(fcs, "finalizedBlockHash") orelse return .fail(rpc.invalid_params);

        // payloadAttributes: structure (-38003) and fork (-38005) before anything changes.
        var attr_ts: ?u64 = null;
        if (params.len == 2 and params[1] != .null) {
            const ts = parseAttributesV3(params[1]) catch return .fail(rpc.invalid_payload_attributes);
            const cfg = n.spec.configAt(ts) orelse return .fail(rpc.unsupported_fork);
            if (!cfg.fork.atLeast(.prague)) return .fail(rpc.unsupported_fork);
            attr_ts = ts;
        }

        const head_node = n.tree.get(head) orelse {
            if (n.invalid.get(head)) |lvh| return fcuResult(ar, .invalid, lvh);
            return fcuResult(ar, .syncing, null);
        };
        for ([_]Hash{ safe, fin }) |h| {
            if (std.mem.eql(u8, &h, &zero_hash)) continue;
            if (!n.isAncestor(h, head)) return .fail(rpc.invalid_forkchoice_state);
        }
        // Apply atomically (nothing below can fail).
        n.tree.setHead(head) catch unreachable;
        n.safe = safe;
        n.finalized = fin;

        if (attr_ts) |ts| {
            if (ts <= head_node.header.timestamp) return .fail(rpc.invalid_payload_attributes);
            return .{ .err = .{ .code = rpc.server_error, .detail = "payload building not supported" } };
        }
        return fcuResult(ar, .valid, head);
    }

    /// PayloadAttributesV3: timestamp, prevRandao, suggestedFeeRecipient,
    /// withdrawals, parentBeaconBlockRoot. Returns the timestamp.
    fn parseAttributesV3(v: json.Value) pl.ParamsError!u64 {
        const o = switch (v) {
            .object => |o| o,
            else => return error.InvalidData,
        };
        const ts = try pl.quantity(u64, o.get("timestamp") orelse return error.MissingField);
        _ = try pl.fixedData(32, o.get("prevRandao") orelse return error.MissingField);
        _ = try pl.fixedData(20, o.get("suggestedFeeRecipient") orelse return error.MissingField);
        _ = try pl.fixedData(32, o.get("parentBeaconBlockRoot") orelse return error.MissingField);
        const ws = o.get("withdrawals") orelse return error.MissingField;
        if (ws != .array) return error.InvalidData;
        for (ws.array.items) |w| {
            if (w != .object) return error.InvalidData;
            const wo = w.object;
            _ = try pl.quantity(u64, wo.get("index") orelse return error.MissingField);
            _ = try pl.quantity(u64, wo.get("validatorIndex") orelse return error.MissingField);
            _ = try pl.fixedData(20, wo.get("address") orelse return error.MissingField);
            _ = try pl.quantity(u64, wo.get("amount") orelse return error.MissingField);
        }
        return ts;
    }

    // --- blobs, capabilities, client version ---------------------------------

    fn getBlobs(n: *Node, ar: Allocator, params: []const json.Value, version: u8) !Outcome {
        if (params.len != 1 or params[0] != .array) return .fail(rpc.invalid_params);
        const hs = params[0].array.items;
        if (hs.len > max_blob_request) return .fail(rpc.too_large_request);
        for (hs) |h| _ = pl.fixedData(32, h) catch return .fail(rpc.invalid_params);
        if (version == 2) return .{ .result = "null" }; // no blob pool: cannot serve
        // V1 is retired once Osaka is active (osaka.md); judged at the head's timestamp.
        const head_ts = n.tree.header(n.tree.head).?.timestamp;
        if (n.spec.configAt(head_ts)) |cfg| if (cfg.fork.atLeast(.osaka)) return .fail(rpc.unsupported_fork);
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        w.writeByte('[') catch return error.OutOfMemory;
        for (0..hs.len) |i| w.writeAll(if (i == 0) "null" else ",null") catch return error.OutOfMemory;
        w.writeByte(']') catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    fn exchangeCapabilities(ar: Allocator, params: []const json.Value) !Outcome {
        if (params.len != 1 or params[0] != .array) return .fail(rpc.invalid_params);
        for (params[0].array.items) |m| if (m != .string) return .fail(rpc.invalid_params);
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        w.writeByte('[') catch return error.OutOfMemory;
        for (capabilities, 0..) |c, i| w.print("{s}\"{s}\"", .{ if (i == 0) "" else ",", c }) catch return error.OutOfMemory;
        w.writeByte(']') catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    fn getClientVersion(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        // One ClientVersionV1 object (the caller's); its contents are not used.
        if (params.len != 1 or params[0] != .object) return .fail(rpc.invalid_params);
        for ([_][]const u8{ "code", "name", "version", "commit" }) |f| {
            const v = params[0].object.get(f) orelse return .fail(rpc.invalid_params);
            if (v != .string) return .fail(rpc.invalid_params);
        }
        const c = n.client;
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        w.writeAll("[{\"code\":") catch return error.OutOfMemory;
        json.Stringify.value(c.code, .{}, w) catch return error.OutOfMemory;
        w.writeAll(",\"name\":") catch return error.OutOfMemory;
        json.Stringify.value(c.name, .{}, w) catch return error.OutOfMemory;
        w.writeAll(",\"version\":") catch return error.OutOfMemory;
        json.Stringify.value(c.version, .{}, w) catch return error.OutOfMemory;
        w.print(",\"commit\":\"0x{x}\"}}]", .{&c.commit}) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    // --- eth_ ------------------------------------------------------------------

    fn fullTxFlag(params: []const json.Value) ?bool {
        if (params.len != 2) return null;
        return switch (params[1]) {
            .bool => |b| b,
            else => null,
        };
    }

    fn getBlockByNumber(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        const full = fullTxFlag(params) orelse return .fail(rpc.invalid_params);
        const tag = switch (params[0]) {
            .string => |s| s,
            else => return .fail(rpc.invalid_params),
        };
        const hash: ?Hash = if (std.mem.eql(u8, tag, "latest") or std.mem.eql(u8, tag, "pending"))
            n.tree.head
        else if (std.mem.eql(u8, tag, "earliest"))
            n.tree.base
        else if (std.mem.eql(u8, tag, "safe"))
            (if (std.mem.eql(u8, &n.safe, &zero_hash)) null else n.safe)
        else if (std.mem.eql(u8, tag, "finalized"))
            (if (std.mem.eql(u8, &n.finalized, &zero_hash)) null else n.finalized)
        else h: {
            const num = pl.quantity(u64, params[0]) catch return .fail(rpc.invalid_params);
            // Walk the canonical chain back from the head.
            var cur = n.tree.head;
            while (true) {
                const node = n.tree.get(cur).?;
                if (node.header.number == num) break :h cur;
                if (node.header.number < num or node.block == null) break :h null;
                cur = node.header.parent_hash;
            }
        };
        return n.blockObject(ar, hash, full);
    }

    fn getBlockByHash(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        const full = fullTxFlag(params) orelse return .fail(rpc.invalid_params);
        const hash = pl.fixedData(32, params[0]) catch return .fail(rpc.invalid_params);
        return n.blockObject(ar, hash, full);
    }

    fn blockObject(n: *Node, ar: Allocator, hash: ?Hash, full: bool) !Outcome {
        const node = n.tree.get(hash orelse return .{ .result = "null" }) orelse return .{ .result = "null" };
        var out: std.Io.Writer.Allocating = .init(ar);
        writeBlock(&out.writer, node, full) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    fn writeBlock(w: *std.Io.Writer, node: *const tree_mod.Node, full: bool) std.Io.Writer.Error!void {
        const h = &node.header;
        try w.print("{{\"hash\":\"0x{x}\",\"parentHash\":\"0x{x}\",\"sha3Uncles\":\"0x{x}\",\"miner\":\"0x{x}\",\"stateRoot\":\"0x{x}\",", .{ &h.hash, &h.parent_hash, &h.ommers_hash, &h.coinbase, &h.state_root });
        try w.print("\"transactionsRoot\":\"0x{x}\",\"receiptsRoot\":\"0x{x}\",\"logsBloom\":\"0x{x}\",\"difficulty\":\"0x{x}\",", .{ &h.transactions_root, &h.receipts_root, &h.logs_bloom, h.difficulty });
        try w.print("\"number\":\"0x{x}\",\"gasLimit\":\"0x{x}\",\"gasUsed\":\"0x{x}\",\"timestamp\":\"0x{x}\",\"extraData\":\"0x{x}\",", .{ h.number, h.gas_limit, h.gas_used, h.timestamp, h.extra_data });
        try w.print("\"mixHash\":\"0x{x}\",\"nonce\":\"0x{x}\",\"baseFeePerGas\":\"0x{x}\",\"withdrawalsRoot\":\"0x{x}\",", .{ &h.prev_randao, &h.nonce, h.base_fee, &h.withdrawals_root });
        try w.print("\"blobGasUsed\":\"0x{x}\",\"excessBlobGas\":\"0x{x}\",\"parentBeaconBlockRoot\":\"0x{x}\",\"requestsHash\":\"0x{x}\",", .{ h.blob_gas_used, h.excess_blob_gas, &h.parent_beacon_block_root, &h.requests_hash });
        try w.print("\"size\":\"0x{x}\",\"uncles\":[],\"transactions\":[", .{node.raw_len});
        if (node.block) |b| for (b.txs, 0..) |*t, i| {
            if (i > 0) try w.writeByte(',');
            if (!full) {
                try w.print("\"0x{x}\"", .{&t.hash});
                continue;
            }
            try w.print("{{\"hash\":\"0x{x}\",\"blockHash\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"transactionIndex\":\"0x{x}\",\"type\":\"0x{x}\",", .{ &t.hash, &h.hash, h.number, i, t.tx_type });
            try w.print("\"from\":\"0x{x}\",\"nonce\":\"0x{x}\",\"gas\":\"0x{x}\",\"value\":\"0x{x}\",\"input\":\"0x{x}\",\"to\":", .{ &t.tx.sender, t.tx.nonce, t.tx.gas_limit, t.tx.value, t.tx.data });
            if (t.tx.to) |to| try w.print("\"0x{x}\"}}", .{&to}) else try w.writeAll("null}");
        };
        try w.writeAll("],\"withdrawals\":[");
        if (node.block) |b| for (b.withdrawals, 0..) |wd, i| {
            try w.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
        };
        try w.writeAll("]}");
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const trie = @import("../trie.zig");

test "engine: routing and forkchoice edge cases on a genesis-only chain" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
    const spec: spec_mod.ChainSpec = .{ .chain_id = 7, .forks = &osaka_only };
    var st = State.init(gpa);
    defer st.deinit();
    var g = std.mem.zeroes(blk.Header);
    g.ommers_hash = blk.empty_ommers_hash;
    g.state_root = try st.stateRoot(gpa);
    g.transactions_root = trie.empty_root;
    g.receipts_root = trie.empty_root;
    g.withdrawals_root = trie.empty_root;
    g.gas_limit = 30_000_000;
    g.base_fee = 7;
    g.timestamp = 100;
    g.extra_data = "";
    g.hash = P.keccak(try blk.encodeHeader(ar, &g));
    const n = try Node.create(gpa, testing.io, spec, &st, g);
    defer n.destroy();
    const h = n.handler();

    const Case = struct { body: []const u8, want: []const u8 };
    const gh = try std.fmt.allocPrint(ar, "0x{x}", .{&g.hash});
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const u = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const fcu = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_forkchoiceUpdatedV3\",\"params\":";
    const fcu_f = "{" ++ fcu; // as a format string
    const attrs = "{{\"timestamp\":\"0x{x}\",\"prevRandao\":\"" ++ z ++ "\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"" ++ z ++ "\"}}";
    const cases = [_]Case{
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}", .want = "\"result\":\"0x7\"" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}", .want = "\"result\":\"0x0\"" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[1]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV3\",\"params\":[]}", .want = "-32601" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV4\",\"params\":[]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_exchangeCapabilities\",\"params\":[[]]}", .want = "\"result\":[\"engine_newPayloadV4\"," },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_exchangeCapabilities\",\"params\":[[1]]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getClientVersionV1\",\"params\":[{\"code\":\"LH\",\"name\":\"l\",\"version\":\"1\",\"commit\":\"0x00000000\"}]}", .want = "\"result\":[{\"code\":\"ZS\",\"name\":\"zest\"" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getBlobsV1\",\"params\":[[\"" ++ z ++ "\"]]}", .want = "-38005" }, // Osaka active
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getBlobsV2\",\"params\":[[\"" ++ z ++ "\"]]}", .want = "\"result\":null" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getBlobsV2\",\"params\":[[\"0x00\"]]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getPayloadV5\",\"params\":[\"0x0000000000000001\"]}", .want = "-38001" },
        .{ .body = fcu ++ "[{\"headBlockHash\":\"" ++ u ++ "\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"},null]}", .want = "{\"payloadStatus\":{\"status\":\"SYNCING\",\"latestValidHash\":null,\"validationError\":null},\"payloadId\":null}" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]}}", .{ gh, gh }), .want = try std.fmt.allocPrint(ar, "{{\"payloadStatus\":{{\"status\":\"VALID\",\"latestValidHash\":\"{s}\",\"validationError\":null}},\"payloadId\":null}}", .{gh}) },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ u ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]}}", .{gh}), .want = "-38002" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]}}", .{gh}), .want = "-32602" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]}}", .{ gh, 100 }), .want = "-38003" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},{{\"timestamp\":\"0x65\"}}]}}", .{gh}), .want = "-38003" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]}}", .{ gh, 112 }), .want = "\"error\":{\"code\":-32000,\"message\":\"Server error\",\"data\":{\"err\":\"payload building not supported\"}}" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"latest\",false]}", .want = try std.fmt.allocPrint(ar, "\"result\":{{\"hash\":\"{s}\"", .{gh}) },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x1\",false]}", .want = "\"result\":null" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"finalized\",false]}", .want = "\"result\":null" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByHash\",\"params\":[\"" ++ u ++ "\",false]}", .want = "\"result\":null" },
    };
    for (cases) |c| {
        const got = (try rpc.handle(ar, c.body, h)).?;
        if (std.mem.indexOf(u8, got, c.want) == null) {
            std.debug.print("request {s}\n  got  {s}\n  want …{s}…\n", .{ c.body, got, c.want });
            return error.TestUnexpectedResult;
        }
    }
    try testing.expectEqualSlices(u8, &g.hash, &n.tree.head);
}
