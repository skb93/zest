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
//!    timestamp ≤ head's → -38003; otherwise a block is built on the head
//!    right away (`chain.builder`, txs from the pool; the state is returned to
//!    the head) and the answer carries its `payloadId` = the first 8 bytes of
//!    sha256(head ‖ timestamp ‖ prevRandao ‖ feeRecipient ‖ withdrawals ‖
//!    parentBeaconBlockRoot), so the same attributes on the same head give the
//!    same id (and reuse the job). A block that cannot be built (e.g. a system
//!    contract without code) → -32000 with `data.err` = the reason. The last
//!    `max_payloads` jobs are kept.
//!  * `engine_getPayloadV4` (Prague) / `V5` (Osaka and BPO forks): unknown id
//!    → -38001; the job's fork does not match the version → -38005. If the
//!    pool changed since the job was built, the block is rebuilt on the same
//!    parent and replaces the old one when its value is not lower. Answer:
//!    `executionPayload` (V3 shape), `blockValue` (Σ priority fees, wei),
//!    `blobsBundle` (V1 for V4, V2 = cell proofs for V5; always empty: the pool
//!    takes no blob txs), `shouldOverrideBuilder: false`, `executionRequests`.
//!    Nothing is imported: the CL sends the payload back via newPayload.
//!  * `eth_sendRawTransaction`: decode, recover the sender and check it against
//!    the head state (`chain.pool`: chain id, nonce, intrinsic gas, fee cap vs
//!    the next base fee, balance, replacement +10 %, per-sender cap; blob txs
//!    rejected) → the tx hash, or -32000 with `data.err` = the reason. Txs
//!    leave the pool when a block including them is imported (newPayload VALID).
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
const pool_mod = @import("../chain/pool.zig");
const builder = @import("../chain/builder.zig");
const Fork = @import("../evm/interpreter.zig").Fork;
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

/// The methods `engine_exchangeCapabilities` reports.
pub const capabilities = [_][]const u8{
    "engine_newPayloadV4",
    "engine_forkchoiceUpdatedV3",
    "engine_getPayloadV4",
    "engine_getPayloadV5",
    "engine_getBlobsV1",
    "engine_getBlobsV2",
    "engine_getClientVersionV1",
};

pub const max_blob_request = 128;
/// Build jobs kept for getPayload (oldest dropped first).
pub const max_payloads = 16;

/// One payload build process (forkchoiceUpdated with attributes).
pub const Job = struct {
    id: [8]u8,
    arena: std.heap.ArenaAllocator,
    parent: Hash,
    attrs: builder.Attributes,
    fork: Fork,
    built: builder.Built,
    pool_version: u64,
    rebuilds: usize = 0,
};

/// Engine API payload id: the first 8 bytes of sha256 over the parent and the attributes.
pub fn payloadId(parent: Hash, a: *const builder.Attributes) [8]u8 {
    var hs = std.crypto.hash.sha2.Sha256.init(.{});
    hs.update(&parent);
    var b8: [8]u8 = undefined;
    std.mem.writeInt(u64, &b8, a.timestamp, .big);
    hs.update(&b8);
    hs.update(&a.prev_randao);
    hs.update(&a.fee_recipient);
    std.mem.writeInt(u64, &b8, a.withdrawals.len, .big);
    hs.update(&b8);
    for (a.withdrawals) |w| {
        for ([_]u64{ w.index, w.validator_index, w.amount_gwei }) |x| {
            std.mem.writeInt(u64, &b8, x, .big);
            hs.update(&b8);
        }
        hs.update(&w.address);
    }
    hs.update(&a.parent_beacon_block_root);
    return hs.finalResult()[0..8].*;
}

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
    pool: pool_mod.Pool,
    /// Gas limit target and extra data of built blocks.
    build_opts: builder.Options = .{},
    /// Build jobs, oldest first.
    jobs: std.ArrayList(*Job) = .empty,
    /// Diagnostics.
    stats: struct { new_payload: usize = 0, fcu: usize = 0, valid: usize = 0, invalid: usize = 0, syncing: usize = 0, built: usize = 0, rebuilt: usize = 0, txs_added: usize = 0 } = .{},

    /// `st` holds the post-state of `genesis` (it is switched to tracking
    /// mode here) and must outlive the node; `spec` is copied. Heap-allocated:
    /// the tree points at `st` and the handler at the node.
    pub fn create(gpa: Allocator, io: std.Io, spec: spec_mod.ChainSpec, st: *State, genesis: blk.Header) !*Node {
        const n = try gpa.create(Node);
        errdefer gpa.destroy(n);
        if (!st.tracking) try st.enableTracking();
        n.* = .{ .gpa = gpa, .io = io, .spec = spec, .st = st, .tree = undefined, .pool = .init(gpa, .{}) };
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
        for (n.jobs.items) |j| n.freeJob(j);
        n.jobs.deinit(n.gpa);
        n.pool.deinit();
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
        eth_sendRawTransaction,
    };

    fn dispatch(n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) !Outcome {
        const m = std.meta.stringToEnum(Method, method) orelse return .fail(rpc.method_not_found);
        return switch (m) {
            .engine_newPayloadV4 => n.newPayloadV4(ar, params),
            .engine_forkchoiceUpdatedV3 => n.forkchoiceUpdatedV3(ar, params),
            .engine_getPayloadV4 => n.getPayload(ar, params, 4),
            .engine_getPayloadV5 => n.getPayload(ar, params, 5),
            .engine_getBlobsV1 => n.getBlobs(ar, params, 1),
            .engine_getBlobsV2 => n.getBlobs(ar, params, 2),
            .engine_exchangeCapabilities => exchangeCapabilities(ar, params),
            .engine_getClientVersionV1 => n.getClientVersion(ar, params),
            .eth_chainId => if (params.len != 0) .fail(rpc.invalid_params) else .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{n.spec.chain_id}) },
            .eth_blockNumber => if (params.len != 0) .fail(rpc.invalid_params) else .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{n.tree.header(n.tree.head).?.number}) },
            .eth_getBlockByNumber => n.getBlockByNumber(ar, params),
            .eth_getBlockByHash => n.getBlockByHash(ar, params),
            .eth_sendRawTransaction => n.sendRawTransaction(ar, params),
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
                n.pool.removeIncluded(b);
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
        return fcuResultId(ar, s, lvh, null);
    }

    fn fcuResultId(ar: Allocator, s: PStatus, lvh: ?Hash, id: ?[8]u8) !Outcome {
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        (struct {
            fn f(w_: *std.Io.Writer, s_: PStatus, l: ?Hash, id_: ?[8]u8) std.Io.Writer.Error!void {
                try w_.writeAll("{\"payloadStatus\":");
                try writeStatus(w_, s_, l, null);
                if (id_) |x| try w_.print(",\"payloadId\":\"0x{x}\"}}", .{&x}) else try w_.writeAll(",\"payloadId\":null}");
            }
        }).f(w, s, lvh, id) catch return error.OutOfMemory;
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
        var attrs: ?builder.Attributes = null;
        if (params.len == 2 and params[1] != .null) {
            const a = parseAttributesV3(ar, params[1]) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .fail(rpc.invalid_payload_attributes),
            };
            const cfg = n.spec.configAt(a.timestamp) orelse return .fail(rpc.unsupported_fork);
            if (!cfg.fork.atLeast(.prague)) return .fail(rpc.unsupported_fork);
            attrs = a;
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

        if (attrs) |*a| {
            if (a.timestamp <= head_node.header.timestamp) return .fail(rpc.invalid_payload_attributes);
            const id = payloadId(head, a);
            if (n.findJob(id) == null) n.startJob(id, head, a) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StateStore => return error.StateStore,
                else => return .{ .err = .{ .code = rpc.server_error, .detail = @errorName(e) } },
            };
            return fcuResultId(ar, .valid, head, id);
        }
        return fcuResult(ar, .valid, head);
    }

    /// PayloadAttributesV3: timestamp, prevRandao, suggestedFeeRecipient,
    /// withdrawals, parentBeaconBlockRoot (withdrawals in `ar`).
    fn parseAttributesV3(ar: Allocator, v: json.Value) (pl.ParamsError || Allocator.Error)!builder.Attributes {
        const o = switch (v) {
            .object => |o| o,
            else => return error.InvalidData,
        };
        var a: builder.Attributes = .{
            .timestamp = try pl.quantity(u64, o.get("timestamp") orelse return error.MissingField),
            .prev_randao = try pl.fixedData(32, o.get("prevRandao") orelse return error.MissingField),
            .fee_recipient = try pl.fixedData(20, o.get("suggestedFeeRecipient") orelse return error.MissingField),
            .parent_beacon_block_root = try pl.fixedData(32, o.get("parentBeaconBlockRoot") orelse return error.MissingField),
            .withdrawals = &.{},
        };
        const ws = o.get("withdrawals") orelse return error.MissingField;
        if (ws != .array) return error.InvalidData;
        const out = try ar.alloc(blk.Withdrawal, ws.array.items.len);
        for (ws.array.items, out) |w, *x| {
            if (w != .object) return error.InvalidData;
            const wo = w.object;
            x.* = .{
                .index = try pl.quantity(u64, wo.get("index") orelse return error.MissingField),
                .validator_index = try pl.quantity(u64, wo.get("validatorIndex") orelse return error.MissingField),
                .address = try pl.fixedData(20, wo.get("address") orelse return error.MissingField),
                .amount_gwei = try pl.quantity(u64, wo.get("amount") orelse return error.MissingField),
            };
        }
        a.withdrawals = out;
        return a;
    }

    // --- payload building ------------------------------------------------------

    fn findJob(n: *Node, id: [8]u8) ?*Job {
        for (n.jobs.items) |j| if (std.mem.eql(u8, &j.id, &id)) return j;
        return null;
    }

    fn freeJob(n: *Node, j: *Job) void {
        j.arena.deinit();
        n.gpa.destroy(j);
    }

    /// Build on the known block `parent_hash`, everything in `arena`.
    fn buildInto(n: *Node, arena: *std.heap.ArenaAllocator, parent_hash: Hash, attrs: *const builder.Attributes) !builder.Built {
        const ja = arena.allocator();
        const cfg = n.spec.configAt(attrs.timestamp) orelse return error.UnsupportedFork;
        try n.tree.checkout(parent_hash);
        const parent = n.tree.header(parent_hash).?.*;
        const anc = try n.tree.ancestry(ja, parent_hash);
        var it = try n.pool.iterator(ja, n.st, blk.baseFee(&parent));
        return builder.build(n.gpa, ja, &cfg, n.st, &parent, attrs, n.build_opts, anc.hashes, anc.base, &it);
    }

    fn startJob(n: *Node, id: [8]u8, parent: Hash, attrs: *const builder.Attributes) !void {
        const j = try n.gpa.create(Job);
        j.* = .{ .id = id, .arena = .init(n.gpa), .parent = parent, .attrs = attrs.*, .fork = undefined, .built = undefined, .pool_version = n.pool.version };
        errdefer n.freeJob(j);
        const ja = j.arena.allocator();
        j.attrs.withdrawals = try ja.dupe(blk.Withdrawal, attrs.withdrawals);
        j.fork = (n.spec.configAt(attrs.timestamp) orelse return error.UnsupportedFork).fork;
        j.built = try n.buildInto(&j.arena, parent, &j.attrs);
        try n.jobs.ensureUnusedCapacity(n.gpa, 1);
        if (n.jobs.items.len >= max_payloads) n.freeJob(n.jobs.orderedRemove(0));
        n.jobs.appendAssumeCapacity(j);
        n.stats.built += 1;
    }

    fn getPayload(n: *Node, ar: Allocator, params: []const json.Value, version: u8) !Outcome {
        if (params.len != 1) return .fail(rpc.invalid_params);
        const id = pl.fixedData(8, params[0]) catch return .fail(rpc.invalid_params);
        const j = n.findJob(id) orelse return .fail(rpc.unknown_payload);
        // V4 = Prague, V5 = Osaka (and the BPO forks, which run Osaka rules).
        if ((version == 5) != j.fork.atLeast(.osaka)) return .fail(rpc.unsupported_fork);
        if (j.pool_version != n.pool.version and n.tree.get(j.parent) != null) {
            // Txs arrived (or left) since the build: rebuild, keep the better block.
            var fresh = std.heap.ArenaAllocator.init(n.gpa);
            var keep = false;
            defer if (!keep) fresh.deinit();
            var attrs = j.attrs;
            attrs.withdrawals = try fresh.allocator().dupe(blk.Withdrawal, j.attrs.withdrawals);
            if (n.buildInto(&fresh, j.parent, &attrs)) |b| {
                if (b.block_value >= j.built.block_value) {
                    keep = true;
                    j.arena.deinit();
                    j.arena = fresh;
                    j.attrs = attrs;
                    j.built = b;
                    j.rebuilds += 1;
                    n.stats.rebuilt += 1;
                }
            } else |e| switch (e) {
                error.OutOfMemory, error.StateStore => |x| return x,
                else => {}, // keep the earlier block
            }
            j.pool_version = n.pool.version;
        }
        var out: std.Io.Writer.Allocating = .init(ar);
        writePayload(&out.writer, &j.built) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    /// The GetPayloadV4 / V5 response object. The blobs bundle is always empty
    /// (the pool admits no blob txs); V1 (V4) and V2 (V5, cell proofs) have the
    /// same three fields.
    pub fn writePayload(w: *std.Io.Writer, b: *const builder.Built) std.Io.Writer.Error!void {
        const h = &b.block.header;
        try w.print("{{\"executionPayload\":{{\"parentHash\":\"0x{x}\",\"feeRecipient\":\"0x{x}\",\"stateRoot\":\"0x{x}\",\"receiptsRoot\":\"0x{x}\",", .{ &h.parent_hash, &h.coinbase, &h.state_root, &h.receipts_root });
        try w.print("\"logsBloom\":\"0x{x}\",\"prevRandao\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"gasLimit\":\"0x{x}\",\"gasUsed\":\"0x{x}\",", .{ &h.logs_bloom, &h.prev_randao, h.number, h.gas_limit, h.gas_used });
        try w.print("\"timestamp\":\"0x{x}\",\"extraData\":\"0x{x}\",\"baseFeePerGas\":\"0x{x}\",\"blockHash\":\"0x{x}\",\"transactions\":[", .{ h.timestamp, h.extra_data, h.base_fee, &h.hash });
        for (b.block.txs, 0..) |*t, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", t.encoding });
        try w.writeAll("],\"withdrawals\":[");
        for (b.block.withdrawals, 0..) |wd, i| {
            try w.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
        }
        try w.print("],\"blobGasUsed\":\"0x{x}\",\"excessBlobGas\":\"0x{x}\"}},\"blockValue\":\"0x{x}\",", .{ h.blob_gas_used, h.excess_blob_gas, b.block_value });
        try w.writeAll("\"blobsBundle\":{\"commitments\":[],\"proofs\":[],\"blobs\":[]},\"shouldOverrideBuilder\":false,\"executionRequests\":[");
        for (b.requests, 0..) |r, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", r });
        try w.writeAll("]}");
    }

    // --- eth_sendRawTransaction --------------------------------------------------

    fn sendRawTransaction(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        if (params.len != 1) return .fail(rpc.invalid_params);
        const raw = pl.data(ar, params[0]) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .fail(rpc.invalid_params),
        };
        const head = n.tree.header(n.tree.head).?.*;
        const cfg = n.spec.configAt(head.timestamp) orelse return .{ .err = .{ .code = rpc.server_error, .detail = "fork of the head not supported" } };
        try n.tree.checkout(n.tree.head);
        const hash = n.pool.add(n.st, &cfg, &head, raw) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .err = .{ .code = rpc.server_error, .detail = pool_mod.reason(e) } },
        };
        n.stats.txs_added += 1;
        return .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{&hash}) };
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
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]}}", .{ gh, 112 }), .want = "\"error\":{\"code\":-32000,\"message\":\"Server error\",\"data\":{\"err\":\"SystemContractEmpty\"}}" }, // no 7002 code: unbuildable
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

test "engine: sendRawTransaction → forkchoiceUpdated(attributes) → getPayload → newPayload → forkchoiceUpdated" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk: [32]u8 = @splat(0x11);
    const sender = try pool_mod.testAddress(&sk);
    var c: builder.Chain = undefined;
    try builder.testChain(&c, ar, &.{sender});
    defer c.st.deinit();
    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
    const n = try Node.create(gpa, testing.io, .{ .chain_id = 1, .forks = &osaka_only }, &c.st, c.genesis);
    defer n.destroy();
    const h = n.handler();
    const S = struct {
        fn call(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !json.Value {
            const body = try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
            const got = (try rpc.handle(a, body, hd)).?;
            return (try json.parseFromSliceLeaky(json.Value, a, got, .{})).object.get("result") orelse {
                std.debug.print("{s} → {s}\n", .{ method, got });
                return error.RpcError;
            };
        }
        fn code(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !i64 {
            const body = try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
            const got = (try rpc.handle(a, body, hd)).?;
            const e = (try json.parseFromSliceLeaky(json.Value, a, got, .{})).object.get("error") orelse return 0;
            return e.object.get("code").?.integer;
        }
    };
    const gwei: u256 = 1_000_000_000;
    const to: P.Address = @splat(0x77);
    const raw = try pool_mod.signDynamicFee(ar, &sk, 1, 0, 2 * gwei, 10 * gwei, 21000, to, 5, "");
    const raw_hex = try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{raw});
    const txh = try S.call(ar, h, "eth_sendRawTransaction", raw_hex);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&P.keccak(raw)}), txh.string);
    try testing.expectEqual(@as(i64, -32000), try S.code(ar, h, "eth_sendRawTransaction", raw_hex)); // already known
    try testing.expectEqual(@as(i64, -32602), try S.code(ar, h, "eth_sendRawTransaction", "[\"0x0\"]"));

    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const gh = try std.fmt.allocPrint(ar, "0x{x}", .{&c.genesis.hash});
    const fcu = try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},{{\"timestamp\":\"0x3f4\",\"prevRandao\":\"0x{x}\",\"suggestedFeeRecipient\":\"0x{x}\",\"withdrawals\":[{{\"index\":\"0x0\",\"validatorIndex\":\"0x1\",\"address\":\"0x{x}\",\"amount\":\"0x20\"}}],\"parentBeaconBlockRoot\":\"0x{x}\"}}]", .{ gh, z, z, &@as(P.Hash, @splat(0xaa)), &@as(P.Address, @splat(0xfe)), &@as(P.Address, @splat(0x55)), &@as(P.Hash, @splat(0xbb)) });
    const r1 = try S.call(ar, h, "engine_forkchoiceUpdatedV3", fcu);
    try testing.expectEqualStrings("VALID", r1.object.get("payloadStatus").?.object.get("status").?.string);
    const id = r1.object.get("payloadId").?.string;
    try testing.expectEqual(@as(usize, 18), id.len);
    const r2 = try S.call(ar, h, "engine_forkchoiceUpdatedV3", fcu); // same attributes → same id, same job
    try testing.expectEqualStrings(id, r2.object.get("payloadId").?.string);
    try testing.expectEqual(@as(usize, 1), n.stats.built);

    const idp = try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id});
    try testing.expectEqual(@as(i64, -38005), try S.code(ar, h, "engine_getPayloadV4", idp)); // Osaka payload
    try testing.expectEqual(@as(i64, -38001), try S.code(ar, h, "engine_getPayloadV5", "[\"0x0102030405060708\"]"));
    try testing.expectEqual(@as(i64, -32602), try S.code(ar, h, "engine_getPayloadV5", "[\"0x01\"]"));
    const gp = try S.call(ar, h, "engine_getPayloadV5", idp);
    const ep = gp.object.get("executionPayload").?;
    try testing.expectEqual(@as(usize, 1), ep.object.get("transactions").?.array.items.len);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{21000 * 2 * gwei}), gp.object.get("blockValue").?.string);
    try testing.expect(gp.object.get("shouldOverrideBuilder").?.bool == false);
    try testing.expectEqual(@as(usize, 0), gp.object.get("blobsBundle").?.object.get("commitments").?.array.items.len);
    try testing.expectEqual(@as(usize, 0), gp.object.get("executionRequests").?.array.items.len);
    try testing.expectEqualStrings(gh, ep.object.get("parentHash").?.string);
    try testing.expectEqualStrings("0x1", ep.object.get("blockNumber").?.string);

    // A second tx after the build: getPayload rebuilds and returns the richer block.
    const raw2 = try pool_mod.signDynamicFee(ar, &sk, 1, 1, 3 * gwei, 10 * gwei, 21000, to, 5, "");
    _ = try S.call(ar, h, "eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{raw2}));
    const gp2 = try S.call(ar, h, "engine_getPayloadV5", idp);
    const ep2 = gp2.object.get("executionPayload").?;
    try testing.expectEqual(@as(usize, 2), ep2.object.get("transactions").?.array.items.len);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{21000 * 5 * gwei}), gp2.object.get("blockValue").?.string);
    try testing.expectEqual(@as(usize, 1), n.stats.rebuilt);

    // The CL sends it back.
    const np = try std.fmt.allocPrint(ar, "[{f},[],\"0x{x}\",{f}]", .{ std.json.fmt(ep2, .{}), &@as(P.Hash, @splat(0xbb)), std.json.fmt(gp2.object.get("executionRequests").?, .{}) });
    const st1 = try S.call(ar, h, "engine_newPayloadV4", np);
    try testing.expectEqualStrings("VALID", st1.object.get("status").?.string);
    try testing.expectEqual(@as(usize, 0), n.pool.count); // included → dropped
    const bh = ep2.object.get("blockHash").?.string;
    const r3 = try S.call(ar, h, "engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ bh, z, z }));
    try testing.expect(r3.object.get("payloadId").? == .null);
    try testing.expectEqualStrings("0x1", (try S.call(ar, h, "eth_blockNumber", "[]")).string);
    // A stale tx (nonce 0 again, now below the account nonce) is refused.
    try testing.expectEqual(@as(i64, -32000), try S.code(ar, h, "eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{try pool_mod.signDynamicFee(ar, &sk, 1, 0, 3 * gwei, 10 * gwei, 21000, to, 5, "")})));
}
