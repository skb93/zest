//! User-facing JSON-RPC (`eth_`, `net_`, `web3_`) over the node's block tree,
//! working `State`, receipts store (`chaindata.ChainData`) and tx pool.
//!
//! Served on its own listener (`server.Server` with `secret = null`: plain
//! HTTP, no JWT, loopback by default) through `handler(node)`, and on the
//! Engine API port for the `eth_` methods a CL uses (`engine.Node` forwards
//! every non-`engine_` method here). Every call runs under the node's one
//! mutex (`Node.mutex`), the same lock as the Engine API: reads see a
//! consistent tree + state and calls are serialized with newPayload /
//! forkchoiceUpdated. (A reader/writer scheme is not safe as things stand:
//! historical reads and `eth_call` move or modify the shared working state.)
//!
//! Disk mode: blocks below the tree's root (finalized / head − 128) are read
//! from the chain DB (`Node.blockNode`, `headerOf`, `canonicalBelow`), receipts
//! and the tx index too (`chaindata.ChainDb`); `earliest` is the tree's root.
//!
//! Block parameters (state methods, `eth_call`, …): `latest`, `pending` (=
//! latest: no pending block), `safe`, `finalized` (-32000 "safe block not
//! found" until a forkchoiceUpdated set one), `earliest` (the tree's base, the
//! genesis), a number on the canonical chain, a 32-byte block hash string, or
//! an EIP-1898 object `{blockHash, requireCanonical?}` / `{blockNumber}`.
//! Unknown number → -32000 "header not found"; unknown hash → -32001
//! "header for hash not found"; `requireCanonical` on a side block → -32000
//! "hash is not currently canonical". State is available for every block in
//! the tree (in memory the tree re-executes from the nearest snapshot,
//! `Tree.checkout`; the state is moved back to the head afterwards); in disk
//! mode only for the block the store holds, else -32000 "historical state not
//! available". Block lookups (`eth_getBlockBy*` and friends) answer `null`
//! for an unknown block. Malformed params → -32602.
//!
//! Methods:
//!  * `eth_chainId`, `net_version` (decimal chain id), `net_listening` (true),
//!    `net_peerCount` (0x0), `web3_clientVersion`, `web3_sha3`, `eth_accounts`
//!    ([]), `eth_syncing` (false, or `{startingBlock, currentBlock,
//!    highestBlock}` while the node's sync driver is behind its target),
//!    `net_peerCount` = established devp2p sessions,
//!    `eth_blockNumber` (head).
//!  * `eth_getBalance`, `eth_getTransactionCount` (`pending`: the head nonce
//!    plus the sender's contiguous pool txs), `eth_getCode`, `eth_getStorageAt`
//!    (key: hex, 0x optional, ≤ 32 bytes; else -32602 with geth's message).
//!  * `eth_call(tx, block?, stateOverrides?, blockOverrides?)`: see
//!    `call.zig` for the execution rules. Gas defaults to `Options.gas_cap`
//!    (50M; 2^24 under Osaka, EIP-7825) and is clamped to it. Success → the
//!    return data (a create: the deployed code, as geth); revert → error 3 "execution reverted[: reason]" with `data`
//!    = the revert data; exceptional halt → -32000; invalid message (fees,
//!    funds, intrinsic gas, …) → -32000 with geth's text. State overrides:
//!    `balance`, `nonce`, `code`, `state` (in memory only), `stateDiff`; block
//!    overrides are refused (-32602).
//!  * `eth_estimateGas(tx, block?, stateOverrides?)`: geth's search (plain
//!    transfer → 21000; upper bound = gas given or the block gas limit, capped
//!    by 2^24 (Osaka), `gas_cap` and the sender's balance at the fee cap; one
//!    run at the top, lower bound = its gas used − 1, an optimistic try at
//!    (peak + 2300)·64/63, then bisection skewed low) but exact (geth stops at
//!    a 1.5 % error). Revert at the top → error 3 with data; other failure →
//!    -32000 "gas required exceeds allowance (N)".
//!  * `eth_createAccessList(tx, block?)`: re-runs with the accessed
//!    addresses/slots until the list is stable; `{accessList, gasUsed, error?}`.
//!    Excluded: sender, recipient, precompiles, coinbase, the recipient's
//!    delegation target, created address, 7702 authorities (unless they have slots).
//!  * `eth_gasPrice` (suggested tip + head base fee), `eth_maxPriorityFeePerGas`
//!    (60th percentile of the 3 lowest effective tips of each of the last 20
//!    canonical blocks; 1 gwei when there are none), `eth_feeHistory(count ≤
//!    1024, newest, percentiles?)` (base fees incl. the next block's, gas used
//!    ratio, blob base fees + ratio, rewards by gas-weighted percentile;
//!    percentiles must be ascending within [0, 100]), `eth_blobBaseFee` (head).
//!  * `eth_getBlockByNumber/Hash(block, fullTx)`, `eth_getHeaderByNumber/Hash`,
//!    `eth_getBlockTransactionCountByNumber/Hash`, `eth_getUncleCountBy*`
//!    (0x0), `eth_getTransactionByHash` (canonical blocks, then the pool with
//!    null block fields), `eth_getTransactionByBlockHashAndIndex` /
//!    `ByBlockNumberAndIndex`, `eth_getTransactionReceipt` (canonical only),
//!    `eth_getBlockReceipts(block)`. Objects follow geth's field sets
//!    (execution-apis): tx `v/r/s/yParity/chainId` are re-read from the
//!    encoding; receipts carry `contractAddress`, `effectiveGasPrice`,
//!    `blobGasUsed/blobGasPrice` (type 3), per-tx `logsBloom`; logs carry
//!    `blockTimestamp`, block-wide `logIndex`, `removed: false`.
//!  * `eth_getLogs(filter)`: `blockHash` xor `fromBlock`/`toBlock` (default
//!    latest; -32602 if both are given, if from > to, or if `toBlock` is past
//!    the head), `address` (one or a list), `topics` (≤ 4 positions; null or
//!    [] = any, a hash or a list = OR); range ≤ `max_logs_range` blocks and
//!    ≤ `max_logs` results (else -32005); each block's header bloom is
//!    checked before its receipts are read.
//!  * `eth_sendRawTransaction`: the pool (`engine.Node.sendRawTransaction`);
//!    rejections → -32000 with the pool's reason as the message.
//!  * `eth_getProof(address, storageKeys, block?)` (EIP-1186, geth's object):
//!    the state at the block as for eth_getBalance (disk mode: the head only,
//!    else -32000 "historical state not available"); keys as for
//!    eth_getStorageAt (hex, ≤ 32 bytes, else -32602), echoed as spelled,
//!    ≤ `max_proof_keys` (1024, else -32602); an absent account / slot gets
//!    an exclusion proof with zero values (`proof.zig`).
//!  * `debug_*` (only when `Options.apis.debug`, `--http.api …,debug`; never on
//!    the Engine API port): `debug.zig`.
//!  * `eth_newFilter` / `eth_newBlockFilter` / `eth_newPendingTransactionFilter` /
//!    `eth_getFilterChanges` / `eth_getFilterLogs` / `eth_uninstallFilter`:
//!    `subs.zig` (both ports); `eth_subscribe` / `eth_unsubscribe`: WebSocket
//!    sessions only (`subs.zig`), here -32601 "notifications not supported".
//!  * `eth_simulateV1`: `simulate.zig`.
//!
//! Namespaces: the user port serves `Options.apis` (`--http.api`, default
//! eth,net,web3); a method of a disabled namespace → -32601.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const blk = @import("../chain/block.zig");
const pl = @import("../chain/payload.zig");
const tree_mod = @import("../chain/tree.zig");
const txdec = @import("../chain/tx.zig");
const interp = @import("../evm/interpreter.zig");
const evm_tx = @import("../evm/transaction.zig");
const state_mod = @import("../evm/state.zig");
const precompiles = @import("../evm/precompiles.zig");
const engine = @import("engine.zig");
const rpc = @import("jsonrpc.zig");
const call_mod = @import("call.zig");
const debug = @import("debug.zig");
const simulate = @import("simulate.zig");
const proof = @import("../proof.zig");
const chaindata = @import("chaindata.zig");
const Receipt = chaindata.Receipt;
const Node = engine.Node;
const Hash = P.Hash;
const Address = P.Address;
const Outcome = rpc.Outcome;

const zero_hash: Hash = @splat(0);
const gwei: u256 = 1_000_000_000;

pub const Options = struct {
    /// eth_call / estimateGas gas ceiling (geth `--rpc.gascap`).
    gas_cap: u64 = 50_000_000,
    /// eth_getLogs: blocks per query and results per query.
    max_logs_range: u64 = 10_000,
    max_logs: usize = 20_000,
    /// eth_feeHistory block count.
    max_fee_history: u64 = 1024,
    /// Gas price oracle: blocks sampled, tips per block, percentile, default.
    gpo_blocks: u64 = 20,
    gpo_percentile: u64 = 60,
    gpo_default_tip: u256 = 1 * gwei,
    gpo_max_price: u256 = 500 * gwei,
    /// eth_createAccessList: rounds before giving up.
    max_access_list_rounds: usize = 16,
    /// eth_estimateGas / eth_createAccessList: wall-clock budget across their
    /// repeated executions (checked between runs; one run is bounded by
    /// `gas_cap`, the interpreter has no preemption) → -32000 "execution timeout".
    call_timeout_ms: u64 = 5000,
    /// Namespaces served on the user port (`--http.api`; the Engine API port
    /// always serves eth / net / web3 and never debug).
    apis: Apis = .{},
    /// eth_getProof: storage keys per request.
    max_proof_keys: usize = 1024,
    /// debug_trace*: per request, struct-log entries and result bytes (else
    /// -32005; struct logs: the logger's own JSON size estimate while tracing,
    /// call frames / prestate accounts estimated by the guard, the final JSON
    /// written through a capped writer).
    trace_max_entries: usize = 1_000_000,
    trace_max_bytes: usize = 128 << 20,
};

/// JSON-RPC namespaces of the user port.
pub const Apis = struct {
    eth: bool = true,
    net: bool = true,
    web3: bool = true,
    debug: bool = false,

    /// `--http.api` list: comma separated names out of eth, net, web3, debug.
    pub fn parse(list: []const u8) error{UnknownApi}!Apis {
        var a: Apis = .{ .eth = false, .net = false, .web3 = false, .debug = false };
        var it = std.mem.tokenizeScalar(u8, list, ',');
        while (it.next()) |raw| {
            const name = std.mem.trim(u8, raw, " ");
            inline for (@typeInfo(Apis).@"struct".field_names) |f| {
                if (std.mem.eql(u8, name, f)) {
                    @field(a, f) = true;
                    break;
                }
            } else return error.UnknownApi;
        }
        return a;
    }

    /// Is `method` in an enabled namespace?
    pub fn allows(a: Apis, method: []const u8) bool {
        const us = std.mem.indexOfScalar(u8, method, '_') orelse return false;
        const ns = method[0..us];
        inline for (@typeInfo(Apis).@"struct".field_names) |f| {
            if (std.mem.eql(u8, ns, f)) return @field(a, f);
        }
        return false;
    }
};

/// Limits of the user port (no authentication): request body and JSON-RPC
/// shape. The Engine API port: 64 MiB, `jsonrpc.engine_limits` (1024 / 128).
pub const user_max_body: usize = 5 << 20;
pub const user_limits: rpc.Limits = .{ .max_batch = 100, .max_depth = 32, .max_values = 50_000 };

pub fn nowNs(io: std.Io) i96 {
    return std.Io.Clock.awake.now(io).nanoseconds;
}

pub const timeout_message = "execution timeout";

/// Per-node caches of the user RPC (owned by `engine.Node`).
pub const Cache = struct {
    /// Canonical hashes by number − base number, valid for `canon_head`.
    canon: std.ArrayList(Hash) = .empty,
    canon_head: Hash = zero_hash,

    pub fn deinit(c: *Cache, gpa: Allocator) void {
        c.canon.deinit(gpa);
    }
};

/// The user port's handler: `eth_` / `net_` / `web3_` methods only.
pub fn handler(n: *Node) rpc.Handler {
    return .{ .ctx = n, .call = userCall };
}

fn userCall(ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) Outcome {
    const n: *Node = @ptrCast(@alignCast(ctx));
    return userCallApis(n, n.user_opts.apis, ar, method, params);
}

/// One user-RPC call with these namespaces (HTTP: `user_opts.apis`; WebSocket: `--ws.api`).
pub fn userCallApis(n: *Node, apis: Apis, ar: Allocator, method: []const u8, params: []const json.Value) Outcome {
    const t0 = nowNs(n.io);
    n.enter();
    defer n.leave();
    const o = dispatchUser(n, apis, ar, method, params) catch |e| {
        n.recordCall(method, t0, true);
        return internal(e);
    };
    const out = userFacing(o orelse .fail(rpc.method_not_found));
    n.recordCall(method, t0, out == .err);
    return out;
}

pub fn internal(e: anyerror) Outcome {
    return switch (e) {
        error.OutOfMemory => .fail(rpc.internal_error),
        else => .{ .err = .{ .code = rpc.internal_error, .message = @errorName(e) } },
    };
}

/// Engine-style `-32000` + `data.err` → the reason as the message.
fn userFacing(o: Outcome) Outcome {
    switch (o) {
        .err => |e| if (e.detail) |d| if (e.message == null) return .{ .err = .{ .code = e.code, .message = d } },
        .result => {},
    }
    return o;
}

pub const Method = enum {
    eth_chainId,
    net_version,
    net_listening,
    net_peerCount,
    web3_clientVersion,
    web3_sha3,
    eth_accounts,
    eth_syncing,
    eth_blockNumber,
    eth_getBalance,
    eth_getTransactionCount,
    eth_getCode,
    eth_getStorageAt,
    eth_call,
    eth_estimateGas,
    eth_createAccessList,
    eth_gasPrice,
    eth_maxPriorityFeePerGas,
    eth_feeHistory,
    eth_blobBaseFee,
    eth_getBlockByNumber,
    eth_getBlockByHash,
    eth_getHeaderByNumber,
    eth_getHeaderByHash,
    eth_getBlockTransactionCountByNumber,
    eth_getBlockTransactionCountByHash,
    eth_getUncleCountByBlockNumber,
    eth_getUncleCountByBlockHash,
    eth_getTransactionByHash,
    eth_getTransactionByBlockHashAndIndex,
    eth_getTransactionByBlockNumberAndIndex,
    eth_getTransactionReceipt,
    eth_getBlockReceipts,
    eth_getLogs,
    eth_sendRawTransaction,
    eth_getProof,
    eth_subscribe,
    eth_unsubscribe,
    eth_newFilter,
    eth_newBlockFilter,
    eth_newPendingTransactionFilter,
    eth_getFilterChanges,
    eth_getFilterLogs,
    eth_uninstallFilter,
    eth_simulateV1,
};

/// The user port: the namespaces `n.user_opts.apis` enables (`debug_` → `debug.zig`).
/// Null: not a method there. Lock held.
pub fn dispatchUser(n: *Node, apis: Apis, ar: Allocator, method: []const u8, params: []const json.Value) !?Outcome {
    if (!apis.allows(method)) return null;
    if (std.mem.startsWith(u8, method, "debug_")) return debug.dispatch(n, ar, method, params);
    return dispatch(n, ar, method, params);
}

/// eth_ / net_ / web3_ methods (the Engine API port forwards only the spec's eth_
/// subset here, see `engine.Node.dispatch`). Null: not such a method. Must be called
/// with `n.mutex` held.
pub fn dispatch(n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) !?Outcome {
    const m = std.meta.stringToEnum(Method, method) orelse return null;
    n.expired_hit = false;
    if (n.disk) n.chain_db.expired_hit = false;
    const o0 = try dispatchMethod(n, ar, m, params);
    // Disk mode with history expiry: block bodies / receipts below the tail are gone.
    if (n.expired_hit or (n.disk and n.chain_db.expired_hit)) switch (m) {
        .eth_getBlockByNumber, .eth_getBlockByHash, .eth_getBlockReceipts, .eth_getLogs, .eth_getBlockTransactionCountByNumber, .eth_getBlockTransactionCountByHash, .eth_getTransactionByBlockHashAndIndex, .eth_getTransactionByBlockNumberAndIndex => return .{ .err = .{ .code = history_pruned, .message = "pruned history unavailable" } },
        else => {},
    };
    return o0;
}

/// EIP-4444 "JSON-RPC changes": go-ethereum `history.PrunedHistoryError`, reth `PrunedHistoryUnavailable`.
pub const history_pruned: i32 = 4444;

fn dispatchMethod(n: *Node, ar: Allocator, m: Method, params: []const json.Value) !Outcome {
    const o: Outcome = switch (m) {
        .eth_chainId => if (params.len != 0) bad() else try quantityResult(ar, n.spec.chain_id),
        .net_version => if (params.len != 0) bad() else .{ .result = try std.fmt.allocPrint(ar, "\"{d}\"", .{n.spec.chain_id}) },
        .net_listening => if (params.len != 0) bad() else .{ .result = "true" },
        .net_peerCount => if (params.len != 0) bad() else try quantityResult(ar, n.peer_count.load(.monotonic)),
        .web3_clientVersion => if (params.len != 0) bad() else .{ .result = try std.fmt.allocPrint(ar, "\"{s}/v{s}-{x}/linux-x86_64/zig-0.17.1\"", .{ n.client.name, n.client.version, &n.client.commit }) },
        .web3_sha3 => try web3Sha3(ar, params),
        .eth_accounts => if (params.len != 0) bad() else .{ .result = "[]" },
        .eth_syncing => if (params.len != 0) bad() else try syncing(n, ar),
        .eth_blockNumber => if (params.len != 0) bad() else try quantityResult(ar, n.headerOf(n.tree.head).?.number),
        .eth_getBalance => try stateRead(n, ar, params, .balance),
        .eth_getTransactionCount => try stateRead(n, ar, params, .nonce),
        .eth_getCode => try stateRead(n, ar, params, .code),
        .eth_getStorageAt => try stateRead(n, ar, params, .storage),
        .eth_call => try ethCall(n, ar, params),
        .eth_estimateGas => try estimateGas(n, ar, params),
        .eth_createAccessList => try createAccessList(n, ar, params),
        .eth_gasPrice => if (params.len != 0) bad() else try gasPrice(n, ar, true),
        .eth_maxPriorityFeePerGas => if (params.len != 0) bad() else try gasPrice(n, ar, false),
        .eth_feeHistory => try feeHistory(n, ar, params),
        .eth_blobBaseFee => if (params.len != 0) bad() else try blobBaseFee(n, ar),
        .eth_getBlockByNumber => try getBlock(n, ar, params, .number, .full),
        .eth_getBlockByHash => try getBlock(n, ar, params, .hash, .full),
        .eth_getHeaderByNumber => try getBlock(n, ar, params, .number, .header),
        .eth_getHeaderByHash => try getBlock(n, ar, params, .hash, .header),
        .eth_getBlockTransactionCountByNumber => try getBlock(n, ar, params, .number, .tx_count),
        .eth_getBlockTransactionCountByHash => try getBlock(n, ar, params, .hash, .tx_count),
        .eth_getUncleCountByBlockNumber => try getBlock(n, ar, params, .number, .uncle_count),
        .eth_getUncleCountByBlockHash => try getBlock(n, ar, params, .hash, .uncle_count),
        .eth_getTransactionByHash => try getTransactionByHash(n, ar, params),
        .eth_getTransactionByBlockHashAndIndex => try getTransactionByBlockAndIndex(n, ar, params, .hash),
        .eth_getTransactionByBlockNumberAndIndex => try getTransactionByBlockAndIndex(n, ar, params, .number),
        .eth_getTransactionReceipt => try getTransactionReceipt(n, ar, params),
        .eth_getBlockReceipts => try getBlockReceipts(n, ar, params),
        .eth_getLogs => try getLogs(n, ar, params),
        .eth_sendRawTransaction => try n.sendRawTransaction(ar, params),
        .eth_getProof => try getProof(n, ar, params),
        // WebSocket sessions answer these themselves (`subs.zig`).
        .eth_subscribe, .eth_unsubscribe => .{ .err = .{ .code = rpc.method_not_found, .message = "notifications not supported" } },
        .eth_newFilter, .eth_newBlockFilter, .eth_newPendingTransactionFilter, .eth_getFilterChanges, .eth_getFilterLogs, .eth_uninstallFilter => (try n.subs.filterMethod(n, ar, @tagName(m), params)).?,
        .eth_simulateV1 => try simulate.simulateV1(n, ar, params),
    };
    return o;
}

// ---------------------------------------------------------------------------
// Small helpers

pub fn bad() Outcome {
    return .fail(rpc.invalid_params);
}

pub fn badMsg(msg: []const u8) Outcome {
    return .{ .err = .{ .code = rpc.invalid_params, .message = msg } };
}

pub fn serverError(msg: []const u8) Outcome {
    return .{ .err = .{ .code = rpc.server_error, .message = msg } };
}

pub fn quantityResult(ar: Allocator, x: anytype) !Outcome {
    return .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{x}) };
}

pub fn render(ar: Allocator, comptime f: anytype, args: anytype) !Outcome {
    var out: Writer.Allocating = .init(ar);
    @call(.auto, f, .{&out.writer} ++ args) catch return error.OutOfMemory;
    return .{ .result = out.written() };
}

pub fn addressParam(v: json.Value) ?Address {
    return pl.fixedData(20, v) catch null;
}

pub fn hashParam(v: json.Value) ?Hash {
    return pl.fixedData(32, v) catch null;
}

pub fn qty(comptime T: type, v: json.Value) ?T {
    return pl.quantity(T, v) catch null;
}

pub fn eql(a: Hash, b: Hash) bool {
    return std.mem.eql(u8, &a, &b);
}

fn syncing(n: *Node, ar: Allocator) !Outcome {
    return syncingAt(ar, n.tree.header(n.tree.head).?.number, n.sync_start.load(.monotonic), n.sync_highest.load(.monotonic));
}

/// `eth_syncing` from a head number and the sync driver's start / highest block (also
/// answered without the node lock: `engine.Node.lockFree`).
pub fn syncingAt(ar: Allocator, head: u64, start: u64, highest: u64) Allocator.Error!Outcome {
    if (highest <= head) return .{ .result = "false" };
    return .{ .result = try std.fmt.allocPrint(ar, "{{\"startingBlock\":\"0x{x}\",\"currentBlock\":\"0x{x}\",\"highestBlock\":\"0x{x}\"}}", .{ @min(start, head), head, highest }) };
}

fn web3Sha3(ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len != 1) return bad();
    const d = pl.data(ar, params[0]) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return bad(),
    };
    return .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{&P.keccak(d)}) };
}

// ---------------------------------------------------------------------------
// Canonical chain and block parameters

/// Rebuild the number → hash index after the head moved: walk back from the
/// head until the index already agrees (a reorg rewrites only its own part).
fn refreshCanon(n: *Node) Allocator.Error!void {
    const c = &n.eth_cache;
    if (c.canon.items.len > 0 and eql(c.canon_head, n.tree.head)) return;
    const base_num = n.tree.header(n.tree.base).?.number;
    const head = n.tree.header(n.tree.head).?;
    const old_len = c.canon.items.len;
    const len: usize = @intCast(head.number - base_num + 1);
    try c.canon.resize(n.gpa, len);
    var cur = n.tree.head;
    var num = head.number;
    while (true) {
        const idx: usize = @intCast(num - base_num);
        if (idx < old_len and idx < len and eql(c.canon.items[idx], cur)) break;
        c.canon.items[idx] = cur;
        if (num == base_num) break;
        cur = n.tree.header(cur).?.parent_hash;
        num -= 1;
    }
    c.canon_head = n.tree.head;
}

/// The canonical block with this number, if any.
pub fn canonicalHash(n: *Node, number: u64) Allocator.Error!?Hash {
    try refreshCanon(n);
    const base_num = n.tree.header(n.tree.base).?.number;
    if (number < base_num) return n.canonicalBelow(number); // disk mode: the chain DB
    const idx = number - base_num;
    if (idx >= n.eth_cache.canon.items.len) return null;
    return n.eth_cache.canon.items[@intCast(idx)];
}

pub fn isCanonical(n: *Node, hash: Hash) Allocator.Error!bool {
    const h = n.headerOf(hash) orelse return false;
    const c = try canonicalHash(n, h.number) orelse return false;
    return eql(c, hash);
}

pub const BlockRef = union(enum) {
    latest,
    pending,
    safe,
    finalized,
    earliest,
    number: u64,
    hash: struct { h: Hash, require_canonical: bool = false },
};

/// A block tag / number / 32-byte hash string / EIP-1898 object.
pub fn parseBlockRef(v: json.Value) ?BlockRef {
    switch (v) {
        .string => |s| {
            if (std.mem.eql(u8, s, "latest")) return .latest;
            if (std.mem.eql(u8, s, "pending")) return .pending;
            if (std.mem.eql(u8, s, "safe")) return .safe;
            if (std.mem.eql(u8, s, "finalized")) return .finalized;
            if (std.mem.eql(u8, s, "earliest")) return .earliest;
            if (s.len == 66) return .{ .hash = .{ .h = hashParam(v) orelse return null } };
            return .{ .number = qty(u64, v) orelse return null };
        },
        .object => |o| {
            const bh = o.get("blockHash");
            const bn = o.get("blockNumber");
            if (bh != null and bn != null) return null;
            if (bh) |x| {
                var rc = false;
                if (o.get("requireCanonical")) |r| switch (r) {
                    .bool => |b| rc = b,
                    .null => {},
                    else => return null,
                };
                return .{ .hash = .{ .h = hashParam(x) orelse return null, .require_canonical = rc } };
            }
            if (bn) |x| {
                if (x != .string or x.string.len == 66) return null;
                return parseBlockRef(x);
            }
            return null;
        },
        else => return null,
    }
}

pub const Missing = enum { not_found, hash_not_found, not_canonical, safe_unset, finalized_unset };

pub const Resolved = union(enum) { hash: Hash, missing: Missing };

pub fn resolve(n: *Node, ref: BlockRef) Allocator.Error!Resolved {
    return switch (ref) {
        .latest, .pending => .{ .hash = n.tree.head },
        .earliest => .{ .hash = n.earliestHash() },
        .safe => if (eql(n.safe, zero_hash)) .{ .missing = .safe_unset } else .{ .hash = n.safe },
        .finalized => if (eql(n.finalized, zero_hash)) .{ .missing = .finalized_unset } else .{ .hash = n.finalized },
        .number => |x| if (try canonicalHash(n, x)) |h| .{ .hash = h } else .{ .missing = .not_found },
        .hash => |x| blk2: {
            if (n.blockNode(x.h) == null) break :blk2 .{ .missing = .hash_not_found };
            if (x.require_canonical and !try isCanonical(n, x.h)) break :blk2 .{ .missing = .not_canonical };
            break :blk2 .{ .hash = x.h };
        },
    };
}

pub fn missingError(m: Missing) Outcome {
    return switch (m) {
        .not_found => serverError("header not found"),
        .hash_not_found => .{ .err = .{ .code = rpc.resource_not_found, .message = "header for hash not found" } },
        .not_canonical => serverError("hash is not currently canonical"),
        .safe_unset => serverError("safe block not found"),
        .finalized_unset => serverError("finalized block not found"),
    };
}

/// Block for a state method: `params[idx]` (absent / null = latest).
pub const StateBlock = union(enum) { hash: Hash, err: Outcome };

pub fn stateBlock(n: *Node, params: []const json.Value, idx: usize) Allocator.Error!StateBlock {
    const ref: BlockRef = if (params.len <= idx or params[idx] == .null) .latest else parseBlockRef(params[idx]) orelse return .{ .err = bad() };
    return switch (try resolve(n, ref)) {
        .hash => |h| .{ .hash = h },
        .missing => |m| .{ .err = missingError(m) },
    };
}

/// Move the working state to `hash` (returns whether it moved: call
/// `restore` after the read).
pub fn enter(n: *Node, hash: Hash) !bool {
    if (eql(n.tree.at, hash)) return false;
    // Disk mode: only the head's state (the working state may sit on a VALID payload above
    // it that awaits its fcU: `Node.poolState`) — anything else is history.
    if (n.st.backend != null and !eql(hash, n.tree.head)) return error.HistoricalStateUnavailable;
    try n.tree.checkout(hash);
    return true;
}

pub fn restore(n: *Node) void {
    n.tree.checkout(n.tree.head) catch |e| std.log.err("user rpc: moving the state back to the head: {t}", .{e});
}

pub fn enterError(e: anyerror) !Outcome {
    return switch (e) {
        error.HistoricalStateUnavailable => serverError("historical state not available"),
        error.OutOfMemory => error.OutOfMemory,
        else => internal(e),
    };
}

// ---------------------------------------------------------------------------
// State reads

const Read = enum { balance, nonce, code, storage };

/// geth `decodeHash`: optional 0x, odd length allowed, at most 32 bytes.
pub fn storageKey(ar: Allocator, v: json.Value) !union(enum) { key: u256, err: Outcome } {
    const s = switch (v) {
        .string => |x| x,
        else => return .{ .err = bad() },
    };
    const h = if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X")) s[2..] else s;
    if (h.len > 64) return .{ .err = badMsg(try std.fmt.allocPrint(ar, "storage key too long (want at most 32 bytes): \"{s}\"", .{s})) };
    var x: u256 = 0;
    for (h) |c| {
        const d = std.fmt.charToDigit(c, 16) catch return .{ .err = badMsg(try std.fmt.allocPrint(ar, "invalid hex in storage key: \"{s}\"", .{s})) };
        x = (x << 4) | d;
    }
    return .{ .key = x };
}

fn stateRead(n: *Node, ar: Allocator, params: []const json.Value, what: Read) !Outcome {
    const nargs: usize = if (what == .storage) 2 else 1;
    if (params.len < nargs or params.len > nargs + 1) return bad();
    const addr = addressParam(params[0]) orelse return bad();
    var key: u256 = 0;
    if (what == .storage) switch (try storageKey(ar, params[1])) {
        .key => |k| key = k,
        .err => |o| return o,
    };
    const hash = switch (try stateBlock(n, params, nargs)) {
        .hash => |h| h,
        .err => |o| return o,
    };
    const moved = enter(n, hash) catch |e| return enterError(e);
    defer if (moved) restore(n);
    const st = n.st;
    return switch (what) {
        .balance => quantityResult(ar, st.balance(addr)),
        .nonce => blk2: {
            var nonce = st.nonce(addr);
            const pending = params.len > nargs and params[nargs] == .string and std.mem.eql(u8, params[nargs].string, "pending");
            if (pending) if (n.pool.senders.get(addr)) |list| for (list.items) |e| {
                if (e.d.tx.nonce == nonce) nonce += 1;
            };
            break :blk2 quantityResult(ar, nonce);
        },
        .code => .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{st.code(addr)}) },
        .storage => .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{&P.u256ToBytes(st.sload(addr, key))}) },
    };
}

/// eth_getProof(address, storageKeys, block?) (EIP-1186): `proof.prove` at the
/// block's state (as the state reads: in memory any block of the tree, disk
/// mode the head only), keys echoed as the request spelled them.
fn getProof(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len < 2 or params.len > 3) return bad();
    const addr = addressParam(params[0]) orelse return bad();
    if (params[1] != .array) return bad();
    const ks = params[1].array.items;
    if (ks.len > n.user_opts.max_proof_keys) return badMsg(try std.fmt.allocPrint(ar, "too many storage keys (max {d})", .{n.user_opts.max_proof_keys}));
    const slots = try ar.alloc(u256, ks.len);
    const spelled = try ar.alloc([]const u8, ks.len);
    for (ks, slots, spelled) |k, *slot, *sp| {
        switch (try storageKey(ar, k)) {
            .key => |x| slot.* = x,
            .err => |o| return o,
        }
        sp.* = k.string;
    }
    const hash = switch (try stateBlock(n, params, 2)) {
        .hash => |h| h,
        .err => |o| return o,
    };
    const moved = enter(n, hash) catch |e| return enterError(e);
    defer if (moved) restore(n);
    const r = try proof.prove(ar, n.st, addr, slots);
    return render(ar, proof.writeJson, .{ &r, @as(?[]const []const u8, spelled) });
}

// ---------------------------------------------------------------------------
// Blocks, transactions, receipts, logs

const BlockKey = enum { number, hash };
const BlockWhat = enum { full, header, tx_count, uncle_count };

fn blockSize(ar: Allocator, node: *const tree_mod.Node) !usize {
    if (node.block != null) return node.raw_len;
    // The base block: rlp([header, [], [], []]) (no txs, ommers, withdrawals).
    const payload = (try blk.encodeHeader(ar, &node.header)).len + 3;
    var hdr: [9]u8 = undefined;
    return payload + rlp.writeHeader(&hdr, 0xc0, payload);
}

fn getBlock(n: *Node, ar: Allocator, params: []const json.Value, key: BlockKey, what: BlockWhat) !Outcome {
    const want: usize = if (what == .full) 2 else 1;
    if (params.len != want) return bad();
    var full = false;
    if (what == .full) full = switch (params[1]) {
        .bool => |b| b,
        else => return bad(),
    };
    const hash: ?Hash = switch (key) {
        .hash => hashParam(params[0]) orelse return bad(),
        .number => blk2: {
            const ref = parseBlockRef(params[0]) orelse return bad();
            if (ref == .hash or params[0] == .object) return bad();
            break :blk2 switch (try resolve(n, ref)) {
                .hash => |h| h,
                .missing => null,
            };
        },
    };
    const node = n.blockNode(hash orelse return .{ .result = "null" }) orelse return .{ .result = "null" };
    return switch (what) {
        .tx_count => quantityResult(ar, if (node.block) |b| b.txs.len else 0),
        .uncle_count => .{ .result = "\"0x0\"" },
        .header => render(ar, writeHeaderObject, .{&node.header}),
        .full => render(ar, writeBlock, .{ n, node, full, try blockSize(ar, node) }),
    };
}

pub fn writeHeaderFields(w: *Writer, h: *const blk.Header) Writer.Error!void {
    // Shanghai headers (17 fields) have no blob fields / beacon root; Cancun (20) no requestsHash.
    try w.print("\"baseFeePerGas\":\"0x{x}\",", .{h.base_fee});
    if (!h.no_blob_fields) try w.print("\"blobGasUsed\":\"0x{x}\",", .{h.blob_gas_used});
    try w.print("\"difficulty\":\"0x{x}\",", .{h.difficulty});
    if (!h.no_blob_fields) try w.print("\"excessBlobGas\":\"0x{x}\",", .{h.excess_blob_gas});
    try w.print("\"extraData\":\"0x{x}\",", .{h.extra_data});
    try w.print("\"gasLimit\":\"0x{x}\",\"gasUsed\":\"0x{x}\",\"hash\":\"0x{x}\",\"logsBloom\":\"0x{x}\",\"miner\":\"0x{x}\",\"mixHash\":\"0x{x}\",\"nonce\":\"0x{x}\",\"number\":\"0x{x}\",", .{ h.gas_limit, h.gas_used, &h.hash, &h.logs_bloom, &h.coinbase, &h.prev_randao, &h.nonce, h.number });
    if (!h.no_blob_fields) try w.print("\"parentBeaconBlockRoot\":\"0x{x}\",", .{&h.parent_beacon_block_root});
    try w.print("\"parentHash\":\"0x{x}\",\"receiptsRoot\":\"0x{x}\",", .{ &h.parent_hash, &h.receipts_root });
    if (!h.no_requests_hash and !h.no_blob_fields) try w.print("\"requestsHash\":\"0x{x}\",", .{&h.requests_hash});
    try w.print("\"sha3Uncles\":\"0x{x}\",\"stateRoot\":\"0x{x}\",\"timestamp\":\"0x{x}\",", .{ &h.ommers_hash, &h.state_root, h.timestamp });
    try w.print("\"transactionsRoot\":\"0x{x}\",\"withdrawalsRoot\":\"0x{x}\"", .{ &h.transactions_root, &h.withdrawals_root });
}

pub fn writeHeaderObject(w: *Writer, h: *const blk.Header) Writer.Error!void {
    try w.writeByte('{');
    try writeHeaderFields(w, h);
    try w.writeByte('}');
}

fn writeBlock(w: *Writer, n: *Node, node: *const tree_mod.Node, full: bool, size: usize) Writer.Error!void {
    const h = &node.header;
    try w.writeByte('{');
    try writeHeaderFields(w, h);
    try w.print(",\"size\":\"0x{x}\",\"transactions\":[", .{size});
    if (node.block) |b| for (b.txs, 0..) |*t, i| {
        if (i > 0) try w.writeByte(',');
        if (full) try writeTx(w, n, t, .{ .header = h, .index = i }) else try w.print("\"0x{x}\"", .{&t.hash});
    };
    try w.writeAll("],\"uncles\":[],\"withdrawals\":[");
    if (node.block) |b| for (b.withdrawals, 0..) |wd, i| {
        try w.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
    };
    try w.writeAll("]}");
}

/// Signature (and the chain id) re-read from a transaction's encoding.
const Sig = struct { chain_id: ?u256, v: u256, r: u256, s: u256 };

fn txSig(enc: []const u8) Sig {
    const fallback: Sig = .{ .chain_id = null, .v = 0, .r = 0, .s = 0 };
    if (enc.len == 0) return fallback;
    const typed = enc[0] < 0xc0;
    const item = rlp.validate(if (typed) enc[1..] else enc) catch return fallback;
    var it = item.list() catch return fallback;
    var last: [3]u256 = .{ 0, 0, 0 };
    var first: u256 = 0;
    var i: usize = 0;
    while (it.next() catch return fallback) |x| : (i += 1) {
        const u: u256 = if (x.kind == .bytes) (x.uint(u256) catch 0) else 0;
        if (i == 0) first = u;
        last = .{ last[1], last[2], u };
    }
    var sig: Sig = .{ .chain_id = if (typed) first else null, .v = last[0], .r = last[1], .s = last[2] };
    if (!typed and sig.v >= 35) sig.chain_id = (sig.v - 35) / 2; // EIP-155
    return sig;
}

fn effectivePrice(t: *const evm_tx.Tx, base_fee: u256) u256 {
    return t.gas_price orelse @min(t.max_fee, base_fee +| t.max_priority_fee);
}

pub const TxPos = struct { header: *const blk.Header, index: usize };

fn writeAccessList(w: *Writer, al: []const evm_tx.AccessListEntry) Writer.Error!void {
    try w.writeByte('[');
    for (al, 0..) |e, i| {
        try w.print("{s}{{\"address\":\"0x{x}\",\"storageKeys\":[", .{ if (i == 0) "" else ",", &e.address });
        for (e.keys, 0..) |k, j| try w.print("{s}\"0x{x}\"", .{ if (j == 0) "" else ",", &P.u256ToBytes(k) });
        try w.writeAll("]}");
    }
    try w.writeByte(']');
}

/// A transaction object (geth `RPCTransaction` field order). `pos` null:
/// a pooled transaction (block fields null, `gasPrice` = the fee cap).
pub fn writeTx(w: *Writer, n: *Node, d: *const txdec.Decoded, pos: ?TxPos) Writer.Error!void {
    _ = n;
    const t = &d.tx;
    const sig = txSig(d.encoding);
    if (pos) |p| {
        try w.print("{{\"blockHash\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"blockTimestamp\":\"0x{x}\",", .{ &p.header.hash, p.header.number, p.header.timestamp });
    } else try w.writeAll("{\"blockHash\":null,\"blockNumber\":null,\"blockTimestamp\":null,");
    const price = if (pos) |p| effectivePrice(t, p.header.base_fee) else (t.gas_price orelse t.max_fee);
    try w.print("\"from\":\"0x{x}\",\"gas\":\"0x{x}\",\"gasPrice\":\"0x{x}\",", .{ &t.sender, t.gas_limit, price });
    if (t.gas_price == null) try w.print("\"maxFeePerGas\":\"0x{x}\",\"maxPriorityFeePerGas\":\"0x{x}\",", .{ t.max_fee, t.max_priority_fee });
    if (t.blob_hashes != null) try w.print("\"maxFeePerBlobGas\":\"0x{x}\",", .{t.max_fee_per_blob_gas});
    try w.print("\"hash\":\"0x{x}\",\"input\":\"0x{x}\",\"nonce\":\"0x{x}\",\"to\":", .{ &d.hash, t.data, t.nonce });
    if (t.to) |to| try w.print("\"0x{x}\"", .{&to}) else try w.writeAll("null");
    if (pos) |p| try w.print(",\"transactionIndex\":\"0x{x}\"", .{p.index}) else try w.writeAll(",\"transactionIndex\":null");
    try w.print(",\"value\":\"0x{x}\",\"type\":\"0x{x}\"", .{ t.value, d.tx_type });
    if (d.tx_type != 0) {
        try w.writeAll(",\"accessList\":");
        try writeAccessList(w, t.access_list);
    }
    if (sig.chain_id) |c| try w.print(",\"chainId\":\"0x{x}\"", .{c});
    if (t.blob_hashes) |hs| {
        try w.writeAll(",\"blobVersionedHashes\":[");
        for (hs, 0..) |h, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &h });
        try w.writeByte(']');
    }
    if (t.authorizations) |auths| {
        try w.writeAll(",\"authorizationList\":[");
        for (auths, 0..) |a, i| try w.print("{s}{{\"chainId\":\"0x{x}\",\"address\":\"0x{x}\",\"nonce\":\"0x{x}\",\"yParity\":\"0x{x}\",\"r\":\"0x{x}\",\"s\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", a.chain_id, &a.address, a.nonce, a.y_parity, a.r, a.s });
        try w.writeByte(']');
    }
    try w.print(",\"v\":\"0x{x}\",\"r\":\"0x{x}\",\"s\":\"0x{x}\"", .{ sig.v, sig.r, sig.s });
    if (d.tx_type != 0) try w.print(",\"yParity\":\"0x{x}\"", .{sig.v});
    try w.writeByte('}');
}

fn blobFeeAt(n: *const Node, h: *const blk.Header) u256 {
    const cfg = n.spec.configAt(h.timestamp) orelse return 0;
    return evm_tx.blobBaseFee(h.excess_blob_gas, cfg.blobs.update_fraction);
}

fn txBloom(logs: []const state_mod.Log) blk.Bloom {
    var b: blk.Bloom = @splat(0);
    for (logs) |l| {
        blk.addToBloom(&b, &l.address);
        for (l.topics) |t| blk.addToBloom(&b, &t);
    }
    return b;
}

fn writeLog(w: *Writer, l: *const state_mod.Log, h: *const blk.Header, tx_hash: *const Hash, tx_index: usize, log_index: usize) Writer.Error!void {
    return writeLogR(w, l, h, tx_hash, tx_index, log_index, false);
}

/// A log object; `removed`: the block left the canonical chain (subscriptions / filters on a reorg).
pub fn writeLogR(w: *Writer, l: *const state_mod.Log, h: *const blk.Header, tx_hash: *const Hash, tx_index: usize, log_index: usize, removed: bool) Writer.Error!void {
    try w.print("{{\"address\":\"0x{x}\",\"topics\":[", .{&l.address});
    for (l.topics, 0..) |t, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &t });
    try w.print("],\"data\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"transactionHash\":\"0x{x}\",\"transactionIndex\":\"0x{x}\",\"blockHash\":\"0x{x}\",\"blockTimestamp\":\"0x{x}\",\"logIndex\":\"0x{x}\",\"removed\":{}}}", .{ l.data, h.number, tx_hash, tx_index, &h.hash, h.timestamp, log_index, removed });
}

/// Receipt `i` of block `b` (geth's field set, alphabetical as geth prints it).
fn writeReceipt(w: *Writer, h: *const blk.Header, b: *const blk.Block, rs: []const Receipt, i: usize, first_log: usize, blob_fee: u256) Writer.Error!void {
    const d = &b.txs[i];
    const t = &d.tx;
    const r = &rs[i];
    const prev: u64 = if (i == 0) 0 else rs[i - 1].cumulative_gas;
    try w.writeByte('{');
    if (t.blob_hashes) |hs| try w.print("\"blobGasPrice\":\"0x{x}\",\"blobGasUsed\":\"0x{x}\",", .{ blob_fee, evm_tx.blob_gas_per_blob * hs.len });
    try w.print("\"blockHash\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"contractAddress\":", .{ &h.hash, h.number });
    if (t.to == null) try w.print("\"0x{x}\"", .{&interp.createAddress(t.sender, t.nonce)}) else try w.writeAll("null");
    try w.print(",\"cumulativeGasUsed\":\"0x{x}\",\"effectiveGasPrice\":\"0x{x}\",\"from\":\"0x{x}\",\"gasUsed\":\"0x{x}\",\"logs\":[", .{ r.cumulative_gas, effectivePrice(t, h.base_fee), &t.sender, r.cumulative_gas - prev });
    for (r.logs, 0..) |*l, j| {
        if (j > 0) try w.writeByte(',');
        try writeLog(w, l, h, &d.hash, i, first_log + j);
    }
    const bloom = r.bloom;
    try w.print("],\"logsBloom\":\"0x{x}\",\"status\":\"0x{x}\",\"to\":", .{ &bloom, @intFromBool(r.status) });
    if (t.to) |to| try w.print("\"0x{x}\"", .{&to}) else try w.writeAll("null");
    try w.print(",\"transactionHash\":\"0x{x}\",\"transactionIndex\":\"0x{x}\",\"type\":\"0x{x}\"}}", .{ &d.hash, i, d.tx_type });
}

/// Receipts of a known block (decoded into `ar`): empty for the base block,
/// null if not stored.
pub fn blockReceipts(n: *Node, ar: Allocator, node: *const tree_mod.Node) !?[]const Receipt {
    const b = node.block orelse return &.{};
    if (b.txs.len == 0) return &.{};
    const encs = try n.chain.receipts(ar, node.header.hash) orelse return null;
    if (encs.len != b.txs.len) return error.ReceiptCountMismatch;
    const out = try ar.alloc(Receipt, encs.len);
    for (encs, out) |e, *r| r.* = try chaindata.decodeReceipt(ar, e);
    return out;
}

fn firstLogIndex(rs: []const Receipt, i: usize) usize {
    var k: usize = 0;
    for (rs[0..i]) |r| k += r.logs.len;
    return k;
}

/// The canonical location of a mined transaction.
pub fn canonicalTx(n: *Node, ar: Allocator, hash: Hash) !?struct { node: *const tree_mod.Node, index: usize } {
    // Disk mode with a fork choice still unpersisted (`Tree.setForkChoiceLazy`): the stored tx
    // index lags the head the CL was just told about, so look through the in-memory canonical
    // blocks first (review 2026-11-12 #7: receipts of just-included txs answered null).
    if (n.disk and n.tree.fc_unpersisted) {
        var cur = n.tree.head;
        while (n.tree.get(cur)) |node| {
            const b = node.block orelse break;
            for (b.txs, 0..) |*t, i| if (std.mem.eql(u8, &t.hash, &hash)) return .{ .node = node, .index = i };
            if (std.mem.eql(u8, &cur, &n.tree.base)) break;
            cur = node.header.parent_hash;
        }
    }
    for (try n.chain.txLocations(ar, hash)) |loc| {
        if (!try isCanonical(n, loc.block)) continue;
        return .{ .node = n.blockNode(loc.block).?, .index = loc.index };
    }
    return null;
}

fn getTransactionByHash(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len != 1) return bad();
    const hash = hashParam(params[0]) orelse return bad();
    if (try canonicalTx(n, ar, hash)) |loc| {
        const b = &loc.node.block.?;
        return render(ar, writeTx, .{ n, &b.txs[loc.index], @as(?TxPos, .{ .header = &loc.node.header, .index = loc.index }) });
    }
    if (n.pool.get(hash)) |e| return render(ar, writeTx, .{ n, &e.d, @as(?TxPos, null) });
    return .{ .result = "null" };
}

fn getTransactionByBlockAndIndex(n: *Node, ar: Allocator, params: []const json.Value, key: BlockKey) !Outcome {
    if (params.len != 2) return bad();
    const index = qty(u64, params[1]) orelse return bad();
    const hash: ?Hash = switch (key) {
        .hash => hashParam(params[0]) orelse return bad(),
        .number => blk2: {
            const ref = parseBlockRef(params[0]) orelse return bad();
            if (ref == .hash or params[0] == .object) return bad();
            break :blk2 switch (try resolve(n, ref)) {
                .hash => |h| h,
                .missing => null,
            };
        },
    };
    const node = n.blockNode(hash orelse return .{ .result = "null" }) orelse return .{ .result = "null" };
    const b = node.block orelse return .{ .result = "null" };
    if (index >= b.txs.len) return .{ .result = "null" };
    const i: usize = @intCast(index);
    return render(ar, writeTx, .{ n, &b.txs[i], @as(?TxPos, .{ .header = &node.header, .index = i }) });
}

fn getTransactionReceipt(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len != 1) return bad();
    const hash = hashParam(params[0]) orelse return bad();
    const loc = try canonicalTx(n, ar, hash) orelse return .{ .result = "null" };
    const rs = try blockReceipts(n, ar, loc.node) orelse return .{ .result = "null" };
    const b = &loc.node.block.?;
    return render(ar, writeReceipt, .{ &loc.node.header, b, rs, loc.index, firstLogIndex(rs, loc.index), blobFeeAt(n, &loc.node.header) });
}

fn getBlockReceipts(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len != 1) return bad();
    const ref = parseBlockRef(params[0]) orelse return bad();
    const hash = switch (try resolve(n, ref)) {
        .hash => |h| h,
        .missing => return .{ .result = "null" },
    };
    const node = n.blockNode(hash).?;
    const rs = try blockReceipts(n, ar, node) orelse return .{ .result = "null" };
    var out: Writer.Allocating = .init(ar);
    const w = &out.writer;
    (struct {
        fn f(w_: *Writer, n_: *Node, node_: *const tree_mod.Node, rs_: []const Receipt) Writer.Error!void {
            try w_.writeByte('[');
            var log_i: usize = 0;
            if (node_.block) |*b| for (rs_, 0..) |r, i| {
                if (i > 0) try w_.writeByte(',');
                try writeReceipt(w_, &node_.header, b, rs_, i, log_i, blobFeeAt(n_, &node_.header));
                log_i += r.logs.len;
            };
            try w_.writeByte(']');
        }
    }).f(w, n, node, rs) catch return error.OutOfMemory;
    return .{ .result = out.written() };
}

// --- eth_getLogs -----------------------------------------------------------------

/// eth_getLogs filter size (go-ethereum's limits): addresses, and alternatives per topic
/// position. Without them one 5 MiB request named ~110k addresses and cost a keccak per address
/// per block under the node mutex (~73 ms/block, ~12 min over 10,000 blocks: security review S8).
pub const max_filter_addresses = 1000;
/// eth_feeHistory reward percentiles per request (go-ethereum `maxQueryLimit`).
pub const max_reward_percentiles = 100;
pub const max_filter_alternatives = 1000;

/// The (≤ 3) bloom bytes / bits one value sets: computed once per filter, not per block.
pub const BloomProbe = struct {
    n: u8 = 0,
    at: [3]u8 = undefined,
    mask: [3]u8 = undefined,

    fn of(data: []const u8) BloomProbe {
        var b: blk.Bloom = @splat(0);
        blk.addToBloom(&b, data);
        var p: BloomProbe = .{};
        for (b, 0..) |x, i| if (x != 0) {
            p.at[p.n] = @intCast(i);
            p.mask[p.n] = x;
            p.n += 1;
        };
        return p;
    }

    fn in(p: *const BloomProbe, bloom: *const blk.Bloom) bool {
        for (p.at[0..p.n], p.mask[0..p.n]) |i, m| if (bloom[i] & m != m) return false;
        return true;
    }
};

pub const Filter = struct {
    addresses: []const Address,
    /// Per position: null = any, else one of these.
    topics: []const ?[]const Hash,
    /// Bloom probes of `addresses` / `topics` (same shapes).
    address_probes: []const BloomProbe = &.{},
    topic_probes: []const ?[]const BloomProbe = &.{},

    pub fn matches(f: *const Filter, l: *const state_mod.Log) bool {
        if (f.addresses.len > 0) {
            for (f.addresses) |a| {
                if (std.mem.eql(u8, &a, &l.address)) break;
            } else return false;
        }
        if (f.topics.len > l.topics.len) {
            // A position beyond the log's topics must be a wildcard.
            for (f.topics[l.topics.len..]) |t| if (t != null) return false;
        }
        for (f.topics, 0..) |want, i| {
            const set = want orelse continue;
            if (i >= l.topics.len) return false;
            for (set) |h| {
                if (eql(h, l.topics[i])) break;
            } else return false;
        }
        return true;
    }

    /// The block's bloom may contain a matching log.
    pub fn mayMatch(f: *const Filter, bloom: *const blk.Bloom) bool {
        if (f.address_probes.len > 0) {
            for (f.address_probes) |*p| {
                if (p.in(bloom)) break;
            } else return false;
        }
        for (f.topic_probes) |want| {
            const set = want orelse continue;
            for (set) |*p| {
                if (p.in(bloom)) break;
            } else return false;
        }
        return true;
    }
};

pub fn bloomHas(bloom: *const blk.Bloom, data: []const u8) bool {
    var probe: blk.Bloom = @splat(0);
    blk.addToBloom(&probe, data);
    for (bloom, probe) |a, b| if (a & b != b) return false;
    return true;
}

pub fn parseFilter(ar: Allocator, o: json.ObjectMap) !?Filter {
    var addrs: std.ArrayList(Address) = .empty;
    if (o.get("address")) |a| switch (a) {
        .null => {},
        .string => try addrs.append(ar, addressParam(a) orelse return null),
        .array => |l| {
            if (l.items.len > max_filter_addresses) return null;
            for (l.items) |x| try addrs.append(ar, addressParam(x) orelse return null);
        },
        else => return null,
    };
    var topics: std.ArrayList(?[]const Hash) = .empty;
    if (o.get("topics")) |t| switch (t) {
        .null => {},
        .array => |l| {
            if (l.items.len > 4) return null;
            for (l.items) |x| switch (x) {
                .null => try topics.append(ar, null),
                .string => {
                    const one = try ar.alloc(Hash, 1);
                    one[0] = hashParam(x) orelse return null;
                    try topics.append(ar, one);
                },
                .array => |alts| {
                    if (alts.items.len == 0) {
                        try topics.append(ar, null);
                        continue;
                    }
                    if (alts.items.len > max_filter_alternatives) return null;
                    const set = try ar.alloc(Hash, alts.items.len);
                    for (alts.items, set) |y, *h| h.* = hashParam(y) orelse return null;
                    try topics.append(ar, set);
                },
                else => return null,
            };
        },
        else => return null,
    };
    const aps = try ar.alloc(BloomProbe, addrs.items.len);
    for (addrs.items, aps) |*a, *p| p.* = .of(a);
    const tps = try ar.alloc(?[]const BloomProbe, topics.items.len);
    for (topics.items, tps) |t, *tp| tp.* = if (t) |set| blk2: {
        const ps = try ar.alloc(BloomProbe, set.len);
        for (set, ps) |*h, *p| p.* = .of(h);
        break :blk2 ps;
    } else null;
    return .{ .addresses = addrs.items, .topics = topics.items, .address_probes = aps, .topic_probes = tps };
}

/// Block number of a filter bound (hash strings are not accepted).
pub fn filterBound(n: *Node, v: ?json.Value) !union(enum) { number: u64, err: Outcome } {
    const x = v orelse return .{ .number = n.headerOf(n.tree.head).?.number };
    if (x == .null) return .{ .number = n.headerOf(n.tree.head).?.number };
    if (x != .string or x.string.len == 66) return .{ .err = bad() };
    const ref = parseBlockRef(x) orelse return .{ .err = bad() };
    return switch (ref) {
        .number => |num| .{ .number = num },
        else => switch (try resolve(n, ref)) {
            .hash => |h| .{ .number = n.headerOf(h).?.number },
            .missing => |m| .{ .err = switch (m) {
                .safe_unset => serverError("safe header not found"),
                .finalized_unset => serverError("finalized header not found"),
                else => missingError(m),
            } },
        },
    };
}

pub fn getLogs(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len != 1 or params[0] != .object) return bad();
    const o = params[0].object;
    const f = try parseFilter(ar, o) orelse return bad();
    var hashes: std.ArrayList(Hash) = .empty;
    if (o.get("blockHash")) |bh| {
        if (o.get("fromBlock") != null or o.get("toBlock") != null)
            return badMsg("invalid argument 0: cannot specify both BlockHash and FromBlock/ToBlock, choose one or the other");
        const h = hashParam(bh) orelse return bad();
        if (n.blockNode(h) == null) return serverError("unknown block");
        try hashes.append(ar, h);
    } else {
        const head = n.headerOf(n.tree.head).?.number;
        const from = switch (try filterBound(n, o.get("fromBlock"))) {
            .number => |x| x,
            .err => |e| return e,
        };
        const to = switch (try filterBound(n, o.get("toBlock"))) {
            .number => |x| x,
            .err => |e| return e,
        };
        if (to > head) return badMsg("block range extends beyond current head block");
        if (from > to) return badMsg("invalid block range params");
        if (to - from + 1 > n.user_opts.max_logs_range)
            return .{ .err = .{ .code = rpc.limit_exceeded, .message = try std.fmt.allocPrint(ar, "block range too large (max {d} blocks)", .{n.user_opts.max_logs_range}) } };
        var num = from;
        while (num <= to) : (num += 1) {
            if (try canonicalHash(n, num)) |h| try hashes.append(ar, h);
        }
    }
    var out: Writer.Allocating = .init(ar);
    const w = &out.writer;
    var count: usize = 0;
    w.writeByte('[') catch return error.OutOfMemory;
    for (hashes.items) |h| {
        const node = n.blockNode(h).?;
        const b = node.block orelse continue;
        if (!f.mayMatch(&node.header.logs_bloom)) continue;
        const rs = try blockReceipts(n, ar, node) orelse continue;
        var log_i: usize = 0;
        for (rs, 0..) |r, ti| {
            for (r.logs) |*l| {
                defer log_i += 1;
                if (!f.matches(l)) continue;
                count += 1;
                if (count > n.user_opts.max_logs)
                    return .{ .err = .{ .code = rpc.limit_exceeded, .message = try std.fmt.allocPrint(ar, "query returned more than {d} results", .{n.user_opts.max_logs}) } };
                if (count > 1) w.writeByte(',') catch return error.OutOfMemory;
                writeLog(w, l, &node.header, &b.txs[ti].hash, ti, log_i) catch return error.OutOfMemory;
            }
        }
    }
    w.writeByte(']') catch return error.OutOfMemory;
    return .{ .result = out.written() };
}

// ---------------------------------------------------------------------------
// Fees

fn headHeader(n: *const Node) *const blk.Header {
    return n.tree.header(n.tree.head).?;
}

/// geth's gas price oracle (simplified): the `gpo_percentile`-th of the 3
/// lowest effective tips (> 2 wei, not from the coinbase) of each of the last
/// `gpo_blocks` canonical blocks.
fn suggestTip(n: *Node, ar: Allocator) !u256 {
    var samples: std.ArrayList(u256) = .empty;
    var cur = n.tree.head;
    var k: u64 = 0;
    while (k < n.user_opts.gpo_blocks) : (k += 1) {
        const node = n.blockNode(cur) orelse break;
        const b = node.block orelse break;
        var tips: std.ArrayList(u256) = .empty;
        for (b.txs) |*d| {
            if (std.mem.eql(u8, &d.tx.sender, &node.header.coinbase)) continue;
            const tip = effectivePrice(&d.tx, node.header.base_fee) -| node.header.base_fee;
            if (tip <= 2) continue;
            try tips.append(ar, tip);
        }
        std.mem.sort(u256, tips.items, {}, std.sort.asc(u256));
        try samples.appendSlice(ar, tips.items[0..@min(3, tips.items.len)]);
        cur = node.header.parent_hash;
    }
    if (samples.items.len == 0) return n.user_opts.gpo_default_tip;
    std.mem.sort(u256, samples.items, {}, std.sort.asc(u256));
    const idx = (samples.items.len - 1) * n.user_opts.gpo_percentile / 100;
    return @min(samples.items[@intCast(idx)], n.user_opts.gpo_max_price);
}

fn gasPrice(n: *Node, ar: Allocator, with_base: bool) !Outcome {
    const tip = try suggestTip(n, ar);
    return quantityResult(ar, if (with_base) tip + headHeader(n).base_fee else tip);
}

fn blobBaseFee(n: *Node, ar: Allocator) !Outcome {
    return quantityResult(ar, blobFeeAt(n, headHeader(n)));
}

fn feeHistory(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len < 2 or params.len > 3) return bad();
    const count: u64 = switch (params[0]) {
        .integer => |x| if (x < 0) return bad() else @intCast(x),
        .string => qty(u64, params[0]) orelse return bad(),
        else => return bad(),
    };
    var pcts: []f64 = &.{};
    if (params.len == 3 and params[2] != .null) {
        if (params[2] != .array) return bad();
        const items = params[2].array.items;
        // go-ethereum's maxQueryLimit. Unbounded, ~1.3M percentiles in a 5 MiB body made every
        // block of the range allocate 32 B + print ~4 B per percentile: ~1.5 GiB for 8 blocks,
        // ~190 GiB for 1,024 (security review S9).
        if (items.len > max_reward_percentiles) return badMsg(try std.fmt.allocPrint(ar, "invalid reward percentile: over the query limit {d}", .{max_reward_percentiles}));
        pcts = try ar.alloc(f64, items.len);
        for (items, pcts, 0..) |x, *p, i| {
            p.* = switch (x) {
                .integer => |v| @floatFromInt(v),
                .float => |v| v,
                else => return bad(),
            };
            if (p.* < 0 or p.* > 100) return badMsg(try std.fmt.allocPrint(ar, "invalid reward percentile: {d}", .{p.*}));
            if (i > 0 and p.* < pcts[i - 1]) return badMsg(try std.fmt.allocPrint(ar, "invalid reward percentile: #{d}:{d} > #{d}:{d}", .{ i - 1, pcts[i - 1], i, p.* }));
        }
    }
    const ref = parseBlockRef(params[1]) orelse return bad();
    if (ref == .hash) return bad();
    const newest_hash = switch (try resolve(n, ref)) {
        .hash => |h| h,
        .missing => |m| return missingError(m),
    };
    const newest = n.headerOf(newest_hash).?;
    const base_num = n.headerOf(n.tree.base).?.number;
    const cnt = @min(count, n.user_opts.max_fee_history, newest.number - base_num + 1);
    if (cnt == 0) return .{ .result = "{\"oldestBlock\":\"0x0\",\"baseFeePerGas\":[],\"gasUsedRatio\":[],\"baseFeePerBlobGas\":[],\"blobGasUsedRatio\":[]}" };
    const oldest = newest.number - cnt + 1;

    // Blocks oldest → newest (walk back from `newest` along its own chain).
    const nodes = try ar.alloc(*const tree_mod.Node, @intCast(cnt));
    var cur = newest_hash;
    var i = nodes.len;
    while (i > 0) {
        i -= 1;
        nodes[i] = n.blockNode(cur).?;
        cur = nodes[i].header.parent_hash;
    }
    var out: Writer.Allocating = .init(ar);
    const w = &out.writer;
    (struct {
        fn f(w_: *Writer, n_: *Node, ar_: Allocator, nodes_: []const *const tree_mod.Node, oldest_: u64, pcts_: []const f64) !void {
            try w_.print("{{\"oldestBlock\":\"0x{x}\",", .{oldest_});
            if (pcts_.len > 0) {
                try w_.writeAll("\"reward\":[");
                for (nodes_, 0..) |nd, bi| {
                    if (bi > 0) try w_.writeByte(',');
                    try w_.writeByte('[');
                    const rewards = try blockRewards(n_, ar_, nd, pcts_);
                    for (rewards, 0..) |r, k| try w_.print("{s}\"0x{x}\"", .{ if (k == 0) "" else ",", r });
                    try w_.writeByte(']');
                }
                try w_.writeAll("],");
            }
            const last = &nodes_[nodes_.len - 1].header;
            try w_.writeAll("\"baseFeePerGas\":[");
            for (nodes_) |nd| try w_.print("\"0x{x}\",", .{nd.header.base_fee});
            try w_.print("\"0x{x}\"],\"gasUsedRatio\":[", .{blk.baseFee(last)});
            for (nodes_, 0..) |nd, k| {
                const ratio: f64 = if (nd.header.gas_limit == 0) 0 else @as(f64, @floatFromInt(nd.header.gas_used)) / @as(f64, @floatFromInt(nd.header.gas_limit));
                try w_.print("{s}{d}", .{ if (k == 0) "" else ",", ratio });
            }
            try w_.writeAll("],\"baseFeePerBlobGas\":[");
            for (nodes_) |nd| try w_.print("\"0x{x}\",", .{blobFeeAt(n_, &nd.header)});
            const next_blob: u256 = if (n_.spec.configAt(last.timestamp)) |cfg| evm_tx.blobBaseFee(blk.excessBlobGas(&cfg, last), cfg.blobs.update_fraction) else 0;
            try w_.print("\"0x{x}\"],\"blobGasUsedRatio\":[", .{next_blob});
            for (nodes_, 0..) |nd, k| {
                const max: u64 = if (n_.spec.configAt(nd.header.timestamp)) |cfg| cfg.blobs.max * evm_tx.blob_gas_per_blob else 0;
                const ratio: f64 = if (max == 0) 0 else @as(f64, @floatFromInt(nd.header.blob_gas_used)) / @as(f64, @floatFromInt(max));
                try w_.print("{s}{d}", .{ if (k == 0) "" else ",", ratio });
            }
            try w_.writeAll("]}");
        }
    }).f(w, n, ar, nodes, oldest, pcts) catch |e| switch (e) {
        error.WriteFailed, error.OutOfMemory => return error.OutOfMemory,
        else => |x| return x,
    };
    return .{ .result = out.written() };
}

/// geth `processBlock`: txs by effective tip, each weighted by its gas used.
fn blockRewards(n: *Node, ar: Allocator, node: *const tree_mod.Node, pcts: []const f64) ![]u256 {
    const out = try ar.alloc(u256, pcts.len);
    @memset(out, 0);
    const b = node.block orelse return out;
    if (b.txs.len == 0) return out;
    const rs = try blockReceipts(n, ar, node) orelse return out;
    const Item = struct { tip: u256, gas: u64 };
    const items = try ar.alloc(Item, b.txs.len);
    for (b.txs, rs, items, 0..) |*d, r, *it, i| {
        const prev: u64 = if (i == 0) 0 else rs[i - 1].cumulative_gas;
        it.* = .{ .tip = effectivePrice(&d.tx, node.header.base_fee) -| node.header.base_fee, .gas = r.cumulative_gas - prev };
    }
    std.mem.sort(Item, items, {}, struct {
        fn lt(_: void, a: Item, c: Item) bool {
            return a.tip < c.tip;
        }
    }.lt);
    const total: f64 = @floatFromInt(node.header.gas_used);
    var ti: usize = 0;
    var sum: u64 = items[0].gas;
    for (pcts, out) |p, *o| {
        const threshold = total * p / 100;
        while (@as(f64, @floatFromInt(sum)) < threshold and ti < items.len - 1) {
            ti += 1;
            sum += items[ti].gas;
        }
        o.* = items[ti].tip;
    }
    return out;
}

// ---------------------------------------------------------------------------
// eth_call / eth_estimateGas / eth_createAccessList

pub const Parsed = struct { args: call_mod.Args, gas: ?u64 };

/// TransactionArgs → `call.Args` (gas left for the caller). Null + message: -32602.
pub fn parseCallArgs(ar: Allocator, chain_id: u256, v: json.Value, msg: *[]const u8) !?Parsed {
    msg.* = "invalid transaction arguments";
    const o = switch (v) {
        .object => |x| x,
        else => return null,
    };
    var a: call_mod.Args = .{ .gas = 0 };
    var gas: ?u64 = null;
    if (o.get("from")) |x| if (x != .null) {
        a.from = addressParam(x) orelse return null;
    };
    if (o.get("to")) |x| if (x != .null) {
        a.to = addressParam(x) orelse return null;
    };
    if (o.get("gas")) |x| if (x != .null) {
        gas = qty(u64, x) orelse return null;
    };
    const u = struct {
        fn f(oo: json.ObjectMap, name: []const u8) error{Bad}!?u256 {
            const x = oo.get(name) orelse return null;
            if (x == .null) return null;
            return qty(u256, x) orelse error.Bad;
        }
    }.f;
    a.gas_price = u(o, "gasPrice") catch return null;
    a.max_fee = u(o, "maxFeePerGas") catch return null;
    a.max_priority_fee = u(o, "maxPriorityFeePerGas") catch return null;
    a.max_fee_per_blob_gas = u(o, "maxFeePerBlobGas") catch return null;
    a.value = (u(o, "value") catch return null) orelse 0;
    _ = u(o, "nonce") catch return null; // the account nonce is used
    if (a.gas_price != null and (a.max_fee != null or a.max_priority_fee != null)) {
        msg.* = "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified";
        return null;
    }
    if (u(o, "chainId") catch return null) |c| if (c != chain_id) {
        msg.* = try std.fmt.allocPrint(ar, "chainId does not match node's (have={d}, want={d})", .{ c, chain_id });
        return null;
    };
    var input: ?[]const u8 = null;
    for ([_][]const u8{ "input", "data" }) |name| if (o.get(name)) |x| if (x != .null) {
        const d = pl.data(ar, x) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        if (input) |prev| if (!std.mem.eql(u8, prev, d)) {
            msg.* = "both \"data\" and \"input\" are set and not equal. Please use \"input\" to pass transaction call data";
            return null;
        };
        input = d;
    };
    a.data = input orelse "";
    if (o.get("accessList")) |x| if (x != .null) {
        if (x != .array) return null;
        const al = try ar.alloc(evm_tx.AccessListEntry, x.array.items.len);
        for (x.array.items, al) |e, *dst| {
            if (e != .object) return null;
            const addr = addressParam(e.object.get("address") orelse return null) orelse return null;
            const ks = e.object.get("storageKeys") orelse return null;
            if (ks != .array) return null;
            const keys = try ar.alloc(u256, ks.array.items.len);
            for (ks.array.items, keys) |k, *kk| kk.* = P.u256FromBytes(&(hashParam(k) orelse return null));
            dst.* = .{ .address = addr, .keys = keys };
        }
        a.access_list = al;
    };
    if (o.get("blobVersionedHashes")) |x| if (x != .null) {
        if (x != .array) return null;
        const hs = try ar.alloc(Hash, x.array.items.len);
        for (x.array.items, hs) |h, *dst| dst.* = hashParam(h) orelse return null;
        a.blob_hashes = hs;
    };
    if (o.get("authorizationList")) |x| if (x != .null) {
        if (x != .array) return null;
        const auths = try ar.alloc(evm_tx.Authorization, x.array.items.len);
        for (x.array.items, auths) |e, *dst| {
            if (e != .object) return null;
            const eo = e.object;
            const f = struct {
                fn f(oo: json.ObjectMap, name: []const u8) ?u256 {
                    return qty(u256, oo.get(name) orelse return null);
                }
            }.f;
            dst.* = .{
                .chain_id = f(eo, "chainId") orelse return null,
                .address = addressParam(eo.get("address") orelse return null) orelse return null,
                .nonce = f(eo, "nonce") orelse return null,
                .y_parity = f(eo, "yParity") orelse f(eo, "v") orelse return null,
                .r = f(eo, "r") orelse return null,
                .s = f(eo, "s") orelse return null,
            };
        }
        a.authorizations = auths;
    };
    return .{ .args = a, .gas = gas };
}

pub const Override = struct {
    addr: Address,
    balance: ?u256 = null,
    nonce: ?u64 = null,
    code: ?[]const u8 = null,
    /// `state`: replace all storage.
    replace: bool = false,
    slots: []const struct { key: u256, value: u256 } = &.{},
};

pub fn parseOverrides(ar: Allocator, v: json.Value, msg: *[]const u8) !?[]const Override {
    if (v == .null) return &.{};
    if (v != .object) return null;
    var out: std.ArrayList(Override) = .empty;
    var it = v.object.iterator();
    while (it.next()) |kv| {
        var ov: Override = .{ .addr = addressParam(.{ .string = kv.key_ptr.* }) orelse return null };
        if (kv.value_ptr.* != .object) return null;
        const o = kv.value_ptr.object;
        if (o.get("balance")) |x| if (x != .null) {
            ov.balance = qty(u256, x) orelse return null;
        };
        if (o.get("nonce")) |x| if (x != .null) {
            ov.nonce = qty(u64, x) orelse return null;
        };
        if (o.get("code")) |x| if (x != .null) {
            ov.code = pl.data(ar, x) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return null,
            };
        };
        if (o.get("movePrecompileToAddress")) |x| if (x != .null) {
            msg.* = "movePrecompileToAddress is not supported";
            return null;
        };
        const st = o.get("state");
        const sd = o.get("stateDiff");
        if (st != null and st.? != .null and sd != null and sd.? != .null) {
            msg.* = try std.fmt.allocPrint(ar, "account 0x{x} has both 'state' and 'stateDiff'", .{&ov.addr});
            return null;
        }
        const slots_v = if (st != null and st.? != .null) st else sd;
        ov.replace = st != null and st.? != .null;
        if (slots_v) |sv| if (sv != .null) {
            if (sv != .object) return null;
            const slots = try ar.alloc(@typeInfo(@TypeOf(ov.slots)).pointer.child, sv.object.count());
            var sit = sv.object.iterator();
            var i: usize = 0;
            while (sit.next()) |s| : (i += 1) {
                const key = hashParam(.{ .string = s.key_ptr.* }) orelse return null;
                const val = hashParam(s.value_ptr.*) orelse return null;
                slots[i] = .{ .key = P.u256FromBytes(&key), .value = P.u256FromBytes(&val) };
            }
            ov.slots = slots;
        };
        try out.append(ar, ov);
    }
    return out.items;
}

pub fn applyOverrides(st: *state_mod.State, gpa: Allocator, ovs: []const Override) !void {
    for (ovs) |ov| {
        if (ov.balance) |b| {
            const cur = st.balance(ov.addr);
            if (b >= cur) try st.addBalance(ov.addr, b - cur) else try st.subBalance(ov.addr, cur - b);
        }
        if (ov.nonce) |x| try st.setNonce(ov.addr, x);
        if (ov.code) |c| try st.setCode(ov.addr, c);
        if (ov.replace) {
            if (st.backend != null) return error.FullStorageOverrideUnsupported;
            if (st.get(ov.addr)) |a| {
                var keys: std.ArrayList(u256) = .empty;
                defer keys.deinit(gpa);
                var kit = a.storage.keyIterator();
                while (kit.next()) |k| try keys.append(gpa, k.*);
                for (keys.items) |k| try st.sstore(ov.addr, k, 0);
            }
        }
        for (ov.slots) |s| {
            _ = st.sload(ov.addr, s.key); // disk mode: load before the write
            try st.sstore(ov.addr, s.key, s.value);
        }
    }
    st.endTx(); // overrides become the transaction's committed state
}

/// One block's execution context for calls.
pub const CallCtx = struct {
    n: *Node,
    ar: Allocator,
    header: *const blk.Header,
    env: interp.BlockEnv,
    overrides: []const Override,

    pub fn init(n: *Node, ar: Allocator, hash: Hash, overrides: []const Override) !?CallCtx {
        const node = n.blockNode(hash).?;
        const cfg = n.spec.configAt(node.header.timestamp) orelse return null;
        var hashes: []const Hash = &.{};
        var base: u64 = node.header.number;
        if (node.block != null) {
            const anc = try n.tree.ancestry(ar, node.header.parent_hash);
            hashes = anc.hashes;
            base = anc.base;
        }
        return .{ .n = n, .ar = ar, .header = &node.header, .env = blk.blockEnv(&cfg, &node.header, hashes, base), .overrides = overrides };
    }

    /// Run once on the block's state and roll everything back.
    pub fn run(c: *const CallCtx, args: *const call_mod.Args, rec: ?*call_mod.Recorder) !call_mod.Outcome {
        return c.runImpl(args, rec, null);
    }

    /// `run` under a tracer (debug_traceCall); rolled back the same way.
    pub fn runTraced(c: *const CallCtx, args: *const call_mod.Args, tracer: *const interp.Tracer) !call_mod.Outcome {
        return c.runImpl(args, null, tracer);
    }

    fn runImpl(c: *const CallCtx, args: *const call_mod.Args, rec: ?*call_mod.Recorder, tracer: ?*const interp.Tracer) !call_mod.Outcome {
        const st = c.n.st;
        var rolled = false;
        errdefer if (!rolled) st.rollbackBlock() catch |e| std.log.err("user rpc: rollback after a failed call: {t}", .{e});
        try applyOverrides(st, c.n.gpa, c.overrides);
        const env = call_mod.adjustEnv(c.env, args);
        const out = if (tracer) |t| try call_mod.executeTraced(c.n.gpa, c.ar, st, env, args, t) else try call_mod.execute(c.n.gpa, c.ar, st, env, args, rec);
        rolled = true;
        st.rollbackBlock() catch return error.StateStore;
        return out;
    }
};

pub fn invalidMessage(ar: Allocator, st: *state_mod.State, args: *const call_mod.Args, why: call_mod.Invalid) ![]const u8 {
    if (why == .insufficient_funds) {
        const pr = args.prices(0);
        const blob: u256 = if (args.blob_hashes) |hs| @as(u256, evm_tx.blob_gas_per_blob * hs.len) * (args.max_fee_per_blob_gas orelse 0) else 0;
        const want: u512 = @as(u512, args.gas) * pr.fee_cap + args.value + blob;
        return std.fmt.allocPrint(ar, "insufficient funds for gas * price + value: address 0x{x} have {d} want {d}", .{ &args.from, st.balance(args.from), want });
    }
    return why.message();
}

pub fn revertError(ar: Allocator, data: []const u8) !Outcome {
    return .{ .err = .{
        .code = rpc.execution_reverted,
        .message = try call_mod.revertMessage(ar, data),
        .data = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{data}),
    } };
}

pub const halt_message = "execution halted (out of gas or an invalid operation)";

/// Shared front of the three call methods: args, block, overrides, state.
pub const Prepared = struct { args: call_mod.Args, gas: ?u64, ctx: CallCtx, moved: bool, deadline: i96 = std.math.maxInt(i96) };

pub fn prepare(n: *Node, ar: Allocator, params: []const json.Value, max_params: usize, out_err: *?Outcome) !?Prepared {
    if (params.len < 1 or params.len > max_params) {
        out_err.* = bad();
        return null;
    }
    var msg: []const u8 = undefined;
    const p = try parseCallArgs(ar, n.spec.chain_id, params[0], &msg) orelse {
        out_err.* = badMsg(msg);
        return null;
    };
    var ovs: []const Override = &.{};
    if (params.len > 2) {
        msg = "invalid state overrides";
        ovs = try parseOverrides(ar, params[2], &msg) orelse {
            out_err.* = badMsg(msg);
            return null;
        };
    }
    if (params.len > 3 and params[3] != .null) {
        out_err.* = badMsg("block overrides are not supported");
        return null;
    }
    const hash = switch (try stateBlock(n, params, 1)) {
        .hash => |h| h,
        .err => |o| {
            out_err.* = o;
            return null;
        },
    };
    const moved = enter(n, hash) catch |e| {
        out_err.* = try enterError(e);
        return null;
    };
    errdefer if (moved) restore(n);
    const ctx = try CallCtx.init(n, ar, hash, ovs) orelse {
        if (moved) restore(n);
        out_err.* = serverError("the block's fork is not supported");
        return null;
    };
    return .{ .args = p.args, .gas = p.gas, .ctx = ctx, .moved = moved, .deadline = nowNs(n.io) + @as(i96, n.user_opts.call_timeout_ms) * std.time.ns_per_ms };
}

pub fn defaultGas(n: *const Node, env: *const interp.BlockEnv, given: ?u64) u64 {
    var g = given orelse n.user_opts.gas_cap;
    if (g > n.user_opts.gas_cap) g = n.user_opts.gas_cap;
    if (given == null and env.fork.atLeast(.osaka)) g = @min(g, evm_tx.max_tx_gas_osaka);
    return g;
}

fn ethCall(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    var err: ?Outcome = null;
    var p = try prepare(n, ar, params, 4, &err) orelse return err.?;
    defer if (p.moved) restore(n);
    p.args.gas = defaultGas(n, &p.ctx.env, p.gas);
    const r = p.ctx.run(&p.args, null) catch |e| return internal(e);
    return switch (r) {
        .invalid => |why| serverError(try invalidMessage(ar, n.st, &p.args, why)),
        .done => |d| switch (d.status) {
            .success => .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{d.output}) },
            .revert => revertError(ar, d.output),
            .failure => serverError(halt_message),
        },
    };
}

fn estimateGas(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    var err: ?Outcome = null;
    var p = try prepare(n, ar, params, 3, &err) orelse return err.?;
    defer if (p.moved) restore(n);
    const r = estimate(n, ar, &p) catch |e| switch (e) {
        error.ExecutionTimeout => return serverError(timeout_message),
        else => return internal(e),
    };
    return switch (r) {
        .gas => |g| quantityResult(ar, g),
        .err => |o| o,
    };
}

const Estimate = union(enum) { gas: u64, err: Outcome };

/// geth `gasestimator.Estimate` with an error ratio of 0.
fn estimate(n: *Node, ar: Allocator, p: *Prepared) !Estimate {
    const st = n.st;
    const env = &p.ctx.env;
    var hi: u64 = p.gas orelse p.ctx.header.gas_limit;
    if (env.fork.atLeast(.osaka)) hi = @min(hi, evm_tx.max_tx_gas_osaka);
    const fee_cap: u256 = p.args.gas_price orelse (p.args.max_fee orelse 0);
    if (fee_cap != 0) {
        // Overrides may change the balance: read it with them applied.
        try applyOverrides(st, n.gpa, p.ctx.overrides);
        var available = st.balance(p.args.from);
        st.rollbackBlock() catch return error.StateStore;
        if (p.args.value >= available and p.args.value != 0) return .{ .err = serverError("insufficient funds for transfer") };
        available -= p.args.value;
        if (p.args.blob_hashes) |hs| {
            const usage: u512 = @as(u512, p.args.max_fee_per_blob_gas orelse 0) * evm_tx.blob_gas_per_blob * hs.len;
            if (usage >= available) return .{ .err = serverError("insufficient funds for blob gas") };
            available -= @intCast(usage);
        }
        const allowance = available / fee_cap;
        if (allowance < hi) hi = @intCast(allowance);
    }
    hi = @min(hi, n.user_opts.gas_cap);

    const Try = struct {
        fn run(pp: *Prepared, gas: u64) !call_mod.Outcome {
            if (nowNs(pp.ctx.n.io) > pp.deadline) return error.ExecutionTimeout;
            var a = pp.args;
            a.gas = gas;
            return pp.ctx.run(&a, null);
        }
        /// Out of gas at this limit (intrinsic/floor too low count as failing).
        fn failed(o: call_mod.Outcome) bool {
            return switch (o) {
                .invalid => |w| w == .intrinsic_gas_too_low or w == .floor_data_gas,
                .done => |d| d.status != .success,
            };
        }
    };
    // A plain value transfer: try exactly 21000 first (geth: executed, not
    // assumed — the recipient may be a precompile, which needs gas).
    if (p.args.to) |to| if (p.args.data.len == 0 and p.args.authorizations == null and p.args.blob_hashes == null and p.args.access_list.len == 0) {
        try applyOverrides(st, n.gpa, p.ctx.overrides);
        const code_len = st.code(to).len;
        st.rollbackBlock() catch return error.StateStore;
        if (code_len == 0 and hi >= 21000) {
            const o = try Try.run(p, 21000);
            if (!Try.failed(o) and o == .done) return .{ .gas = 21000 };
        }
    };

    const top = try Try.run(p, hi);
    switch (top) {
        .invalid => |why| if (!Try.failed(top)) return .{ .err = serverError(try invalidMessage(ar, st, &p.args, why)) },
        .done => {},
    }
    if (Try.failed(top)) {
        if (top == .done and top.done.status == .revert) return .{ .err = try revertError(ar, top.done.output) };
        return .{ .err = serverError(try std.fmt.allocPrint(ar, "gas required exceeds allowance ({d})", .{hi})) };
    }
    const first = top.done;
    var lo: u64 = first.gas_used - 1;
    const optimistic = (first.peak_gas + 2300) * 64 / 63;
    if (optimistic < hi) {
        const o = try Try.run(p, optimistic);
        if (o == .invalid and !Try.failed(o)) return .{ .err = serverError(try invalidMessage(ar, st, &p.args, o.invalid)) };
        if (Try.failed(o)) lo = optimistic else hi = optimistic;
    }
    while (lo + 1 < hi) {
        var mid = lo + (hi - lo) / 2;
        if (mid > lo * 2) mid = lo * 2;
        const o = try Try.run(p, mid);
        if (o == .invalid and !Try.failed(o)) return .{ .err = serverError(try invalidMessage(ar, st, &p.args, o.invalid)) };
        if (Try.failed(o)) lo = mid else hi = mid;
    }
    return .{ .gas = hi };
}

fn createAccessList(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    var err: ?Outcome = null;
    var p = try prepare(n, ar, params, 2, &err) orelse return err.?;
    defer if (p.moved) restore(n);
    p.args.gas = defaultGas(n, &p.ctx.env, p.gas);
    const st = n.st;

    // Never listed (geth's exclusions): sender, recipient, precompiles, created address, authorities.
    var excl: std.AutoHashMapUnmanaged(Address, void) = .empty;
    try excl.put(ar, p.args.from, {});
    try excl.put(ar, p.ctx.env.coinbase, {});
    if (p.args.to) |to| {
        try excl.put(ar, to, {});
        if (state_mod.delegationTarget(st.code(to))) |d| try excl.put(ar, d, {});
    } else try excl.put(ar, interp.createAddress(p.args.from, st.nonce(p.args.from)), {});
    var wbuf: [precompiles.last + 1]u16 = undefined;
    for (precompiles.warmSet(p.ctx.env.fork, &wbuf)) |id| try excl.put(ar, precompiles.address(id), {});
    if (p.args.authorizations) |auths| for (auths) |*a| {
        // The authority is the signer of the authorization tuple.
        if (authority(a)) |addr| try excl.put(ar, addr, {});
    };

    var list: []const evm_tx.AccessListEntry = p.args.access_list;
    var round: usize = 0;
    while (true) : (round += 1) {
        if (round >= n.user_opts.max_access_list_rounds) return serverError("access list did not converge");
        if (nowNs(n.io) > p.deadline) return serverError(timeout_message);
        var args = p.args;
        args.access_list = list;
        var rec: call_mod.Recorder = .{};
        const r = p.ctx.run(&args, &rec) catch |e| return internal(e);
        const d = switch (r) {
            .invalid => |why| return serverError(try invalidMessage(ar, st, &args, why)),
            .done => |d| d,
        };
        const next = try buildAccessList(ar, &rec, &excl);
        if (sameAccessList(next, list)) {
            var out: Writer.Allocating = .init(ar);
            const w = &out.writer;
            (struct {
                fn f(w_: *Writer, al: []const evm_tx.AccessListEntry, d_: call_mod.Done, ar_: Allocator) !void {
                    try w_.writeAll("{\"accessList\":");
                    try writeAccessList(w_, al);
                    switch (d_.status) {
                        .success => {},
                        .revert => {
                            try w_.writeAll(",\"error\":");
                            try json.Stringify.value(try call_mod.revertMessage(ar_, d_.output), .{}, w_);
                        },
                        .failure => try w_.writeAll(",\"error\":\"" ++ halt_message ++ "\""),
                    }
                    try w_.print(",\"gasUsed\":\"0x{x}\"}}", .{d_.gas_used});
                }
            }).f(w, next, d, ar) catch return error.OutOfMemory;
            return .{ .result = out.written() };
        }
        list = next;
    }
}

fn authority(a: *const evm_tx.Authorization) ?Address {
    const secp = @import("../secp256k1.zig");
    if (a.y_parity > 1 or a.s > secp.half_n) return null;
    var payload: std.ArrayList(u8) = .empty;
    var buf: [160]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const fa = fba.allocator();
    rlp.appendUint(&payload, fa, a.chain_id) catch return null;
    rlp.appendBytes(&payload, fa, &a.address) catch return null;
    rlp.appendUint(&payload, fa, a.nonce) catch return null;
    var msg: [128]u8 = undefined;
    msg[0] = 0x05;
    const hl = rlp.writeHeader(msg[1..], 0xc0, payload.items.len);
    @memcpy(msg[1 + hl ..][0..payload.items.len], payload.items);
    return secp.recoverAddress(P.keccak(msg[0 .. 1 + hl + payload.items.len]), @intCast(a.y_parity), a.r, a.s);
}

/// Accessed addresses (minus the exclusions, unless they have slots) and
/// slots, sorted.
fn buildAccessList(ar: Allocator, rec: *const call_mod.Recorder, excl: *const std.AutoHashMapUnmanaged(Address, void)) ![]const evm_tx.AccessListEntry {
    var addrs: std.AutoArrayHashMapUnmanaged(Address, std.ArrayList(u256)) = .empty;
    for (rec.slots.keys()) |sk| {
        const g = try addrs.getOrPut(ar, sk.addr);
        if (!g.found_existing) g.value_ptr.* = .empty;
        try g.value_ptr.append(ar, sk.key);
    }
    for (rec.addrs.keys()) |a| {
        if (excl.contains(a)) continue;
        const g = try addrs.getOrPut(ar, a);
        if (!g.found_existing) g.value_ptr.* = .empty;
    }
    const out = try ar.alloc(evm_tx.AccessListEntry, addrs.count());
    for (addrs.keys(), addrs.values(), out) |a, *keys, *o| {
        std.mem.sort(u256, keys.items, {}, std.sort.asc(u256));
        o.* = .{ .address = a, .keys = keys.items };
    }
    std.mem.sort(evm_tx.AccessListEntry, out, {}, struct {
        fn lt(_: void, x: evm_tx.AccessListEntry, y: evm_tx.AccessListEntry) bool {
            return std.mem.order(u8, &x.address, &y.address) == .lt;
        }
    }.lt);
    return out;
}

fn sameAccessList(a: []const evm_tx.AccessListEntry, b: []const evm_tx.AccessListEntry) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (!std.mem.eql(u8, &x.address, &y.address)) return false;
        if (!std.mem.eql(u256, x.keys, y.keys)) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Tests: a three-block chain built and imported through the Engine API, then
// every user method against it (in process, and over HTTP on an ephemeral 127.0.0.1 port).

const testing = std.testing;
const builder = @import("../chain/builder.zig");
const pool_mod = @import("../chain/pool.zig");
const spec_mod = @import("../chain/spec.zig");
const server = @import("server.zig");

/// Runtime code of the test contract (78 bytes): empty calldata → returns
/// slot 0; first byte 1 → slot 0 = calldatasize, LOG1(topic 0xaa, calldata);
/// first byte 2 → revert Panic(1); anything else → INVALID.
const test_runtime = "3615601a57" ++ "60003560f81c" ++ "80600114602657" ++ "80600214603857" ++ "fe" ++
    "5b60005460005260206000f3" ++ "5b3660005536600060003760aa366000a100" ++ "5b634e487b7160e01b600052600160045260246000fd";
const test_initcode = "604e80600b6000396000f3";
const z62 = "00000000000000000000000000000000000000000000000000000000000000";
const z64 = z62 ++ "00";

pub const TestChain = struct {
    c: builder.Chain,
    n: *Node,
    sk: [32]u8,
    sender: Address,
    contract: Address,
    txs: [4]Hash = undefined,

    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};

    pub fn deinit(t: *TestChain) void {
        t.n.destroy();
        t.c.st.deinit();
    }
};

pub fn hexAlloc(ar: Allocator, comptime s: []const u8) ![]u8 {
    const out = try ar.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

pub fn rpcValue(ar: Allocator, h: rpc.Handler, method: []const u8, params: []const u8) !json.Value {
    const body = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
    const got = (try rpc.handle(ar, body, h)).?;
    return try json.parseFromSliceLeaky(json.Value, ar, got, .{});
}

pub fn rpcResult(ar: Allocator, h: rpc.Handler, method: []const u8, params: []const u8) !json.Value {
    const v = try rpcValue(ar, h, method, params);
    return v.object.get("result") orelse {
        std.debug.print("{s}({s}) → {f}\n", .{ method, params, std.json.fmt(v, .{}) });
        return error.RpcError;
    };
}

pub fn rpcError(ar: Allocator, h: rpc.Handler, method: []const u8, params: []const u8) !json.ObjectMap {
    const v = try rpcValue(ar, h, method, params);
    const e = v.object.get("error") orelse {
        std.debug.print("{s}({s}) → {f} (expected an error)\n", .{ method, params, std.json.fmt(v, .{}) });
        return error.ExpectedError;
    };
    return e.object;
}

pub fn expectCode(ar: Allocator, h: rpc.Handler, method: []const u8, params: []const u8, code: i64) !void {
    const e = try rpcError(ar, h, method, params);
    if (e.get("code").?.integer != code) {
        std.debug.print("{s}({s}) → code {d}, want {d}\n", .{ method, params, e.get("code").?.integer, code });
        return error.WrongCode;
    }
}

pub fn expectStr(ar: Allocator, h: rpc.Handler, method: []const u8, params: []const u8, want: []const u8) !void {
    const r = try rpcResult(ar, h, method, params);
    if (r != .string or !std.ascii.eqlIgnoreCase(r.string, want)) {
        std.debug.print("{s}({s}) → {f}, want {s}\n", .{ method, params, std.json.fmt(r, .{}), want });
        return error.WrongResult;
    }
}

pub fn hexNum(comptime T: type, v: json.Value) !T {
    return std.fmt.parseInt(T, v.string[2..], 16);
}

/// fcU(attributes) → getPayloadV5 → newPayloadV4 → fcU(head): one block from the pool.
pub fn mine(ar: Allocator, eh: rpc.Handler, head: Hash, ts: u64) !Hash {
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const fcu = try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"0x{x}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},{{\"timestamp\":\"0x{x}\",\"prevRandao\":\"{s}\",\"suggestedFeeRecipient\":\"0x{x}\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"{s}\"}}]", .{ &head, z, z, ts, z, &@as(Address, @splat(0xfe)), z });
    const r1 = try rpcResult(ar, eh, "engine_forkchoiceUpdatedV3", fcu);
    const id = r1.object.get("payloadId").?.string;
    const gp = try rpcResult(ar, eh, "engine_getPayloadV5", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id}));
    const ep = gp.object.get("executionPayload").?;
    const np = try std.fmt.allocPrint(ar, "[{f},[],\"{s}\",{f}]", .{ std.json.fmt(ep, .{}), z, std.json.fmt(gp.object.get("executionRequests").?, .{}) });
    const st = try rpcResult(ar, eh, "engine_newPayloadV4", np);
    try testing.expectEqualStrings("VALID", st.object.get("status").?.string);
    const bh = ep.object.get("blockHash").?.string;
    _ = try rpcResult(ar, eh, "engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ bh, z, z }));
    return pl.fixedData(32, .{ .string = bh });
}

pub fn sendTx(ar: Allocator, h: rpc.Handler, t: *TestChain, nonce: u64, to: ?Address, value: u256, data: []const u8, gas: u64) !Hash {
    const raw = try pool_mod.signDynamicFee(ar, &t.sk, 1, nonce, 2 * gwei, 10 * gwei, gas, to, value, data);
    const r = try rpcResult(ar, h, "eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{raw}));
    return pl.fixedData(32, r);
}

/// Block 1: deploy the contract (tx0), send 5 wei to 0x77.. (tx1).
/// Block 2: call the contract with `01 02 03` (store + log, tx2).
/// Block 3: empty. Then tx3 (nonce 3) stays in the pool.
pub fn testChain(t: *TestChain, ar: Allocator) !void {
    t.sk = @splat(0x11);
    t.sender = try pool_mod.testAddress(&t.sk);
    try builder.testChain(&t.c, ar, &.{t.sender});
    t.n = try Node.create(testing.allocator, testing.io, .{ .chain_id = 1, .forks = &TestChain.osaka_only }, &t.c.st, t.c.genesis);
    const eh = t.n.handler();
    t.contract = interp.createAddress(t.sender, 0);
    t.txs[0] = try sendTx(ar, eh, t, 0, null, 0, try hexAlloc(ar, test_initcode ++ test_runtime), 200_000);
    t.txs[1] = try sendTx(ar, eh, t, 1, @splat(0x77), 5, "", 21000);
    const b1 = try mine(ar, eh, t.c.genesis.hash, 1012);
    t.txs[2] = try sendTx(ar, eh, t, 2, t.contract, 0, &.{ 1, 2, 3 }, 100_000);
    const b2 = try mine(ar, eh, b1, 1024);
    _ = try mine(ar, eh, b2, 1036);
    t.txs[3] = try sendTx(ar, eh, t, 3, @splat(0x78), 1, "", 21000);
}

pub fn fmtA(a: Allocator, comptime fmt: []const u8, args: anytype) ![]const u8 {
    return std.fmt.allocPrint(a, fmt, args);
}

test "eth: state, blocks, txs, receipts, logs on an engine-built chain" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: TestChain = undefined;
    try testChain(&t, ar);
    defer t.deinit();
    const h = handler(t.n);
    const c = try fmtA(ar, "0x{x}", .{&t.contract});
    const s = try fmtA(ar, "0x{x}", .{&t.sender});
    const g = try fmtA(ar, "0x{x}", .{&t.c.genesis.hash});

    try expectStr(ar, h, "eth_chainId", "[]", "0x1");
    try expectStr(ar, h, "net_version", "[]", "1");
    try expectStr(ar, h, "eth_blockNumber", "[]", "0x3");
    try testing.expect((try rpcResult(ar, h, "eth_syncing", "[]")) == .bool);
    try expectCode(ar, h, "eth_blockNumber", "[1]", -32602);
    try expectCode(ar, h, "engine_forkchoiceUpdatedV3", "[]", -32601); // not on the user port
    try expectCode(ar, h, "eth_nope", "[]", -32601);

    // Balances / nonces / code / storage, at the head and historically.
    const to77 = "\"0x7777777777777777777777777777777777777777\"";
    try expectStr(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"latest\"]", "0x5");
    try expectStr(ar, h, "eth_getBalance", "[" ++ to77 ++ "]", "0x5");
    try expectStr(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"0x0\"]", "0x0");
    try expectStr(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"earliest\"]", "0x0");
    try expectStr(ar, h, "eth_getBalance", try fmtA(ar, "[" ++ to77 ++ ",{{\"blockHash\":\"{s}\"}}]", .{g}), "0x0");
    try expectStr(ar, h, "eth_getBalance", try fmtA(ar, "[" ++ to77 ++ ",{{\"blockHash\":\"{s}\",\"requireCanonical\":true}}]", .{g}), "0x0");
    try expectStr(ar, h, "eth_getBalance", "[" ++ to77 ++ ",{\"blockNumber\":\"0x1\"}]", "0x5");
    try expectStr(ar, h, "eth_getBalance", try fmtA(ar, "[" ++ to77 ++ ",\"{s}\"]", .{g}), "0x0");
    try expectCode(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"0x9\"]", -32000);
    try expectCode(ar, h, "eth_getBalance", "[" ++ to77 ++ ",{\"blockHash\":\"0x1111111111111111111111111111111111111111111111111111111111111111\"}]", -32001);
    try expectCode(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"safe\"]", -32000); // no safe block yet
    try expectCode(ar, h, "eth_getBalance", "[\"0x77\",\"latest\"]", -32602);
    try expectCode(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"0x01\"]", -32602); // leading zero
    try expectCode(ar, h, "eth_getBalance", "[" ++ to77 ++ ",\"latest\",1]", -32602);
    try expectStr(ar, h, "eth_getTransactionCount", try fmtA(ar, "[\"{s}\",\"latest\"]", .{s}), "0x3");
    try expectStr(ar, h, "eth_getTransactionCount", try fmtA(ar, "[\"{s}\",\"pending\"]", .{s}), "0x4"); // + tx3 in the pool
    try expectStr(ar, h, "eth_getTransactionCount", try fmtA(ar, "[\"{s}\",\"0x1\"]", .{s}), "0x2");
    try expectStr(ar, h, "eth_getCode", try fmtA(ar, "[\"{s}\",\"latest\"]", .{c}), "0x" ++ test_runtime);
    try expectStr(ar, h, "eth_getCode", try fmtA(ar, "[\"{s}\",\"0x0\"]", .{c}), "0x");
    const slot0 = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const word3 = "0x0000000000000000000000000000000000000000000000000000000000000003";
    try expectStr(ar, h, "eth_getStorageAt", try fmtA(ar, "[\"{s}\",\"" ++ slot0 ++ "\",\"latest\"]", .{c}), word3);
    try expectStr(ar, h, "eth_getStorageAt", try fmtA(ar, "[\"{s}\",\"0x0\"]", .{c}), word3);
    try expectStr(ar, h, "eth_getStorageAt", try fmtA(ar, "[\"{s}\",\"0\"]", .{c}), word3);
    try expectStr(ar, h, "eth_getStorageAt", try fmtA(ar, "[\"{s}\",\"0x0\",\"0x1\"]", .{c}), slot0);
    try expectCode(ar, h, "eth_getStorageAt", try fmtA(ar, "[\"{s}\",\"0xasdf\"]", .{c}), -32602);
    try expectCode(ar, h, "eth_getStorageAt", try fmtA(ar, "[\"{s}\",\"0x" ++ z64 ++ "0\"]", .{c}), -32602);
    // The historical reads moved the state back to the head.
    try testing.expectEqualSlices(u8, &t.n.tree.head, &t.n.tree.at);

    // Blocks.
    const b1 = try rpcResult(ar, h, "eth_getBlockByNumber", "[\"0x1\",true]");
    const txs1 = b1.object.get("transactions").?.array.items;
    try testing.expectEqual(@as(usize, 2), txs1.len);
    try testing.expect(txs1[0].object.get("to").? == .null);
    try testing.expectEqualStrings(s, txs1[0].object.get("from").?.string);
    try testing.expectEqualStrings("0x2", txs1[0].object.get("type").?.string);
    try testing.expectEqualStrings("0x1", txs1[0].object.get("chainId").?.string);
    try testing.expectEqualStrings(txs1[1].object.get("v").?.string, txs1[1].object.get("yParity").?.string);
    try testing.expect((try rpcResult(ar, h, "eth_getBlockByNumber", "[\"0x9\",true]")) == .null);
    try testing.expect((try rpcResult(ar, h, "eth_getBlockByHash", "[\"" ++ slot0 ++ "\",false]")) == .null);
    try expectCode(ar, h, "eth_getBlockByNumber", "[\"x\",true]", -32602);
    try expectCode(ar, h, "eth_getBlockByNumber", "[\"latest\"]", -32602);
    const b0 = try rpcResult(ar, h, "eth_getBlockByNumber", "[\"earliest\",false]");
    try testing.expectEqualStrings(g, b0.object.get("hash").?.string);
    try testing.expect(try hexNum(u64, b0.object.get("size").?) > 500);
    const hdr = try rpcResult(ar, h, "eth_getHeaderByNumber", "[\"0x1\"]");
    try testing.expectEqualStrings(b1.object.get("hash").?.string, hdr.object.get("hash").?.string);
    try testing.expect(hdr.object.get("transactions") == null);
    try expectStr(ar, h, "eth_getBlockTransactionCountByNumber", "[\"0x1\"]", "0x2");
    try expectStr(ar, h, "eth_getBlockTransactionCountByHash", try fmtA(ar, "[\"{s}\"]", .{b1.object.get("hash").?.string}), "0x2");
    try testing.expect((try rpcResult(ar, h, "eth_getBlockTransactionCountByNumber", "[\"0x7\"]")) == .null);
    try expectStr(ar, h, "eth_getUncleCountByBlockNumber", "[\"0x1\"]", "0x0");

    // Transactions.
    const tx1 = try rpcResult(ar, h, "eth_getTransactionByHash", try fmtA(ar, "[\"0x{x}\"]", .{&t.txs[1]}));
    try testing.expectEqualStrings("0x1", tx1.object.get("blockNumber").?.string);
    try testing.expectEqualStrings("0x1", tx1.object.get("transactionIndex").?.string);
    try testing.expectEqualStrings("0x5", tx1.object.get("value").?.string);
    try testing.expectEqualStrings(b1.object.get("hash").?.string, tx1.object.get("blockHash").?.string);
    const pend = try rpcResult(ar, h, "eth_getTransactionByHash", try fmtA(ar, "[\"0x{x}\"]", .{&t.txs[3]}));
    try testing.expect(pend.object.get("blockHash").? == .null);
    try testing.expect((try rpcResult(ar, h, "eth_getTransactionByHash", "[\"" ++ slot0 ++ "\"]")) == .null);
    try expectCode(ar, h, "eth_getTransactionByHash", "[\"0x00\"]", -32602);
    const byidx = try rpcResult(ar, h, "eth_getTransactionByBlockNumberAndIndex", "[\"0x2\",\"0x0\"]");
    try testing.expectEqualStrings(try fmtA(ar, "0x{x}", .{&t.txs[2]}), byidx.object.get("hash").?.string);
    try testing.expect((try rpcResult(ar, h, "eth_getTransactionByBlockNumberAndIndex", "[\"0x2\",\"0x1\"]")) == .null);
    try testing.expect((try rpcResult(ar, h, "eth_getTransactionByBlockHashAndIndex", try fmtA(ar, "[\"{s}\",\"0x1\"]", .{b1.object.get("hash").?.string}))) == .object);

    // Receipts: contract address, cumulative gas, status, logs.
    const r0 = try rpcResult(ar, h, "eth_getTransactionReceipt", try fmtA(ar, "[\"0x{x}\"]", .{&t.txs[0]}));
    try testing.expectEqualStrings(c, r0.object.get("contractAddress").?.string);
    try testing.expectEqualStrings("0x1", r0.object.get("status").?.string);
    const r1 = try rpcResult(ar, h, "eth_getTransactionReceipt", try fmtA(ar, "[\"0x{x}\"]", .{&t.txs[1]}));
    const cum0 = try hexNum(u64, r0.object.get("cumulativeGasUsed").?);
    const cum1 = try hexNum(u64, r1.object.get("cumulativeGasUsed").?);
    try testing.expectEqual(cum0 + 21000, cum1);
    try testing.expectEqual(try hexNum(u64, b1.object.get("gasUsed").?), cum1);
    try testing.expectEqualStrings("0x5208", r1.object.get("gasUsed").?.string);
    try testing.expect(r1.object.get("contractAddress").? == .null);
    const bf1 = try hexNum(u256, b1.object.get("baseFeePerGas").?);
    try testing.expectEqualStrings(try fmtA(ar, "0x{x}", .{bf1 + 2 * gwei}), r1.object.get("effectiveGasPrice").?.string);
    const r2 = try rpcResult(ar, h, "eth_getTransactionReceipt", try fmtA(ar, "[\"0x{x}\"]", .{&t.txs[2]}));
    const logs = r2.object.get("logs").?.array.items;
    try testing.expectEqual(@as(usize, 1), logs.len);
    try testing.expectEqualStrings(c, logs[0].object.get("address").?.string);
    try testing.expectEqualStrings("0x010203", logs[0].object.get("data").?.string);
    try testing.expectEqualStrings("0x" ++ z62 ++ "aa", logs[0].object.get("topics").?.array.items[0].string);
    try testing.expectEqualStrings("0x0", logs[0].object.get("logIndex").?.string);
    try testing.expect(!std.mem.allEqual(u8, r2.object.get("logsBloom").?.string[2..], '0'));
    try testing.expect((try rpcResult(ar, h, "eth_getTransactionReceipt", try fmtA(ar, "[\"0x{x}\"]", .{&t.txs[3]}))) == .null); // pending
    const br = try rpcResult(ar, h, "eth_getBlockReceipts", "[\"0x1\"]");
    try testing.expectEqual(@as(usize, 2), br.array.items.len);
    try testing.expectEqual(@as(usize, 0), (try rpcResult(ar, h, "eth_getBlockReceipts", "[\"earliest\"]")).array.items.len);
    try testing.expect((try rpcResult(ar, h, "eth_getBlockReceipts", "[\"0x9\"]")) == .null);

    // Logs.
    const aa = "\"0x" ++ z62 ++ "aa\"";
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x0\",\"toBlock\":\"latest\"}]")).array.items.len);
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_getLogs", try fmtA(ar, "[{{\"fromBlock\":\"0x0\",\"address\":[\"{s}\"],\"topics\":[[" ++ aa ++ "]]}}]", .{c}))).array.items.len);
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x0\",\"topics\":[[]]}]")).array.items.len);
    try testing.expectEqual(@as(usize, 0), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x0\",\"address\":" ++ to77 ++ "}]")).array.items.len);
    try testing.expectEqual(@as(usize, 0), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x0\",\"topics\":[null," ++ aa ++ "]}]")).array.items.len);
    try testing.expectEqual(@as(usize, 0), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x3\"}]")).array.items.len);
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_getLogs", try fmtA(ar, "[{{\"blockHash\":\"0x{x}\"}}]", .{&t.n.headerOf(t.n.tree.head).?.parent_hash}))).array.items.len);
    try expectCode(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x2\",\"toBlock\":\"0x1\"}]", -32602);
    try expectCode(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x1\",\"toBlock\":\"0x9\"}]", -32602);
    try expectCode(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x9\"}]", -32602);
    try expectCode(ar, h, "eth_getLogs", try fmtA(ar, "[{{\"blockHash\":\"{s}\",\"fromBlock\":\"0x1\"}}]", .{g}), -32602);
    try expectCode(ar, h, "eth_getLogs", "[{\"topics\":[null,null,null,null,null]}]", -32602);
    t.n.user_opts.max_logs_range = 2;
    try expectCode(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x0\"}]", -32005);
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x2\"}]")).array.items.len); // 2 blocks: at the cap
    t.n.user_opts.max_logs_range = 10_000;
    t.n.user_opts.max_logs = 0; // result-count cap
    try expectCode(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x0\"}]", -32005);
    try testing.expectEqual(@as(usize, 0), (try rpcResult(ar, h, "eth_getLogs", "[{\"fromBlock\":\"0x3\"}]")).array.items.len); // no match: fine
    t.n.user_opts.max_logs = 20_000;

    // The Engine API port answers only the spec's eth_ subset (review 2026-11-12 #12).
    try expectCode(ar, t.n.handler(), "eth_getBalance", "[" ++ to77 ++ ",\"latest\"]", -32601);
    try expectStr(ar, t.n.handler(), "eth_chainId", "[]", try fmtA(ar, "0x{x}", .{t.n.spec.chain_id}));
    // Nothing above changed the state.
    try testing.expectEqualSlices(u8, &t.n.headerOf(t.n.tree.head).?.state_root, &(try t.n.st.stateRoot(testing.allocator)));
}

test "eth: call, estimateGas, createAccessList, fees" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: TestChain = undefined;
    try testChain(&t, ar);
    defer t.deinit();
    const h = handler(t.n);
    const c = try fmtA(ar, "0x{x}", .{&t.contract});
    const s = try fmtA(ar, "0x{x}", .{&t.sender});
    const head_root = t.n.headerOf(t.n.tree.head).?.state_root;
    const to77 = "\"0x7777777777777777777777777777777777777777\"";

    // eth_call.
    const word3 = "0x0000000000000000000000000000000000000000000000000000000000000003";
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\"}},\"latest\"]", .{c}), word3);
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\"}}]", .{c}), word3);
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\"}},\"0x1\"]", .{c}), "0x" ++ z64);
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\"}},\"latest\",{{\"{s}\":{{\"stateDiff\":{{\"0x" ++ z64 ++ "\":\"0x" ++ z62 ++ "07\"}}}}}}]", .{ c, c }), "0x" ++ z62 ++ "07");
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\"}},\"latest\",{{\"{s}\":{{\"state\":{{}}}}}}]", .{ c, c }), "0x" ++ z64);
    try expectStr(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ "}]", "0x");
    // An unfunded sender with no value and no price is fine (geth).
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"from\":\"0xaa00000000000000000000000000000000000000\",\"to\":\"{s}\"}}]", .{c}), word3);
    {
        const e = try rpcError(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\",\"input\":\"0x02\"}}]", .{c}));
        try testing.expectEqual(@as(i64, 3), e.get("code").?.integer);
        try testing.expectEqualStrings("execution reverted: assert(false)", e.get("message").?.string);
        try testing.expectEqualStrings("0x4e487b71" ++ z62 ++ "01", e.get("data").?.string);
    }
    try expectCode(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\",\"input\":\"0x09\"}}]", .{c}), -32000); // INVALID
    try expectCode(ar, h, "eth_call", try fmtA(ar, "[{{\"to\":\"{s}\",\"gas\":\"0x5000\"}}]", .{c}), -32000); // < intrinsic
    try expectCode(ar, h, "eth_call", "[{\"from\":\"0xaa00000000000000000000000000000000000000\",\"to\":" ++ to77 ++ ",\"value\":\"0x1\"}]", -32000); // funds
    try expectCode(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ ",\"maxFeePerGas\":\"0x1\"}]", -32000); // fee cap < base fee
    try expectCode(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ ",\"gasPrice\":\"0x1\",\"maxFeePerGas\":\"0x1\"}]", -32602);
    try expectCode(ar, h, "eth_call", "[{\"to\":\"0x77\"}]", -32602);
    try expectCode(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ "},\"latest\",{},{\"number\":\"0x1\"}]", -32602);
    try expectCode(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ "},\"0x9\"]", -32000);
    try expectCode(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ ",\"gas\":\"0x1000001\"}]", -32000); // > 2^24 (Osaka)
    try expectCode(ar, h, "eth_call", "[{\"to\":" ++ to77 ++ ",\"chainId\":\"0x2\"}]", -32602);
    // Funded caller with a gas price: the balance is charged inside the call only.
    try expectStr(ar, h, "eth_call", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"maxFeePerGas\":\"0x{x}\"}}]", .{ s, c, 10 * gwei }), word3);

    // eth_estimateGas: transfer, store call (estimate succeeds, estimate − 1 fails), revert.
    try expectStr(ar, h, "eth_estimateGas", "[{\"to\":" ++ to77 ++ ",\"value\":\"0x0\"}]", "0x5208");
    // A precompile recipient without data is no plain transfer: ecrecover charges 3000.
    try expectStr(ar, h, "eth_estimateGas", "[{\"to\":\"0x0000000000000000000000000000000000000001\"}]", "0x5dc0");
    try expectCode(ar, h, "eth_call", "[{\"to\":\"0x0000000000000000000000000000000000000001\",\"gas\":\"0x5208\"}]", -32000);
    const est = try rpcResult(ar, h, "eth_estimateGas", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\"}}]", .{ s, c }));
    const eg = try hexNum(u64, est);
    try testing.expect(eg > 21000 + 2900);
    _ = try rpcResult(ar, h, "eth_call", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\",\"gas\":\"0x{x}\"}}]", .{ s, c, eg }));
    try expectCode(ar, h, "eth_call", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\",\"gas\":\"0x{x}\"}}]", .{ s, c, eg - 1 }), -32000);
    try expectCode(ar, h, "eth_estimateGas", try fmtA(ar, "[{{\"to\":\"{s}\",\"input\":\"0x02\"}}]", .{c}), 3);
    try expectCode(ar, h, "eth_estimateGas", try fmtA(ar, "[{{\"to\":\"{s}\",\"input\":\"0x09\"}}]", .{c}), -32000);
    // Capped by the balance at the fee cap: an unfunded sender with a price cannot pay for 21000.
    try expectCode(ar, h, "eth_estimateGas", "[{\"from\":\"0xaa00000000000000000000000000000000000000\",\"to\":" ++ to77 ++ ",\"gasPrice\":\"0x3b9aca00\"}]", -32000);
    // With a balance override it can.
    try expectStr(ar, h, "eth_estimateGas", "[{\"from\":\"0xaa00000000000000000000000000000000000000\",\"to\":" ++ to77 ++ ",\"gasPrice\":\"0x3b9aca00\"},\"latest\",{\"0xaa00000000000000000000000000000000000000\":{\"balance\":\"0x1000000000000000\"}}]", "0x5208");

    // eth_createAccessList: the recipient is excluded but its slot is listed.
    const al = try rpcResult(ar, h, "eth_createAccessList", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\"}}]", .{ s, c }));
    const list = al.object.get("accessList").?.array.items;
    try testing.expectEqual(@as(usize, 1), list.len);
    try testing.expectEqualStrings(c, list[0].object.get("address").?.string);
    try testing.expectEqualStrings("0x" ++ z64, list[0].object.get("storageKeys").?.array.items[0].string);
    try testing.expect(al.object.get("error") == null);
    const al2 = try rpcResult(ar, h, "eth_createAccessList", try fmtA(ar, "[{{\"to\":\"{s}\",\"input\":\"0x02\"}}]", .{c}));
    try testing.expectEqualStrings("execution reverted: assert(false)", al2.object.get("error").?.string);

    // Fees.
    const head = t.n.headerOf(t.n.tree.head).?;
    const gp = try rpcResult(ar, h, "eth_gasPrice", "[]");
    try testing.expectEqual(head.base_fee + 2 * gwei, try hexNum(u256, gp)); // the blocks' tips are 2 gwei
    try expectStr(ar, h, "eth_maxPriorityFeePerGas", "[]", try fmtA(ar, "0x{x}", .{2 * gwei}));
    try expectStr(ar, h, "eth_blobBaseFee", "[]", "0x1");
    const fh = try rpcResult(ar, h, "eth_feeHistory", "[\"0x2\",\"latest\",[0,50,100]]");
    try testing.expectEqualStrings("0x2", fh.object.get("oldestBlock").?.string);
    try testing.expectEqual(@as(usize, 3), fh.object.get("baseFeePerGas").?.array.items.len);
    try testing.expectEqual(@as(usize, 2), fh.object.get("gasUsedRatio").?.array.items.len);
    try testing.expectEqual(@as(usize, 3), fh.object.get("baseFeePerBlobGas").?.array.items.len);
    const rw = fh.object.get("reward").?.array.items;
    try testing.expectEqualStrings(try fmtA(ar, "0x{x}", .{2 * gwei}), rw[0].array.items[1].string); // block 2: one tx, tip 2 gwei
    try testing.expectEqualStrings("0x0", rw[1].array.items[2].string); // block 3: empty
    try testing.expectEqualStrings(try fmtA(ar, "0x{x}", .{blk.baseFee(head)}), fh.object.get("baseFeePerGas").?.array.items[2].string);
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_feeHistory", "[1,\"0x1\"]")).object.get("gasUsedRatio").?.array.items.len);
    try expectCode(ar, h, "eth_feeHistory", "[\"0x2\",\"latest\",[50,10]]", -32602);
    try expectCode(ar, h, "eth_feeHistory", "[\"0x2\",\"latest\",[101]]", -32602);

    // Execution caps: the gas cap clamps eth_call's gas and estimateGas's upper bound;
    // the time budget stops estimateGas / createAccessList.
    t.n.user_opts.gas_cap = eg - 1;
    try expectCode(ar, h, "eth_call", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\",\"gas\":\"0x100000\"}}]", .{ s, c }), -32000); // clamped to the cap: OOG
    try expectCode(ar, h, "eth_estimateGas", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\"}}]", .{ s, c }), -32000); // needs more than the cap
    t.n.user_opts.gas_cap = eg;
    _ = try rpcResult(ar, h, "eth_call", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\",\"gas\":\"0x100000\"}}]", .{ s, c })); // clamped to exactly enough
    t.n.user_opts.gas_cap = 50_000_000;
    t.n.user_opts.call_timeout_ms = 0;
    {
        const e = try rpcError(ar, h, "eth_estimateGas", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\"}}]", .{ s, c }));
        try testing.expectEqualStrings("execution timeout", e.get("message").?.string);
        const e2 = try rpcError(ar, h, "eth_createAccessList", try fmtA(ar, "[{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x0102\"}}]", .{ s, c }));
        try testing.expectEqualStrings("execution timeout", e2.get("message").?.string);
    }
    t.n.user_opts.call_timeout_ms = 5000;
    // Fee history: block count capped.
    t.n.user_opts.max_fee_history = 1;
    try testing.expectEqual(@as(usize, 1), (try rpcResult(ar, h, "eth_feeHistory", "[\"0x3\",\"latest\"]")).object.get("gasUsedRatio").?.array.items.len);
    t.n.user_opts.max_fee_history = 1024;

    // No call left anything behind.
    try testing.expectEqualSlices(u8, &head_root, &(try t.n.st.stateRoot(testing.allocator)));
    try testing.expectEqualSlices(u8, &t.n.tree.head, &t.n.tree.at);
}

test "eth: user port over HTTP (no JWT), batch, server stops" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: TestChain = undefined;
    try testChain(&t, ar);
    defer t.deinit();
    // Port 0: an ephemeral port of our own (a fixed range collided with other agents' HTTP tests).
    const srv = try server.Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) }, .secret = null, .max_body = 4096, .limits = user_limits }, handler(t.n));
    defer srv.stop();
    const cl = try server.Client.connect(testing.allocator, testing.io, .{ .ip4 = std.Io.net.Ip4Address.loopback(srv.port) });
    defer cl.close();
    const r = try cl.post(ar, null, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getBalance\",\"params\":[\"0x7777777777777777777777777777777777777777\",\"latest\"]}");
    try testing.expectEqual(@as(u16, 200), r.status);
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x5\"}", r.body);
    const b = try cl.post(ar, null, "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"engine_getPayloadV5\",\"params\":[\"0x0000000000000001\"]}]");
    try testing.expectEqualStrings("[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x3\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32601,\"message\":\"Method not found\",\"data\":null}}]", b.body);
    // Batch cap (user_limits: 100).
    var big: std.ArrayList(u8) = .empty;
    try big.append(ar, '[');
    for (0..101) |i| try big.print(ar, "{s}{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"eth_chainId\"}}", .{ if (i == 0) "" else ",", i });
    try big.append(ar, ']');
    const cl2 = try server.Client.connect(testing.allocator, testing.io, .{ .ip4 = std.Io.net.Ip4Address.loopback(srv.port) });
    defer cl2.close();
    // Over max_body (4096): 413 from the declared length, before any body byte is read, then
    // the server closes. Deterministic: only the head is sent, so the server never closes
    // with unread request bytes (which would make its kernel answer RST and could drop the
    // 413 before the client reads it); the next read on the connection sees EOF.
    try testing.expect(big.items.len > 4096);
    try cl2.sendRaw(try std.fmt.allocPrint(ar, "POST / HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {d}\r\n\r\n", .{big.items.len}));
    try testing.expectEqual(@as(u16, 413), (try cl2.readResponse(ar)).status);
    try testing.expectError(error.EndOfStream, cl2.readResponse(ar));
    const cl3 = try server.Client.connect(testing.allocator, testing.io, .{ .ip4 = std.Io.net.Ip4Address.loopback(srv.port) });
    defer cl3.close();
    var b101: std.ArrayList(u8) = .empty;
    try b101.append(ar, '[');
    for (0..101) |i| try b101.print(ar, "{s}{{\"jsonrpc\":\"2.0\",\"method\":\"x\",\"id\":{d}}}", .{ if (i == 0) "" else ",", i % 10 });
    try b101.append(ar, ']');
    try testing.expect(b101.items.len < 4096);
    const rb = try cl3.post(ar, null, b101.items);
    try testing.expectEqual(@as(u16, 200), rb.status);
    try testing.expect(std.mem.indexOf(u8, rb.body, "batch too large") != null);
    // Nesting depth cap (32).
    const deep = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":" ++ "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}";
    const rd = try cl3.post(ar, null, deep);
    try testing.expect(std.mem.indexOf(u8, rd.body, "nesting too deep") != null);
}

test "eth: header fields per fork (Shanghai 17, Cancun 20, Prague 21 fields)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var h = std.mem.zeroes(blk.Header);
    h.extra_data = "";
    const Layout = struct { no_blob: bool, no_req: bool };
    for ([_]Layout{ .{ .no_blob = false, .no_req = false }, .{ .no_blob = false, .no_req = true }, .{ .no_blob = true, .no_req = true } }) |l| {
        h.no_blob_fields = l.no_blob;
        h.no_requests_hash = l.no_req;
        var out: Writer.Allocating = .init(arena.allocator());
        try writeHeaderObject(&out.writer, &h);
        const v = try json.parseFromSliceLeaky(json.Value, arena.allocator(), out.written(), .{});
        try testing.expectEqual(!l.no_req, v.object.get("requestsHash") != null);
        for ([_][]const u8{ "parentBeaconBlockRoot", "blobGasUsed", "excessBlobGas" }) |k| try testing.expectEqual(!l.no_blob, v.object.get(k) != null);
        try testing.expect(v.object.get("withdrawalsRoot") != null and v.object.get("baseFeePerGas") != null);
    }
}

test "eth: getLogs filter size capped, bloom probes match bloomHas (security review S8)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    // Probes agree with the per-call bloom test, both ways.
    var bloom: blk.Bloom = @splat(0);
    const a1: Address = @splat(0x11);
    const t1: Hash = @splat(0x22);
    blk.addToBloom(&bloom, &a1);
    blk.addToBloom(&bloom, &t1);
    for (0..200) |i| {
        var x: Hash = @splat(@intCast(i));
        x[0] ^= 0x5a;
        try testing.expectEqual(bloomHas(&bloom, &x), BloomProbe.of(&x).in(&bloom));
        try testing.expectEqual(bloomHas(&bloom, x[0..20]), BloomProbe.of(x[0..20]).in(&bloom));
    }
    try testing.expect(BloomProbe.of(&a1).in(&bloom) and BloomProbe.of(&t1).in(&bloom));
    // Sizes: 1000 addresses / alternatives parse, 1001 are -32602.
    for ([_]usize{ 1000, 1001 }) |count| for ([_]bool{ false, true }) |as_topic| {
        var txt: std.ArrayList(u8) = .empty;
        try txt.appendSlice(ar, if (as_topic) "{\"topics\":[[" else "{\"address\":[");
        for (0..count) |i| {
            if (i > 0) try txt.append(ar, ',');
            if (as_topic) try txt.print(ar, "\"0x{x:0>64}\"", .{i}) else try txt.print(ar, "\"0x{x:0>40}\"", .{i});
        }
        try txt.appendSlice(ar, if (as_topic) "]]}" else "]}");
        const v = try json.parseFromSliceLeaky(json.Value, ar, txt.items, .{});
        const f = try parseFilter(ar, v.object);
        try testing.expectEqual(count <= 1000, f != null);
        if (f) |ff| {
            try testing.expectEqual(ff.addresses.len, ff.address_probes.len);
            try testing.expectEqual(ff.topics.len, ff.topic_probes.len);
        }
    };
}

test "eth: feeHistory percentile count capped (security review S9)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: TestChain = undefined;
    try testChain(&t, ar);
    defer t.deinit();
    const h = handler(t.n);
    for ([_]usize{ 100, 101 }) |count| {
        var p: std.ArrayList(u8) = .empty;
        try p.appendSlice(ar, "[\"0x3\",\"latest\",[");
        for (0..count) |i| try p.appendSlice(ar, if (i == 0) "50" else ",50");
        try p.appendSlice(ar, "]]");
        if (count <= max_reward_percentiles) {
            const r = try rpcResult(ar, h, "eth_feeHistory", p.items);
            try testing.expectEqual(@as(usize, 3), r.object.get("reward").?.array.items.len);
            try testing.expectEqual(count, r.object.get("reward").?.array.items[0].array.items.len);
        } else try expectCode(ar, h, "eth_feeHistory", p.items, rpc.invalid_params);
    }
}

test "eth: getProof (verified, historical, absent, key errors) and debug_* (namespace gate, tracers, blocks, call, limits)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: TestChain = undefined;
    try testChain(&t, ar);
    defer t.deinit();
    const h = handler(t.n);
    const head_root = t.n.tree.header(t.n.tree.head).?.state_root;
    const c = try fmtA(ar, "0x{x}", .{&t.contract});

    // --- eth_getProof ------------------------------------------------------------
    const Proof = struct {
        fn list(a: Allocator, x: json.Value) ![]const []const u8 {
            const out = try a.alloc([]const u8, x.array.items.len);
            for (x.array.items, out) |e, *d| d.* = try pl.data(a, e);
            return out;
        }
        fn parse(a: Allocator, v: json.Value) !proof.AccountProof {
            const o = v.object;
            var r: proof.AccountProof = .{ .address = addressParam(o.get("address").?).?, .account_proof = try list(a, o.get("accountProof").?), .balance = try hexNum(u256, o.get("balance").?), .code_hash = hashParam(o.get("codeHash").?).?, .nonce = try hexNum(u64, o.get("nonce").?), .storage_hash = hashParam(o.get("storageHash").?).? };
            const sp = o.get("storageProof").?.array.items;
            const out = try a.alloc(proof.StorageProof, sp.len);
            for (sp, out) |e, *d| d.* = .{ .key = P.u256ToBytes(try hexNum(u256, e.object.get("key").?)), .value = try hexNum(u256, e.object.get("value").?), .proof = try list(a, e.object.get("proof").?) };
            r.storage_proof = out;
            return r;
        }
    };
    {
        const v = try rpcResult(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",[\"0x0\",\"0x01\",\"0x00000000000000000000000000000000000000000000000000000000000000ff\"],\"latest\"]", .{c}));
        const r = try Proof.parse(ar, v);
        try proof.verifyAccount(head_root, &r);
        try testing.expectEqual(@as(u256, 3), r.storage_proof[0].value); // slot 0 = calldatasize of block 2's call
        try testing.expectEqual(@as(u256, 0), r.storage_proof[1].value);
        try testing.expectEqualStrings("0x01", v.object.get("storageProof").?.array.items[1].object.get("key").?.string); // echoed
        try testing.expect(r.storage_proof[1].proof.len > 0); // exclusion proof
        // Block 1 (historical, in memory: re-executed): slot 0 still empty, verified against block 1's root.
        const b1 = (try canonicalHash(t.n, 1)).?;
        const v1 = try rpcResult(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",[\"0x0\"],\"0x1\"]", .{c}));
        const r1 = try Proof.parse(ar, v1);
        try proof.verifyAccount(t.n.tree.header(b1).?.state_root, &r1);
        try testing.expectEqual(@as(u256, 0), r1.storage_proof[0].value);
        // An absent account: zero fields + an exclusion proof.
        const va = try rpcResult(ar, h, "eth_getProof", "[\"0x00000000000000000000000000000000000000aa\",[\"0x1\"]]");
        const ra = try Proof.parse(ar, va);
        try proof.verifyAccount(head_root, &ra);
        try testing.expectEqual(@as(u256, 0), ra.balance);
        try expectCode(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",[\"0xzz\"],\"latest\"]", .{c}), -32602);
        try expectCode(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",[\"0x{s}00\"],\"latest\"]", .{ c, z64 }), -32602);
        try expectCode(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",\"0x0\",\"latest\"]", .{c}), -32602);
        try expectCode(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",[],\"0x9\"]", .{c}), -32000);
        t.n.user_opts.max_proof_keys = 2;
        try expectCode(ar, h, "eth_getProof", try fmtA(ar, "[\"{s}\",[\"0x0\",\"0x1\",\"0x2\"]]", .{c}), -32602);
        t.n.user_opts.max_proof_keys = 1024;
    }

    // --- debug_* --------------------------------------------------------------
    const tx2 = try fmtA(ar, "0x{x}", .{&t.txs[2]});
    const ct_cfg = "{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true}}";
    // Not enabled by default (the user port's namespaces), never on the Engine API port.
    try expectCode(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\"]", .{tx2}), -32601);
    t.n.user_opts.apis.debug = true;
    try expectCode(ar, t.n.handler(), "debug_traceTransaction", try fmtA(ar, "[\"{s}\"]", .{tx2}), -32601);
    try testing.expectError(error.UnknownApi, Apis.parse("eth,admin"));
    try testing.expect((try Apis.parse("eth,debug")).debug and !(try Apis.parse("eth,debug")).net);
    t.n.user_opts.apis.net = false;
    try expectCode(ar, h, "net_version", "[]", -32601);
    t.n.user_opts.apis.net = true;

    // callTracer = the in-process replay (traceTx from the parent state).
    const loc = (try canonicalTx(t.n, ar, t.txs[2])).?;
    const want = blk2: {
        t.n.enter();
        defer t.n.leave();
        const node = loc.node;
        const cfg = t.n.spec.configAt(node.header.timestamp).?;
        try t.n.tree.checkout(node.header.parent_hash);
        const anc = try t.n.tree.ancestry(ar, node.header.parent_hash);
        var ct: @import("../evm/tracer.zig").CallTracer = .{ .ar = ar, .cfg = .{ .with_log = true } };
        const tt = ct.tracer();
        _ = try @import("../chain/trace.zig").traceTx(testing.allocator, ar, &cfg, t.n.st, &node.block.?, anc.hashes, anc.base, loc.index, &tt, &ct.log_base);
        try t.n.st.rollbackBlock();
        try t.n.tree.checkout(t.n.tree.head);
        var out: Writer.Allocating = .init(ar);
        try ct.writeJson(&out.writer);
        break :blk2 out.written();
    };
    const got = try rpcResult(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{s}]", .{ tx2, ct_cfg }));
    try testing.expectEqualStrings(try json.Stringify.valueAlloc(ar, try json.parseFromSliceLeaky(json.Value, ar, want, .{}), .{}), try json.Stringify.valueAlloc(ar, got, .{}));
    try testing.expectEqual(@as(usize, 1), got.object.get("logs").?.array.items.len);
    const rc = try rpcResult(ar, h, "eth_getTransactionReceipt", try fmtA(ar, "[\"{s}\"]", .{tx2}));
    try testing.expectEqualStrings(rc.object.get("gasUsed").?.string, got.object.get("gasUsed").?.string);

    // Struct logger (default): gas = receipt, SSTORE with its storage, LOG1 present.
    const sl = try rpcResult(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\"]", .{tx2}));
    try testing.expectEqual(try hexNum(u64, rc.object.get("gasUsed").?), @as(u64, @intCast(sl.object.get("gas").?.integer)));
    try testing.expect(!sl.object.get("failed").?.bool);
    var saw_sstore = false;
    var saw_log1 = false;
    for (sl.object.get("structLogs").?.array.items) |e| {
        if (std.mem.eql(u8, e.object.get("op").?.string, "SSTORE")) saw_sstore = e.object.get("storage") != null;
        if (std.mem.eql(u8, e.object.get("op").?.string, "LOG1")) saw_log1 = true;
    }
    try testing.expect(saw_sstore and saw_log1);
    // prestateTracer diffMode: the contract's slot 0 goes 0 → 3.
    const ps = try rpcResult(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{{\"tracer\":\"prestateTracer\",\"tracerConfig\":{{\"diffMode\":true}}}}]", .{tx2}));
    var post_it = ps.object.get("post").?.object.iterator();
    var slot0: ?[]const u8 = null;
    while (post_it.next()) |kv| if (std.ascii.eqlIgnoreCase(kv.key_ptr.*, c)) {
        slot0 = kv.value_ptr.object.get("storage").?.object.get("0x" ++ z64).?.string;
    };
    try testing.expectEqualStrings("0x" ++ z62 ++ "03", slot0.?);

    // Blocks: [{txHash, result}] with each = traceTransaction.
    const b1t = try rpcResult(ar, h, "debug_traceBlockByNumber", "[\"0x1\",{\"tracer\":\"callTracer\"}]");
    try testing.expectEqual(@as(usize, 2), b1t.array.items.len);
    for (b1t.array.items, 0..) |e, i| {
        try testing.expectEqualStrings(try fmtA(ar, "0x{x}", .{&t.txs[i]}), e.object.get("txHash").?.string);
        const one = try rpcResult(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"0x{x}\",{{\"tracer\":\"callTracer\"}}]", .{&t.txs[i]}));
        try testing.expectEqualStrings(try json.Stringify.valueAlloc(ar, one, .{}), try json.Stringify.valueAlloc(ar, e.object.get("result").?, .{}));
    }
    try testing.expectEqualStrings("CREATE", b1t.array.items[0].object.get("result").?.object.get("type").?.string);
    const b2h = (try canonicalHash(t.n, 2)).?;
    const b2t = try rpcResult(ar, h, "debug_traceBlockByHash", try fmtA(ar, "[\"0x{x}\",{s}]", .{ &b2h, ct_cfg }));
    try testing.expectEqualStrings(try json.Stringify.valueAlloc(ar, got, .{}), try json.Stringify.valueAlloc(ar, b2t.array.items[0].object.get("result").?, .{}));
    try testing.expectEqual(@as(usize, 0), (try rpcResult(ar, h, "debug_traceBlockByNumber", "[\"0x3\"]")).array.items.len);
    try testing.expectEqualStrings("genesis is not traceable", (try rpcError(ar, h, "debug_traceBlockByNumber", "[\"0x0\"]")).get("message").?.string);
    try testing.expectEqualStrings("block #9 not found", (try rpcError(ar, h, "debug_traceBlockByNumber", "[\"0x9\"]")).get("message").?.string);
    try expectCode(ar, h, "debug_traceBlockByHash", "[\"0x" ++ z64 ++ "\"]", -32000);
    try testing.expectEqualStrings("transaction not found", (try rpcError(ar, h, "debug_traceTransaction", "[\"0x" ++ z64 ++ "\"]")).get("message").?.string);
    try testing.expectEqualStrings("tracer not found", (try rpcError(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{{\"tracer\":\"4byteTracer\"}}]", .{tx2}))).get("message").?.string);
    try expectCode(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{{\"disableStack\":1}}]", .{tx2}), -32602);
    try expectCode(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{{\"timeout\":\"soon\"}}]", .{tx2}), -32602);

    // traceCall: returns slot 0 (3) at latest; with a stateDiff override 7; at block 1 0.
    const call_args = try fmtA(ar, "{{\"from\":\"0x{x}\",\"to\":\"{s}\"}}", .{ &t.sender, c });
    const tc = try rpcResult(ar, h, "debug_traceCall", try fmtA(ar, "[{s},\"latest\",{{\"tracer\":\"callTracer\"}}]", .{call_args}));
    try testing.expectEqualStrings("0x" ++ z62 ++ "03", tc.object.get("output").?.string);
    const tco = try rpcResult(ar, h, "debug_traceCall", try fmtA(ar, "[{s},\"latest\",{{\"tracer\":\"callTracer\",\"stateOverrides\":{{\"{s}\":{{\"stateDiff\":{{\"0x{s}\":\"0x{s}07\"}}}}}}}}]", .{ call_args, c, z64, z62 }));
    try testing.expectEqualStrings("0x" ++ z62 ++ "07", tco.object.get("output").?.string);
    const tc1 = try rpcResult(ar, h, "debug_traceCall", try fmtA(ar, "[{s},\"0x1\",{{\"tracer\":\"callTracer\"}}]", .{call_args}));
    try testing.expectEqualStrings("0x" ++ z64, tc1.object.get("output").?.string);
    const tcs = try rpcResult(ar, h, "debug_traceCall", try fmtA(ar, "[{s}]", .{call_args}));
    try testing.expect(tcs.object.get("structLogs").?.array.items.len > 5);
    try expectCode(ar, h, "debug_traceCall", try fmtA(ar, "[{s},\"latest\",{{\"blockOverrides\":{{}}}}]", .{call_args}), -32602);

    // Limits: entries / bytes → -32005; time → "execution timeout" (inside a run and between txs).
    t.n.user_opts.trace_max_entries = 3;
    try expectCode(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\"]", .{tx2}), rpc.limit_exceeded);
    try expectCode(ar, h, "debug_traceBlockByNumber", "[\"0x1\"]", rpc.limit_exceeded);
    t.n.user_opts.trace_max_entries = 1_000_000;
    t.n.user_opts.trace_max_bytes = 300;
    try expectCode(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{s}]", .{ tx2, ct_cfg }), rpc.limit_exceeded);
    try expectCode(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{{\"tracer\":\"prestateTracer\"}}]", .{tx2}), rpc.limit_exceeded);
    // `limit` truncates instead (geth): under the cap, no error.
    t.n.user_opts.trace_max_bytes = 4096;
    _ = try rpcResult(ar, h, "debug_traceTransaction", try fmtA(ar, "[\"{s}\",{{\"limit\":1000}}]", .{tx2}));
    t.n.user_opts.trace_max_bytes = 128 << 20;
    const loop = try fmtA(ar, "[{{\"from\":\"0x{x}\",\"to\":\"0x00000000000000000000000000000000000000bb\"}},\"latest\",{{\"tracer\":\"callTracer\",\"timeout\":\"0s\",\"stateOverrides\":{{\"0x00000000000000000000000000000000000000bb\":{{\"code\":\"0x5b600056\"}}}}}}]", .{&t.sender});
    try testing.expectEqualStrings(timeout_message, (try rpcError(ar, h, "debug_traceCall", loop)).get("message").?.string);
    t.n.user_opts.call_timeout_ms = 0;
    try testing.expectEqualStrings(timeout_message, (try rpcError(ar, h, "debug_traceBlockByNumber", "[\"0x1\"]")).get("message").?.string);
    t.n.user_opts.call_timeout_ms = 5000;

    // Nothing left behind: the state is the head's.
    try testing.expectEqualSlices(u8, &t.n.tree.head, &t.n.tree.at);
    try testing.expectEqualSlices(u8, &head_root, &(try t.c.st.stateRoot(testing.allocator)));
}
