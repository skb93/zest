//! Block building (payload production) for `engine_forkchoiceUpdatedV3` with
//! payloadAttributes (Prague / Osaka, incl. BPO forks).
//!
//! `build` assembles a block on top of `parent`, whose post-state `st` holds
//! (tracking enabled), from the attributes the consensus layer sends and a tx
//! source (`pool.Iterator`, or anything with `peek`/`shift`/`pop`):
//!   * header: number = parent + 1, base fee from the parent (EIP-1559,
//!     `blk.baseFee`), excess blob gas from the parent and the blob schedule of
//!     the fork at `timestamp` (`blk.excessBlobGas`, EIP-4844 + Osaka's EIP-7918
//!     reserve price), gas limit moved toward `Options.gas_limit_target` (geth's
//!     `CalcGasLimit`: by at most parent/1024 − 1 per block, never past the
//!     target; default target 60,000,000 = geth's / reth's current default),
//!     difficulty 0, nonce 0, empty ommers, `extra_data` from the options
//!     (≤ 32 bytes);
//!   * block-start system calls: EIP-4788 (beacon root) then EIP-2935 (parent
//!     hash), exactly as `blk.execute`;
//!   * transactions in source order while they fit: a tx is skipped — and its
//!     sender dropped for this block (`pop`) — when its gas limit exceeds the
//!     gas left, its blobs exceed the blob gas left (`blobs.max` per block),
//!     it would push the block over the EIP-7934 RLP size cap (Osaka), or it
//!     fails validation in `evm.transaction` (nonce, balance, fee cap, Osaka
//!     tx gas cap, …: such an outcome changes no state). Building stops once
//!     less than 21,000 gas is left. Execution itself never fails a block: a
//!     reverted tx is included with status 0, like any block;
//!   * withdrawals credited (gwei → wei), EIP-7685 requests: EIP-6110 deposit
//!     logs, then the EIP-7002 and EIP-7251 system calls (a missing or failing
//!     system contract makes the block unbuildable, as it would make it
//!     invalid); `requests_hash` over the non-empty ones;
//!   * commitments: receipts root, logs bloom, transactions and withdrawals
//!     roots, state root (`st.commitRoot`), block hash = keccak(rlp(header)).
//! `st` is always returned to the parent state (`rollbackBlock`), success or
//! not: the payload is imported later through `newPayload` like any block.
//! `blockValue` = Σ gas used × effective tip of the included txs (the fee
//! recipient's priority-fee income; base fee is burnt, blob fees too).

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const blk = @import("block.zig");
const txdec = @import("tx.zig");
const state_mod = @import("../evm/state.zig");
const interp = @import("../evm/interpreter.zig");
const evm_tx = @import("../evm/transaction.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

/// Desired gas limit (geth `miner.gaslimit` / reth default since 2025: 60M).
pub const default_gas_limit: u64 = 60_000_000;
pub const default_extra_data = "zest";
const min_gas_limit: u64 = 5000;
const tx_gas: u64 = 21_000;

pub const Attributes = struct {
    timestamp: u64,
    prev_randao: Hash,
    fee_recipient: Address,
    withdrawals: []const blk.Withdrawal,
    parent_beacon_block_root: Hash,
};

pub const Options = struct {
    gas_limit_target: u64 = default_gas_limit,
    extra_data: []const u8 = default_extra_data,
};

pub const Built = struct {
    block: blk.Block,
    /// RLP length of the whole block (EIP-7934).
    rlp_len: usize,
    /// EIP-7685 `executionRequests`: each non-empty `type ‖ data`, ascending type.
    requests: []const []const u8,
    /// Σ gas used × effective tip (wei).
    block_value: u256,
    /// Txs offered by the source and not included.
    skipped: usize,
};

pub const Error = blk.ExecError || error{ InvalidAttributes, ExtraDataTooLong };

/// geth `core.CalcGasLimit`: move the parent's gas limit toward `desired` by
/// at most `parent/1024 − 1` (the largest step `validateHeader` accepts).
pub fn calcGasLimit(parent_gas_limit: u64, desired_in: u64) u64 {
    const desired = @max(desired_in, min_gas_limit);
    const step = parent_gas_limit / 1024;
    const delta = if (step == 0) 0 else step - 1;
    if (parent_gas_limit < desired) return @min(parent_gas_limit + delta, desired);
    if (parent_gas_limit > desired) return @max(parent_gas_limit - delta, desired);
    return parent_gas_limit;
}

/// RLP of one withdrawal `[index, validator_index, address, amount]`.
pub fn encodeWithdrawal(ar: Allocator, w: blk.Withdrawal) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    try rlp.appendUint(&out, ar, w.index);
    try rlp.appendUint(&out, ar, w.validator_index);
    try rlp.appendBytes(&out, ar, &w.address);
    try rlp.appendUint(&out, ar, w.amount_gwei);
    rlp.endList(&out, m);
    return out.items;
}

/// Copy a decoded tx (and everything it points at) into `ar`.
fn cloneDecoded(ar: Allocator, d: *const txdec.Decoded) Allocator.Error!txdec.Decoded {
    var c = d.*;
    c.encoding = try ar.dupe(u8, d.encoding);
    c.tx.data = try ar.dupe(u8, d.tx.data);
    const al = try ar.alloc(evm_tx.AccessListEntry, d.tx.access_list.len);
    for (al, d.tx.access_list) |*x, y| x.* = .{ .address = y.address, .keys = try ar.dupe(u256, y.keys) };
    c.tx.access_list = al;
    if (d.tx.blob_hashes) |hs| c.tx.blob_hashes = try ar.dupe(Hash, hs);
    if (d.tx.authorizations) |as| c.tx.authorizations = try ar.dupe(evm_tx.Authorization, as);
    return c;
}

/// RLP length of an integer.
fn uintLen(v: anytype) usize {
    if (v < 0x80) return 1;
    return 1 + (@bitSizeOf(@TypeOf(v)) - @clz(v) + 7) / 8;
}

/// `blk.encodeHeader(h).len` without encoding: 586 bytes of fixed-size fields
/// (9 hashes, coinbase, bloom, nonce, with their prefixes) + the integers +
/// extra data + the list header.
fn headerLen(h: *const blk.Header) usize {
    const payload = 586 + uintLen(h.difficulty) + uintLen(h.number) + uintLen(h.gas_limit) + uintLen(h.gas_used) +
        uintLen(h.timestamp) + rlp.bytesLen(h.extra_data) + uintLen(h.base_fee) + uintLen(h.blob_gas_used) + uintLen(h.excess_blob_gas);
    return rlp.headerLen(payload) + payload;
}

/// Size of a tx as an item of the block body's tx list.
fn txItemLen(d: *const txdec.Decoded) usize {
    return if (d.tx_type == 0) d.encoding.len else rlp.bytesLen(d.encoding);
}

/// Build a block on `parent` (see the file comment). `cfg` = the fork at
/// `attrs.timestamp`; `hashes`/`hashes_base` = the BLOCKHASH window ending at
/// the parent (`tree.ancestry`). Everything returned lives in `ar`.
pub fn build(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, parent: *const blk.Header, attrs: *const Attributes, opts: Options, hashes: []const Hash, hashes_base: u64, source: anytype) Error!Built {
    std.debug.assert(st.tracking);
    const r = buildUnchecked(gpa, ar, cfg, st, parent, attrs, opts, hashes, hashes_base, source);
    const read_failed = st.read_error != null;
    st.rollbackBlock() catch |e| {
        std.log.err("rollback after building: {t}", .{e});
        return error.StateStore;
    };
    if (read_failed) return error.StateStore;
    return r;
}

fn buildUnchecked(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, parent: *const blk.Header, attrs: *const Attributes, opts: Options, hashes: []const Hash, hashes_base: u64, source: anytype) Error!Built {
    if (attrs.timestamp <= parent.timestamp) return error.InvalidAttributes;
    if (opts.extra_data.len > 32) return error.ExtraDataTooLong;

    var h: blk.Header = .{
        .parent_hash = parent.hash,
        .ommers_hash = blk.empty_ommers_hash,
        .coinbase = attrs.fee_recipient,
        .state_root = undefined,
        .transactions_root = undefined,
        .receipts_root = undefined,
        .logs_bloom = @splat(0),
        .difficulty = 0,
        .number = parent.number + 1,
        .gas_limit = calcGasLimit(parent.gas_limit, opts.gas_limit_target),
        .gas_used = 0,
        .timestamp = attrs.timestamp,
        .extra_data = try ar.dupe(u8, opts.extra_data),
        .prev_randao = attrs.prev_randao,
        .nonce = @splat(0),
        .base_fee = blk.baseFee(parent),
        .withdrawals_root = undefined,
        .blob_gas_used = 0,
        .excess_blob_gas = blk.excessBlobGas(cfg, parent),
        .parent_beacon_block_root = attrs.parent_beacon_block_root,
        .requests_hash = undefined,
        .hash = undefined,
    };
    const env = blk.blockEnv(cfg, &h, hashes, hashes_base);

    _ = try blk.systemCall(gpa, ar, st, env, blk.beacon_roots_address, &h.parent_beacon_block_root);
    _ = try blk.systemCall(gpa, ar, st, env, blk.history_storage_address, &h.parent_hash);

    // Withdrawals first (their size counts against EIP-7934 too).
    const ws = try ar.dupe(blk.Withdrawal, attrs.withdrawals);
    const ws_raw = try ar.alloc([]const u8, ws.len);
    var ws_len: usize = 0;
    for (ws, ws_raw) |w, *raw| {
        raw.* = try encodeWithdrawal(ar, w);
        ws_len += raw.len;
    }
    const size_limit: ?usize = if (cfg.fork.atLeast(.osaka)) blk.max_block_size else null;

    var txs: std.ArrayList(txdec.Decoded) = .empty;
    var receipts: std.ArrayList([]const u8) = .empty;
    var tx_encodings: std.ArrayList([]const u8) = .empty;
    var deposits: std.ArrayList(u8) = .empty;
    var gas_used: u64 = 0;
    var blob_gas_used: u64 = 0;
    const max_blob_gas = cfg.blobs.max * evm_tx.blob_gas_per_blob;
    var txs_len: usize = 0;
    var value: u256 = 0;
    var skipped: usize = 0;

    while (h.gas_limit - gas_used >= tx_gas) {
        const d = source.peek() orelse break;
        if (d.tx.gas_limit > h.gas_limit - gas_used) {
            skipped += 1;
            source.pop();
            continue;
        }
        const blob_gas: u64 = if (d.tx.blob_hashes) |bh| evm_tx.blob_gas_per_blob * bh.len else 0;
        if (blob_gas > max_blob_gas - blob_gas_used) {
            skipped += 1;
            source.pop();
            continue;
        }
        if (size_limit) |lim| {
            // Exact, except that gasUsed is bounded by the tx's gas limit (its RLP
            // length can only shrink), so a block can land exactly on the limit.
            var hb = h;
            hb.gas_used = gas_used + d.tx.gas_limit;
            hb.blob_gas_used = blob_gas_used + blob_gas;
            const new_txs = txs_len + txItemLen(d);
            const body = headerLen(&hb) + rlp.headerLen(new_txs) + new_txs + 1 + rlp.headerLen(ws_len) + ws_len;
            if (rlp.headerLen(body) + body > lim) {
                skipped += 1;
                source.pop();
                continue;
            }
        }
        var logs: std.ArrayList(state_mod.Log) = .empty;
        const outcome = try evm_tx.applyWithLogs(gpa, st, env, &d.tx, &logs, ar);
        const rc = switch (outcome) {
            .ok => |x| x,
            .invalid => {
                skipped += 1;
                source.pop();
                continue;
            },
        };
        gas_used += rc.gas_used;
        blob_gas_used += blob_gas;
        txs_len += txItemLen(d);
        const price: u256 = d.tx.gas_price orelse @min(d.tx.max_fee, h.base_fee + d.tx.max_priority_fee);
        value += @as(u256, rc.gas_used) * (price - h.base_fee);
        var bloom: blk.Bloom = @splat(0);
        for (logs.items) |l| {
            blk.addToBloom(&bloom, &l.address);
            for (l.topics) |t| blk.addToBloom(&bloom, &t);
            if (std.mem.eql(u8, &l.address, &blk.deposit_contract_address) and l.topics.len > 0 and
                std.mem.eql(u8, &l.topics[0], &blk.deposit_event_topic))
                try blk.depositData(&deposits, ar, l.data);
        }
        for (&h.logs_bloom, bloom) |*x, y| x.* |= y;
        const c = try cloneDecoded(ar, d);
        try txs.append(ar, c);
        try tx_encodings.append(ar, c.encoding);
        try receipts.append(ar, try blk.encodeReceipt(ar, d.tx_type, rc.status, gas_used, &bloom, logs.items));
        source.shift();
    }

    for (ws) |w| try st.addBalance(w.address, @as(u256, w.amount_gwei) * 1_000_000_000);
    st.endTx();

    const wr = try blk.systemCall(gpa, ar, st, env, blk.withdrawal_request_address, "") orelse return error.SystemContractEmpty;
    if (!wr.ok) return error.SystemContractCallFailed;
    const cr = try blk.systemCall(gpa, ar, st, env, blk.consolidation_request_address, "") orelse return error.SystemContractEmpty;
    if (!cr.ok) return error.SystemContractCallFailed;

    var requests: std.ArrayList([]const u8) = .empty;
    var req_hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for ([_]struct { t: u8, d: []const u8 }{ .{ .t = 0, .d = deposits.items }, .{ .t = 1, .d = wr.output }, .{ .t = 2, .d = cr.output } }) |req| {
        if (req.d.len == 0) continue;
        const one = try ar.alloc(u8, 1 + req.d.len);
        one[0] = req.t;
        @memcpy(one[1..], req.d);
        try requests.append(ar, one);
        var digest: Hash = undefined;
        std.crypto.hash.sha2.Sha256.hash(one, &digest, .{});
        req_hasher.update(&digest);
    }

    h.gas_used = gas_used;
    h.blob_gas_used = blob_gas_used;
    h.requests_hash = req_hasher.finalResult();
    h.transactions_root = try trie.orderedRoot(ar, tx_encodings.items);
    h.withdrawals_root = try trie.orderedRoot(ar, ws_raw);
    h.receipts_root = try trie.orderedRoot(ar, receipts.items);
    h.state_root = st.commitRoot() catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            std.log.err("state store: {t}", .{e});
            return error.StateStore;
        },
    };
    const header_rlp = try blk.encodeHeader(ar, &h);
    std.debug.assert(header_rlp.len == headerLen(&h));
    h.hash = P.keccak(header_rlp);

    const body_len = header_rlp.len + rlp.headerLen(txs_len) + txs_len + 1 + rlp.headerLen(ws_len) + ws_len;
    const rlp_len = rlp.headerLen(body_len) + body_len;
    if (size_limit) |lim| std.debug.assert(rlp_len <= lim);
    return .{
        .block = .{ .header = h, .txs = txs.items, .withdrawals = ws, .withdrawals_raw = ws_raw },
        .rlp_len = rlp_len,
        .requests = requests.items,
        .block_value = value,
        .skipped = skipped,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const pool_mod = @import("pool.zig");

test "calcGasLimit follows geth" {
    // Toward a higher target: +parent/1024 − 1, capped at the target.
    try testing.expectEqual(@as(u64, 30_000_000 + 29_295), calcGasLimit(30_000_000, 60_000_000));
    try testing.expectEqual(@as(u64, 60_000_000), calcGasLimit(59_990_000, 60_000_000));
    // Toward a lower target.
    try testing.expectEqual(@as(u64, 120_000_000 - 117_186), calcGasLimit(120_000_000, 60_000_000));
    try testing.expectEqual(@as(u64, 60_000_000), calcGasLimit(60_010_000, 60_000_000));
    try testing.expectEqual(@as(u64, 60_000_000), calcGasLimit(60_000_000, 60_000_000));
    // Floor at 5000; tiny parents cannot move.
    try testing.expectEqual(@as(u64, 5000), calcGasLimit(5000, 0));
    try testing.expectEqual(@as(u64, 1000), calcGasLimit(1000, 60_000_000));
    // Every step is accepted by header validation.
    var gl: u64 = 30_000_000;
    while (gl != 60_000_000) {
        const next = calcGasLimit(gl, 60_000_000);
        try testing.expect(next > gl and next - gl < gl / 1024);
        gl = next;
    }
}

/// Test helper: a genesis state with the system contracts (see `testChain`).
pub const Chain = struct {
    st: State,
    genesis: blk.Header,
    cfg: blk.Config,
};

/// A genesis with funded keys and the four system contracts' code (from
/// EEST pre-states: 4788, 2935, 7002, 7251).
pub fn testChain(c: *Chain, ar: Allocator, funded: []const Address) !void {
    const codes = [_]struct { a: Address, hex: []const u8 }{
        .{ .a = blk.beacon_roots_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe14604d57602036146024575f5ffd5b5f35801560495762001fff810690815414603c575f5ffd5b62001fff01545f5260205ff35b5f5ffd5b62001fff42064281555f359062001fff015500" },
        .{ .a = blk.history_storage_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500" },
        .{ .a = blk.withdrawal_request_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe1460cb5760115f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff146101f457600182026001905f5b5f82111560685781019083028483029004916001019190604d565b909390049250505036603814608857366101f457346101f4575f5260205ff35b34106101f457600154600101600155600354806003026004013381556001015f35815560010160203590553360601b5f5260385f601437604c5fa0600101600355005b6003546002548082038060101160df575060105b5f5b8181146101835782810160030260040181604c02815460601b8152601401816001015481526020019060020154807fffffffffffffffffffffffffffffffff00000000000000000000000000000000168252906010019060401c908160381c81600701538160301c81600601538160281c81600501538160201c81600401538160181c81600301538160101c81600201538160081c81600101535360010160e1565b910180921461019557906002556101a0565b90505f6002555f6003555b5f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff14156101cd57505f5b6001546002828201116101e25750505f6101e8565b01600290035b5f555f600155604c025ff35b5f5ffd" },
        .{ .a = blk.consolidation_request_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe1460d35760115f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff1461019a57600182026001905f5b5f82111560685781019083028483029004916001019190604d565b9093900492505050366060146088573661019a573461019a575f5260205ff35b341061019a57600154600101600155600354806004026004013381556001015f358155600101602035815560010160403590553360601b5f5260605f60143760745fa0600101600355005b6003546002548082038060021160e7575060025b5f5b8181146101295782810160040260040181607402815460601b815260140181600101548152602001816002015481526020019060030154905260010160e9565b910180921461013b5790600255610146565b90505f6002555f6003555b5f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff141561017357505f5b6001546001828201116101885750505f61018e565b01600190035b5f555f6001556074025ff35b5f5ffd" },
    };
    c.st = State.init(testing.allocator);
    for (codes) |k| {
        const code = try ar.alloc(u8, k.hex.len / 2);
        _ = try std.fmt.hexToBytes(code, k.hex);
        const a = try c.st.getOrCreate(k.a);
        a.code = code;
        a.code_hash = P.keccak(code);
        a.nonce = 1;
    }
    for (funded) |f| (try c.st.getOrCreate(f)).balance = 1 << 80;
    c.st.endTx();
    var g = std.mem.zeroes(blk.Header);
    g.ommers_hash = blk.empty_ommers_hash;
    g.state_root = try c.st.stateRoot(testing.allocator);
    g.transactions_root = trie.empty_root;
    g.receipts_root = trie.empty_root;
    g.withdrawals_root = trie.empty_root;
    g.gas_limit = 30_000_000;
    g.base_fee = 1_000_000_000;
    g.timestamp = 1000;
    g.extra_data = "";
    var empty_req = std.crypto.hash.sha2.Sha256.init(.{});
    g.requests_hash = empty_req.finalResult();
    g.hash = P.keccak(try blk.encodeHeader(ar, &g));
    c.genesis = g;
    c.cfg = .{ .fork = .osaka, .chain_id = 1, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } };
    try c.st.enableTracking();
}

test "builder: block is valid under blk.execute, skips bad txs, returns the state" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk_a: [32]u8 = @splat(0x11);
    const sk_b: [32]u8 = @splat(0x22);
    const a = try pool_mod.testAddress(&sk_a);
    const b = try pool_mod.testAddress(&sk_b);
    var c: Chain = undefined;
    try testChain(&c, ar, &.{ a, b });
    defer c.st.deinit();
    const to: Address = @splat(0x77);
    var pool = pool_mod.Pool.init(gpa, .{});
    defer pool.deinit();
    const gwei: u256 = 1_000_000_000;
    // a: nonces 0, 1 (tip 2 gwei); b: nonce 0 (tip 3 gwei), nonce 1 whose value needs b's whole
    // balance: each passes the pool's per-tx check, but after b0 b cannot pay b1 → skipped.
    _ = try pool.add(&c.st, &c.cfg, &c.genesis, try pool_mod.signDynamicFee(ar, &sk_a, 1, 0, 2 * gwei, 10 * gwei, 21000, to, 5, ""));
    _ = try pool.add(&c.st, &c.cfg, &c.genesis, try pool_mod.signDynamicFee(ar, &sk_a, 1, 1, 2 * gwei, 10 * gwei, 30000, to, 5, ""));
    _ = try pool.add(&c.st, &c.cfg, &c.genesis, try pool_mod.signDynamicFee(ar, &sk_b, 1, 0, 3 * gwei, 10 * gwei, 21000, to, 7, ""));
    _ = try pool.add(&c.st, &c.cfg, &c.genesis, try pool_mod.signDynamicFee(ar, &sk_b, 1, 1, 3 * gwei, 10 * gwei, 21000, to, (1 << 80) - 21000 * 10 * gwei, ""));
    const pre_root = try c.st.commitRoot();

    const attrs: Attributes = .{
        .timestamp = 1012,
        .prev_randao = @splat(0xaa),
        .fee_recipient = @splat(0xfe),
        .withdrawals = &.{.{ .index = 0, .validator_index = 1, .address = @splat(0x55), .amount_gwei = 32 }},
        .parent_beacon_block_root = @splat(0xbb),
    };
    var it = try pool.iterator(ar, &c.st, blk.baseFee(&c.genesis));
    const built = try build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{}, &.{c.genesis.hash}, 0, &it);
    try testing.expectEqualSlices(u8, &pre_root, &(try c.st.commitRoot())); // state back at the parent
    const h = &built.block.header;
    try testing.expectEqual(@as(usize, 3), built.block.txs.len);
    try testing.expectEqual(@as(usize, 1), built.skipped);
    try testing.expectEqualSlices(u8, &b, &built.block.txs[0].tx.sender); // highest tip first
    try testing.expectEqual(@as(u64, 21000 * 3), h.gas_used);
    try testing.expectEqual(@as(u256, 21000 * (3 + 2 + 2) * gwei), built.block_value);
    try testing.expectEqual(calcGasLimit(30_000_000, default_gas_limit), h.gas_limit);
    try testing.expectEqualSlices(u8, "zest", h.extra_data);
    try testing.expectEqual(@as(usize, 0), built.requests.len);

    // The block must pass the import path unchanged.
    try blk.validateHeader(&c.cfg, h, &c.genesis);
    try blk.execute(gpa, ar, &c.cfg, &c.st, &built.block, &.{c.genesis.hash}, 0, built.rlp_len);
    try c.st.rollbackBlock();

    // Mutations an importer must catch: base fee, skipped system call (beacon root).
    var bad = built.block;
    bad.header.base_fee += 1;
    try testing.expectError(error.InvalidBaseFee, blk.validateHeader(&c.cfg, &bad.header, &c.genesis));
    bad = built.block;
    bad.header.parent_beacon_block_root[0] ^= 1; // the 4788 call would store another root
    try testing.expectError(error.InvalidStateRoot, blk.execute(gpa, ar, &c.cfg, &c.st, &bad, &.{c.genesis.hash}, 0, built.rlp_len));
    try c.st.rollbackBlock();
    try testing.expectEqualSlices(u8, &pre_root, &(try c.st.commitRoot()));
}

test "builder: gas limit and empty source" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var c: Chain = undefined;
    try testChain(&c, ar, &.{});
    defer c.st.deinit();
    const Empty = struct {
        fn peek(_: *@This()) ?*const txdec.Decoded {
            return null;
        }
        fn shift(_: *@This()) void {}
        fn pop(_: *@This()) void {}
    };
    var src: Empty = .{};
    const attrs: Attributes = .{ .timestamp = 1001, .prev_randao = @splat(0), .fee_recipient = @splat(0), .withdrawals = &.{}, .parent_beacon_block_root = @splat(0) };
    const built = try build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{ .gas_limit_target = 30_000_000, .extra_data = "" }, &.{c.genesis.hash}, 0, &src);
    try testing.expectEqual(@as(u64, 30_000_000), built.block.header.gas_limit);
    try testing.expectEqual(@as(u64, 0), built.block.header.gas_used);
    try blk.execute(gpa, ar, &c.cfg, &c.st, &built.block, &.{c.genesis.hash}, 0, built.rlp_len);
    try c.st.rollbackBlock();
    try testing.expectError(error.ExtraDataTooLong, build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{ .extra_data = "0123456789abcdef0123456789abcdef!" }, &.{c.genesis.hash}, 0, &src));
    var late = attrs;
    late.timestamp = 1000;
    try testing.expectError(error.InvalidAttributes, build(gpa, ar, &c.cfg, &c.st, &c.genesis, &late, .{}, &.{c.genesis.hash}, 0, &src));
}
