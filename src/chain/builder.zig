//! Block building (payload production) for `engine_forkchoiceUpdatedV2` / `V3` with
//! payloadAttributes (Shanghai, Cancun, Prague, Osaka, incl. BPO forks: the header layout,
//! the EIP-4788 / EIP-2935 calls and the EIP-7685 requests follow the fork at `timestamp`).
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
//!
//! Blobs: a blob tx is included only while its blobs fit the fork's per-block
//! max (`cfg.blobs.max`, from the blob schedule incl. BPO forks) and, when the
//! source has sidecars (`source.sidecar()`, `pool.Iterator`), only if its
//! sidecar version is the fork's (0 = blob proofs before Osaka, 1 = cell proofs
//! from Osaka; otherwise skipped like an unfitting tx). `Built.blobs` is the
//! `blobsBundle`: commitments, proofs and blobs of the included blob txs in
//! block order, copied into `ar` (V1 for getPayloadV4: one proof per blob; V2
//! for getPayloadV5: 128 cell proofs per blob, blob-major). A blob tx admitted
//! without a sidecar (pool test switch only) is counted in `blobs.missing`.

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
const kzg = @import("../crypto/kzg.zig");
const blobtx = @import("blobtx.zig");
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

/// engine `blobsBundle` (data only; the JSON is the RPC layer's).
pub const BlobsBundle = struct {
    /// 1 = BlobsBundleV1 (Prague, getPayloadV4), 2 = BlobsBundleV2 (Osaka, getPayloadV5).
    version: u8,
    commitments: []const kzg.Bytes48 = &.{},
    /// V1: one per blob; V2: 128 cell proofs per blob (blob i: proofs[128·i ..][0..128]).
    proofs: []const kzg.Bytes48 = &.{},
    blobs: []const kzg.Blob = &.{},
    /// Blob txs included without a sidecar (pool test switch only; 0 on a node).
    missing: usize = 0,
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
    blobs: BlobsBundle,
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
    var payload = 586 + uintLen(h.difficulty) + uintLen(h.number) + uintLen(h.gas_limit) + uintLen(h.gas_used) +
        uintLen(h.timestamp) + rlp.bytesLen(h.extra_data) + uintLen(h.base_fee) + uintLen(h.blob_gas_used) + uintLen(h.excess_blob_gas);
    // Cancun (20 fields): no requests hash; Shanghai (17): no blob fields / beacon root either.
    if (h.no_requests_hash or h.no_blob_fields) payload -= 33;
    if (h.no_blob_fields) payload -= 33 + uintLen(h.blob_gas_used) + uintLen(h.excess_blob_gas);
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
    // Header layout and system calls per fork (Shanghai: 17 fields, no 4788; Cancun: 20, no
    // 2935 / requests; Prague+: 21).
    const cancun = cfg.fork.atLeast(.cancun);
    const prague = cfg.fork.atLeast(.prague);
    h.no_blob_fields = !cancun;
    h.no_requests_hash = !prague;
    if (!cancun) {
        h.excess_blob_gas = 0;
        h.parent_beacon_block_root = @splat(0);
    }
    const env = blk.blockEnv(cfg, &h, hashes, hashes_base);

    if (cancun) _ = try blk.systemCall(gpa, ar, st, env, blk.beacon_roots_address, &h.parent_beacon_block_root);
    if (prague) _ = try blk.systemCall(gpa, ar, st, env, blk.history_storage_address, &h.parent_hash);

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
    const has_sidecars = comptime @hasDecl(@typeInfo(@TypeOf(source)).pointer.child, "sidecar");
    const want_version: u8 = if (cfg.fork.atLeast(.osaka)) 1 else 0;
    var b_coms: std.ArrayList(kzg.Bytes48) = .empty;
    var b_proofs: std.ArrayList(kzg.Bytes48) = .empty;
    var b_blobs: std.ArrayList(kzg.Blob) = .empty;
    var b_missing: usize = 0;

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
        const sc: ?*const blobtx.Sidecar = if (has_sidecars and blob_gas != 0) source.sidecar() else null;
        if (sc) |x| {
            if (x.version != want_version or x.blobs.len != d.tx.blob_hashes.?.len) {
                skipped += 1; // wrong proof kind for this fork (converted on the next head)
                source.pop();
                continue;
            }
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
            if (prague and std.mem.eql(u8, &l.address, &blk.deposit_contract_address) and l.topics.len > 0 and
                std.mem.eql(u8, &l.topics[0], &blk.deposit_event_topic))
                try blk.depositData(&deposits, ar, l.data);
        }
        for (&h.logs_bloom, bloom) |*x, y| x.* |= y;
        const c = try cloneDecoded(ar, d);
        try txs.append(ar, c);
        try tx_encodings.append(ar, c.encoding);
        try receipts.append(ar, try blk.encodeReceipt(ar, d.tx_type, rc.status, gas_used, &bloom, logs.items));
        if (sc) |x| {
            try b_coms.appendSlice(ar, x.commitments);
            try b_proofs.appendSlice(ar, x.proofs);
            try b_blobs.appendSlice(ar, x.blobs);
        } else if (blob_gas != 0) b_missing += 1;
        source.shift();
    }

    for (ws) |w| try st.addBalance(w.address, @as(u256, w.amount_gwei) * 1_000_000_000);
    st.endTx();

    var wr_out: []const u8 = "";
    var cr_out: []const u8 = "";
    if (prague) {
        const wr = try blk.systemCall(gpa, ar, st, env, blk.withdrawal_request_address, "") orelse return error.SystemContractEmpty;
        if (!wr.ok) return error.SystemContractCallFailed;
        const cr = try blk.systemCall(gpa, ar, st, env, blk.consolidation_request_address, "") orelse return error.SystemContractEmpty;
        if (!cr.ok) return error.SystemContractCallFailed;
        wr_out = wr.output;
        cr_out = cr.output;
    }

    var requests: std.ArrayList([]const u8) = .empty;
    var req_hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for ([_]struct { t: u8, d: []const u8 }{ .{ .t = 0, .d = deposits.items }, .{ .t = 1, .d = wr_out }, .{ .t = 2, .d = cr_out } }) |req| {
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
        .blobs = .{ .version = want_version + 1, .commitments = b_coms.items, .proofs = b_proofs.items, .blobs = b_blobs.items, .missing = b_missing },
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

/// Runtime code of the four system contracts (EIP-4788, 2935, 7002, 7251; from EEST
/// pre-states): test chains and tools that need a buildable Prague genesis.
pub const system_contract_code = [_]struct { a: Address, hex: []const u8 }{
    .{ .a = blk.beacon_roots_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe14604d57602036146024575f5ffd5b5f35801560495762001fff810690815414603c575f5ffd5b62001fff01545f5260205ff35b5f5ffd5b62001fff42064281555f359062001fff015500" },
    .{ .a = blk.history_storage_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe14604657602036036042575f35600143038111604257611fff81430311604257611fff9006545f5260205ff35b5f5ffd5b5f35611fff60014303065500" },
    .{ .a = blk.withdrawal_request_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe1460cb5760115f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff146101f457600182026001905f5b5f82111560685781019083028483029004916001019190604d565b909390049250505036603814608857366101f457346101f4575f5260205ff35b34106101f457600154600101600155600354806003026004013381556001015f35815560010160203590553360601b5f5260385f601437604c5fa0600101600355005b6003546002548082038060101160df575060105b5f5b8181146101835782810160030260040181604c02815460601b8152601401816001015481526020019060020154807fffffffffffffffffffffffffffffffff00000000000000000000000000000000168252906010019060401c908160381c81600701538160301c81600601538160281c81600501538160201c81600401538160181c81600301538160101c81600201538160081c81600101535360010160e1565b910180921461019557906002556101a0565b90505f6002555f6003555b5f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff14156101cd57505f5b6001546002828201116101e25750505f6101e8565b01600290035b5f555f600155604c025ff35b5f5ffd" },
    .{ .a = blk.consolidation_request_address, .hex = "3373fffffffffffffffffffffffffffffffffffffffe1460d35760115f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff1461019a57600182026001905f5b5f82111560685781019083028483029004916001019190604d565b9093900492505050366060146088573661019a573461019a575f5260205ff35b341061019a57600154600101600155600354806004026004013381556001015f358155600101602035815560010160403590553360601b5f5260605f60143760745fa0600101600355005b6003546002548082038060021160e7575060025b5f5b8181146101295782810160040260040181607402815460601b815260140181600101548152602001816002015481526020019060030154905260010160e9565b910180921461013b5790600255610146565b90505f6002555f6003555b5f54807fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff141561017357505f5b6001546001828201116101885750505f61018e565b01600190035b5f555f6001556074025ff35b5f5ffd" },
};

/// Test helper: a genesis state with the system contracts (see `testChain`).
pub const Chain = struct {
    st: State,
    genesis: blk.Header,
    cfg: blk.Config,
};

/// A genesis with funded keys and the four system contracts' code (from
/// EEST pre-states: 4788, 2935, 7002, 7251).
pub fn testChain(c: *Chain, ar: Allocator, funded: []const Address) !void {
    const codes = system_contract_code;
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

test "builder: Shanghai and Cancun blocks (older header layouts, no 2935 call / requests) pass blk.execute" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk_a: [32]u8 = @splat(0x11);
    const a = try pool_mod.testAddress(&sk_a);
    for ([_]interp.Fork{ .shanghai, .cancun }) |fork| {
        var c: Chain = undefined;
        try testChain(&c, ar, &.{a});
        defer c.st.deinit();
        c.cfg.fork = fork;
        c.cfg.blobs = if (fork == .cancun) .{ .target = 3, .max = 6, .update_fraction = 3_338_477 } else .{ .target = 0, .max = 0, .update_fraction = 0 };
        var pool = pool_mod.Pool.init(gpa, .{});
        defer pool.deinit();
        const gwei: u256 = 1_000_000_000;
        _ = try pool.add(&c.st, &c.cfg, &c.genesis, try pool_mod.signDynamicFee(ar, &sk_a, 1, 0, 2 * gwei, 10 * gwei, 21000, @splat(0x77), 5, ""));
        const pre_root = try c.st.commitRoot();
        const attrs: Attributes = .{ .timestamp = 1012, .prev_randao = @splat(0xaa), .fee_recipient = @splat(0xfe), .withdrawals = &.{.{ .index = 0, .validator_index = 1, .address = @splat(0x55), .amount_gwei = 32 }}, .parent_beacon_block_root = @splat(0xbb) };
        var it = try pool.iterator(ar, &c.st, blk.baseFee(&c.genesis));
        const built = try build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{}, &.{c.genesis.hash}, 0, &it);
        try testing.expectEqualSlices(u8, &pre_root, &(try c.st.commitRoot()));
        const h = &built.block.header;
        try testing.expectEqual(@as(usize, 1), built.block.txs.len);
        try testing.expectEqual(@as(usize, 0), built.requests.len);
        try testing.expect(h.no_requests_hash);
        try testing.expectEqual(fork == .shanghai, h.no_blob_fields);
        // 17 (Shanghai) / 20 (Cancun) header fields; the hash is over that encoding.
        const enc = try blk.encodeHeader(ar, h);
        try testing.expectEqual(@as(usize, if (fork == .shanghai) 17 else 20), try (try (try rlp.decode(enc)).list()).count());
        try testing.expectEqualSlices(u8, &P.keccak(enc), &h.hash);
        try blk.validateHeader(&c.cfg, h, &c.genesis);
        try blk.execute(gpa, ar, &c.cfg, &c.st, &built.block, &.{c.genesis.hash}, 0, built.rlp_len);
        // No EIP-2935 write before Prague (the parent hash slot stays empty).
        try testing.expect(!c.st.hasStorage(blk.history_storage_address));
        try c.st.rollbackBlock();
        if (fork == .cancun) {
            // Cancun ran the 4788 call: another beacon root gives another state root.
            var bad = built.block;
            bad.header.parent_beacon_block_root[0] ^= 1;
            try testing.expectError(error.InvalidStateRoot, blk.execute(gpa, ar, &c.cfg, &c.st, &bad, &.{c.genesis.hash}, 0, built.rlp_len));
            try c.st.rollbackBlock();
        }
    }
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

/// The engine payload of a built block (as getPayload returns it → newPayloadV4).
pub fn toNewPayload(ar: Allocator, built: *const Built, versioned_hashes: []const Hash) Allocator.Error!@import("payload.zig").NewPayload {
    const h = &built.block.header;
    const txs = try ar.alloc([]const u8, built.block.txs.len);
    for (txs, built.block.txs) |*t, *d| t.* = d.encoding;
    return .{
        .version = 4,
        .payload = .{
            .parent_hash = h.parent_hash,
            .fee_recipient = h.coinbase,
            .state_root = h.state_root,
            .receipts_root = h.receipts_root,
            .logs_bloom = h.logs_bloom,
            .prev_randao = h.prev_randao,
            .block_number = h.number,
            .gas_limit = h.gas_limit,
            .gas_used = h.gas_used,
            .timestamp = h.timestamp,
            .extra_data = h.extra_data,
            .base_fee = h.base_fee,
            .block_hash = h.hash,
            .transactions = txs,
            .withdrawals = built.block.withdrawals,
            .blob_gas_used = h.blob_gas_used,
            .excess_blob_gas = h.excess_blob_gas,
        },
        .versioned_hashes = versioned_hashes,
        .parent_beacon_block_root = h.parent_beacon_block_root,
        .execution_requests = built.requests,
    };
}

test "builder: blob txs with sidecars → blobsBundle V1 (Prague) / V2 (Osaka), blob limit, newPayload VALID" {
    const gpa = testing.allocator;
    const payload = @import("payload.zig");
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var sks: [4][32]u8 = undefined;
    var addrs: [4]Address = undefined;
    for (&sks, &addrs, 0..) |*k, *a, i| {
        k.* = @splat(@intCast(0x61 + i));
        a.* = try pool_mod.testAddress(k);
    }
    const gwei: u256 = 1_000_000_000;
    for ([_]bool{ false, true }) |osaka| {
        var c: Chain = undefined;
        try testChain(&c, ar, &addrs);
        defer c.st.deinit();
        if (!osaka) c.cfg.fork = .prague;
        c.cfg.blobs.max = 4; // per block
        const version: u8 = if (osaka) 1 else 0;
        var pool = pool_mod.Pool.init(gpa, .{});
        defer pool.deinit();
        // a: 2 blobs (tip 5) then 1 blob (tip 5); b: 3 blobs (tip 4: does not fit after a's 2+1);
        // c: 1 blob (tip 1); d: a plain tx.
        const txs = [_]struct { k: usize, nonce: u64, blobs: usize, tip: u256 }{
            .{ .k = 0, .nonce = 0, .blobs = 2, .tip = 5 },
            .{ .k = 0, .nonce = 1, .blobs = 1, .tip = 5 },
            .{ .k = 1, .nonce = 0, .blobs = 3, .tip = 4 },
            .{ .k = 2, .nonce = 0, .blobs = 1, .tip = 1 },
        };
        for (txs, 0..) |t, i| {
            const n = try blobtx.makeNetworkTx(ar, &sks[t.k], 1, t.nonce, t.tip * gwei, 100 * gwei, 1000, t.blobs, 100 + i, version);
            _ = try pool.add(&c.st, &c.cfg, &c.genesis, n.raw);
        }
        _ = try pool.add(&c.st, &c.cfg, &c.genesis, try pool_mod.signDynamicFee(ar, &sks[3], 1, 0, 3 * gwei, 100 * gwei, 21000, @as(Address, @splat(0x77)), 1, ""));
        try testing.expectEqual(@as(usize, 4), pool.blobs.count);

        const attrs: Attributes = .{ .timestamp = 1012, .prev_randao = @splat(1), .fee_recipient = @splat(0xfe), .withdrawals = &.{}, .parent_beacon_block_root = @splat(2) };
        var it = try pool.iterator(ar, &c.st, blk.baseFee(&c.genesis));
        const built = try build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{}, &.{c.genesis.hash}, 0, &it);
        const b = &built.blobs;
        // Included in tip order: a0 (2), a1 (1), d (plain), then b (3) does not fit, c (1) does.
        try testing.expectEqual(@as(usize, 4), built.block.txs.len);
        try testing.expectEqual(@as(usize, 1), built.skipped);
        try testing.expectEqual(@as(u64, 4 * evm_tx.blob_gas_per_blob), built.block.header.blob_gas_used);
        try testing.expectEqual(@as(u8, if (osaka) 2 else 1), b.version);
        try testing.expectEqual(@as(usize, 4), b.blobs.len);
        try testing.expectEqual(@as(usize, 4), b.commitments.len);
        try testing.expectEqual(@as(usize, if (osaka) 4 * 128 else 4), b.proofs.len);
        try testing.expectEqual(@as(usize, 0), b.missing);
        // The bundle verifies, and its commitments give the block's versioned hashes in order.
        const sc: blobtx.Sidecar = .{ .version = version, .blobs = b.blobs, .commitments = b.commitments, .proofs = b.proofs };
        var vhs: std.ArrayList(Hash) = .empty;
        for (built.block.txs) |*d| if (d.tx.blob_hashes) |hs| try vhs.appendSlice(ar, hs);
        try blobtx.verify(gpa, &sc, vhs.items);

        // newPayloadV4 on a fresh copy of the parent state: VALID with the bundle's hashes.
        const want = try ar.alloc(Hash, b.commitments.len);
        for (want, b.commitments) |*h, *cm| h.* = blobtx.versionedHash(cm);
        const np = try toNewPayload(ar, &built, want);
        const r = try payload.newPayload(gpa, ar, &c.cfg, &c.st, &c.genesis, &np, &.{c.genesis.hash}, 0);
        try testing.expectEqual(payload.Status.valid, r.status);
        try c.st.rollbackBlock();
        // Mutation: a versioned hash the block does not carry → INVALID.
        var bad = try ar.dupe(Hash, want);
        bad[3][31] ^= 1;
        const np_bad = try toNewPayload(ar, &built, bad);
        const r2 = try payload.newPayload(gpa, ar, &c.cfg, &c.st, &c.genesis, &np_bad, &.{c.genesis.hash}, 0);
        try testing.expectEqual(payload.Status.invalid, r2.status);

        // Inclusion: the pool drops the included blob txs (into the limbo), b's stays.
        var blk_copy = built.block;
        pool.removeIncluded(&blk_copy);
        try testing.expectEqual(@as(usize, 1), pool.blobs.count);
        try testing.expectEqual(@as(usize, 3), pool.blobs.limbo.items.len);
    }
}

test "builder: a sidecar of the wrong version for the fork is skipped" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk: [32]u8 = @splat(0x71);
    const a = try pool_mod.testAddress(&sk);
    var c: Chain = undefined;
    try testChain(&c, ar, &.{a});
    defer c.st.deinit();
    c.cfg.fork = .prague;
    var pool = pool_mod.Pool.init(gpa, .{});
    defer pool.deinit();
    const n = try blobtx.makeNetworkTx(ar, &sk, 1, 0, 1_000_000_000, 100_000_000_000, 1000, 1, 5, 0);
    _ = try pool.add(&c.st, &c.cfg, &c.genesis, n.raw);
    // The block is Osaka (fork at the payload timestamp) but the pooled sidecar is version 0.
    c.cfg.fork = .osaka;
    const attrs: Attributes = .{ .timestamp = 1012, .prev_randao = @splat(1), .fee_recipient = @splat(0xfe), .withdrawals = &.{}, .parent_beacon_block_root = @splat(2) };
    var it = try pool.iterator(ar, &c.st, blk.baseFee(&c.genesis));
    const built = try build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{}, &.{c.genesis.hash}, 0, &it);
    try testing.expectEqual(@as(usize, 0), built.block.txs.len);
    try testing.expectEqual(@as(usize, 1), built.skipped);
    try testing.expectEqual(@as(u8, 2), built.blobs.version);
    // After the head reaches Osaka the pool converts it and the next build includes it.
    try pool.onNewHead(&c.st, &c.cfg, &c.genesis);
    var it2 = try pool.iterator(ar, &c.st, blk.baseFee(&c.genesis));
    const built2 = try build(gpa, ar, &c.cfg, &c.st, &c.genesis, &attrs, .{}, &.{c.genesis.hash}, 0, &it2);
    try testing.expectEqual(@as(usize, 1), built2.block.txs.len);
    try testing.expectEqual(@as(usize, 128), built2.blobs.proofs.len);
}
