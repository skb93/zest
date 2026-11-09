//! Blocks (Shanghai/Cancun/Prague/Osaka): header and body decoding, header validation
//! and block execution (system calls, transactions, receipts, withdrawals,
//! EIP-7685 requests from Prague) with every header commitment checked.
//!
//! Cancun differs from Prague here by: a 20-field header (no `requests_hash`,
//! EIP-7685), no EIP-2935 history system call, no EIP-6110 deposit requests
//! and no EIP-7002/7251 system calls. The rest of the Cancun/Prague
//! differences are fork gates in `src/evm` (EIP-7702, 7623, 2537) and the
//! blob schedule (EIP-7691) in `Config.blobs`.
//!
//! Shanghai differs from Cancun here by: a 17-field header (no
//! `blob_gas_used`, `excess_blob_gas`, `parent_beacon_block_root`; EIP-4844 /
//! EIP-4788), no excess-blob-gas rule and no EIP-4788 beacon-root system call.
//! Blob transactions are rejected by `evm/transaction.zig` (type not supported).

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const state_mod = @import("../evm/state.zig");
const interp = @import("../evm/interpreter.zig");
const evm_tx = @import("../evm/transaction.zig");
const txdec = @import("tx.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;
const Fork = interp.Fork;

pub const Bloom = [256]u8;

pub const empty_ommers_hash: Hash = P.hexBytes(32, "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

pub const system_address: Address = P.hexBytes(20, "fffffffffffffffffffffffffffffffffffffffe");
pub const beacon_roots_address: Address = P.hexBytes(20, "000f3df6d732807ef1319fb7b8bb8522d0beac02");
pub const history_storage_address: Address = P.hexBytes(20, "0000f90827f1c53a10cb7a02335b175320002935");
pub const withdrawal_request_address: Address = P.hexBytes(20, "00000961ef480eb55e80d19ad83579a64c007002");
pub const consolidation_request_address: Address = P.hexBytes(20, "0000bbddc7ce488642fb579f8b00f3a590007251");
pub const deposit_contract_address: Address = P.hexBytes(20, "00000000219ab540356cbb839cbe05303d7705fa");
pub const deposit_event_topic: Hash = P.hexBytes(32, "649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5");
const system_call_gas: u64 = 30_000_000;

/// EIP-7918 (Osaka) blob reserve price.
const blob_base_cost: u256 = 1 << 13;
/// EIP-7934 (Osaka) maximum RLP-encoded block size.
pub const max_block_size: usize = 10 * 1024 * 1024 - 2 * 1024 * 1024;

pub const Header = struct {
    parent_hash: Hash,
    ommers_hash: Hash,
    coinbase: Address,
    state_root: Hash,
    transactions_root: Hash,
    receipts_root: Hash,
    logs_bloom: Bloom,
    difficulty: u256,
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: []const u8,
    prev_randao: Hash,
    nonce: [8]u8,
    base_fee: u256,
    withdrawals_root: Hash,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    parent_beacon_block_root: Hash,
    requests_hash: Hash,
    /// keccak256(rlp(header))
    hash: Hash,
    /// Cancun header (20 fields): there is no `requests_hash` (left zero, not
    /// encoded). False (= 21 fields, Prague+) is the zero value on purpose.
    no_requests_hash: bool = false,
    /// Shanghai header (17 fields): no `blob_gas_used`, `excess_blob_gas`,
    /// `parent_beacon_block_root` (left zero, not encoded) and no
    /// `requests_hash`; `no_requests_hash` must then be true as well.
    no_blob_fields: bool = false,
};

pub const Withdrawal = struct { index: u64, validator_index: u64, address: Address, amount_gwei: u64 };

pub const Block = struct {
    header: Header,
    txs: []const txdec.Decoded,
    withdrawals: []const Withdrawal,
    withdrawals_raw: []const []const u8,
};

pub const DecodeError = txdec.Error || error{ InvalidHeader, InvalidBody };

fn fixed(comptime n: usize, item: rlp.Item) DecodeError![n]u8 {
    const b = try item.bytes();
    if (b.len != n) return error.InvalidHeader;
    return b[0..n].*;
}

fn nextItem(it: *rlp.Iterator) DecodeError!rlp.Item {
    return (try it.next()) orelse error.InvalidHeader;
}

pub fn decodeHeader(item: rlp.Item) DecodeError!Header {
    var it = try item.list();
    const n = try it.count();
    if (n != 17 and n != 20 and n != 21) return error.InvalidHeader;
    var h: Header = undefined;
    h.no_blob_fields = n == 17;
    h.no_requests_hash = n <= 20;
    h.parent_hash = try fixed(32, try nextItem(&it));
    h.ommers_hash = try fixed(32, try nextItem(&it));
    h.coinbase = try fixed(20, try nextItem(&it));
    h.state_root = try fixed(32, try nextItem(&it));
    h.transactions_root = try fixed(32, try nextItem(&it));
    h.receipts_root = try fixed(32, try nextItem(&it));
    h.logs_bloom = try fixed(256, try nextItem(&it));
    h.difficulty = try (try nextItem(&it)).uint(u256);
    h.number = try (try nextItem(&it)).uint(u64);
    h.gas_limit = try (try nextItem(&it)).uint(u64);
    h.gas_used = try (try nextItem(&it)).uint(u64);
    h.timestamp = try (try nextItem(&it)).uint(u64);
    h.extra_data = try (try nextItem(&it)).bytes();
    h.prev_randao = try fixed(32, try nextItem(&it));
    h.nonce = try fixed(8, try nextItem(&it));
    h.base_fee = try (try nextItem(&it)).uint(u256);
    h.withdrawals_root = try fixed(32, try nextItem(&it));
    if (n == 17) {
        h.blob_gas_used = 0;
        h.excess_blob_gas = 0;
        h.parent_beacon_block_root = @splat(0);
    } else {
        h.blob_gas_used = try (try nextItem(&it)).uint(u64);
        h.excess_blob_gas = try (try nextItem(&it)).uint(u64);
        h.parent_beacon_block_root = try fixed(32, try nextItem(&it));
    }
    h.requests_hash = if (n == 21) try fixed(32, try nextItem(&it)) else @splat(0);
    h.hash = P.keccak(item.raw);
    return h;
}

/// RLP-encode a header (21 fields; 20 for a Cancun header, 17 for Shanghai: inverse of `decodeHeader`).
/// `keccak` of the result is the block hash. `h.hash` is not read.
pub fn encodeHeader(ar: Allocator, h: *const Header) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&out, ar);
    try rlp.appendBytes(&out, ar, &h.parent_hash);
    try rlp.appendBytes(&out, ar, &h.ommers_hash);
    try rlp.appendBytes(&out, ar, &h.coinbase);
    try rlp.appendBytes(&out, ar, &h.state_root);
    try rlp.appendBytes(&out, ar, &h.transactions_root);
    try rlp.appendBytes(&out, ar, &h.receipts_root);
    try rlp.appendBytes(&out, ar, &h.logs_bloom);
    try rlp.appendUint(&out, ar, h.difficulty);
    try rlp.appendUint(&out, ar, h.number);
    try rlp.appendUint(&out, ar, h.gas_limit);
    try rlp.appendUint(&out, ar, h.gas_used);
    try rlp.appendUint(&out, ar, h.timestamp);
    try rlp.appendBytes(&out, ar, h.extra_data);
    try rlp.appendBytes(&out, ar, &h.prev_randao);
    try rlp.appendBytes(&out, ar, &h.nonce);
    try rlp.appendUint(&out, ar, h.base_fee);
    try rlp.appendBytes(&out, ar, &h.withdrawals_root);
    if (!h.no_blob_fields) {
        try rlp.appendUint(&out, ar, h.blob_gas_used);
        try rlp.appendUint(&out, ar, h.excess_blob_gas);
        try rlp.appendBytes(&out, ar, &h.parent_beacon_block_root);
        if (!h.no_requests_hash) try rlp.appendBytes(&out, ar, &h.requests_hash);
    }
    rlp.endList(&out, m);
    return out.items;
}

/// Decode a full block. All transaction signatures are recovered here.
pub fn decodeBlock(ar: Allocator, raw: []const u8, chain_id: u256) DecodeError!Block {
    const top = try rlp.validate(raw);
    var it = try top.list();
    if (try it.count() != 4) return error.InvalidBody;
    const header = try decodeHeader(try nextItem(&it));

    // Grown per decoded tx, not sized from the item count: a block of n empty lists made this
    // allocate n·@sizeOf(Decoded) (~400 bytes per input byte) before the first tx failed.
    var txs_it = try (try nextItem(&it)).list();
    var txs_list: std.ArrayList(txdec.Decoded) = .empty;
    while (try txs_it.next()) |t| try txs_list.append(ar, try txdec.decode(ar, t, chain_id));
    const txs = txs_list.items;

    var ommers = try (try nextItem(&it)).list();
    if (try ommers.count() != 0) return error.InvalidBody;

    var w_it = try (try nextItem(&it)).list();
    var ws: std.ArrayList(Withdrawal) = .empty;
    var ws_raw: std.ArrayList([]const u8) = .empty;
    while (try w_it.next()) |wi| {
        var f = try wi.list();
        if (try f.count() != 4) return error.InvalidBody;
        try ws.append(ar, .{
            .index = try (try nextItem(&f)).uint(u64),
            .validator_index = try (try nextItem(&f)).uint(u64),
            .address = try fixed(20, try nextItem(&f)),
            .amount_gwei = try (try nextItem(&f)).uint(u64),
        });
        try ws_raw.append(ar, wi.raw);
    }
    return .{ .header = header, .txs = txs, .withdrawals = ws.items, .withdrawals_raw = ws_raw.items };
}

// ---------------------------------------------------------------------------
// Chain parameters and header rules
// ---------------------------------------------------------------------------

pub const BlobSchedule = struct { target: u64, max: u64, update_fraction: u64 };

pub const Config = struct {
    fork: Fork,
    chain_id: u256,
    blobs: BlobSchedule,
};

pub fn baseFee(parent: *const Header) u256 {
    const target = parent.gas_limit / 2;
    if (parent.gas_used == target) return parent.base_fee;
    if (parent.gas_used > target) {
        const delta = parent.base_fee * (parent.gas_used - target) / target / 8;
        return parent.base_fee + @max(delta, 1);
    }
    const delta = parent.base_fee * (target - parent.gas_used) / target / 8;
    return parent.base_fee - delta;
}

pub fn excessBlobGas(cfg: *const Config, parent: *const Header) u64 {
    const target_gas = cfg.blobs.target * evm_tx.blob_gas_per_blob;
    const parent_total = parent.excess_blob_gas + parent.blob_gas_used;
    if (parent_total < target_gas) return 0;
    if (cfg.fork.atLeast(.osaka)) {
        // EIP-7918: when the execution base fee dominates, blobs only drain the excess.
        const parent_blob_fee = evm_tx.blobBaseFee(parent.excess_blob_gas, cfg.blobs.update_fraction);
        if (blob_base_cost * parent.base_fee > @as(u256, evm_tx.blob_gas_per_blob) * parent_blob_fee) {
            return parent.excess_blob_gas + parent.blob_gas_used * (cfg.blobs.max - cfg.blobs.target) / cfg.blobs.max;
        }
    }
    return parent_total - target_gas;
}

pub const Invalid = error{
    InvalidParentHash,
    InvalidNumber,
    InvalidTimestamp,
    InvalidGasLimit,
    GasUsedAboveLimit,
    InvalidBaseFee,
    InvalidExcessBlobGas,
    InvalidExtraData,
    InvalidDifficulty,
    InvalidNonce,
    InvalidOmmersHash,
    BlockTooLarge,
    /// Header field set does not match the fork (blob fields + beacon root present iff
    /// Cancun+, requests_hash present iff Prague+).
    InvalidHeaderFields,
};

/// Largest header gas limit (go-ethereum `params.MaxGasLimit`).
pub const max_gas_limit: u64 = (1 << 63) - 1;

pub fn validateHeader(cfg: *const Config, h: *const Header, parent: *const Header) Invalid!void {
    if (!std.mem.eql(u8, &h.parent_hash, &parent.hash)) return error.InvalidParentHash;
    if (h.number != parent.number + 1) return error.InvalidNumber;
    if (h.timestamp <= parent.timestamp) return error.InvalidTimestamp;
    const delta = parent.gas_limit / 1024;
    // u128: `parent.gas_limit + delta` must not wrap for limits near 2^64.
    if (@as(u128, h.gas_limit) >= @as(u128, parent.gas_limit) + delta or h.gas_limit <= parent.gas_limit - delta or h.gas_limit < 5000)
        return error.InvalidGasLimit;
    // go-ethereum `params.MaxGasLimit` (reth: MAXIMUM_GAS_LIMIT_BLOCK): 2^63 - 1. Not in
    // execution-specs (unbounded Uint), but ethereum/tests GasLimitHigherThan2p63m1 expects it.
    if (h.gas_limit > max_gas_limit) return error.InvalidGasLimit;
    if (h.gas_used > h.gas_limit) return error.GasUsedAboveLimit;
    if (h.base_fee != baseFee(parent)) return error.InvalidBaseFee;
    if (!layoutOk(cfg.fork, h)) return error.InvalidHeaderFields;
    // EIP-4844 (Cancun); a Shanghai parent counts as excess = used = 0 (its decoded zeros).
    if (cfg.fork.atLeast(.cancun) and h.excess_blob_gas != excessBlobGas(cfg, parent)) return error.InvalidExcessBlobGas;
    if (h.extra_data.len > 32) return error.InvalidExtraData;
    if (h.difficulty != 0) return error.InvalidDifficulty;
    if (!std.mem.allEqual(u8, &h.nonce, 0)) return error.InvalidNonce;
    if (!std.mem.eql(u8, &h.ommers_hash, &empty_ommers_hash)) return error.InvalidOmmersHash;
}

/// The header carries exactly the fields of `fork`: 17 (Shanghai), 20 (Cancun), 21 (Prague+).
pub fn layoutOk(fork: Fork, h: *const Header) bool {
    return h.no_blob_fields != fork.atLeast(.cancun) and h.no_requests_hash != fork.atLeast(.prague) and
        (!h.no_blob_fields or h.no_requests_hash);
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

pub const ExecError = Invalid || interp.Internal || error{
    /// The state database failed (I/O, map full, corruption): not a block fault.
    StateStore,
    InvalidTransaction,
    GasAllowanceExceeded,
    BlobGasAboveLimit,
    InvalidBlobGasUsed,
    InvalidGasUsed,
    InvalidStateRoot,
    InvalidReceiptsRoot,
    InvalidLogsBloom,
    InvalidTransactionsRoot,
    InvalidWithdrawalsRoot,
    InvalidRequestsHash,
    InvalidDepositEventLayout,
    SystemContractEmpty,
    SystemContractCallFailed,
};

pub fn blockEnv(cfg: *const Config, h: *const Header, hashes: []const Hash, hashes_base: u64) interp.BlockEnv {
    return .{
        .fork = cfg.fork,
        .coinbase = h.coinbase,
        .number = h.number,
        .timestamp = h.timestamp,
        .gas_limit = h.gas_limit,
        .prevrandao = h.prev_randao,
        .base_fee = h.base_fee,
        // No blobs before Cancun (and no blob schedule: update_fraction 0).
        .blob_base_fee = if (cfg.fork.atLeast(.cancun)) evm_tx.blobBaseFee(h.excess_blob_gas, cfg.blobs.update_fraction) else 0,
        .chain_id = cfg.chain_id,
        .max_blobs_per_block = cfg.blobs.max,
        .block_hashes = hashes,
        .block_hashes_base = hashes_base,
    };
}

/// Run a system call from SYSTEM_ADDRESS. Returns null when the target has
/// no code; otherwise the call's status and a copy of its output.
pub fn systemCall(gpa: Allocator, ar: Allocator, st: *State, env: interp.BlockEnv, target: Address, input: []const u8) !?struct { ok: bool, output: []const u8 } {
    const code = st.code(target);
    if (code.len == 0) return null;
    var evm = interp.Evm.init(gpa, st, env, .{ .origin = system_address, .gas_price = 0 });
    defer evm.deinit();
    const r = try evm.call(.{
        .kind = .call,
        .caller = system_address,
        .target = target,
        .code = code,
        .value = 0,
        .input = input,
        .gas = system_call_gas,
        .depth = 0,
        .is_static = false,
    });
    const out = try ar.dupe(u8, r.output);
    st.endTx();
    return .{ .ok = r.status == .success, .output = out };
}

pub fn addToBloom(bloom: *Bloom, data: []const u8) void {
    const h = P.keccak(data);
    var i: usize = 0;
    while (i < 6) : (i += 2) {
        const bit: u16 = ((@as(u16, h[i]) << 8) | h[i + 1]) & 2047;
        bloom[255 - bit / 8] |= @as(u8, 1) << @intCast(bit % 8);
    }
}

pub fn encodeReceipt(ar: Allocator, tx_type: u8, ok: bool, cumulative_gas: u64, bloom: *const Bloom, logs: []const state_mod.Log) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    if (tx_type != 0) try out.append(ar, tx_type);
    const m = try rlp.beginList(&out, ar);
    try rlp.appendUint(&out, ar, @as(u8, @intFromBool(ok)));
    try rlp.appendUint(&out, ar, cumulative_gas);
    try rlp.appendBytes(&out, ar, bloom);
    const lm = try rlp.beginList(&out, ar);
    for (logs) |l| {
        const one = try rlp.beginList(&out, ar);
        try rlp.appendBytes(&out, ar, &l.address);
        const tm = try rlp.beginList(&out, ar);
        for (l.topics) |t| try rlp.appendBytes(&out, ar, &t);
        rlp.endList(&out, tm);
        try rlp.appendBytes(&out, ar, l.data);
        rlp.endList(&out, one);
    }
    rlp.endList(&out, lm);
    rlp.endList(&out, m);
    return out.items;
}

/// EIP-6110: extract the 192-byte deposit request from a DepositEvent log.
pub fn depositData(out: *std.ArrayList(u8), ar: Allocator, data: []const u8) !void {
    const offsets = [_]u64{ 160, 256, 320, 384, 512 };
    const sizes = [_]u64{ 48, 32, 8, 96, 8 };
    if (data.len != 576) return error.InvalidDepositEventLayout;
    for (offsets, sizes, 0..) |off, size, i| {
        const got_off = P.u256FromSlice(data[i * 32 ..][0..32]);
        if (got_off != off) return error.InvalidDepositEventLayout;
        const got_size = P.u256FromSlice(data[@intCast(off)..][0..32]);
        if (got_size != size) return error.InvalidDepositEventLayout;
        try out.appendSlice(ar, data[@intCast(off + 32)..][0..@intCast(size)]);
    }
}

/// Execute `block` on `st` (which the caller has cloned) and verify every
/// commitment in its header. `hashes` holds the canonical hashes of blocks
/// `hashes_base`..number-1 (BLOCKHASH needs at most the last 256).
///
/// Witness mode: if any state read could not be proven (`st.read_error`), the
/// result is `error.StateStore` whatever the block did with the placeholder
/// value: a verdict drawn from unproven state is no verdict.
/// Diagnostics (Engine API phase timing): when `execute` on this thread finished the
/// transactions and started the state root (`monoNs`), and the process's major page faults then.
pub threadlocal var exec_end_ns: u64 = 0;
pub threadlocal var exec_end_majflt: u64 = 0;
/// Called by `execute` on this thread when the transactions are done, before the state
/// root (the Engine API stops its prefetch workers' speculative execution there).
pub threadlocal var on_txs_done: ?struct { ctx: *anyopaque, f: *const fn (ctx: *anyopaque) void } = null;

/// CLOCK_MONOTONIC in ns (0 off Linux).
pub fn monoNs() u64 {
    if (@import("builtin").os.tag != .linux) return 0;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// Major page faults of the whole process (0 off Linux).
pub fn majorFaults() u64 {
    if (@import("builtin").os.tag != .linux) return 0;
    var ru: std.os.linux.rusage = undefined;
    if (std.os.linux.getrusage(0, &ru) != 0) return 0; // RUSAGE_SELF
    return @intCast(ru.majflt);
}

pub fn execute(gpa: Allocator, ar: Allocator, cfg: *const Config, st: *State, block: *const Block, hashes: []const Hash, hashes_base: u64, raw_len: usize) ExecError!void {
    st.last_receipts = &.{};
    // Disk mode: a missing bytecode of an earlier attempt (fetched since) is not this run's.
    if (st.backend != null) st.read_error = null;
    executeUnchecked(gpa, ar, cfg, st, block, hashes, hashes_base, raw_len) catch |e| {
        if (st.read_error != null) return error.StateStore;
        return e;
    };
    if (st.read_error != null) return error.StateStore;
}

fn executeUnchecked(gpa: Allocator, ar: Allocator, cfg: *const Config, st: *State, block: *const Block, hashes: []const Hash, hashes_base: u64, raw_len: usize) ExecError!void {
    const h = &block.header;
    if (cfg.fork.atLeast(.osaka) and raw_len > max_block_size) return error.BlockTooLarge;
    const env = blockEnv(cfg, h, hashes, hashes_base);

    const prague = cfg.fork.atLeast(.prague);
    // A header of the wrong layout for the fork (also checked by `validateHeader`).
    if (!layoutOk(cfg.fork, h)) return error.InvalidHeaderFields;
    // System calls at block start (EIP-4788 Cancun, EIP-2935 Prague); absence of code is not an error.
    if (cfg.fork.atLeast(.cancun)) _ = try systemCall(gpa, ar, st, env, beacon_roots_address, &h.parent_beacon_block_root);
    if (prague) _ = try systemCall(gpa, ar, st, env, history_storage_address, &h.parent_hash);

    var gas_used: u64 = 0;
    var blob_gas_used: u64 = 0;
    const max_blob_gas = cfg.blobs.max * evm_tx.blob_gas_per_blob;
    var block_bloom: Bloom = @splat(0);
    const receipts = try ar.alloc([]const u8, block.txs.len);
    const tx_encodings = try ar.alloc([]const u8, block.txs.len);
    var deposits: std.ArrayList(u8) = .empty;

    for (block.txs, receipts, tx_encodings) |*d, *rc, *te| {
        te.* = d.encoding;
        if (d.tx.gas_limit > h.gas_limit - gas_used) return error.GasAllowanceExceeded;
        if (d.tx.blob_hashes) |bh| {
            blob_gas_used += evm_tx.blob_gas_per_blob * bh.len;
            if (blob_gas_used > max_blob_gas) return error.BlobGasAboveLimit;
        }
        // Logs are consumed before `apply` resets the per-tx substate, so copy them first.
        var logs_copy: std.ArrayList(state_mod.Log) = .empty;
        const outcome = try evm_tx.applyWithLogs(gpa, st, env, &d.tx, &logs_copy, ar);
        const r = switch (outcome) {
            .ok => |x| x,
            .invalid => return error.InvalidTransaction,
        };
        gas_used += r.gas_used;
        var bloom: Bloom = @splat(0);
        for (logs_copy.items) |l| {
            addToBloom(&bloom, &l.address);
            for (l.topics) |t| addToBloom(&bloom, &t);
            if (prague and std.mem.eql(u8, &l.address, &deposit_contract_address) and l.topics.len > 0 and
                std.mem.eql(u8, &l.topics[0], &deposit_event_topic))
                try depositData(&deposits, ar, l.data);
        }
        for (&block_bloom, bloom) |*a, b| a.* |= b;
        rc.* = try encodeReceipt(ar, d.tx_type, r.status, gas_used, &bloom, logs_copy.items);
    }

    // Withdrawals (EIP-4895): gwei → wei balance credits.
    for (block.withdrawals) |w| {
        try st.addBalance(w.address, @as(u256, w.amount_gwei) * 1_000_000_000);
    }
    st.endTx();

    // Requests (EIP-7685, Prague): deposits, then the 7002 and 7251 system contracts.
    if (prague) {
        const wr = try systemCall(gpa, ar, st, env, withdrawal_request_address, "") orelse return error.SystemContractEmpty;
        if (!wr.ok) return error.SystemContractCallFailed;
        const cr = try systemCall(gpa, ar, st, env, consolidation_request_address, "") orelse return error.SystemContractEmpty;
        if (!cr.ok) return error.SystemContractCallFailed;

        var req_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        for ([_]struct { t: u8, d: []const u8 }{ .{ .t = 0, .d = deposits.items }, .{ .t = 1, .d = wr.output }, .{ .t = 2, .d = cr.output } }) |req| {
            if (req.d.len == 0) continue;
            var one = std.crypto.hash.sha2.Sha256.init(.{});
            one.update(&.{req.t});
            one.update(req.d);
            req_hasher.update(&one.finalResult());
        }
        if (!std.mem.eql(u8, &req_hasher.finalResult(), &h.requests_hash)) return error.InvalidRequestsHash;
    }

    // Commitments.
    if (gas_used != h.gas_used) return error.InvalidGasUsed;
    if (blob_gas_used != h.blob_gas_used) return error.InvalidBlobGasUsed;
    if (!std.mem.eql(u8, &(try trie.orderedRoot(ar, tx_encodings)), &h.transactions_root)) return error.InvalidTransactionsRoot;
    if (!std.mem.eql(u8, &(try trie.orderedRoot(ar, block.withdrawals_raw)), &h.withdrawals_root)) return error.InvalidWithdrawalsRoot;
    if (!std.mem.eql(u8, &block_bloom, &h.logs_bloom)) return error.InvalidLogsBloom;
    if (!std.mem.eql(u8, &(try trie.orderedRoot(ar, receipts)), &h.receipts_root)) return error.InvalidReceiptsRoot;
    st.last_receipts = receipts; // for the chain store (`chain.tree.Tree.commitBlock`)
    exec_end_ns = monoNs();
    exec_end_majflt = majorFaults();
    if (on_txs_done) |cb| cb.f(cb.ctx);
    const root = (if (st.tracking) st.commitRoot() else st.stateRoot(gpa)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            std.log.err("state store: {t}", .{e});
            return error.StateStore;
        },
    };
    if (!std.mem.eql(u8, &root, &h.state_root)) return error.InvalidStateRoot;
}

test "encodeHeader is the inverse of decodeHeader" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var h: Header = undefined;
    h.parent_hash = @splat(0x11);
    h.ommers_hash = empty_ommers_hash;
    h.coinbase = @splat(0x22);
    h.state_root = @splat(0x33);
    h.transactions_root = trie.empty_root;
    h.receipts_root = trie.empty_root;
    h.logs_bloom = @splat(0);
    h.logs_bloom[7] = 0x80;
    h.difficulty = 0;
    h.number = 0x1234;
    h.gas_limit = 30_000_000;
    h.gas_used = 0x7f; // single-byte RLP integer
    h.timestamp = 1 << 40;
    h.extra_data = "zest";
    h.prev_randao = @splat(0x44);
    h.nonce = @splat(0);
    h.base_fee = (1 << 70) + 7;
    h.withdrawals_root = trie.empty_root;
    h.blob_gas_used = 0;
    h.excess_blob_gas = 0x80; // smallest two-byte integer
    h.parent_beacon_block_root = @splat(0x55);
    h.requests_hash = @splat(0x66);
    h.no_requests_hash = false;
    h.no_blob_fields = false;
    const enc = try encodeHeader(ar, &h);
    const d = try decodeHeader(try rlp.validate(enc));
    try std.testing.expectEqualSlices(u8, &P.keccak(enc), &d.hash);
    h.hash = d.hash;
    try std.testing.expectEqualDeep(h, d);

    // Cancun layout: 20 fields, requests_hash absent (decoded as zero).
    h.no_requests_hash = true;
    h.requests_hash = @splat(0);
    const enc20 = try encodeHeader(ar, &h);
    try std.testing.expectEqual(enc.len - 33, enc20.len);
    const d20 = try decodeHeader(try rlp.validate(enc20));
    h.hash = d20.hash;
    try std.testing.expectEqualDeep(h, d20);
    // Shanghai layout: 17 fields, the blob fields and beacon root absent (decoded as zero).
    h.no_blob_fields = true;
    h.blob_gas_used = 0;
    h.excess_blob_gas = 0;
    h.parent_beacon_block_root = @splat(0);
    const enc17 = try encodeHeader(ar, &h);
    const d17 = try decodeHeader(try rlp.validate(enc17));
    h.hash = d17.hash;
    try std.testing.expectEqualDeep(h, d17);
    try std.testing.expect(layoutOk(.shanghai, &d17) and !layoutOk(.cancun, &d17));
    try std.testing.expect(layoutOk(.cancun, &d20) and !layoutOk(.shanghai, &d20) and !layoutOk(.prague, &d20));
    try std.testing.expect(layoutOk(.prague, &d) and !layoutOk(.cancun, &d));
    // 18 and 19 fields are no header layout.
    for ([_]usize{ 18, 19 }) |nf| {
        var it = try (try rlp.validate(enc20)).list();
        var short: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&short, ar);
        for (0..nf) |_| try short.appendSlice(ar, (try it.next()).?.raw);
        rlp.endList(&short, m);
        try std.testing.expectError(error.InvalidHeader, decodeHeader(try rlp.validate(short.items)));
    }
}

test "logs bloom bit placement" {
    var b: Bloom = @splat(0);
    addToBloom(&b, &P.zero_address);
    var set: usize = 0;
    for (b) |x| set += @popCount(x);
    try std.testing.expect(set >= 1 and set <= 3);
}

test "validateHeader: header layout per fork, gas limit cap 2^63 - 1" {
    const cfg: Config = .{ .fork = .shanghai, .chain_id = 1, .blobs = .{ .target = 0, .max = 0, .update_fraction = 0 } };
    var parent = std.mem.zeroes(Header);
    parent.ommers_hash = empty_ommers_hash;
    parent.gas_limit = max_gas_limit;
    parent.gas_used = max_gas_limit / 2; // at target: base fee unchanged
    parent.base_fee = 7;
    parent.hash = @splat(1);
    parent.no_blob_fields = true;
    parent.no_requests_hash = true;
    var h = parent;
    h.parent_hash = parent.hash;
    h.number = 1;
    h.timestamp = 1;
    h.gas_used = 0;
    try validateHeader(&cfg, &h, &parent);
    h.gas_limit = max_gas_limit + 1; // within parent ± 1/1024, but above the cap
    try std.testing.expectError(error.InvalidGasLimit, validateHeader(&cfg, &h, &parent));
    h.gas_limit = max_gas_limit;
    // A Cancun-layout header (blob fields present) is not a Shanghai header, and vice versa.
    h.no_blob_fields = false;
    try std.testing.expectError(error.InvalidHeaderFields, validateHeader(&cfg, &h, &parent));
    const cancun: Config = .{ .fork = .cancun, .chain_id = 1, .blobs = .{ .target = 3, .max = 6, .update_fraction = 3_338_477 } };
    try validateHeader(&cancun, &h, &parent); // Shanghai parent: excess blob gas 0
    h.no_blob_fields = true;
    try std.testing.expectError(error.InvalidHeaderFields, validateHeader(&cancun, &h, &parent));
}
