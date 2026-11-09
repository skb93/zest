//! Engine API payload import: `engine_newPayloadV2` (Shanghai), `engine_newPayloadV3` (Cancun) and
//! `engine_newPayloadV4` (Prague and Osaka). V2 here takes only ExecutionPayloadV2 (withdrawals
//! required): V1 payloads (pre-Shanghai) are out of scope.
//!
//! A consensus client hands the execution layer an ExecutionPayload plus side
//! parameters (expected blob versioned hashes, parentBeaconBlockRoot,
//! executionRequests). The payload is not a block: the header commitments that
//! the payload does not carry (transactionsRoot, withdrawalsRoot, requestsHash;
//! ommersHash/difficulty/nonce constant since the merge) are recomputed here,
//! the header is RLP-encoded and its keccak must equal `blockHash`. Only then is
//! the block validated and executed by the same code as RLP block import
//! (`block.validateHeader` / `block.execute`).
//!
//! Outcomes follow the Engine API: a structurally malformed request is a
//! JSON-RPC error (-32602 invalid params, -38005 unsupported fork), a payload
//! that is well-formed but not a valid block is `INVALID` (and leaves the state
//! exactly as it was), an unknown parent is `SYNCING`.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const blk = @import("block.zig");
const txdec = @import("tx.zig");
const State = @import("../evm/state.zig").State;
const Hash = P.Hash;
const Address = P.Address;

pub const ExecutionPayload = struct {
    parent_hash: Hash,
    fee_recipient: Address,
    state_root: Hash,
    receipts_root: Hash,
    logs_bloom: blk.Bloom,
    prev_randao: Hash,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: []const u8,
    base_fee: u256,
    block_hash: Hash,
    /// Opaque transactions: a legacy tx is its RLP list, a typed tx is `type ‖ rlp(fields)`.
    transactions: []const []const u8,
    /// V2+ (Shanghai).
    withdrawals: ?[]const blk.Withdrawal = null,
    /// V3+ (Cancun).
    blob_gas_used: ?u64 = null,
    excess_blob_gas: ?u64 = null,
};

/// One `engine_newPayloadVN` call.
pub const NewPayload = struct {
    version: u8,
    payload: ExecutionPayload,
    /// V3+: versioned hashes of every blob, in transaction order.
    versioned_hashes: ?[]const Hash = null,
    /// V3+.
    parent_beacon_block_root: ?Hash = null,
    /// V4+: EIP-7685 requests, each `request_type ‖ request_data`.
    execution_requests: ?[]const []const u8 = null,
};

/// Every member maps to JSON-RPC error -32602 (invalid params).
pub const ParamsError = error{
    WrongParamCount,
    MissingField,
    UnexpectedField,
    InvalidQuantity,
    InvalidData,
    /// EIP-7685 list malformed: element of ≤ 1 byte, types not strictly ascending.
    InvalidRequests,
};

pub const Status = enum {
    valid,
    invalid,
    /// The parent is not the block the caller supplied (a real node would sync).
    syncing,
    /// JSON-RPC error -32602.
    invalid_params,
    /// JSON-RPC error -38005: the payload version does not match the fork at its timestamp.
    unsupported_fork,
};

pub const Result = struct {
    status: Status,
    /// The reason, for every status except `valid`.
    err: ?anyerror = null,
    /// `valid` only: the imported block. Its state changes are still applied
    /// to the State and not yet finalized (`finalizeBlock` / `rollbackBlock`).
    block: ?blk.Block = null,
    /// `valid` only: RLP size of the block (EIP-7934), for re-execution.
    rlp_len: usize = 0,
    /// `invalid` only: the payload was rejected by header validation or
    /// execution on top of its (valid) parent, so the Engine API's
    /// `latestValidHash` is the parent hash. False for the checks that run
    /// before the parent is looked at (blockHash, transaction decoding, blob
    /// versioned hashes), which answer `latestValidHash: null`.
    on_parent: bool = false,

    /// JSON-RPC error code, for the statuses that are errors rather than a PayloadStatus.
    pub fn errorCode(r: Result) ?i32 {
        return switch (r.status) {
            .invalid_params => -32602,
            .unsupported_fork => -38005,
            else => null,
        };
    }
};

// ---------------------------------------------------------------------------
// JSON (Engine API encoding: QUANTITY = minimal 0x-hex, DATA = 0x-hex bytes)
// ---------------------------------------------------------------------------

fn str(v: json.Value) ParamsError![]const u8 {
    return switch (v) {
        .string => |s| s,
        else => error.InvalidData,
    };
}

pub fn quantity(comptime T: type, v: json.Value) ParamsError!T {
    const s = try str(v);
    if (s.len < 3 or s[0] != '0' or s[1] != 'x') return error.InvalidQuantity;
    const h = s[2..];
    if (h.len > 1 and h[0] == '0') return error.InvalidQuantity; // leading zeros are not allowed
    var x: T = 0;
    for (h) |c| {
        const d = std.fmt.charToDigit(c, 16) catch return error.InvalidQuantity;
        x = std.math.mul(T, x, 16) catch return error.InvalidQuantity;
        x |= d;
    }
    return x;
}

pub fn data(ar: Allocator, v: json.Value) (ParamsError || Allocator.Error)![]u8 {
    const s = try str(v);
    if (s.len < 2 or s[0] != '0' or s[1] != 'x' or s.len % 2 != 0) return error.InvalidData;
    const out = try ar.alloc(u8, (s.len - 2) / 2);
    _ = std.fmt.hexToBytes(out, s[2..]) catch return error.InvalidData;
    return out;
}

pub fn fixedData(comptime n: usize, v: json.Value) ParamsError![n]u8 {
    const s = try str(v);
    if (s.len != 2 + 2 * n or s[0] != '0' or s[1] != 'x') return error.InvalidData;
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s[2..]) catch return error.InvalidData;
    return out;
}

fn obj(v: json.Value) ParamsError!json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => error.InvalidData,
    };
}

fn arr(v: json.Value) ParamsError![]const json.Value {
    return switch (v) {
        .array => |a| a.items,
        else => error.InvalidData,
    };
}

fn field(o: json.ObjectMap, name: []const u8) ParamsError!json.Value {
    return o.get(name) orelse error.MissingField;
}

/// Parse the positional params of `engine_newPayload<version>`. Structural
/// version rules (which fields must be present) are checked by `checkParams`.
pub fn fromJson(ar: Allocator, version: u8, params: []const json.Value) (ParamsError || Allocator.Error)!NewPayload {
    const want: usize = switch (version) {
        1, 2 => 1,
        3 => 3,
        else => 4,
    };
    if (params.len != want) return error.WrongParamCount;
    const o = try obj(params[0]);
    var p: ExecutionPayload = .{
        .parent_hash = try fixedData(32, try field(o, "parentHash")),
        .fee_recipient = try fixedData(20, try field(o, "feeRecipient")),
        .state_root = try fixedData(32, try field(o, "stateRoot")),
        .receipts_root = try fixedData(32, try field(o, "receiptsRoot")),
        .logs_bloom = try fixedData(256, try field(o, "logsBloom")),
        .prev_randao = try fixedData(32, try field(o, "prevRandao")),
        .block_number = try quantity(u64, try field(o, "blockNumber")),
        .gas_limit = try quantity(u64, try field(o, "gasLimit")),
        .gas_used = try quantity(u64, try field(o, "gasUsed")),
        .timestamp = try quantity(u64, try field(o, "timestamp")),
        .extra_data = try data(ar, try field(o, "extraData")),
        .base_fee = try quantity(u256, try field(o, "baseFeePerGas")),
        .block_hash = try fixedData(32, try field(o, "blockHash")),
        .transactions = &.{},
    };
    const txs_j = try arr(try field(o, "transactions"));
    const txs = try ar.alloc([]const u8, txs_j.len);
    for (txs, txs_j) |*t, j| t.* = try data(ar, j);
    p.transactions = txs;
    if (o.get("withdrawals")) |wv| {
        const ws_j = try arr(wv);
        const ws = try ar.alloc(blk.Withdrawal, ws_j.len);
        for (ws, ws_j) |*w, j| {
            const wo = try obj(j);
            w.* = .{
                .index = try quantity(u64, try field(wo, "index")),
                .validator_index = try quantity(u64, try field(wo, "validatorIndex")),
                .address = try fixedData(20, try field(wo, "address")),
                .amount_gwei = try quantity(u64, try field(wo, "amount")),
            };
        }
        p.withdrawals = ws;
    }
    if (o.get("blobGasUsed")) |v| p.blob_gas_used = try quantity(u64, v);
    if (o.get("excessBlobGas")) |v| p.excess_blob_gas = try quantity(u64, v);

    var np: NewPayload = .{ .version = version, .payload = p };
    if (version >= 3) {
        const hs_j = try arr(params[1]);
        const hs = try ar.alloc(Hash, hs_j.len);
        for (hs, hs_j) |*h, j| h.* = try fixedData(32, j);
        np.versioned_hashes = hs;
        np.parent_beacon_block_root = try fixedData(32, params[2]);
    }
    if (version >= 4) {
        const rs_j = try arr(params[3]);
        const rs = try ar.alloc([]const u8, rs_j.len);
        for (rs, rs_j) |*r, j| r.* = try data(ar, j);
        np.execution_requests = rs;
    }
    return np;
}

/// Structural checks of `engine_newPayloadV2..V4` (all JSON-RPC -32602 on failure): V2 needs
/// `withdrawals` and must not carry the V3 blob fields (engine Cancun spec: the wrong payload
/// structure for the method is -32602, checked before the fork).
pub fn checkParams(np: *const NewPayload) ParamsError!void {
    const p = &np.payload;
    if (np.version >= 2 and p.withdrawals == null) return error.MissingField;
    if (np.version >= 3 and (p.blob_gas_used == null or p.excess_blob_gas == null or
        np.versioned_hashes == null or np.parent_beacon_block_root == null)) return error.MissingField;
    if (np.version < 3 and (p.blob_gas_used != null or p.excess_blob_gas != null)) return error.UnexpectedField;
    if (np.version >= 4) {
        const reqs = np.execution_requests orelse return error.MissingField;
        // EIP-7685 / engine Prague: ordered by type, no duplicates, no empty request_data.
        var prev: ?u8 = null;
        for (reqs) |r| {
            if (r.len <= 1) return error.InvalidRequests;
            if (prev) |t| if (r[0] <= t) return error.InvalidRequests;
            prev = r[0];
        }
    }
}

// ---------------------------------------------------------------------------
// Payload → block
// ---------------------------------------------------------------------------

pub const BlockError = txdec.Error || error{
    /// keccak(rlp(header)) != payload.blockHash.
    InvalidBlockHash,
    /// The versioned hashes of the blob transactions != the expected list.
    InvalidVersionedHashes,
};

pub const Built = struct {
    block: blk.Block,
    /// Length of the block's RLP encoding (EIP-7934 size cap).
    rlp_len: usize,
};

/// Build the block a V2/V3/V4 payload describes (V2: Shanghai header without blob fields and beacon
/// root; V3: Cancun header, no requests hash) and check its hash and (V3+) blob versioned hashes.
/// `checkParams` must have passed. Signatures are recovered.
pub fn toBlock(ar: Allocator, np: *const NewPayload, chain_id: u256) BlockError!Built {
    const p = &np.payload;
    const withdrawals = p.withdrawals.?;
    const ws_raw = try ar.alloc([]const u8, withdrawals.len);
    for (withdrawals, ws_raw) |w, *r| {
        var out: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&out, ar);
        try rlp.appendUint(&out, ar, w.index);
        try rlp.appendUint(&out, ar, w.validator_index);
        try rlp.appendBytes(&out, ar, &w.address);
        try rlp.appendUint(&out, ar, w.amount_gwei);
        rlp.endList(&out, m);
        r.* = out.items;
    }
    var req_hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (np.execution_requests orelse &.{}) |r| {
        var one: Hash = undefined;
        std.crypto.hash.sha2.Sha256.hash(r, &one, .{});
        req_hasher.update(&one);
    }
    const v4 = np.version >= 4;
    const v2 = np.version <= 2;

    var h: blk.Header = .{
        .parent_hash = p.parent_hash,
        .ommers_hash = blk.empty_ommers_hash,
        .coinbase = p.fee_recipient,
        .state_root = p.state_root,
        // The transactions trie holds the opaque payload bytes as they are.
        .transactions_root = try trie.orderedRoot(ar, p.transactions),
        .receipts_root = p.receipts_root,
        .logs_bloom = p.logs_bloom,
        .difficulty = 0,
        .number = p.block_number,
        .gas_limit = p.gas_limit,
        .gas_used = p.gas_used,
        .timestamp = p.timestamp,
        .extra_data = p.extra_data,
        .prev_randao = p.prev_randao,
        .nonce = @splat(0),
        .base_fee = p.base_fee,
        .withdrawals_root = try trie.orderedRoot(ar, ws_raw),
        .blob_gas_used = if (v2) 0 else p.blob_gas_used.?,
        .excess_blob_gas = if (v2) 0 else p.excess_blob_gas.?,
        .parent_beacon_block_root = if (v2) @splat(0) else np.parent_beacon_block_root.?,
        .requests_hash = if (v4) req_hasher.finalResult() else @splat(0),
        .hash = undefined,
        .no_requests_hash = !v4,
        .no_blob_fields = v2,
    };
    const header_rlp = try blk.encodeHeader(ar, &h);
    h.hash = P.keccak(header_rlp);
    if (!std.mem.eql(u8, &h.hash, &p.block_hash)) return error.InvalidBlockHash;

    // Transactions, with the same strictness as a block body (whole-structure RLP validation).
    const txs = try ar.alloc(txdec.Decoded, p.transactions.len);
    var txs_len: usize = 0;
    for (txs, p.transactions) |*t, raw| {
        if (raw.len == 0) return error.InvalidTxType;
        const item: rlp.Item = if (raw[0] >= 0xc0) try rlp.validate(raw) else blk: {
            // Typed envelope: `type ‖ rlp(list)`; `txdec.decode` rejects types ≥ 0x7f.
            if (raw[0] < 0x7f) _ = try rlp.validate(raw[1..]);
            break :blk .{ .kind = .bytes, .payload = raw, .raw = raw };
        };
        t.* = try txdec.decode(ar, item, chain_id);
        txs_len += if (item.kind == .list) raw.len else rlp.bytesLen(raw);
    }

    // engine_newPayloadV3+: the blob hashes of all blob txs, in order, must be exactly the expected list.
    // (V2 has no list: a blob tx in a Shanghai payload is rejected by execution, type not supported.)
    const expected = np.versioned_hashes orelse &.{};
    var k: usize = 0;
    if (!v2) for (txs) |*t| {
        const bh = t.tx.blob_hashes orelse continue;
        for (bh) |x| {
            if (k >= expected.len or !std.mem.eql(u8, &x, &expected[k])) return error.InvalidVersionedHashes;
            k += 1;
        }
    };
    if (k != expected.len) return error.InvalidVersionedHashes;

    var ws_len: usize = 0;
    for (ws_raw) |r| ws_len += r.len;
    const body_len = header_rlp.len + rlp.headerLen(txs_len) + txs_len + 1 + rlp.headerLen(ws_len) + ws_len;
    return .{
        .block = .{ .header = h, .txs = txs, .withdrawals = withdrawals, .withdrawals_raw = ws_raw },
        .rlp_len = rlp.headerLen(body_len) + body_len,
    };
}

// ---------------------------------------------------------------------------
// newPayload
// ---------------------------------------------------------------------------

pub const HardError = error{ OutOfMemory, StateStore };

/// Diagnostics: time the last `newPayloadIn` on this thread spent in `toBlock` (transaction
/// decoding, sender recovery, block hash), ns.
pub threadlocal var to_block_ns: u64 = 0;

/// Called by `newPayloadIn` on this thread with the decoded, header-checked block right
/// before it is executed (the Engine API starts its prefetch workers there).
pub threadlocal var before_execute: ?struct { ctx: *anyopaque, f: *const fn (ctx: *anyopaque, b: *const blk.Block) void } = null;

/// Process one `engine_newPayload` call against `st`, whose current state is
/// that of `parent` (with tracking enabled). `cfg` is the fork configuration at
/// the payload's timestamp. `hashes` = canonical hashes of blocks
/// `hashes_base`..parent (for BLOCKHASH).
///
/// INVALID leaves `st` exactly at the parent state (`rollbackBlock`). VALID
/// leaves the block applied but not finalized. Errors are only returned for
/// faults that say nothing about the payload (memory, state store).
pub fn newPayload(gpa: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, parent: *const blk.Header, np: *const NewPayload, hashes: []const Hash, hashes_base: u64) HardError!Result {
    return newPayloadIn(gpa, ar, ar, cfg, st, parent, np, hashes, hashes_base);
}

/// `newPayload` with separate arenas: the block (`Result.block`: decoded
/// transactions, withdrawals) is built in `block_ar`, which must outlive it
/// (e.g. as long as the block tree keeps the block); execution scratch goes
/// to `ar` and may be freed as soon as this returns. `np` must already live
/// in `block_ar` (the block keeps slices of its transactions / extra data).
pub fn newPayloadIn(gpa: Allocator, block_ar: Allocator, ar: Allocator, cfg: *const blk.Config, st: *State, parent: *const blk.Header, np: *const NewPayload, hashes: []const Hash, hashes_base: u64) HardError!Result {
    checkParams(np) catch |e| return .{ .status = .invalid_params, .err = e };
    // zest implements Shanghai (engine_newPayloadV2), Cancun (V3), Prague and Osaka (both V4).
    const want: u8 = if (cfg.fork.atLeast(.prague)) 4 else if (cfg.fork.atLeast(.cancun)) 3 else 2;
    if (np.version != want) return .{ .status = .unsupported_fork, .err = error.UnsupportedFork };

    const t_block = blk.monoNs();
    const built_or = toBlock(block_ar, np, cfg.chain_id);
    to_block_ns = blk.monoNs() - t_block;
    const built = built_or catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        // A wrong blockHash or versioned-hash list: latestValidHash null (paris.md / cancun.md).
        error.InvalidBlockHash, error.InvalidVersionedHashes => return .{ .status = .invalid, .err = e },
        // A transaction that does not decode (or has another chain id) in a payload whose hash
        // is right and whose parent we have: the parent is the latest valid block (like geth;
        // hive "Invalid NewPayload, Transaction ChainID").
        else => return .{ .status = .invalid, .err = e, .on_parent = true },
    };
    const b = &built.block;
    if (!std.mem.eql(u8, &b.header.parent_hash, &parent.hash)) return .{ .status = .syncing, .err = error.UnknownParent };
    blk.validateHeader(cfg, &b.header, parent) catch |e| return .{ .status = .invalid, .err = e, .on_parent = true };
    if (before_execute) |h| h.f(h.ctx, b);
    blk.execute(gpa, ar, cfg, st, b, hashes, hashes_base, built.rlp_len) catch |e| {
        switch (e) {
            error.OutOfMemory => {
                st.rollbackBlock() catch {};
                return error.OutOfMemory;
            },
            error.StateStore => {
                // Not a verdict (disk: a bytecode missing from the store; witness: an
                // unprovable read): leave the state as it was before the block.
                st.rollbackBlock() catch {};
                return error.StateStore;
            },
            else => {},
        }
        st.rollbackBlock() catch |re| {
            std.log.err("rollback after invalid payload: {t}", .{re});
            return error.StateStore;
        };
        return .{ .status = .invalid, .err = e, .on_parent = true };
    };
    return .{ .status = .valid, .block = built.block, .rlp_len = built.rlp_len };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

// EEST v5.4.0 osaka/eip7594_peerdas/test_max_blobs_per_tx_fork_transition
// [PragueToOsakaAtTime15k-blob_count_7], payload 0: one blob tx with 7 blobs.
const sample_params =
    \\[{"parentHash": "0xad98e722591e7f2cbf13a247b27edaa43908da20b8246ccd5c4606fdd5bb01e5", "feeRecipient": "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", "stateRoot": "0x94d942a0c1c0566749d6f4bc3e81b8c732b64efafe4d50dd5ead5919ce661912", "receiptsRoot": "0xeaa8c40899a61ae59615cf9985f5e2194f8fd2b57d273be63bde6733e89b12ab", "logsBloom": "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "blockNumber": "0x1", "gasLimit": "0x7270e00", "gasUsed": "0x5208", "timestamp": "0x3a97", "extraData": "0x", "prevRandao": "0x0000000000000000000000000000000000000000000000000000000000000000", "baseFeePerGas": "0x7", "blobGasUsed": "0xe0000", "excessBlobGas": "0x0", "blockHash": "0x61b210081a5c4281a36a1822174d967831faa6e4b5b8f43300f49330899e1351", "transactions": ["0x03f9014c0180010a82520894dc089266ae515ab0942c503ca1b4fad631f8ca9e0180c001f8e7a00100000000000000000000000000000000000000000000000000000000000000a00100000000000000000000000000000000000000000000000000000000000001a00100000000000000000000000000000000000000000000000000000000000002a00100000000000000000000000000000000000000000000000000000000000003a00100000000000000000000000000000000000000000000000000000000000004a00100000000000000000000000000000000000000000000000000000000000005a0010000000000000000000000000000000000000000000000000000000000000680a0b6f0b6347bd07d35f1850992c4eee6e7b3229607a47d6b9d31d28513a3b2287ea02a2e181bf062b1fa7e71abe7c6b8c6deb4d2af35b32d302efe527710191284d3"], "withdrawals": []},
    \\ ["0x0100000000000000000000000000000000000000000000000000000000000000", "0x0100000000000000000000000000000000000000000000000000000000000001", "0x0100000000000000000000000000000000000000000000000000000000000002", "0x0100000000000000000000000000000000000000000000000000000000000003", "0x0100000000000000000000000000000000000000000000000000000000000004", "0x0100000000000000000000000000000000000000000000000000000000000005", "0x0100000000000000000000000000000000000000000000000000000000000006"],
    \\ "0x0000000000000000000000000000000000000000000000000000000000000000", []]
;

fn sample(ar: Allocator) !NewPayload {
    const v = try json.parseFromSliceLeaky(json.Value, ar, sample_params, .{});
    const np = try fromJson(ar, 4, v.array.items);
    try checkParams(&np);
    return np;
}

test "payload → block: hash and blob versioned hashes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var np = try sample(ar);
    const built = try toBlock(ar, &np, 1);
    try testing.expectEqual(@as(usize, 1), built.block.txs.len);
    try testing.expectEqualSlices(u8, &np.payload.block_hash, &built.block.header.hash);
    // A typed tx is a byte string inside the block body list: header + tx string + [] + [].
    const hdr_len = (try blk.encodeHeader(ar, &built.block.header)).len;
    const tx_len = rlp.bytesLen(np.payload.transactions[0]);
    const body = hdr_len + rlp.headerLen(tx_len) + tx_len + 2;
    try testing.expectEqual(rlp.headerLen(body) + body, built.rlp_len);

    // Expected hashes: wrong order, one missing, one extra.
    const hs = try ar.dupe(Hash, np.versioned_hashes.?);
    std.mem.swap(Hash, &hs[0], &hs[1]);
    np.versioned_hashes = hs;
    try testing.expectError(error.InvalidVersionedHashes, toBlock(ar, &np, 1));
    std.mem.swap(Hash, &hs[0], &hs[1]);
    np.versioned_hashes = hs[0..6];
    try testing.expectError(error.InvalidVersionedHashes, toBlock(ar, &np, 1));
    const more = try ar.alloc(Hash, 8);
    @memcpy(more[0..7], hs);
    more[7] = hs[6];
    np.versioned_hashes = more;
    try testing.expectError(error.InvalidVersionedHashes, toBlock(ar, &np, 1));
    np.versioned_hashes = hs;
    _ = try toBlock(ar, &np, 1);

    // Any header field the hash covers.
    np.payload.gas_used += 1;
    try testing.expectError(error.InvalidBlockHash, toBlock(ar, &np, 1));
    np.payload.gas_used -= 1;
    np.parent_beacon_block_root.?[31] = 1;
    try testing.expectError(error.InvalidBlockHash, toBlock(ar, &np, 1));
}

test "V3 payload (Cancun): 20-field header, no requests hash" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var np = try sample(ar);
    np.version = 3;
    np.execution_requests = null;
    try checkParams(&np);
    // The sample's blockHash commits to a Prague header: the V3 header differs (no requests_hash).
    try testing.expectError(error.InvalidBlockHash, toBlock(ar, &np, 1));
    const v4 = try sample(ar);
    const b4 = try toBlock(ar, &v4, 1);
    var h3 = b4.block.header;
    h3.no_requests_hash = true;
    np.payload.block_hash = P.keccak(try blk.encodeHeader(ar, &h3));
    const b3 = try toBlock(ar, &np, 1);
    try testing.expect(b3.block.header.no_requests_hash);
    try testing.expectEqual(b4.rlp_len - 33, b3.rlp_len);
}

test "executionRequests structure" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var np = try sample(ar);
    const cases = [_]struct { reqs: []const []const u8, ok: bool }{
        .{ .reqs = &.{}, .ok = true },
        .{ .reqs = &.{ "\x00a", "\x01b", "\x02c" }, .ok = true },
        .{ .reqs = &.{ "\x00a", "\x02c" }, .ok = true },
        .{ .reqs = &.{"\x00"}, .ok = false }, // empty request_data
        .{ .reqs = &.{ "\x01b", "\x01b" }, .ok = false }, // duplicate type
        .{ .reqs = &.{ "\x02c", "\x01b" }, .ok = false }, // descending
        .{ .reqs = &.{""}, .ok = false },
    };
    for (cases) |c| {
        np.execution_requests = c.reqs;
        if (c.ok) try checkParams(&np) else try testing.expectError(error.InvalidRequests, checkParams(&np));
    }
    np.execution_requests = null;
    try testing.expectError(error.MissingField, checkParams(&np));
    np.execution_requests = &.{};
    np.payload.blob_gas_used = null;
    try testing.expectError(error.MissingField, checkParams(&np));
}

test "engine hex encodings are strict" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    try testing.expectEqual(@as(u64, 0), try quantity(u64, .{ .string = "0x0" }));
    try testing.expectEqual(@as(u64, 0x7270e00), try quantity(u64, .{ .string = "0x7270e00" }));
    try testing.expectError(error.InvalidQuantity, quantity(u64, .{ .string = "0x" }));
    try testing.expectError(error.InvalidQuantity, quantity(u64, .{ .string = "0x00" }));
    try testing.expectError(error.InvalidQuantity, quantity(u64, .{ .string = "0x01" }));
    try testing.expectError(error.InvalidQuantity, quantity(u64, .{ .string = "12" }));
    try testing.expectError(error.InvalidQuantity, quantity(u64, .{ .string = "0x10000000000000000" }));
    try testing.expectError(error.InvalidData, quantity(u64, .{ .integer = 1 }));
    try testing.expectEqual(@as(usize, 0), (try data(ar, .{ .string = "0x" })).len);
    try testing.expectError(error.InvalidData, data(ar, .{ .string = "0x0" }));
    try testing.expectError(error.InvalidData, data(ar, .{ .string = "0xzz" }));
    try testing.expectError(error.InvalidData, fixedData(2, .{ .string = "0x00" }));
}

test "V2 payload (Shanghai): 17-field header, no blob fields, no versioned hashes" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    // The sample payload without its blob tx, as a V2 call (one param).
    const tx_start = std.mem.indexOf(u8, sample_params, "\"transactions\": [").? + "\"transactions\": [".len;
    const tx_end = std.mem.indexOfPos(u8, sample_params, tx_start, "]").?;
    const no_tx = try std.mem.concat(ar, u8, &.{ sample_params[0..tx_start], sample_params[tx_end..] });
    const all = try json.parseFromSliceLeaky(json.Value, ar, no_tx, .{});
    try testing.expectError(error.WrongParamCount, fromJson(ar, 2, all.array.items));
    var np = try fromJson(ar, 2, all.array.items[0..1]);
    // The blob fields are not part of ExecutionPayloadV2.
    try testing.expectError(error.UnexpectedField, checkParams(&np));
    np.payload.blob_gas_used = null;
    np.payload.excess_blob_gas = null;
    try checkParams(&np);
    try testing.expectError(error.InvalidBlockHash, toBlock(ar, &np, 1));
    var h: blk.Header = std.mem.zeroes(blk.Header);
    h.parent_hash = np.payload.parent_hash;
    h.ommers_hash = blk.empty_ommers_hash;
    h.coinbase = np.payload.fee_recipient;
    h.state_root = np.payload.state_root;
    h.transactions_root = trie.empty_root;
    h.receipts_root = np.payload.receipts_root;
    h.logs_bloom = np.payload.logs_bloom;
    h.number = np.payload.block_number;
    h.gas_limit = np.payload.gas_limit;
    h.gas_used = np.payload.gas_used;
    h.timestamp = np.payload.timestamp;
    h.extra_data = np.payload.extra_data;
    h.prev_randao = np.payload.prev_randao;
    h.base_fee = np.payload.base_fee;
    h.withdrawals_root = trie.empty_root;
    h.no_requests_hash = true;
    h.no_blob_fields = true;
    np.payload.block_hash = P.keccak(try blk.encodeHeader(ar, &h));
    const b = try toBlock(ar, &np, 1);
    try testing.expect(b.block.header.no_blob_fields and b.block.header.no_requests_hash);
    try testing.expectEqualSlices(u8, &np.payload.block_hash, &b.block.header.hash);
    // V3 without the blob fields is -32602 (missing); so is V2 without withdrawals.
    var np3 = np;
    np3.version = 3;
    try testing.expectError(error.MissingField, checkParams(&np3));
    np.payload.withdrawals = null;
    try testing.expectError(error.MissingField, checkParams(&np));
}
