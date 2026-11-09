//! `eth_simulateV1` (execution-apis `src/eth/execute.yaml`, notes in
//! `docs-api/docs/ethsimulatev1-notes.mdx`): a sequence of simulated blocks on
//! top of a base block, each with optional block overrides, state overrides
//! and calls that build on each other's state; nothing is kept (the state is
//! rolled back and moved back to the head afterwards).
//!
//! Params: `[{blockStateCalls: [{blockOverrides?, stateOverrides?, calls?}],
//! traceTransfers?, validation?, returnFullTransactions?}, block?]` (block as
//! for eth_call, default `latest`).
//!
//! Blocks: number = override or parent + 1 (must increase, else -38020; a gap
//! is filled with empty blocks, 12 s apart, which count against the limit),
//! time = override or parent + 12 (must be after the parent / last filler,
//! else -38021), gasLimit /
//! feeRecipient / prevRandao / baseFeePerGas / blobBaseFee / withdrawals from
//! the overrides, else the base block's gas limit, zero coinbase / randao,
//! and — `validation: false` — base fee 0 and blob base fee 0, or —
//! `validation: true` — the EIP-1559 / EIP-4844 values from the parent.
//! `difficulty` → -32602 (post-merge); unknown override keys → -32602. Each
//! block runs as a real one of its fork: EIP-4788 (zero beacon root) and
//! EIP-2935 system calls first, the calls, the withdrawals, then (Prague+)
//! the EIP-7002 / 7251 system calls; header fields are computed (state,
//! transactions, receipts and withdrawals roots, logs bloom, gas used, blob
//! gas, requests hash) and the hash is keccak(rlp(header)), so BLOCKHASH in a
//! later simulated block sees it.
//!
//! Calls (TransactionArgs as eth_call; `nonce` honoured with validation):
//! defaults from = 0x0, gas = the block's remaining gas (capped by the
//! remaining `gas_cap` budget and, at Osaka, 2^24), fees 0 (the base fee is
//! then treated as 0 for that call, as eth_call). The gas budget
//! (`Options.gas_cap`) is shared by the whole simulation (each call's gas
//! used is subtracted). Validation: nonce ≠ account nonce → -38010 (too low)
//! / -38011 (too high). Both modes: fee cap below the block's base fee →
//! -38012, gas below intrinsic → -38013, balance below gas·price + value →
//! -38014, a gas limit above the block's remaining gas → -38015, initcode too
//! large → -38025, other invalid messages → -32602 (the message as eth_call's).
//! A sender at nonce 2^64−1 → -32603 (validation; geth's code). An invalid call
//! ends the simulation with that error. Result per call: `{returnData, logs,
//! gasUsed, maxUsedGas, status}` (returnData empty when it failed) plus, if it failed,
//! `error`: `{code: 3, message: "execution reverted[: reason]", data}` or
//! `{code: -32015, message}` for an exceptional halt. `logs` follow
//! `logIndex` across the block; with `traceTransfers`, every value transfer
//! (call / create / selfdestruct with non-zero value, not delegatecall) adds
//! an ERC-20 style `Transfer(from, to, value)` log from
//! 0xeeee…eeee in execution order (dropped with a reverted frame; not in the
//! blooms / receipts). Transactions in the block: the calls as unsigned
//! transactions (type 0 with `gasPrice`, 3 with blob hashes, 4 with an
//! authorization list, else 2; v = r = s = 0) → hashes, or full objects with
//! `returnFullTransactions`.
//!
//! Limits: ≤ `max_blocks` (256) blocks incl. gap fillers and ≤ `max_calls`
//! (1,000) calls in total (else -38026), the shared gas budget, the
//! request-size limits of the port. Disk mode: -32000 (the state root of a
//! simulated block needs the in-memory tries; not done).

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const blk = @import("../chain/block.zig");
const txdec = @import("../chain/tx.zig");
const interp = @import("../evm/interpreter.zig");
const evm_tx = @import("../evm/transaction.zig");
const state_mod = @import("../evm/state.zig");
const engine = @import("engine.zig");
const eth = @import("eth.zig");
const call_mod = @import("call.zig");
const rpc = @import("jsonrpc.zig");
const pl = @import("../chain/payload.zig");
const Node = engine.Node;
const Outcome = rpc.Outcome;
const Hash = P.Hash;
const Address = P.Address;

pub const max_blocks: usize = 256;
pub const max_calls: usize = 1000;
pub const block_time: u64 = 12;

/// geth's traceTransfers emitter and the ERC-20 Transfer topic.
pub const transfer_address: Address = @splat(0xee);
pub const transfer_topic: Hash = P.hexBytes(32, "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");

fn err(code: i32, msg: []const u8) Outcome {
    return .{ .err = .{ .code = code, .message = msg } };
}

const BlockOv = struct {
    number: ?u64 = null,
    time: ?u64 = null,
    gas_limit: ?u64 = null,
    coinbase: ?Address = null,
    randao: ?Hash = null,
    base_fee: ?u256 = null,
    blob_base_fee: ?u256 = null,
    withdrawals: []const blk.Withdrawal = &.{},
};

fn parseBlockOv(ar: Allocator, v: ?json.Value) !union(enum) { ok: BlockOv, bad: []const u8 } {
    var o: BlockOv = .{};
    const x = v orelse return .{ .ok = o };
    if (x == .null) return .{ .ok = o };
    if (x != .object) return .{ .bad = "invalid block overrides" };
    var it = x.object.iterator();
    while (it.next()) |kv| {
        const k = kv.key_ptr.*;
        const val = kv.value_ptr.*;
        if (val == .null) continue;
        if (std.mem.eql(u8, k, "number")) {
            o.number = eth.qty(u64, val) orelse return .{ .bad = "invalid number" };
        } else if (std.mem.eql(u8, k, "time")) {
            o.time = eth.qty(u64, val) orelse return .{ .bad = "invalid time" };
        } else if (std.mem.eql(u8, k, "gasLimit")) {
            o.gas_limit = eth.qty(u64, val) orelse return .{ .bad = "invalid gasLimit" };
        } else if (std.mem.eql(u8, k, "feeRecipient")) {
            o.coinbase = eth.addressParam(val) orelse return .{ .bad = "invalid feeRecipient" };
        } else if (std.mem.eql(u8, k, "prevRandao")) {
            o.randao = eth.hashParam(val) orelse return .{ .bad = "invalid prevRandao" };
        } else if (std.mem.eql(u8, k, "baseFeePerGas")) {
            o.base_fee = eth.qty(u256, val) orelse return .{ .bad = "invalid baseFeePerGas" };
        } else if (std.mem.eql(u8, k, "blobBaseFee")) {
            o.blob_base_fee = eth.qty(u256, val) orelse return .{ .bad = "invalid blobBaseFee" };
        } else if (std.mem.eql(u8, k, "withdrawals")) {
            if (val != .array) return .{ .bad = "invalid withdrawals" };
            const ws = try ar.alloc(blk.Withdrawal, val.array.items.len);
            for (val.array.items, ws) |wv, *w| {
                if (wv != .object) return .{ .bad = "invalid withdrawal" };
                const wo = wv.object;
                w.* = .{
                    .index = eth.qty(u64, wo.get("index") orelse return .{ .bad = "invalid withdrawal" }) orelse return .{ .bad = "invalid withdrawal" },
                    .validator_index = eth.qty(u64, wo.get("validatorIndex") orelse return .{ .bad = "invalid withdrawal" }) orelse return .{ .bad = "invalid withdrawal" },
                    .address = eth.addressParam(wo.get("address") orelse return .{ .bad = "invalid withdrawal" }) orelse return .{ .bad = "invalid withdrawal" },
                    .amount_gwei = eth.qty(u64, wo.get("amount") orelse return .{ .bad = "invalid withdrawal" }) orelse return .{ .bad = "invalid withdrawal" },
                };
            }
            o.withdrawals = ws;
        } else if (std.mem.eql(u8, k, "difficulty")) {
            return .{ .bad = "difficulty can't be overridden after the merge" };
        } else return .{ .bad = try std.fmt.allocPrint(ar, "unknown block override key \"{s}\"", .{k}) };
    }
    return .{ .ok = o };
}

/// The state-override keys eth_simulateV1 accepts (others → -32602).
fn checkStateOvKeys(ar: Allocator, v: json.Value) !?[]const u8 {
    if (v != .object) return null;
    var it = v.object.iterator();
    while (it.next()) |kv| {
        if (kv.value_ptr.* != .object) continue;
        var kit = kv.value_ptr.object.iterator();
        while (kit.next()) |f| {
            const k = f.key_ptr.*;
            inline for (.{ "balance", "nonce", "code", "state", "stateDiff", "movePrecompileToAddress" }) |ok| {
                if (std.mem.eql(u8, k, ok)) break;
            } else return try std.fmt.allocPrint(ar, "unknown account override key \"{s}\"", .{k});
        }
    }
    return null;
}

/// Log collection per call frame (+ transfer logs): a frame's entries are
/// dropped when it fails, else appended to its parent's.
const Collector = struct {
    ar: Allocator,
    transfers: bool,
    frames: std.ArrayList(std.ArrayList(Entry)) = .empty,
    failed: bool = false,
    done: bool = false,

    const Entry = struct { log: state_mod.Log, transfer: bool };

    fn tracer(c: *Collector) interp.Tracer {
        return .{ .ctx = c, .vt = &vt };
    }

    const vt: interp.Tracer.VTable = .{ .enter = onEnter, .exit = onExit, .log = onLog };

    fn onEnter(ctx: *anyopaque, e: *const interp.Enter) Allocator.Error!void {
        const c: *Collector = @ptrCast(@alignCast(ctx));
        try c.frames.append(c.ar, .empty);
        if (!c.transfers or !e.has_value or e.value == 0) return;
        switch (e.kind) {
            .delegatecall, .staticcall, .callcode => return,
            else => {},
        }
        const topics = try c.ar.alloc(Hash, 3);
        topics[0] = transfer_topic;
        topics[1] = @splat(0);
        @memcpy(topics[1][12..], &e.from);
        topics[2] = @splat(0);
        @memcpy(topics[2][12..], &e.to);
        const data = try c.ar.alloc(u8, 32);
        data[0..32].* = P.u256ToBytes(e.value);
        try c.frames.items[c.frames.items.len - 1].append(c.ar, .{ .log = .{ .address = transfer_address, .topics = topics, .data = data }, .transfer = true });
    }

    fn onExit(ctx: *anyopaque, e: *const interp.Exit) Allocator.Error!void {
        const c: *Collector = @ptrCast(@alignCast(ctx));
        if (c.frames.items.len == 0) return;
        const top = c.frames.pop().?;
        if (e.err != null) {
            if (c.frames.items.len == 0) c.failed = true;
            return;
        }
        if (c.frames.items.len == 0) {
            // The transaction's frame: keep its entries at the bottom slot.
            try c.frames.append(c.ar, top);
            c.done = true;
            return;
        }
        try c.frames.items[c.frames.items.len - 1].appendSlice(c.ar, top.items);
    }

    fn onLog(ctx: *anyopaque, l: *const state_mod.Log, index: usize) Allocator.Error!void {
        _ = index;
        const c: *Collector = @ptrCast(@alignCast(ctx));
        if (c.frames.items.len == 0) return;
        const topics = try c.ar.dupe(Hash, l.topics);
        const data = try c.ar.dupe(u8, l.data);
        try c.frames.items[c.frames.items.len - 1].append(c.ar, .{ .log = .{ .address = l.address, .topics = topics, .data = data }, .transfer = false });
    }

    fn entries(c: *const Collector) []const Entry {
        if (!c.done or c.frames.items.len == 0) return &.{};
        return c.frames.items[0].items;
    }
};

const CallRes = struct {
    hash: Hash,
    d: txdec.Decoded,
    done: call_mod.Done,
    logs: []const Collector.Entry,
};

/// The call as an unsigned transaction (v = r = s = 0): its encoding and type.
fn encodeTx(ar: Allocator, chain_id: u256, a: *const call_mod.Args, nonce: u64) !struct { enc: []const u8, ty: u8 } {
    var f: std.ArrayList(u8) = .empty;
    const ty: u8 = if (a.gas_price != null and a.blob_hashes == null and a.authorizations == null) 0 else if (a.blob_hashes != null) 3 else if (a.authorizations != null) 4 else 2;
    const m = try rlp.beginList(&f, ar);
    if (ty == 0) {
        try rlp.appendUint(&f, ar, nonce);
        try rlp.appendUint(&f, ar, a.gas_price.?);
        try rlp.appendUint(&f, ar, a.gas);
        try rlp.appendBytes(&f, ar, if (a.to) |*t| t else "");
        try rlp.appendUint(&f, ar, a.value);
        try rlp.appendBytes(&f, ar, a.data);
        try rlp.appendUint(&f, ar, @as(u8, 0));
        try rlp.appendUint(&f, ar, @as(u8, 0));
        try rlp.appendUint(&f, ar, @as(u8, 0));
        rlp.endList(&f, m);
        return .{ .enc = f.items, .ty = 0 };
    }
    try rlp.appendUint(&f, ar, chain_id);
    try rlp.appendUint(&f, ar, nonce);
    try rlp.appendUint(&f, ar, a.max_priority_fee orelse a.gas_price orelse 0);
    try rlp.appendUint(&f, ar, a.max_fee orelse a.gas_price orelse 0);
    try rlp.appendUint(&f, ar, a.gas);
    try rlp.appendBytes(&f, ar, if (a.to) |*t| t else "");
    try rlp.appendUint(&f, ar, a.value);
    try rlp.appendBytes(&f, ar, a.data);
    const al = try rlp.beginList(&f, ar);
    for (a.access_list) |e| {
        const em = try rlp.beginList(&f, ar);
        try rlp.appendBytes(&f, ar, &e.address);
        const km = try rlp.beginList(&f, ar);
        for (e.keys) |k| try rlp.appendBytes(&f, ar, &P.u256ToBytes(k));
        rlp.endList(&f, km);
        rlp.endList(&f, em);
    }
    rlp.endList(&f, al);
    if (ty == 3) {
        try rlp.appendUint(&f, ar, a.max_fee_per_blob_gas orelse 0);
        const hm = try rlp.beginList(&f, ar);
        for (a.blob_hashes.?) |h| try rlp.appendBytes(&f, ar, &h);
        rlp.endList(&f, hm);
    }
    if (ty == 4) {
        const am = try rlp.beginList(&f, ar);
        for (a.authorizations.?) |au| {
            const om = try rlp.beginList(&f, ar);
            try rlp.appendUint(&f, ar, au.chain_id);
            try rlp.appendBytes(&f, ar, &au.address);
            try rlp.appendUint(&f, ar, au.nonce);
            try rlp.appendUint(&f, ar, au.y_parity);
            try rlp.appendUint(&f, ar, au.r);
            try rlp.appendUint(&f, ar, au.s);
            rlp.endList(&f, om);
        }
        rlp.endList(&f, am);
    }
    try rlp.appendUint(&f, ar, @as(u8, 0));
    try rlp.appendUint(&f, ar, @as(u8, 0));
    try rlp.appendUint(&f, ar, @as(u8, 0));
    rlp.endList(&f, m);
    const out = try ar.alloc(u8, f.items.len + 1);
    out[0] = ty;
    @memcpy(out[1..], f.items);
    return .{ .enc = out, .ty = ty };
}

fn invalidOutcome(ar: Allocator, st: *state_mod.State, args: *const call_mod.Args, why: call_mod.Invalid) !Outcome {
    const msg = try eth.invalidMessage(ar, st, args, why);
    const code: i32 = switch (why) {
        .fee_cap_too_low => -38012,
        .intrinsic_gas_too_low, .floor_data_gas => -38013,
        .insufficient_funds => -38014,
        .gas_limit_too_high => -38015,
        .initcode_size_exceeded => -38025,
        .nonce_is_max => rpc.internal_error, // as the golden (geth)
        else => rpc.invalid_params,
    };
    return err(code, msg);
}

pub fn simulateV1(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len < 1 or params.len > 2 or params[0] != .object) return eth.bad();
    if (n.st.backend != null) return eth.serverError("eth_simulateV1 is not available in disk mode yet");
    const po = params[0].object;
    const bscs_v = po.get("blockStateCalls") orelse return eth.badMsg("missing blockStateCalls");
    if (bscs_v != .array) return eth.bad();
    const flag = struct {
        fn f(o: json.ObjectMap, name: []const u8) ?bool {
            const x = o.get(name) orelse return false;
            return switch (x) {
                .bool => |b| b,
                .null => false,
                else => null,
            };
        }
    }.f;
    const trace_transfers = flag(po, "traceTransfers") orelse return eth.bad();
    const validation = flag(po, "validation") orelse return eth.bad();
    const full_txs = flag(po, "returnFullTransactions") orelse return eth.bad();
    if (bscs_v.array.items.len > max_blocks) return err(-38026, "too many blocks");
    const base_hash = switch (try eth.stateBlock(n, params, 1)) {
        .hash => |h| h,
        .err => |o| return o,
    };
    const base = n.blockNode(base_hash).?;

    // Parse everything first (errors before any execution).
    const Bsc = struct { ov: BlockOv, state_ov: []const eth.Override, calls: []const json.Value };
    const bscs = try ar.alloc(Bsc, bscs_v.array.items.len);
    var ncalls: usize = 0;
    for (bscs_v.array.items, bscs) |bv, *b| {
        if (bv != .object) return eth.bad();
        const bo = bv.object;
        b.ov = switch (try parseBlockOv(ar, bo.get("blockOverrides"))) {
            .ok => |o| o,
            .bad => |m| return eth.badMsg(m),
        };
        b.state_ov = &.{};
        if (bo.get("stateOverrides")) |sv| if (sv != .null) {
            if (try checkStateOvKeys(ar, sv)) |m| return eth.badMsg(m);
            var msg: []const u8 = "invalid state overrides";
            b.state_ov = try eth.parseOverrides(ar, sv, &msg) orelse return eth.badMsg(msg);
        };
        b.calls = &.{};
        if (bo.get("calls")) |cv| if (cv != .null) {
            if (cv != .array) return eth.bad();
            b.calls = cv.array.items;
        };
        ncalls += b.calls.len;
    }
    if (ncalls > max_calls) return err(-38026, "too many calls");

    // Block numbers / times (defaults filled, then checked).
    var prev_num = base.header.number;
    var prev_time = base.header.timestamp;
    var total_blocks: usize = 0;
    for (bscs) |*b| {
        const num = b.ov.number orelse prev_num + 1;
        if (num <= prev_num) return err(-38020, try std.fmt.allocPrint(ar, "block numbers must be in order: {d} <= {d}", .{ num, prev_num }));
        total_blocks += @intCast(@min(num - prev_num, max_blocks + 1));
        if (total_blocks > max_blocks) return err(-38026, "too many blocks");
        // Filled blocks advance the time by 12 each (geth): the block must come after the last filler.
        const filled_time = prev_time + block_time * (num - prev_num - 1);
        const t = b.ov.time orelse filled_time + block_time;
        if (t <= filled_time) return err(-38021, try std.fmt.allocPrint(ar, "block timestamps must be in order: {d} <= {d}", .{ t, filled_time }));
        b.ov.number = num;
        b.ov.time = t;
        prev_num = num;
        prev_time = t;
    }

    const moved = eth.enter(n, base_hash) catch |e| return eth.enterError(e);
    defer if (moved) eth.restore(n);
    const st = n.st;
    var rolled = false;
    defer if (!rolled) st.rollbackBlock() catch |e| std.log.err("eth_simulateV1: rollback: {t}", .{e});

    // BLOCKHASH: the base block's ancestry, then each simulated block.
    var hashes: std.ArrayList(Hash) = .empty;
    var hashes_base: u64 = base.header.number;
    {
        const anc = try n.tree.ancestry(ar, base_hash);
        try hashes.appendSlice(ar, anc.hashes);
        hashes_base = anc.base;
    }
    var budget: u64 = n.user_opts.gas_cap;
    var parent: blk.Header = base.header;
    var out: Writer.Allocating = .init(ar);
    const w = &out.writer;
    w.writeByte('[') catch return error.OutOfMemory;
    var first_block = true;
    for (bscs) |*b| {
        const num = b.ov.number.?;
        // Gap: empty blocks in between.
        while (parent.number + 1 < num) {
            const r = try runBlock(n, ar, st, &parent, .{ .number = parent.number + 1, .time = parent.timestamp + block_time }, &.{}, &.{}, &hashes, hashes_base, validation, trace_transfers, &budget);
            switch (r) {
                .err => |o| return o,
                .ok => |sb| {
                    try writeBlock(w, n, ar, &sb, full_txs, &first_block);
                    parent = sb.header;
                },
            }
        }
        const r = try runBlock(n, ar, st, &parent, b.ov, b.state_ov, b.calls, &hashes, hashes_base, validation, trace_transfers, &budget);
        switch (r) {
            .err => |o| return o,
            .ok => |sb| {
                try writeBlock(w, n, ar, &sb, full_txs, &first_block);
                parent = sb.header;
            },
        }
    }
    w.writeByte(']') catch return error.OutOfMemory;
    rolled = true;
    st.rollbackBlock() catch return error.StateStore;
    return .{ .result = out.written() };
}

const SimBlock = struct {
    header: blk.Header,
    calls: []const CallRes,
    withdrawals: []const blk.Withdrawal,
    size: usize,
};

fn runBlock(n: *Node, ar: Allocator, st: *state_mod.State, parent: *const blk.Header, ov: BlockOv, state_ov: []const eth.Override, calls_v: []const json.Value, hashes: *std.ArrayList(Hash), hashes_base: u64, validation: bool, trace_transfers: bool, budget: *u64) !union(enum) { ok: SimBlock, err: Outcome } {
    const time = ov.time orelse parent.timestamp + block_time;
    const cfg = n.spec.configAt(time) orelse return .{ .err = eth.serverError("fork of the simulated block not supported") };
    var h: blk.Header = .{
        .parent_hash = parent.hash,
        .ommers_hash = blk.empty_ommers_hash,
        .coinbase = ov.coinbase orelse @splat(0),
        .state_root = @splat(0),
        .transactions_root = trie.empty_root,
        .receipts_root = trie.empty_root,
        .logs_bloom = @splat(0),
        .difficulty = 0,
        .number = ov.number orelse parent.number + 1,
        .gas_limit = ov.gas_limit orelse parent.gas_limit,
        .gas_used = 0,
        .timestamp = time,
        .extra_data = "",
        .prev_randao = ov.randao orelse @splat(0),
        .nonce = @splat(0),
        .base_fee = 0,
        .withdrawals_root = trie.empty_root,
        .blob_gas_used = 0,
        .excess_blob_gas = 0,
        .parent_beacon_block_root = @splat(0),
        .requests_hash = @splat(0),
        .hash = @splat(0),
        .no_requests_hash = !cfg.fork.atLeast(.prague),
        .no_blob_fields = !cfg.fork.atLeast(.cancun),
    };
    if (cfg.fork.atLeast(.cancun)) h.excess_blob_gas = blk.excessBlobGas(&cfg, parent);
    h.base_fee = ov.base_fee orelse if (validation) blk.baseFee(parent) else 0;
    var env = blk.blockEnv(&cfg, &h, hashes.items, hashes_base);
    if (ov.blob_base_fee) |x| env.blob_base_fee = x else if (!validation) env.blob_base_fee = 0;

    // State overrides first, then the system calls.
    try eth.applyOverrides(st, n.gpa, state_ov);
    if (cfg.fork.atLeast(.cancun)) _ = try blk.systemCall(n.gpa, ar, st, env, blk.beacon_roots_address, &h.parent_beacon_block_root);
    if (cfg.fork.atLeast(.prague)) _ = try blk.systemCall(n.gpa, ar, st, env, blk.history_storage_address, &h.parent_hash);

    const calls = try ar.alloc(CallRes, calls_v.len);
    const receipts = try ar.alloc([]const u8, calls_v.len);
    const encs = try ar.alloc([]const u8, calls_v.len);
    var gas_used: u64 = 0;
    var blob_gas: u64 = 0;
    var deposits: std.ArrayList(u8) = .empty;
    for (calls_v, calls, receipts, encs) |cv, *cr, *rc, *te| {
        var msg: []const u8 = undefined;
        const p = try eth.parseCallArgs(ar, n.spec.chain_id, cv, &msg) orelse return .{ .err = eth.badMsg(msg) };
        var args = p.args;
        const remaining = h.gas_limit - gas_used;
        if (p.gas) |g| {
            if (g > remaining) return .{ .err = err(-38015, try std.fmt.allocPrint(ar, "block gas limit reached: {d} > {d}", .{ g, remaining })) };
            args.gas = @min(g, budget.*);
        } else {
            var g = @min(remaining, budget.*);
            if (cfg.fork.atLeast(.osaka)) g = @min(g, evm_tx.max_tx_gas_osaka);
            args.gas = g;
        }
        var want_nonce: ?u64 = null;
        if (cv.object.get("nonce")) |x| if (x != .null) {
            want_nonce = eth.qty(u64, x) orelse return .{ .err = eth.bad() };
        };
        const nonce_before = st.nonce(args.from);
        var col: Collector = .{ .ar = ar, .transfers = trace_transfers };
        const tr = col.tracer();
        // Validation: the block's base fee applies to every call (no zero-price relaxation).
        const cenv = if (validation) env else call_mod.adjustEnv(env, &args);
        if (validation) {
            // geth's preCheck order: nonce (too low / too high / max), then fees.
            if (want_nonce) |wn| {
                if (wn < nonce_before) return .{ .err = err(-38010, try std.fmt.allocPrint(ar, "nonce too low: address 0x{x}, tx: {d} state: {d}", .{ &args.from, wn, nonce_before })) };
                if (wn > nonce_before) return .{ .err = err(-38011, try std.fmt.allocPrint(ar, "nonce too high: address 0x{x}, tx: {d} state: {d}", .{ &args.from, wn, nonce_before })) };
            }
            if (nonce_before == std.math.maxInt(u64)) return .{ .err = try invalidOutcome(ar, st, &args, .nonce_is_max) };
            const pr = args.prices(env.base_fee);
            if (pr.fee_cap < env.base_fee) return .{ .err = err(-38012, try std.fmt.allocPrint(ar, "max fee per gas less than block base fee: address 0x{x}, maxFeePerGas: {d}, baseFee: {d}", .{ &args.from, pr.fee_cap, env.base_fee })) };
        }
        const res = try call_mod.executeSim(n.gpa, ar, st, cenv, &args, .{ .tracer = &tr });
        const done = switch (res) {
            .invalid => |why| return .{ .err = try invalidOutcome(ar, st, &args, why) },
            .nonce_low => |have| return .{ .err = err(-38010, try std.fmt.allocPrint(ar, "nonce too low: address 0x{x}, tx: {d} state: {d}", .{ &args.from, want_nonce.?, have })) },
            .nonce_high => |have| return .{ .err = err(-38011, try std.fmt.allocPrint(ar, "nonce too high: address 0x{x}, tx: {d} state: {d}", .{ &args.from, want_nonce.?, have })) },
            .done => |d| d,
        };
        budget.* -|= done.gas_used;
        gas_used += done.gas_used;
        if (args.blob_hashes) |bh| blob_gas += evm_tx.blob_gas_per_blob * bh.len;
        const enc = try encodeTx(ar, n.spec.chain_id, &args, nonce_before);
        te.* = enc.enc;
        const hash = P.keccak(enc.enc);
        // Receipt: the real logs only (transfer logs are not in blooms / receipts).
        var real: std.ArrayList(state_mod.Log) = .empty;
        for (col.entries()) |e| if (!e.transfer) try real.append(ar, e.log);
        var bloom: blk.Bloom = @splat(0);
        for (real.items) |l| {
            blk.addToBloom(&bloom, &l.address);
            for (l.topics) |t| blk.addToBloom(&bloom, &t);
            if (cfg.fork.atLeast(.prague) and std.mem.eql(u8, &l.address, &blk.deposit_contract_address) and l.topics.len > 0 and std.mem.eql(u8, &l.topics[0], &blk.deposit_event_topic)) try blk.depositData(&deposits, ar, l.data);
        }
        for (&h.logs_bloom, bloom) |*a, x| a.* |= x;
        rc.* = try blk.encodeReceipt(ar, enc.ty, done.status == .success, gas_used, &bloom, real.items);
        const tx: evm_tx.Tx = .{ .sender = args.from, .to = args.to, .nonce = nonce_before, .gas_limit = args.gas, .gas_price = args.gas_price, .max_fee = args.max_fee orelse args.gas_price orelse 0, .max_priority_fee = args.max_priority_fee orelse args.gas_price orelse 0, .value = args.value, .data = args.data, .access_list = args.access_list, .blob_hashes = args.blob_hashes, .max_fee_per_blob_gas = args.max_fee_per_blob_gas orelse 0, .authorizations = args.authorizations };
        cr.* = .{ .hash = hash, .d = .{ .tx_type = enc.ty, .tx = tx, .hash = hash, .encoding = enc.enc }, .done = done, .logs = col.entries() };
    }
    for (ov.withdrawals) |wd| try st.addBalance(wd.address, @as(u256, wd.amount_gwei) * 1_000_000_000);
    st.endTx();
    if (cfg.fork.atLeast(.prague)) {
        const wr = try blk.systemCall(n.gpa, ar, st, env, blk.withdrawal_request_address, "");
        const cr = try blk.systemCall(n.gpa, ar, st, env, blk.consolidation_request_address, "");
        var req_hasher = std.crypto.hash.sha2.Sha256.init(.{});
        for ([_]struct { t: u8, d: []const u8 }{ .{ .t = 0, .d = deposits.items }, .{ .t = 1, .d = if (wr) |x| x.output else "" }, .{ .t = 2, .d = if (cr) |x| x.output else "" } }) |req| {
            if (req.d.len == 0) continue;
            var one = std.crypto.hash.sha2.Sha256.init(.{});
            one.update(&.{req.t});
            one.update(req.d);
            req_hasher.update(&one.finalResult());
        }
        h.requests_hash = req_hasher.finalResult();
    }
    h.gas_used = gas_used;
    h.blob_gas_used = blob_gas;
    h.transactions_root = try trie.orderedRoot(ar, encs);
    h.receipts_root = try trie.orderedRoot(ar, receipts);
    var wraw = try ar.alloc([]const u8, ov.withdrawals.len);
    for (ov.withdrawals, 0..) |wd, i| {
        var wb: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&wb, ar);
        try rlp.appendUint(&wb, ar, wd.index);
        try rlp.appendUint(&wb, ar, wd.validator_index);
        try rlp.appendBytes(&wb, ar, &wd.address);
        try rlp.appendUint(&wb, ar, wd.amount_gwei);
        rlp.endList(&wb, m);
        wraw[i] = wb.items;
    }
    h.withdrawals_root = try trie.orderedRoot(ar, wraw);
    h.state_root = st.commitRoot() catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.StateStore,
    };
    const hdr_rlp = try blk.encodeHeader(ar, &h);
    h.hash = P.keccak(hdr_rlp);
    try hashes.append(ar, h.hash);
    // Block size: rlp([header, txs, [], withdrawals]).
    var body: usize = hdr_rlp.len;
    var txs_len: usize = 0;
    for (encs) |e| txs_len += rlpStrLen(e, e.len > 0 and e[0] < 0x80);
    body += listLen(txs_len) + 1;
    var wl: usize = 0;
    for (wraw) |x| wl += x.len;
    body += listLen(wl);
    return .{ .ok = .{ .header = h, .calls = calls, .withdrawals = ov.withdrawals, .size = listLen(body) } };
}

fn listLen(payload: usize) usize {
    if (payload < 56) return payload + 1;
    var k: usize = 0;
    var x = payload;
    while (x > 0) : (x >>= 8) k += 1;
    return payload + 1 + k;
}

/// RLP size of a tx in a block body: typed txs are byte strings, legacy ones lists (as is).
fn rlpStrLen(e: []const u8, typed: bool) usize {
    if (!typed) return e.len;
    return listLen(e.len); // same header sizes for strings and lists
}

fn writeBlock(w: *Writer, n: *Node, ar: Allocator, b: *const SimBlock, full: bool, first: *bool) !void {
    _ = ar;
    (struct {
        fn f(ww: *Writer, nn: *Node, bb: *const SimBlock, ff: bool, fi: *bool) Writer.Error!void {
            if (!fi.*) try ww.writeByte(',');
            fi.* = false;
            try ww.writeByte('{');
            try eth.writeHeaderFields(ww, &bb.header);
            try ww.writeAll(",\"calls\":[");
            var log_i: usize = 0;
            for (bb.calls, 0..) |*c, ci| {
                if (ci > 0) try ww.writeByte(',');
                const ok = c.done.status == .success;
                // A failed call: no return data (a revert's data is the error's `data`), as geth.
                try ww.print("{{\"returnData\":\"0x{x}\",\"logs\":[", .{if (ok) c.done.output else ""});
                if (ok) for (c.logs, 0..) |*e, li| {
                    if (li > 0) try ww.writeByte(',');
                    try eth.writeLogR(ww, &e.log, &bb.header, &c.hash, ci, log_i, false);
                    log_i += 1;
                };
                try ww.print("],\"gasUsed\":\"0x{x}\",\"maxUsedGas\":\"0x{x}\",\"status\":\"0x{x}\"", .{ c.done.gas_used, c.done.peak_gas, @intFromBool(ok) });
                if (!ok) {
                    if (c.done.status == .revert) {
                        var buf: [512]u8 = undefined;
                        var fba = std.heap.FixedBufferAllocator.init(&buf);
                        const m = call_mod.revertMessage(fba.allocator(), c.done.output) catch "execution reverted";
                        try ww.print(",\"error\":{{\"code\":3,\"message\":\"{s}\",\"data\":\"0x{x}\"}}", .{ m, c.done.output });
                    } else try ww.print(",\"error\":{{\"code\":-32015,\"message\":\"{s}\"}}", .{eth.halt_message});
                }
                try ww.writeByte('}');
            }
            try ww.print("],\"size\":\"0x{x}\",\"transactions\":[", .{bb.size});
            for (bb.calls, 0..) |*c, ci| {
                if (ci > 0) try ww.writeByte(',');
                if (ff) try eth.writeTx(ww, nn, &c.d, .{ .header = &bb.header, .index = ci }) else try ww.print("\"0x{x}\"", .{&c.hash});
            }
            try ww.writeAll("],\"uncles\":[],\"withdrawals\":[");
            for (bb.withdrawals, 0..) |wd, i| try ww.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
            try ww.writeAll("]}");
        }
    }).f(w, n, b, full, first) catch return error.OutOfMemory;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn simulate(ar: Allocator, h: rpc.Handler, params: []const u8) !json.Value {
    return eth.rpcValue(ar, h, "eth_simulateV1", params);
}

test "simulate: chained blocks, overrides, validation errors, transfers, reverts, limits" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: eth.TestChain = undefined;
    try eth.testChain(&t, ar);
    defer t.deinit();
    const h = eth.handler(t.n);
    const root0 = try t.n.st.stateRoot(testing.allocator);
    const c0 = "0xc000000000000000000000000000000000000000";
    const c1 = "0xc100000000000000000000000000000000000000";
    const contract = try std.fmt.allocPrint(ar, "0x{x}", .{&t.contract});

    // Two blocks: fund c0, send 1000 to c1 (traceTransfers: 1 transfer log), then c1 → c2 in block 2.
    const v = try simulate(ar, h, try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"stateOverrides\":{{\"{s}\":{{\"balance\":\"0x3e8\"}}}},\"calls\":[{{\"from\":\"{s}\",\"to\":\"{s}\",\"value\":\"0x3e8\"}}]}},{{\"calls\":[{{\"from\":\"{s}\",\"to\":\"0xc200000000000000000000000000000000000000\",\"value\":\"0x3e8\"}},{{\"from\":\"{s}\",\"to\":\"{s}\",\"input\":\"0x010203\"}}]}}],\"traceTransfers\":true}},\"latest\"]", .{ c0, c0, c1, c1, c0, contract }));
    const blocks = v.object.get("result").?.array.items;
    try testing.expectEqual(@as(usize, 2), blocks.len);
    const b1 = blocks[0].object;
    const b2 = blocks[1].object;
    try testing.expectEqualStrings("0x4", b1.get("number").?.string);
    try testing.expectEqualStrings("0x5", b2.get("number").?.string);
    try testing.expectEqualStrings(b1.get("hash").?.string, b2.get("parentHash").?.string);
    try testing.expectEqualStrings("0x0", b1.get("baseFeePerGas").?.string);
    const call1 = b1.get("calls").?.array.items[0].object;
    try testing.expectEqualStrings("0x1", call1.get("status").?.string);
    try testing.expectEqualStrings("0x5208", call1.get("gasUsed").?.string);
    const tl = call1.get("logs").?.array.items;
    try testing.expectEqual(@as(usize, 1), tl.len);
    try testing.expectEqualStrings("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", tl[0].object.get("address").?.string);
    try testing.expectEqualStrings("0x00000000000000000000000000000000000000000000000000000000000003e8", tl[0].object.get("data").?.string);
    // Transfer logs are not in the bloom: block 1's bloom is empty.
    try testing.expect(std.mem.indexOfNone(u8, b1.get("logsBloom").?.string[2..], "0") == null);
    const calls2 = b2.get("calls").?.array.items;
    try testing.expectEqualStrings("0x1", calls2[0].object.get("status").?.string);
    // The contract call: transfer log first? (no value) → only the LOG1, logIndex 1 after c1→c2's transfer.
    const l2 = calls2[1].object.get("logs").?.array.items;
    try testing.expectEqual(@as(usize, 1), l2.len);
    try testing.expectEqualStrings(contract, l2[0].object.get("address").?.string);
    try testing.expectEqualStrings("0x1", l2[0].object.get("logIndex").?.string);
    try testing.expectEqual(@as(usize, 2), b2.get("transactions").?.array.items.len);
    // The state is untouched afterwards.
    try testing.expect(std.mem.eql(u8, &root0, &(try t.n.st.stateRoot(testing.allocator))));
    try testing.expect(eth.eql(t.n.tree.at, t.n.tree.head));

    // Revert → error 3 in the call result (status 0), the simulation goes on.
    const rv = try simulate(ar, h, try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"to\":\"{s}\",\"input\":\"0x02\"}},{{\"to\":\"{s}\",\"input\":\"0x03\"}}]}}]}}]", .{ contract, contract }));
    const rcalls = rv.object.get("result").?.array.items[0].object.get("calls").?.array.items;
    try testing.expectEqualStrings("0x0", rcalls[0].object.get("status").?.string);
    try testing.expectEqual(@as(i64, 3), rcalls[0].object.get("error").?.object.get("code").?.integer);
    try testing.expectEqualStrings("execution reverted: assert(false)", rcalls[0].object.get("error").?.object.get("message").?.string);
    try testing.expectEqual(@as(i64, -32015), rcalls[1].object.get("error").?.object.get("code").?.integer);

    // Validation: nonce too low / high, base fee too low; funds; block gas; ordering; limits; keys.
    const codes = [_]struct { []const u8, i64 }{
        .{ try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"from\":\"0x{x}\",\"to\":\"{s}\",\"nonce\":\"0x0\",\"maxFeePerGas\":\"0x3b9aca00\"}}]}}],\"validation\":true}}]", .{ &t.sender, c1 }), -38010 },
        .{ try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"from\":\"0x{x}\",\"to\":\"{s}\",\"nonce\":\"0x9\",\"maxFeePerGas\":\"0x3b9aca00\"}}]}}],\"validation\":true}}]", .{ &t.sender, c1 }), -38011 },
        .{ try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"from\":\"0x{x}\",\"to\":\"{s}\"}}]}}],\"validation\":true}}]", .{ &t.sender, c1 }), -38012 },
        .{ try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"from\":\"{s}\",\"to\":\"{s}\",\"value\":\"0x1\"}}]}}]}}]", .{ c0, c1 }), -38014 },
        .{ try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"from\":\"{s}\",\"to\":\"{s}\",\"gas\":\"0x5000\"}}]}}]}}]", .{ c0, c1 }), -38013 },
        .{ try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"blockOverrides\":{{\"gasLimit\":\"0x5208\"}},\"calls\":[{{\"from\":\"{s}\",\"to\":\"{s}\"}},{{\"from\":\"{s}\",\"to\":\"{s}\",\"gas\":\"0x5208\"}}]}}]}}]", .{ c0, c1, c0, c1 }), -38015 },
        .{ "[{\"blockStateCalls\":[{\"blockOverrides\":{\"number\":\"0x9\"}},{\"blockOverrides\":{\"number\":\"0x8\"}}]}]", -38020 },
        .{ "[{\"blockStateCalls\":[{\"blockOverrides\":{\"time\":\"0x9999\"}},{\"blockOverrides\":{\"time\":\"0x9998\"}}]}]", -38021 },
        .{ "[{\"blockStateCalls\":[{\"blockOverrides\":{\"number\":\"0x1000\"}}]}]", -38026 },
        .{ "[{\"blockStateCalls\":[{\"blockOverrides\":{\"difficulty\":\"0x1\"}}]}]", -32602 },
        .{ "[{\"blockStateCalls\":[{\"blockOverrides\":{\"foo\":\"0x1\"}}]}]", -32602 },
        .{ "[{\"blockStateCalls\":[{\"stateOverrides\":{\"0xc000000000000000000000000000000000000000\":{\"foo\":\"0x1\"}}}]}]", -32602 },
    };
    for (codes) |c| {
        const r = try simulate(ar, h, c[0]);
        const e = r.object.get("error") orelse {
            std.debug.print("{s} → {f}\n", .{ c[0], json.fmt(r, .{}) });
            return error.ExpectedError;
        };
        testing.expectEqual(c[1], e.object.get("code").?.integer) catch |x| {
            std.debug.print("{s} → {f}\n", .{ c[0], json.fmt(r, .{}) });
            return x;
        };
    }
    // Validation on with the right nonce + fees: succeeds; base fee computed from the parent (≠ 0).
    const ok = try simulate(ar, h, try std.fmt.allocPrint(ar, "[{{\"blockStateCalls\":[{{\"calls\":[{{\"from\":\"0x{x}\",\"to\":\"{s}\",\"nonce\":\"0x3\",\"maxFeePerGas\":\"0x3b9aca00\",\"maxPriorityFeePerGas\":\"0x1\"}}]}}],\"validation\":true,\"returnFullTransactions\":true}}]", .{ &t.sender, c1 }));
    const ob = ok.object.get("result").?.array.items[0].object;
    try testing.expect(!std.mem.eql(u8, "0x0", ob.get("baseFeePerGas").?.string));
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&t.sender}), ob.get("transactions").?.array.items[0].object.get("from").?.string);
    // A gap: number +3 → 3 blocks (2 empty fillers), BLOCKHASH-visible chain.
    const gap = try simulate(ar, h, "[{\"blockStateCalls\":[{\"blockOverrides\":{\"number\":\"0x6\"}}]}]");
    try testing.expectEqual(@as(usize, 3), gap.object.get("result").?.array.items.len);
    try testing.expect(std.mem.eql(u8, &root0, &(try t.n.st.stateRoot(testing.allocator))));
}
