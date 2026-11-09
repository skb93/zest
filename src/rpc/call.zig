//! Message execution for `eth_call` / `eth_estimateGas` / `eth_createAccessList`
//! (geth `core.ApplyMessage` with the eth_call relaxations) on the node's
//! working `State`. The caller rolls the state back afterwards
//! (`State.rollbackBlock`): nothing a call does is kept.
//!
//! Differences from block execution (`evm/transaction.zig`), as geth's
//! `doCall`: the nonce is not checked (the account nonce is used), the sender
//! may have code, the block gas limit is not enforced, and when the effective
//! gas price is zero (no fee fields, or all zero) the block's base fee is
//! treated as zero (also for the BASEFEE opcode), likewise the blob base fee
//! when `maxFeePerBlobGas` is zero/absent. Everything else is the consensus
//! rule set of the block's fork (Cancun / Prague / Osaka gates as in
//! `evm/transaction.zig`): intrinsic gas + EIP-7623 floor (Prague), EIP-7825 cap
//! (Osaka), initcode size, fee cap ≥ base fee, tip ≤ fee cap, balance ≥
//! gas·feeCap + value (+ blob gas), blob and set-code tx shape, EIP-2929 warm
//! set + access list, EIP-7702 authorizations, refunds.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const state_mod = @import("../evm/state.zig");
const interp = @import("../evm/interpreter.zig");
const precompiles = @import("../evm/precompiles.zig");
const evm_tx = @import("../evm/transaction.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

/// A call request (TransactionArgs) with defaults resolved by the caller.
pub const Args = struct {
    from: Address = P.zero_address,
    to: ?Address = null,
    gas: u64,
    /// Legacy `gasPrice` (exclusive with the 1559 fields).
    gas_price: ?u256 = null,
    max_fee: ?u256 = null,
    max_priority_fee: ?u256 = null,
    value: u256 = 0,
    data: []const u8 = "",
    access_list: []const evm_tx.AccessListEntry = &.{},
    blob_hashes: ?[]const Hash = null,
    max_fee_per_blob_gas: ?u256 = null,
    authorizations: ?[]const evm_tx.Authorization = null,

    /// geth `ToMessage`: (fee cap, tip cap, effective gas price) at `base_fee`.
    pub fn prices(a: *const Args, base_fee: u256) struct { fee_cap: u256, tip: u256, price: u256 } {
        if (a.gas_price) |gp| return .{ .fee_cap = gp, .tip = gp, .price = gp };
        const cap = a.max_fee orelse 0;
        const tip = a.max_priority_fee orelse 0;
        if (cap == 0 and tip == 0) return .{ .fee_cap = 0, .tip = 0, .price = 0 };
        return .{ .fee_cap = cap, .tip = tip, .price = @min(cap, base_fee +| tip) };
    }
};

pub const Invalid = enum {
    blob_contract_creation,
    blob_zero_blobs,
    blob_invalid_versioned_hash,
    blob_count_exceeded,
    insufficient_max_fee_per_blob_gas,
    setcode_contract_creation,
    setcode_empty_authorizations,
    gas_limit_too_high,
    fee_cap_too_low,
    tip_above_fee_cap,
    intrinsic_gas_too_low,
    floor_data_gas,
    initcode_size_exceeded,
    insufficient_funds,
    nonce_is_max,
    type_not_supported,

    /// geth's error text (core/error.go).
    pub fn message(i: Invalid) []const u8 {
        return switch (i) {
            .blob_contract_creation => "blob transaction of type create",
            .blob_zero_blobs => "blob transaction missing blob hashes",
            .blob_invalid_versioned_hash => "blob with invalid hash version",
            .blob_count_exceeded => "blob transaction has too many blobs",
            .insufficient_max_fee_per_blob_gas => "max fee per blob gas less than block blob gas fee",
            .setcode_contract_creation => "set code transaction must not be a create transaction",
            .setcode_empty_authorizations => "EIP-7702 transaction with empty auth list",
            .gas_limit_too_high => "transaction gas limit too high",
            .fee_cap_too_low => "max fee per gas less than block base fee",
            .tip_above_fee_cap => "max priority fee per gas higher than max fee per gas",
            .intrinsic_gas_too_low => "intrinsic gas too low",
            .floor_data_gas => "insufficient gas for floor data gas cost",
            .initcode_size_exceeded => "max initcode size exceeded",
            .insufficient_funds => "insufficient funds for gas * price + value",
            .nonce_is_max => "nonce has max value",
            .type_not_supported => "transaction type not supported",
        };
    }
};

pub const Done = struct {
    status: interp.Status,
    /// Gas charged (after refund, at least the EIP-7623 floor).
    gas_used: u64,
    /// Gas consumed before the refund (geth `MaxUsedGas`).
    peak_gas: u64,
    /// Return data / revert data (in the caller's arena).
    output: []const u8,
    /// Created contract (create calls).
    created: ?Address = null,
};

pub const Outcome = union(enum) { invalid: Invalid, done: Done };

/// Where the sender, recipient, precompiles, coinbase (EIP-3651) and the
/// 7702 authorities were warmed: `eth_createAccessList` excludes them.
pub const Recorder = struct {
    /// Filled from the state's warm sets after execution (before cleanup).
    addrs: std.AutoArrayHashMapUnmanaged(Address, void) = .empty,
    slots: std.AutoArrayHashMapUnmanaged(state_mod.SlotKey, void) = .empty,
};

/// Execute `args` on `st` under `env` (already adjusted for the zero-price
/// rule by `adjustEnv`). The caller must roll the state back
/// (`rollbackBlock`) afterwards. `rec`: copy the warm sets out.
pub fn execute(gpa: Allocator, ar: Allocator, st: *State, env: interp.BlockEnv, args: *const Args, rec: ?*Recorder) interp.Internal!Outcome {
    return executeImpl(gpa, ar, st, env, args, rec, null, .{});
}

/// eth_simulateV1 (`simulate.zig`): a call as a block transaction would run —
/// the gas refund goes back to the sender and the tip to the coinbase (kept in
/// the state: the next call / block sees them), the hooks of `tracer` (log
/// collection, transfer logs) are called, and with `nonce` set (validation
/// mode) the account nonce must equal it. The caller rolls back at the end.
pub const SimOpts = struct { tracer: ?*const interp.Tracer = null, nonce: ?u64 = null };

pub fn executeSim(gpa: Allocator, ar: Allocator, st: *State, env: interp.BlockEnv, args: *const Args, opts: SimOpts) interp.Internal!union(enum) { invalid: Invalid, nonce_low: u64, nonce_high: u64, done: Done } {
    if (opts.nonce) |want| {
        const have = st.nonce(args.from);
        if (want < have) return .{ .nonce_low = have };
        if (want > have) return .{ .nonce_high = have };
    }
    return switch (try executeImpl(gpa, ar, st, env, args, null, opts.tracer, .{ .settle = true })) {
        .invalid => |i| .{ .invalid = i },
        .done => |d| .{ .done = d },
    };
}

const Extra = struct { settle: bool = false };

/// `execute` under an execution tracer (`debug_traceCall`): `tx_start` before
/// the sender is charged, every frame / opcode hook, then the gas refund to the
/// sender and the tip to the coinbase (as a transaction would; prestateTracer's
/// diff mode sees them) and `tx_end` with the gas used. The caller rolls back.
pub fn executeTraced(gpa: Allocator, ar: Allocator, st: *State, env: interp.BlockEnv, args: *const Args, tracer: *const interp.Tracer) interp.Internal!Outcome {
    return executeImpl(gpa, ar, st, env, args, null, tracer, .{ .settle = true });
}

fn executeImpl(gpa: Allocator, ar: Allocator, st: *State, env: interp.BlockEnv, args: *const Args, rec: ?*Recorder, tracer: ?*const interp.Tracer, x: Extra) interp.Internal!Outcome {
    const pr = args.prices(env.base_fee);
    if (args.blob_hashes) |hs| {
        if (!env.fork.atLeast(.cancun)) return .{ .invalid = .type_not_supported }; // EIP-4844
        if (args.to == null) return .{ .invalid = .blob_contract_creation };
        if (hs.len == 0) return .{ .invalid = .blob_zero_blobs };
        for (hs) |h| if (h[0] != 0x01) return .{ .invalid = .blob_invalid_versioned_hash };
        const per_tx: u64 = if (env.fork.atLeast(.osaka)) @min(evm_tx.max_blobs_per_tx_osaka, env.max_blobs_per_block) else env.max_blobs_per_block;
        if (hs.len > per_tx) return .{ .invalid = .blob_count_exceeded };
        if ((args.max_fee_per_blob_gas orelse 0) < env.blob_base_fee) return .{ .invalid = .insufficient_max_fee_per_blob_gas };
    }
    const prague = env.fork.atLeast(.prague);
    if (args.authorizations) |a| {
        if (!prague) return .{ .invalid = .type_not_supported };
        if (args.to == null) return .{ .invalid = .setcode_contract_creation };
        if (a.len == 0) return .{ .invalid = .setcode_empty_authorizations };
    }
    if (env.fork.atLeast(.osaka) and args.gas > evm_tx.max_tx_gas_osaka) return .{ .invalid = .gas_limit_too_high };
    // geth: skipped when the fee fields are all zero (the base fee is then zero too).
    if (pr.fee_cap != 0 or pr.tip != 0) {
        if (pr.tip > pr.fee_cap) return .{ .invalid = .tip_above_fee_cap };
        if (pr.fee_cap < env.base_fee) return .{ .invalid = .fee_cap_too_low };
    }
    const sender_nonce = st.nonce(args.from);
    if (sender_nonce == std.math.maxInt(u64)) return .{ .invalid = .nonce_is_max };

    const tx: evm_tx.Tx = .{
        .sender = args.from,
        .to = args.to,
        .nonce = sender_nonce,
        .gas_limit = args.gas,
        .value = args.value,
        .data = args.data,
        .access_list = args.access_list,
        .blob_hashes = args.blob_hashes,
        .authorizations = args.authorizations,
    };
    const ig = evm_tx.intrinsicGas(&tx);
    if (args.gas < ig.gas) return .{ .invalid = .intrinsic_gas_too_low };
    if (prague and args.gas < ig.floor) return .{ .invalid = .floor_data_gas }; // EIP-7623
    if (args.to == null and args.data.len > interp.max_initcode_size) return .{ .invalid = .initcode_size_exceeded };

    const blob_gas: u64 = if (args.blob_hashes) |hs| evm_tx.blob_gas_per_blob * hs.len else 0;
    {
        const need: u512 = @as(u512, args.gas) * pr.fee_cap + args.value + @as(u512, blob_gas) * (args.max_fee_per_blob_gas orelse 0);
        if (need > st.balance(args.from)) return .{ .invalid = .insufficient_funds };
    }
    var evm = interp.Evm.init(gpa, st, env, .{ .origin = args.from, .gas_price = pr.price, .blob_hashes = args.blob_hashes orelse &.{} });
    defer evm.deinit();
    if (tracer) |t| {
        evm.tracer = t;
        if (t.vt.tx_start) |h| try h(t.ctx, &evm, &tx);
    }
    const upfront: u256 = @as(u256, args.gas) * pr.price + @as(u256, blob_gas) * env.blob_base_fee;
    try st.subBalance(args.from, upfront);
    if (args.to != null) try st.setNonce(args.from, sender_nonce + 1);

    _ = try st.warmAddress(args.from);
    if (args.to) |to| _ = try st.warmAddress(to);
    _ = try st.warmAddress(env.coinbase);
    var wbuf: [precompiles.last + 1]u16 = undefined;
    for (precompiles.warmSet(env.fork, &wbuf)) |id| _ = try st.warmAddress(precompiles.address(id));
    for (args.access_list) |e| {
        _ = try st.warmAddress(e.address);
        for (e.keys) |k| _ = try st.warmSlot(e.address, k);
    }
    if (args.authorizations) |auths| for (auths) |*a| try evm_tx.applyAuthorization(st, env.chain_id, a);

    const exec_gas = args.gas - ig.gas;
    var r: interp.Result = undefined;
    if (args.to) |to| {
        const code = st.code(to);
        if (prague) if (state_mod.delegationTarget(code)) |d| {
            _ = try st.warmAddress(d);
        };
        const exe = evm.executable(to);
        r = try evm.call(.{
            .kind = .call,
            .caller = args.from,
            .target = to,
            .precompile = precompiles.index(env.fork, to),
            .code = exe.code,
            .code_hash = exe.hash,
            .value = args.value,
            .input = args.data,
            .gas = exec_gas,
            .depth = 0,
            .is_static = false,
        });
    } else {
        r = try evm.create(args.from, args.value, args.data, exec_gas, 0, null);
    }
    const peak = args.gas - r.gas_left;
    const refund: u64 = @intCast(@min(@max(st.refund, 0), peak / 5));
    const used = if (prague) @max(peak - refund, ig.floor) else peak - refund;
    if (x.settle) {
        try st.addBalance(args.from, @as(u256, args.gas - used) * pr.price);
        try st.addBalance(env.coinbase, @as(u256, used) * (pr.price -| env.base_fee));
    }
    if (tracer) |t| if (t.vt.tx_end) |h| try h(t.ctx, &evm, used);
    if (rec) |rc| {
        var it = st.warm_addrs.keyIterator();
        while (it.next()) |k| try rc.addrs.put(ar, k.*, {});
        var sit = st.warm_slots.keyIterator();
        while (sit.next()) |k| try rc.slots.put(ar, k.*, {});
    }
    // A successful create returns the deployed code (geth's eth_call; the
    // interpreter's create result carries no output when untraced).
    const out = try ar.dupe(u8, if (args.to == null and r.status == .success) st.code(r.created) else r.output);
    st.endTx();
    return .{ .done = .{
        .status = r.status,
        .gas_used = used,
        .peak_gas = peak,
        .output = out,
        .created = if (args.to == null and r.status == .success) r.created else null,
    } };
}

/// geth `doCall`: a zero effective gas price runs with base fee 0; a zero /
/// absent `maxFeePerBlobGas` with blob base fee 0.
pub fn adjustEnv(env: interp.BlockEnv, args: *const Args) interp.BlockEnv {
    var e = env;
    if (args.prices(env.base_fee).price == 0) e.base_fee = 0;
    if ((args.max_fee_per_blob_gas orelse 0) == 0) e.blob_base_fee = 0;
    return e;
}

/// `execution reverted[: reason]` for revert data (geth `abi.UnpackRevert`):
/// `Error(string)` → the string, `Panic(uint256)` → solc's description.
pub fn revertMessage(ar: Allocator, data: []const u8) Allocator.Error![]const u8 {
    const plain = "execution reverted";
    if (data.len < 4) return plain;
    const sel = data[0..4];
    if (std.mem.eql(u8, sel, &.{ 0x08, 0xc3, 0x79, 0xa0 })) {
        // abi: offset (32) ‖ length (32) ‖ bytes
        const body = data[4..];
        if (body.len < 64) return plain;
        const off = P.u256FromSlice(body[0..32]);
        if (off > body.len - 32) return plain;
        const o: usize = @intCast(off);
        const len = P.u256FromSlice(body[o..][0..32]);
        if (len > body.len - o - 32) return plain;
        const s = body[o + 32 ..][0..@intCast(len)];
        const msg = try ar.alloc(u8, plain.len + 2 + s.len);
        @memcpy(msg[0..plain.len], plain);
        @memcpy(msg[plain.len..][0..2], ": ");
        // Keep the JSON text printable ASCII.
        for (s, msg[plain.len + 2 ..]) |c, *o2| o2.* = if (c >= 0x20 and c < 0x7f) c else '?';
        return msg;
    }
    if (std.mem.eql(u8, sel, &.{ 0x4e, 0x48, 0x7b, 0x71 }) and data.len == 36) {
        const code = P.u256FromSlice(data[4..36]);
        const what: ?[]const u8 = switch (code) {
            0x00 => "generic panic",
            0x01 => "assert(false)",
            0x11 => "arithmetic underflow or overflow",
            0x12 => "division or modulo by zero",
            0x21 => "enum overflow",
            0x22 => "invalid encoded storage byte array accessed",
            0x31 => "out-of-bounds array access; popping on an empty array",
            0x32 => "out-of-bounds access of an array or bytesN",
            0x41 => "out of memory",
            0x51 => "uninitialized function",
            else => null,
        };
        if (what) |w| return std.fmt.allocPrint(ar, "{s}: {s}", .{ plain, w });
        return std.fmt.allocPrint(ar, "{s}: unknown panic code: 0x{x}", .{ plain, code });
    }
    return plain;
}

test "call: revert reasons" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var err_data: [4 + 96]u8 = @splat(0);
    err_data[0..4].* = .{ 0x08, 0xc3, 0x79, 0xa0 };
    err_data[4 + 31] = 0x20;
    err_data[4 + 63] = 10;
    @memcpy(err_data[4 + 64 ..][0..10], "user error");
    try std.testing.expectEqualStrings("execution reverted: user error", try revertMessage(ar, &err_data));
    // Length beyond the data → plain.
    err_data[4 + 63] = 33;
    try std.testing.expectEqualStrings("execution reverted", try revertMessage(ar, &err_data));
    var panic: [36]u8 = @splat(0);
    panic[0..4].* = .{ 0x4e, 0x48, 0x7b, 0x71 };
    panic[35] = 1;
    try std.testing.expectEqualStrings("execution reverted: assert(false)", try revertMessage(ar, &panic));
    panic[35] = 0x99;
    try std.testing.expectEqualStrings("execution reverted: unknown panic code: 0x99", try revertMessage(ar, &panic));
    try std.testing.expectEqualStrings("execution reverted", try revertMessage(ar, "wrong-calldatasize"));
    try std.testing.expectEqualStrings("execution reverted", try revertMessage(ar, ""));
}

test "call: prices (geth ToMessage)" {
    const a: Args = .{ .gas = 21000, .max_fee = 100, .max_priority_fee = 3 };
    try std.testing.expectEqual(@as(u256, 13), a.prices(10).price);
    try std.testing.expectEqual(@as(u256, 100), a.prices(99).price);
    const z: Args = .{ .gas = 21000 };
    try std.testing.expectEqual(@as(u256, 0), z.prices(10).price);
    const tip_only: Args = .{ .gas = 21000, .max_priority_fee = 5 };
    try std.testing.expectEqual(@as(u256, 0), tip_only.prices(10).price); // min(cap 0, …) → base fee kept → tip > cap error
    const legacy: Args = .{ .gas = 21000, .gas_price = 7 };
    try std.testing.expectEqual(@as(u256, 7), legacy.prices(10).fee_cap);
}
