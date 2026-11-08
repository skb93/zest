//! Transaction execution (Shanghai … Osaka): validation, gas purchase, EIP-7702
//! authorizations, message execution, refunds and the EIP-7623 floor.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const secp = @import("../secp256k1.zig");
const state_mod = @import("state.zig");
const interp = @import("interpreter.zig");
const precompiles = @import("precompiles.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

pub const AccessListEntry = struct { address: Address, keys: []const u256 };

pub const Authorization = struct {
    chain_id: u256,
    address: Address,
    nonce: u256,
    y_parity: u256,
    r: u256,
    s: u256,
};

pub const Tx = struct {
    sender: Address,
    to: ?Address,
    nonce: u64,
    gas_limit: u64,
    value: u256,
    data: []const u8,
    /// Legacy / EIP-2930 price. Null for EIP-1559-style transactions.
    gas_price: ?u256 = null,
    max_fee: u256 = 0,
    max_priority_fee: u256 = 0,
    access_list: []const AccessListEntry = &.{},
    /// Non-null ⇒ blob transaction (type 3).
    blob_hashes: ?[]const Hash = null,
    max_fee_per_blob_gas: u256 = 0,
    /// Non-null ⇒ set-code transaction (type 4).
    authorizations: ?[]const Authorization = null,
};

pub const Invalid = enum {
    nonce_mismatch,
    nonce_is_max,
    sender_not_eoa,
    gas_allowance_exceeded,
    insufficient_max_fee_per_gas,
    priority_greater_than_max_fee,
    insufficient_funds,
    intrinsic_gas_too_low,
    intrinsic_gas_below_floor,
    initcode_size_exceeded,
    blob_contract_creation,
    blob_zero_blobs,
    blob_invalid_versioned_hash,
    blob_count_exceeded,
    insufficient_max_fee_per_blob_gas,
    setcode_contract_creation,
    setcode_empty_authorizations,
    gas_limit_exceeds_maximum,
    /// A transaction type the fork does not have (EIP-7702 set-code before Prague).
    type_not_supported,
};

pub const Receipt = struct {
    status: bool,
    gas_used: u64,
    logs_hash: Hash,
};

pub const Outcome = union(enum) { ok: Receipt, invalid: Invalid };

pub const blob_gas_per_blob: u64 = 131072;
/// EIP-7594 (Osaka): per-transaction blob cap, independent of the block limit.
pub const max_blobs_per_tx_osaka = 6;
/// EIP-7825 (Osaka): transaction gas limit cap.
pub const max_tx_gas_osaka: u64 = 1 << 24;

/// EIP-4844 fake_exponential(1, excess, update_fraction).
pub fn blobBaseFee(excess_blob_gas: u64, update_fraction: u64) u256 {
    const factor: u512 = 1;
    const num: u512 = excess_blob_gas;
    const den: u512 = update_fraction;
    var i: u512 = 1;
    var output: u512 = 0;
    var acc: u512 = factor * den;
    while (acc > 0) : (i += 1) {
        output += acc;
        acc = acc * num / (den * i);
    }
    return @intCast(output / den);
}

pub fn intrinsicGas(tx: *const Tx) struct { gas: u64, floor: u64 } {
    var zeros: u64 = 0;
    for (tx.data) |b| zeros += @intFromBool(b == 0);
    const nonzeros = tx.data.len - zeros;
    var gas: u64 = 21000 + 4 * zeros + 16 * nonzeros;
    if (tx.to == null) gas += 32000 + 2 * ((tx.data.len + 31) / 32);
    for (tx.access_list) |e| gas += 2400 + 1900 * @as(u64, e.keys.len);
    if (tx.authorizations) |a| gas += 25000 * @as(u64, a.len);
    const tokens = zeros + 4 * nonzeros;
    return .{ .gas = gas, .floor = 21000 + 10 * tokens };
}

pub const Static = union(enum) {
    /// Intrinsic gas (`gas`) and the EIP-7623 floor (Prague+; 0 before).
    ok: struct { gas: u64, floor: u64 },
    invalid: Invalid,
};

/// The validity checks that need neither state nor a block: execution-specs
/// `validate_transaction` (intrinsic gas, EIP-7623 floor, EIP-3860 initcode
/// size, EIP-2681 nonce, priority ≤ max fee) plus the stateless parts of
/// `check_transaction` (transaction type exists in the fork, blob / set-code
/// structure, EIP-7594 per-tx blob cap, EIP-7825 gas cap). `apply` runs these
/// first; `zest-txtest` runs only these.
pub fn staticCheck(fork: interp.Fork, tx: *const Tx) Static {
    if (tx.blob_hashes) |hs| {
        if (!fork.atLeast(.cancun)) return .{ .invalid = .type_not_supported }; // EIP-4844 is Cancun
        if (tx.to == null) return .{ .invalid = .blob_contract_creation };
        if (hs.len == 0) return .{ .invalid = .blob_zero_blobs };
        for (hs) |h| if (h[0] != 0x01) return .{ .invalid = .blob_invalid_versioned_hash };
        if (fork.atLeast(.osaka) and hs.len > max_blobs_per_tx_osaka) return .{ .invalid = .blob_count_exceeded };
    }
    const prague = fork.atLeast(.prague);
    if (tx.authorizations) |a| {
        if (!prague) return .{ .invalid = .type_not_supported };
        if (tx.to == null) return .{ .invalid = .setcode_contract_creation };
        if (a.len == 0) return .{ .invalid = .setcode_empty_authorizations };
    }
    if (tx.nonce == std.math.maxInt(u64)) return .{ .invalid = .nonce_is_max };
    if (fork.atLeast(.osaka) and tx.gas_limit > max_tx_gas_osaka) return .{ .invalid = .gas_limit_exceeds_maximum };
    if (tx.gas_price == null and tx.max_priority_fee > tx.max_fee) return .{ .invalid = .priority_greater_than_max_fee };
    // gas × fee cap ≥ 2^256 can never be covered by a balance (`check_transaction`'s
    // balance test; geth: ErrInsufficientFunds / GASLIMIT_PRICE_PRODUCT_OVERFLOW).
    if (@as(u512, tx.gas_limit) * (tx.gas_price orelse tx.max_fee) > std.math.maxInt(u256)) return .{ .invalid = .insufficient_funds };
    const ig = intrinsicGas(tx);
    if (tx.gas_limit < ig.gas) return .{ .invalid = .intrinsic_gas_too_low };
    // EIP-7623 calldata floor (Prague).
    if (prague and tx.gas_limit < ig.floor) return .{ .invalid = .intrinsic_gas_below_floor };
    // EIP-3860 (Shanghai).
    if (tx.to == null and tx.data.len > interp.max_initcode_size) return .{ .invalid = .initcode_size_exceeded };
    return .{ .ok = .{ .gas = ig.gas, .floor = if (prague) ig.floor else 0 } };
}

pub fn apply(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx) interp.Internal!Outcome {
    return applyWithLogs(gpa, st, block, tx, null, gpa);
}

/// Like `apply`, and also appends the transaction's logs to `logs_out`
/// (allocated with `out_alloc`). Log payloads live in the state's arena.
pub fn applyWithLogs(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx, logs_out: ?*std.ArrayList(state_mod.Log), out_alloc: Allocator) interp.Internal!Outcome {
    return applyImpl(gpa, st, block, tx, logs_out, out_alloc, null);
}

/// `apply` under an execution tracer (`debug_trace*`): `tx_start` before
/// any state change (geth `OnTxStart`), every frame/opcode hook during
/// execution, `tx_end` with the receipt's gas used after refunds and fees
/// (before the end-of-transaction cleanup). An invalid transaction calls
/// neither and returns `.invalid`.
pub fn applyTraced(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx, tracer: *const interp.Tracer) interp.Internal!Outcome {
    return applyImpl(gpa, st, block, tx, null, gpa, tracer);
}

fn applyImpl(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx, logs_out: ?*std.ArrayList(state_mod.Log), out_alloc: Allocator, tracer: ?*const interp.Tracer) interp.Internal!Outcome {
    // ---------------- validation (no state changes) ----------------
    const ig = switch (staticCheck(block.fork, tx)) {
        .ok => |x| x,
        .invalid => |why| return .{ .invalid = why },
    };
    if (tx.blob_hashes) |hs| {
        if (hs.len > block.max_blobs_per_block) return .{ .invalid = .blob_count_exceeded };
        if (tx.max_fee_per_blob_gas < block.blob_base_fee) return .{ .invalid = .insufficient_max_fee_per_blob_gas };
    }
    const prague = block.fork.atLeast(.prague);

    const sender_nonce = st.nonce(tx.sender);
    if (sender_nonce == std.math.maxInt(u64)) return .{ .invalid = .nonce_is_max };
    if (tx.nonce != sender_nonce) return .{ .invalid = .nonce_mismatch };
    const sender_code = st.code(tx.sender);
    // EIP-3607; since Prague a delegation designator (EIP-7702) is still an EOA.
    if (sender_code.len != 0 and (!prague or state_mod.delegationTarget(sender_code) == null)) return .{ .invalid = .sender_not_eoa };
    if (tx.gas_limit > block.gas_limit) return .{ .invalid = .gas_allowance_exceeded };

    const fee_cap: u256 = tx.gas_price orelse tx.max_fee;
    if (fee_cap < block.base_fee) return .{ .invalid = .insufficient_max_fee_per_gas };
    const price: u256 = tx.gas_price orelse @min(tx.max_fee, block.base_fee + tx.max_priority_fee);

    const blob_gas: u64 = if (tx.blob_hashes) |hs| blob_gas_per_blob * hs.len else 0;
    {
        const need: u512 = @as(u512, tx.gas_limit) * fee_cap + tx.value + @as(u512, blob_gas) * tx.max_fee_per_blob_gas;
        if (need > st.balance(tx.sender)) return .{ .invalid = .insufficient_funds };
    }

    var evm = interp.Evm.init(gpa, st, block, .{
        .origin = tx.sender,
        .gas_price = price,
        .blob_hashes = tx.blob_hashes orelse &.{},
    });
    defer evm.deinit();
    if (tracer) |t| {
        evm.tracer = t;
        if (t.vt.tx_start) |h| try h(t.ctx, &evm, tx);
    }

    // ---------------- buy gas ----------------
    const upfront: u256 = @as(u256, tx.gas_limit) * price + @as(u256, blob_gas) * block.blob_base_fee;
    try st.subBalance(tx.sender, upfront);
    if (tx.to != null) try st.setNonce(tx.sender, sender_nonce + 1);

    // ---------------- warm set (EIP-2929, 3651) ----------------
    _ = try st.warmAddress(tx.sender);
    if (tx.to) |to| _ = try st.warmAddress(to);
    _ = try st.warmAddress(block.coinbase);
    var wbuf: [precompiles.last + 1]u16 = undefined;
    for (precompiles.warmSet(block.fork, &wbuf)) |id| _ = try st.warmAddress(precompiles.address(id));
    for (tx.access_list) |e| {
        _ = try st.warmAddress(e.address);
        for (e.keys) |k| _ = try st.warmSlot(e.address, k);
    }

    // ---------------- EIP-7702 authorizations ----------------
    if (tx.authorizations) |auths| for (auths) |*a| try applyAuthorization(st, block.chain_id, a);

    // ---------------- execute ----------------
    const exec_gas = tx.gas_limit - ig.gas;
    var r: interp.Result = undefined;
    if (tx.to) |to| {
        const code = st.code(to);
        if (prague) {
            if (state_mod.delegationTarget(code)) |d| _ = try st.warmAddress(d);
        }
        const exe = evm.executable(to);
        r = try evm.call(.{
            .kind = .call,
            .caller = tx.sender,
            .target = to,
            .precompile = precompiles.index(block.fork, to),
            .code = exe.code,
            .code_hash = exe.hash,
            .value = tx.value,
            .input = tx.data,
            .gas = exec_gas,
            .depth = 0,
            .is_static = false,
        });
    } else {
        r = try evm.create(tx.sender, tx.value, tx.data, exec_gas, 0, null);
    }

    // ---------------- refunds & fees ----------------
    var gas_used = tx.gas_limit - r.gas_left;
    const refund: u64 = @intCast(@min(@max(st.refund, 0), gas_used / 5));
    gas_used -= refund;
    if (prague and gas_used < ig.floor) gas_used = ig.floor;

    try st.addBalance(tx.sender, @as(u256, tx.gas_limit - gas_used) * price);
    try st.addBalance(block.coinbase, @as(u256, gas_used) * (price - block.base_fee));

    if (tracer) |t| if (t.vt.tx_end) |h| try h(t.ctx, &evm, gas_used);
    const lh = try state_mod.logsHash(gpa, st.logs.items);
    if (logs_out) |lo| try lo.appendSlice(out_alloc, st.logs.items);
    st.endTx();
    return .{ .ok = .{ .status = r.status == .success, .gas_used = gas_used, .logs_hash = lh } };
}

pub fn applyAuthorization(st: *State, chain_id: u256, a: *const Authorization) !void {
    if (a.chain_id != 0 and a.chain_id != chain_id) return;
    if (a.nonce >= std.math.maxInt(u64)) return;
    const authority = authorityOf(a) orelse return;
    _ = try st.warmAddress(authority);
    const code = st.code(authority);
    if (code.len != 0 and state_mod.delegationTarget(code) == null) return;
    if (st.nonce(authority) != a.nonce) return;
    if (st.exists(authority)) try st.addRefund(25000 - 12500);
    if (std.mem.allEqual(u8, &a.address, 0)) {
        try st.setCode(authority, "");
    } else {
        var designator: [23]u8 = undefined;
        designator[0..3].* = state_mod.delegation_prefix;
        designator[3..23].* = a.address;
        try st.setCode(authority, &designator);
    }
    try st.setNonce(authority, @intCast(a.nonce + 1));
}

/// The signer of an EIP-7702 authorization (null: invalid signature). Used by
/// `applyAuthorization` and the prestate tracer (geth `auth.Authority()`).
pub fn authorityOf(a: *const Authorization) ?Address {
    if (a.y_parity > 1 or a.s > secp.half_n) return null;
    if (a.nonce >= std.math.maxInt(u64)) return null;

    // keccak(0x05 || rlp([chain_id, address, nonce]))
    var buf: [128]u8 = undefined;
    var list: std.ArrayList(u8) = .initBuffer(&buf);
    var payload: [80]u8 = undefined;
    var pl: std.ArrayList(u8) = .initBuffer(&payload);
    appendUintFixed(&pl, a.chain_id);
    pl.appendAssumeCapacity(0x94);
    pl.appendSliceAssumeCapacity(&a.address);
    appendUintFixed(&pl, a.nonce);
    list.appendAssumeCapacity(0x05);
    var hdr: [9]u8 = undefined;
    const h = rlp.writeHeader(&hdr, 0xc0, pl.items.len);
    list.appendSliceAssumeCapacity(hdr[0..h]);
    list.appendSliceAssumeCapacity(pl.items);
    const msg = P.keccak(list.items);
    return secp.recoverAddress(msg, @intCast(a.y_parity), a.r, a.s);
}

/// RLP-encode a u256 into a pre-sized buffer.
fn appendUintFixed(out: *std.ArrayList(u8), v: u256) void {
    if (v == 0) {
        out.appendAssumeCapacity(0x80);
        return;
    }
    if (v < 0x80) {
        out.appendAssumeCapacity(@intCast(v));
        return;
    }
    const be = P.u256ToBytes(v);
    const n: usize = (256 - @as(usize, @clz(v)) + 7) / 8;
    out.appendAssumeCapacity(0x80 + @as(u8, @intCast(n)));
    out.appendSliceAssumeCapacity(be[32 - n ..]);
}
