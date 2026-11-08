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

/// Options for `applyOpts` (experiment hooks; the defaults are `applyWithLogs`).
pub const Opts = struct {
    /// false: leave the transaction's journal and substate in place (the caller
    /// discards it with `State.abandonTx`): a shadow execution.
    end_tx: bool = true,
    trace: ?*std.ArrayList(interp.TraceFrame) = null,
    sim: ?*SimInfo = null,
};

/// glamsterdam_sim per-transaction details (EIP-8037 two-dimensional gas).
pub const SimInfo = struct {
    intrinsic: u64 = 0,
    floor: u64 = 0,
    state_gas: i64 = 0,
    exec_gas: u64 = 0,
    pre_exec_oog: bool = false,
    new_ops: u32 = 0,
};

/// Like `apply`, and also appends the transaction's logs to `logs_out`
/// (allocated with `out_alloc`). Log payloads live in the state's arena.
pub fn applyWithLogs(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx, logs_out: ?*std.ArrayList(state_mod.Log), out_alloc: Allocator) interp.Internal!Outcome {
    return applyOpts(gpa, st, block, tx, logs_out, out_alloc, .{});
}

/// EIP-2780 + EIP-7976 + EIP-7981 + EIP-8038 intrinsic gas (glamsterdam_sim).
pub fn intrinsicGasGlam(tx: *const Tx) struct { gas: u64, floor: u64 } {
    var zeros: u64 = 0;
    for (tx.data) |b| zeros += @intFromBool(b == 0);
    const nonzeros = tx.data.len - zeros;
    var base: u64 = 12000; // TX_BASE_COST
    if (tx.to) |to| {
        if (!std.mem.eql(u8, &to, &tx.sender)) {
            base += interp.glam.cold_account; // recipient touch, always cold
            if (tx.value != 0) base += 6000; // TX_VALUE_COST
        }
    } else base += interp.glam.create_access;
    var al_cost: u64 = 0;
    var al_data: u64 = 0;
    for (tx.access_list) |e| {
        al_cost += 2900 + 2000 * @as(u64, e.keys.len); // EIP-8038
        al_data += 64 * (20 + 32 * @as(u64, e.keys.len)); // EIP-7981
    }
    var gas: u64 = base + al_data + al_cost + 4 * zeros + 16 * nonzeros;
    if (tx.to == null) gas += 2 * ((tx.data.len + 31) / 32);
    if (tx.authorizations) |a| gas += 7816 * @as(u64, a.len); // EXECUTION_PER_AUTH_BASE_COST
    return .{ .gas = gas, .floor = base + al_data + 64 * @as(u64, tx.data.len) };
}

pub fn applyOpts(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx, logs_out: ?*std.ArrayList(state_mod.Log), out_alloc: Allocator, opts: Opts) interp.Internal!Outcome {
    if (block.fork == .glamsterdam_sim) return applyGlam(gpa, st, block, tx, logs_out, out_alloc, opts);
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
    var evm = interp.Evm.init(gpa, st, block, .{
        .origin = tx.sender,
        .gas_price = price,
        .blob_hashes = tx.blob_hashes orelse &.{},
    });
    defer evm.deinit();
    evm.trace = opts.trace;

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
            .code_addr = if (prague) state_mod.delegationTarget(code) orelse to else to,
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

    const lh = try state_mod.logsHash(gpa, st.logs.items);
    if (logs_out) |lo| try lo.appendSlice(out_alloc, st.logs.items);
    if (opts.end_tx) st.endTx();
    return .{ .ok = .{ .status = r.status == .success, .gas_used = gas_used, .logs_hash = lh } };
}

/// glamsterdam_sim transaction processing: EIP-2780 intrinsic + runtime charges,
/// EIP-8037 reservoir split / state gas / settlement, EIP-7702 per-authority charges,
/// EIP-7708 transfer logs (in the interpreter). Block-level two-dimensional
/// accounting (EIP-8037/7778) is reported in `opts.sim`, not enforced here.
fn applyGlam(gpa: Allocator, st: *State, block: interp.BlockEnv, tx: *const Tx, logs_out: ?*std.ArrayList(state_mod.Log), out_alloc: Allocator, opts: Opts) interp.Internal!Outcome {
    const G = interp.glam;
    const tx_max: u64 = max_tx_gas_osaka; // EIP-7825 cap, now on execution gas only
    if (tx.blob_hashes) |hs| {
        if (tx.to == null) return .{ .invalid = .blob_contract_creation };
        if (hs.len == 0) return .{ .invalid = .blob_zero_blobs };
        for (hs) |h| if (h[0] != 0x01) return .{ .invalid = .blob_invalid_versioned_hash };
        const per_tx: u64 = @min(max_blobs_per_tx_osaka, block.max_blobs_per_block);
        if (hs.len > per_tx) return .{ .invalid = .blob_count_exceeded };
        if (tx.max_fee_per_blob_gas < block.blob_base_fee) return .{ .invalid = .insufficient_max_fee_per_blob_gas };
    }
    if (tx.authorizations) |a| {
        if (tx.to == null) return .{ .invalid = .setcode_contract_creation };
        if (a.len == 0) return .{ .invalid = .setcode_empty_authorizations };
    }
    const sender_nonce = st.nonce(tx.sender);
    if (sender_nonce == std.math.maxInt(u64)) return .{ .invalid = .nonce_is_max };
    if (tx.nonce != sender_nonce) return .{ .invalid = .nonce_mismatch };
    const sender_code = st.code(tx.sender);
    if (sender_code.len != 0 and state_mod.delegationTarget(sender_code) == null) return .{ .invalid = .sender_not_eoa };
    if (tx.gas_limit > std.math.maxInt(u32)) return .{ .invalid = .gas_limit_exceeds_maximum }; // TX_MAX_TOTAL_GAS_LIMIT
    if (tx.gas_limit > block.gas_limit) return .{ .invalid = .gas_allowance_exceeded };
    const fee_cap: u256 = tx.gas_price orelse tx.max_fee;
    if (fee_cap < block.base_fee) return .{ .invalid = .insufficient_max_fee_per_gas };
    if (tx.gas_price == null and tx.max_priority_fee > tx.max_fee) return .{ .invalid = .priority_greater_than_max_fee };
    const price: u256 = tx.gas_price orelse @min(tx.max_fee, block.base_fee + tx.max_priority_fee);

    const ig = intrinsicGasGlam(tx);
    if (opts.sim) |si| {
        si.intrinsic = ig.gas;
        si.floor = ig.floor;
    }
    if (tx.gas_limit < ig.gas) return .{ .invalid = .intrinsic_gas_too_low };
    if (tx.gas_limit < ig.floor) return .{ .invalid = .intrinsic_gas_below_floor };
    if (@max(ig.gas, ig.floor) > tx_max) return .{ .invalid = .gas_limit_exceeds_maximum };
    if (tx.to == null and tx.data.len > G.max_initcode_size) return .{ .invalid = .initcode_size_exceeded };

    const blob_gas: u64 = if (tx.blob_hashes) |hs| blob_gas_per_blob * hs.len else 0;
    {
        const need: u512 = @as(u512, tx.gas_limit) * fee_cap + tx.value + @as(u512, blob_gas) * tx.max_fee_per_blob_gas;
        if (need > st.balance(tx.sender)) return .{ .invalid = .insufficient_funds };
    }
    const upfront: u256 = @as(u256, tx.gas_limit) * price + @as(u256, blob_gas) * block.blob_base_fee;
    try st.subBalance(tx.sender, upfront);
    if (tx.to != null) try st.setNonce(tx.sender, sender_nonce + 1);

    _ = try st.warmAddress(tx.sender);
    if (tx.to) |to| _ = try st.warmAddress(to);
    _ = try st.warmAddress(block.coinbase);
    var wbuf: [precompiles.last + 1]u16 = undefined;
    for (precompiles.warmSet(block.fork, &wbuf)) |id| _ = try st.warmAddress(precompiles.address(id));
    for (tx.access_list) |e| {
        _ = try st.warmAddress(e.address);
        for (e.keys) |k| _ = try st.warmSlot(e.address, k);
    }

    // ---------------- EIP-8037 split + EIP-2780 pre-execution phase ----------------
    const evm_gas = tx.gas_limit - ig.gas;
    var gas_left: u64 = @min(tx_max - ig.gas, evm_gas);
    var reservoir: u64 = evm_gas - gas_left;
    const reservoir0 = reservoir;
    var sgl: u64 = 0;
    var state_used: i64 = 0;
    const cp_pre = st.checkpoint();
    var oog = false;
    const Charge = struct {
        fn state(gl: *u64, res: *u64, s: *u64, used: *i64, n: u64) bool {
            const r = @min(res.*, n);
            if (gl.* < n - r) return false;
            res.* -= r;
            gl.* -= n - r;
            s.* += n - r;
            used.* += @intCast(n);
            return true;
        }
        fn exec(gl: *u64, n: u64) bool {
            if (gl.* < n) return false;
            gl.* -= n;
            return true;
        }
    };
    if (tx.authorizations) |auths| {
        var written: std.ArrayList(Address) = .empty; // authorities already written this tx
        defer written.deinit(gpa);
        var had: std.ArrayList(struct { a: Address, deleg: bool }) = .empty; // indicator at tx start / set earlier
        defer had.deinit(gpa);
        for (auths) |*a| {
            if (oog) break;
            const info = try applyAuthorizationGlam(st, block.chain_id, a) orelse continue;
            if (!info.existed and !Charge.state(&gas_left, &reservoir, &sgl, &state_used, G.new_account)) oog = true;
            var first = true;
            for (written.items) |w| if (std.mem.eql(u8, &w, &info.authority)) {
                first = false;
            };
            const covered = std.mem.eql(u8, &info.authority, &tx.sender) or
                (tx.value != 0 and tx.to != null and std.mem.eql(u8, &info.authority, &tx.to.?));
            if (!oog and first and !covered and !Charge.exec(&gas_left, G.account_write)) oog = true;
            if (first) try written.append(gpa, info.authority);
            var seen: ?usize = null;
            for (had.items, 0..) |h, i| if (std.mem.eql(u8, &h.a, &info.authority)) {
                seen = i;
            };
            const had_indicator = if (seen) |i| had.items[i].deleg else info.had_deleg;
            if (!oog and info.sets and !had_indicator and !Charge.state(&gas_left, &reservoir, &sgl, &state_used, G.auth_base)) oog = true;
            if (seen) |i| {
                if (info.sets) had.items[i].deleg = true;
            } else try had.append(gpa, .{ .a = info.authority, .deleg = info.had_deleg or info.sets });
        }
    }
    // Commit the authorization state gas (not refilled by the top frame's rollback).
    const baseline = reservoir;
    sgl = 0;
    if (!oog) {
        if (tx.to) |to| {
            const exists = if (st.get(to)) |acc| !acc.isEmpty() else false;
            if (tx.value != 0 and !exists and !Charge.state(&gas_left, &reservoir, &sgl, &state_used, G.new_account)) oog = true;
            if (!oog) if (state_mod.delegationTarget(st.code(to))) |d| {
                const c: u64 = if (try st.warmAddress(d)) 100 else G.cold_account;
                if (!Charge.exec(&gas_left, c)) oog = true;
            };
        } else {
            const addr = interp.createAddress(tx.sender, sender_nonce);
            const exists = if (st.get(addr)) |acc| !acc.isEmpty() else false;
            if (!exists and !Charge.state(&gas_left, &reservoir, &sgl, &state_used, G.new_account)) oog = true;
        }
    }

    var evm = interp.Evm.init(gpa, st, block, .{
        .origin = tx.sender,
        .gas_price = price,
        .blob_hashes = tx.blob_hashes orelse &.{},
    });
    defer evm.deinit();
    evm.trace = opts.trace;

    var r: interp.Result = undefined;
    if (oog) {
        // EIP-2780: OOG before the first frame: roll back the pre-execution phase
        // (delegations included); the gas is consumed, the reservoir returned.
        st.revert(cp_pre);
        if (tx.to == null) try st.setNonce(tx.sender, sender_nonce + 1);
        r = .{ .status = .failure, .gas_left = 0 };
        reservoir = reservoir0;
        state_used = 0;
        evm.reservoir = reservoir;
    } else {
        evm.reservoir = reservoir;
        evm.state_used = state_used;
        evm.top_sgl = sgl;
        evm.top_baseline = baseline;
        if (tx.to) |to| {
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
                .gas = gas_left,
                .depth = 0,
                .is_static = false,
                .code_addr = state_mod.delegationTarget(st.code(to)) orelse to,
            });
        } else {
            r = try evm.create(tx.sender, tx.value, tx.data, gas_left, 0, null);
        }
    }

    // ---------------- EIP-8037 settlement ----------------
    const before_refund = tx.gas_limit - r.gas_left - evm.reservoir;
    const refund: u64 = @intCast(@min(@max(st.refund, 0), before_refund / 5));
    const after_refund = before_refund - refund;
    const gas_used = @max(after_refund, ig.floor);
    if (opts.sim) |si| {
        si.pre_exec_oog = oog;
        si.state_gas = evm.state_used;
        const sg: u64 = @intCast(@max(evm.state_used, 0));
        si.exec_gas = @max(before_refund -| sg, ig.floor); // with EIP-7778
        si.new_ops = evm.new_ops;
    }

    try st.addBalance(tx.sender, @as(u256, tx.gas_limit - gas_used) * price);
    try st.addBalance(block.coinbase, @as(u256, gas_used) * (price - block.base_fee));

    const lh = try state_mod.logsHash(gpa, st.logs.items);
    if (logs_out) |lo| try lo.appendSlice(out_alloc, st.logs.items);
    if (opts.end_tx) {
        st.keep_destructed_balance = true;
        st.endTx();
        st.keep_destructed_balance = false;
    }
    return .{ .ok = .{ .status = r.status == .success, .gas_used = gas_used, .logs_hash = lh } };
}

const AuthInfo = struct { authority: Address, existed: bool, had_deleg: bool, sets: bool };

/// EIP-7702 authorization under glamsterdam_sim: as `applyAuthorization`, without the
/// legacy refund; reports what EIP-2780 needs to charge.
fn applyAuthorizationGlam(st: *State, chain_id: u256, a: *const Authorization) !?AuthInfo {
    if (a.chain_id != 0 and a.chain_id != chain_id) return null;
    if (a.nonce >= std.math.maxInt(u64)) return null;
    if (a.y_parity > 1 or a.s > secp.half_n) return null;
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
    const authority = secp.recoverAddress(msg, @intCast(a.y_parity), a.r, a.s) orelse return null;
    _ = try st.warmAddress(authority);
    const code = st.code(authority);
    const had_deleg = state_mod.delegationTarget(code) != null;
    if (code.len != 0 and !had_deleg) return null;
    if (st.nonce(authority) != a.nonce) return null;
    const existed = if (st.get(authority)) |acc| !acc.isEmpty() else false;
    const sets = !std.mem.allEqual(u8, &a.address, 0);
    if (!sets) {
        try st.setCode(authority, "");
    } else {
        var designator: [23]u8 = undefined;
        designator[0..3].* = state_mod.delegation_prefix;
        designator[3..23].* = a.address;
        try st.setCode(authority, &designator);
    }
    try st.setNonce(authority, @intCast(a.nonce + 1));
    return .{ .authority = authority, .existed = existed, .had_deleg = had_deleg, .sets = sets };
}

pub fn applyAuthorization(st: *State, chain_id: u256, a: *const Authorization) !void {
    if (a.chain_id != 0 and a.chain_id != chain_id) return;
    if (a.nonce >= std.math.maxInt(u64)) return;
    if (a.y_parity > 1 or a.s > secp.half_n) return;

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

    const authority = secp.recoverAddress(msg, @intCast(a.y_parity), a.r, a.s) orelse return;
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
