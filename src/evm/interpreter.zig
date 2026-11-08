//! EVM interpreter (Shanghai, Cancun, Prague and Osaka rules).
//!
//! Frames are executed recursively; per-depth buffers (stack, memory,
//! return data, jumpdest bitmap) are pooled on the `Evm` so a call costs no
//! allocation once the pool is warm. The stack is a fixed [1024]u256 per
//! depth, heap allocated, so native recursion only carries a small frame.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const state_mod = @import("state.zig");
const precompiles = @import("precompiles.zig");
const bigint = @import("bigint.zig");
const mpt = @import("../mpt.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

pub const max_depth = 1024;
pub const max_code_size = 24576;
pub const max_initcode_size = 2 * max_code_size;
const max_mem: u64 = 1 << 32;

pub const Fork = enum(u8) {
    /// Shanghai: Cancun without EIP-1153 (TLOAD/TSTORE), EIP-5656 (MCOPY),
    /// EIP-4844 (BLOBHASH, blob txs, point evaluation 0x0a), EIP-7516
    /// (BLOBBASEFEE) and EIP-6780 (SELFDESTRUCT always deletes the account);
    /// outside the interpreter also without EIP-4788 (beacon root call) and the
    /// blob header fields (17-field header).
    shanghai,
    /// Cancun: Prague's opcode set, without EIP-7702 delegations (and, outside
    /// the interpreter, without EIP-2537/2935/6110/7002/7251/7623/7685).
    cancun,
    prague,
    osaka,
    /// EXPERIMENT (not a real fork, never scheduled by any chain spec): Osaka plus the
    /// EVM-visible Glamsterdam (Amsterdam) changes as of 2026-11-08 — EIP-8037 state gas
    /// (CPSB 1530, reservoir model), EIP-8038 access/write repricing, EIP-2780 intrinsic
    /// gas, EIP-7976/7981 floor + access-list cost, EIP-7954 code size, EIP-7843 SLOTNUM,
    /// EIP-8024 DUPN/SWAPN/EXCHANGE, EIP-7708 transfer logs, EIP-8246 no self-burn.
    /// Only `zest-import --sim-glamsterdam` / `zest-statetest --fork Amsterdam` select it.
    glamsterdam_sim,

    pub fn atLeast(self: Fork, other: Fork) bool {
        return @intFromEnum(self) >= @intFromEnum(other);
    }
};

pub const BlockEnv = struct {
    fork: Fork = .prague,
    coinbase: Address,
    number: u64,
    timestamp: u64,
    gas_limit: u64,
    prevrandao: Hash,
    base_fee: u256,
    blob_base_fee: u256,
    chain_id: u256,
    /// Blob limits from the fork's blob schedule (EIP-7691/7840).
    max_blobs_per_block: u64 = 9,
    /// Canonical hashes indexed by block number minus `block_hashes_base`
    /// (BLOCKHASH). Null in state tests, which define BLOCKHASH(n) =
    /// keccak256(decimal(n)).
    block_hashes: ?[]const Hash = null,
    /// Block number of `block_hashes[0]` (0 = from genesis; a witness import
    /// passes only the last ≤ 256 hashes).
    block_hashes_base: u64 = 0,
    /// EIP-7843 SLOTNUM (glamsterdam_sim only).
    slot_number: u64 = 0,
};

pub const TxEnv = struct {
    origin: Address,
    gas_price: u256,
    blob_hashes: []const Hash = &.{},
};

pub const Status = enum { success, revert, failure };

pub const Result = struct {
    status: Status,
    gas_left: u64,
    /// glamsterdam_sim: the frame's outstanding `state_gas_from_gas_left` on success
    /// (EIP-8037), merged into the caller. Always 0 for real forks.
    state_gas: u64 = 0,
    /// Valid until the next call at the same depth.
    output: []const u8 = "",
    created: Address = P.zero_address,
};

pub const CallKind = enum { call, callcode, delegatecall, staticcall };

pub const Message = struct {
    kind: CallKind,
    caller: Address,
    /// Account whose storage and balance the frame operates on.
    target: Address,
    /// Precompile index if the called address is a precompile.
    precompile: ?u16 = null,
    code: []const u8,
    /// keccak(code) when `code` is account code (enables the cross-call
    /// jumpdest-analysis cache); null for initcode or unknown provenance.
    code_hash: ?Hash = null,
    value: u256,
    input: []const u8,
    gas: u64,
    depth: u16,
    is_static: bool,
    /// Address whose code runs (differs from target for DELEGATECALL/CALLCODE and 7702
    /// delegations); only used by the call-frame trace.
    code_addr: Address = P.zero_address,
};

/// glamsterdam_sim parameters (EIP-8037 / EIP-8038 / EIP-2780, ethereum/EIPs master 2026-10-22).
pub const glam = struct {
    pub const cpsb: u64 = 1530;
    pub const storage_set: u64 = 64 * cpsb; // 97,920 state gas
    pub const new_account: u64 = 120 * cpsb; // 183,600 state gas
    pub const auth_base: u64 = 23 * cpsb; // 35,190 state gas
    pub const cold_account: u64 = 3000;
    pub const account_write: u64 = 9000;
    pub const storage_write: u64 = 10000;
    pub const create_access: u64 = 12000;
    pub const clear_refund: i64 = 11616;
    pub const max_code_size: usize = 0x10000; // EIP-7954
    pub const max_initcode_size: usize = 0x20000;
    pub const mainnet_genesis_time: u64 = 1606824023; // SLOTNUM = (timestamp - genesis) / 12
    /// EIP-7708 transfer log: SYSTEM_ADDRESS, Transfer(address,address,uint256).
    pub const log_address: Address = P.hexBytes(20, "fffffffffffffffffffffffffffffffffffffffe");
    pub const transfer_topic: Hash = .{ 0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa, 0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef };
};

/// EIP-7708: emit the ETH transfer log (glamsterdam_sim only).
pub fn transferLog(st: *State, from: Address, to: Address, value: u256) !void {
    var topics: [3]Hash = .{ glam.transfer_topic, P.zero_hash, P.zero_hash };
    topics[1][12..32].* = from;
    topics[2][12..32].* = to;
    const data = P.u256ToBytes(value);
    try st.addLog(glam.log_address, &topics, &data);
}

/// One call frame (pre-order), recorded when `Evm.trace` is set.
pub const TraceFrame = struct {
    depth: u16,
    kind: CallKind,
    is_create: bool,
    caller: Address,
    target: Address,
    code_addr: Address,
    selector: [4]u8,
    value_nonzero: bool,
    /// Gas the frame started with, the CALL's gas argument (clipped to u64), and the
    /// 63/64 cap at the call (0 = top level or CREATE).
    gas: u64,
    gas_req: u64,
    avail: u64,
    status: Status = .failure,
    gas_left: u64 = 0,
    /// Exceptional halt reason (empty if none) and its pc / opcode (glamsterdam_sim only).
    err: []const u8 = "",
    err_pc: u64 = 0,
    err_op: u8 = 0,
    /// First bytes of the revert data (rev_len = its total length).
    rev: [164]u8 = @splat(0),
    rev_len: usize = 0,
};

pub const Internal = error{ OutOfMemory, NotImplemented };
const Halt = error{
    OutOfGas,
    StackUnderflow,
    StackOverflow,
    InvalidJump,
    InvalidOpcode,
    StaticViolation,
    ReturnDataOutOfBounds,
};

const Bufs = struct {
    stack: [1024]u256,
    mem: std.ArrayList(u8) = .empty,
    jumpdests: std.ArrayList(u64) = .empty,
    /// Padded copy of code without a hash (initcode); see `code_pad`.
    code: std.ArrayList(u8) = .empty,
};

pub const Evm = struct {
    gpa: Allocator,
    state: *State,
    block: BlockEnv,
    tx: TxEnv,
    bufs: std.ArrayList(*Bufs) = .empty,
    pre_out: std.ArrayList(u8) = .empty,
    // ---- glamsterdam_sim (EIP-8037 reservoir model); unused by real forks ----
    reservoir: u64 = 0,
    state_used: i64 = 0,
    /// The top-level frame's initial `state_gas_from_gas_left` / `state_gas_baseline`.
    top_sgl: u64 = 0,
    top_baseline: u64 = 0,
    /// New opcodes (SLOTNUM, DUPN, SWAPN, EXCHANGE) executed in this tx.
    new_ops: u32 = 0,
    // ---- call-frame trace (any fork) ----
    trace: ?*std.ArrayList(TraceFrame) = null,
    pend_creating: bool = false,
    pend_req: u64 = 0,
    pend_avail: u64 = 0,

    pub fn init(gpa: Allocator, state: *State, block: BlockEnv, tx: TxEnv) Evm {
        return .{ .gpa = gpa, .state = state, .block = block, .tx = tx };
    }

    pub fn deinit(evm: *Evm) void {
        for (evm.bufs.items) |b| {
            b.mem.deinit(evm.gpa);
            b.jumpdests.deinit(evm.gpa);
            b.code.deinit(evm.gpa);
            evm.gpa.destroy(b);
        }
        evm.bufs.deinit(evm.gpa);
        evm.pre_out.deinit(evm.gpa);
        jumpdest_cache.trim();
    }

    fn bufsAt(evm: *Evm, depth: usize) !*Bufs {
        while (evm.bufs.items.len <= depth) {
            const b = try evm.gpa.create(Bufs);
            b.* = .{ .stack = undefined };
            try evm.bufs.append(evm.gpa, b);
        }
        return evm.bufs.items[depth];
    }

    /// Code that runs when `addr` is called, following an EIP-7702 delegation.
    pub fn executableCode(evm: *Evm, addr: Address) []const u8 {
        return evm.executable(addr).code;
    }

    /// Like `executableCode`, plus the code's hash (for the analysis cache).
    pub fn executable(evm: *Evm, addr: Address) CodeRef {
        const c = accountCode(evm.state, addr);
        if (!evm.block.fork.atLeast(.prague)) return c; // EIP-7702 is Prague
        if (state_mod.delegationTarget(c.code)) |d| return accountCode(evm.state, d);
        return c;
    }

    /// Execute a message call. Value transfer and depth/balance checks for
    /// opcode-initiated calls are done by the caller before invoking this.
    pub fn call(evm: *Evm, msg: Message) Internal!Result {
        const st = evm.state;
        const cp = st.checkpoint();

        switch (msg.kind) {
            .call => {
                const target_empty = if (st.get(msg.target)) |a| a.isEmpty() else blk: {
                    if (msg.precompile == null and msg.value == 0) return .{ .status = .success, .gas_left = msg.gas };
                    break :blk true;
                };
                // A zero-value call leaves the caller alone (geth: SubBalance(0) is a
                // no-op). Every caller is non-empty (it runs code or sent the tx)
                // except SYSTEM_ADDRESS in system calls, whose state is never read:
                // stateless witnesses carry no proof for it.
                if (msg.value != 0) {
                    try st.subBalance(msg.caller, msg.value);
                    try st.addBalance(msg.target, msg.value);
                    if (evm.block.fork == .glamsterdam_sim and !std.mem.eql(u8, &msg.caller, &msg.target))
                        try transferLog(st, msg.caller, msg.target, msg.value);
                } else if (target_empty) try st.addBalance(msg.target, 0); // EIP-161 touch
            },
            // A zero-value touch, kept for EIP-161 parity with other clients. It
            // only matters for an empty (or absent) account: a touched non-empty
            // account is never deleted (it can only become empty through a
            // balance change, which touches it again).
            .staticcall => if (st.get(msg.target)) |a| {
                if (a.isEmpty()) try st.addBalance(msg.target, 0);
            } else try st.addBalance(msg.target, 0),
            .callcode, .delegatecall => {},
        }

        var r: Result = undefined;
        if (msg.precompile) |id| {
            evm.pre_out.clearRetainingCapacity();
            if (try precompiles.run(evm.gpa, evm.block.fork, id, msg.input, msg.gas, &evm.pre_out)) |used| {
                r = .{ .status = .success, .gas_left = msg.gas - used, .output = evm.pre_out.items };
            } else {
                r = .{ .status = .failure, .gas_left = 0 };
                // glamsterdam_sim: a failing top-level precompile frame restores the
                // tx's state gas to the top frame's baseline (EIP-8037).
                if (evm.block.fork == .glamsterdam_sim and msg.depth == 0) {
                    evm.state_used -= @as(i64, @intCast(evm.top_baseline)) - @as(i64, @intCast(evm.reservoir)) + @as(i64, @intCast(evm.top_sgl));
                    evm.reservoir = evm.top_baseline;
                }
            }
        } else if (msg.code.len == 0) {
            return .{ .status = .success, .gas_left = msg.gas };
        } else {
            r = try evm.execute(&msg);
        }

        if (r.status != .success) {
            st.revert(cp);
            if (r.status == .failure) r.gas_left = 0;
        }
        return r;
    }

    /// CREATE / CREATE2 (salt != null). Caller has already checked depth,
    /// balance and nonce overflow, and charged the creation gas.
    pub fn create(evm: *Evm, caller: Address, value: u256, initcode: []const u8, gas: u64, depth: u16, salt: ?u256) Internal!Result {
        const st = evm.state;
        const n = st.nonce(caller);
        try st.setNonce(caller, n + 1);
        const addr = if (salt) |s| create2Address(caller, s, initcode) else createAddress(caller, n);
        _ = try st.warmAddress(addr);

        if (st.get(addr)) |a| {
            if (a.nonce != 0 or !std.mem.eql(u8, &a.code_hash, &P.empty_code_hash) or st.hasStorage(addr))
                return .{ .status = .failure, .gas_left = 0 };
        }

        const cp = st.checkpoint();
        try st.setNonce(addr, 1);
        try st.markCreated(addr);
        try st.subBalance(caller, value);
        try st.addBalance(addr, value);
        if (evm.block.fork == .glamsterdam_sim and value != 0) try transferLog(st, caller, addr, value);

        const msg: Message = .{
            .kind = .call,
            .caller = caller,
            .target = addr,
            .code = initcode,
            .value = value,
            .input = "",
            .gas = gas,
            .depth = depth,
            .is_static = false,
        };
        const base_res = if (depth == 0) evm.top_baseline else evm.reservoir;
        if (evm.trace != null) evm.pend_creating = true;
        var r = try evm.execute(&msg);
        if (evm.block.fork == .glamsterdam_sim and r.status == .success) {
            // EIP-8037: code deposit = L x CPSB state gas + 6 x words(L) hash cost (execution).
            const out = r.output;
            var ok = out.len <= glam.max_code_size and !(out.len > 0 and out[0] == 0xef);
            var gl = r.gas_left;
            var sg = r.state_gas;
            const sdep = glam.cpsb * @as(u64, out.len);
            const edep = 6 * words(out.len);
            if (ok) ok = gl >= edep;
            if (ok) {
                gl -= edep;
                const from_res = @min(evm.reservoir, sdep);
                if (gl < sdep - from_res) {
                    ok = false;
                } else {
                    evm.reservoir -= from_res;
                    gl -= sdep - from_res;
                    sg += sdep - from_res;
                    evm.state_used += @intCast(sdep);
                }
            }
            if (!ok) {
                const net: i64 = @as(i64, @intCast(base_res)) - @as(i64, @intCast(evm.reservoir)) + @as(i64, @intCast(r.state_gas));
                evm.state_used -= net;
                evm.reservoir = base_res;
                st.revert(cp);
                if (evm.trace) |t| {
                    if (findFrame(t.items, depth)) |e| {
                        e.status = .failure;
                        e.gas_left = 0;
                        e.err = "CodeDeposit";
                    }
                }
                return .{ .status = .failure, .gas_left = 0 };
            }
            try st.setCode(addr, out);
            return .{ .status = .success, .gas_left = gl, .state_gas = sg, .created = addr };
        }
        switch (r.status) {
            .success => {
                const out = r.output;
                const deposit = 200 * @as(u64, out.len);
                if (out.len > max_code_size or (out.len > 0 and out[0] == 0xef) or r.gas_left < deposit) {
                    st.revert(cp);
                    return .{ .status = .failure, .gas_left = 0 };
                }
                try st.setCode(addr, out);
                return .{ .status = .success, .gas_left = r.gas_left - deposit, .created = addr };
            },
            .revert => {
                st.revert(cp);
                return r;
            },
            .failure => {
                st.revert(cp);
                r.gas_left = 0;
                return r;
            },
        }
    }

    fn execute(evm: *Evm, msg: *const Message) Internal!Result {
        const b = try evm.bufsAt(msg.depth);
        b.mem.clearRetainingCapacity();
        const an: Analysis = if (msg.code_hash) |h| try jumpdest_cache.get(h, msg.code) else blk: {
            try analyzeJumpdests(evm.gpa, msg.code, &b.jumpdests);
            try padCode(evm.gpa, msg.code, &b.code);
            break :blk .{ .jumpdests = b.jumpdests.items, .code = b.code.items.ptr };
        };
        var f: Frame = .{
            .evm = evm,
            .msg = msg,
            .code = msg.code,
            .padded = an.code,
            .jumpdests = an.jumpdests,
            .stack = &b.stack,
            .mem = &b.mem,
            .gas = msg.gas,
        };
        const sim = evm.block.fork == .glamsterdam_sim;
        if (sim) {
            f.sgl = if (msg.depth == 0) evm.top_sgl else 0;
            f.baseline = if (msg.depth == 0) evm.top_baseline else evm.reservoir;
        }
        var ti: ?usize = null;
        if (evm.trace) |t| {
            ti = t.items.len;
            var sel: [4]u8 = @splat(0);
            const n = @min(4, msg.input.len);
            @memcpy(sel[0..n], msg.input[0..n]);
            try t.append(evm.gpa, .{
                .depth = msg.depth,
                .kind = msg.kind,
                .is_create = evm.pend_creating,
                .caller = msg.caller,
                .target = msg.target,
                .code_addr = msg.code_addr,
                .selector = sel,
                .value_nonzero = msg.value != 0,
                .gas = msg.gas,
                .gas_req = if (msg.depth == 0) msg.gas else evm.pend_req,
                .avail = if (msg.depth == 0) 0 else evm.pend_avail,
            });
            evm.pend_creating = false;
        }
        // One copy of `run` per fork, so the opcode table is a constant
        // address (one register fewer in the dispatch loop), and never
        // inlined here (more live values make LLVM spill `gas`/`sp`/`ip`).
        const res = switch (evm.block.fork) {
            inline else => |fork| @call(.never_inline, Frame.run, .{ &f, fork }),
        };
        var r: Result = res catch |e| switch (e) {
            error.OutOfMemory, error.NotImplemented => |ie| return ie,
            else => blk: {
                if (ti) |i| evm.trace.?.items[i].err = @errorName(e);
                break :blk .{ .status = .failure, .gas_left = 0 };
            },
        };
        if (sim) {
            if (r.status == .success) {
                r.state_gas = f.sgl;
            } else {
                // EIP-8037: restore the frame's state gas to its baseline.
                const net: i64 = @as(i64, @intCast(f.baseline)) - @as(i64, @intCast(evm.reservoir)) + @as(i64, @intCast(f.sgl));
                evm.state_used -= net;
                if (r.status == .revert) r.gas_left += f.sgl;
                evm.reservoir = f.baseline;
                r.state_gas = 0;
            }
        }
        if (ti) |i| {
            const e = &evm.trace.?.items[i];
            e.status = r.status;
            e.gas_left = r.gas_left;
            e.err_pc = f.err_pc;
            e.err_op = f.err_op;
            if (r.status == .revert) {
                e.rev_len = r.output.len;
                const n = @min(r.output.len, e.rev.len);
                @memcpy(e.rev[0..n], r.output[0..n]);
            }
        }
        return r;
    }
};

/// The most recent trace frame at `depth` (the create frame that just returned).
fn findFrame(items: []TraceFrame, depth: u16) ?*TraceFrame {
    var i = items.len;
    while (i > 0) {
        i -= 1;
        if (items[i].depth == depth) return &items[i];
    }
    return null;
}

pub fn createAddress(caller: Address, nonce: u64) Address {
    var buf: [1 + 21 + 9]u8 = undefined;
    var nb: [9]u8 = undefined;
    const nlen = encodeNonce(&nb, nonce);
    const payload = 21 + nlen;
    buf[0] = 0xc0 + @as(u8, @intCast(payload));
    buf[1] = 0x94;
    @memcpy(buf[2..22], &caller);
    @memcpy(buf[22..][0..nlen], nb[0..nlen]);
    const h = P.keccak(buf[0 .. 1 + payload]);
    return h[12..32].*;
}

fn encodeNonce(out: *[9]u8, v: u64) usize {
    if (v == 0) {
        out[0] = 0x80;
        return 1;
    }
    if (v < 0x80) {
        out[0] = @intCast(v);
        return 1;
    }
    const n: usize = (64 - @clz(v) + 7) / 8;
    out[0] = 0x80 + @as(u8, @intCast(n));
    var i: usize = 0;
    while (i < n) : (i += 1) out[n - i] = @truncate(v >> @intCast(i * 8));
    return n + 1;
}

pub fn create2Address(caller: Address, salt: u256, initcode: []const u8) Address {
    var buf: [85]u8 = undefined;
    buf[0] = 0xff;
    @memcpy(buf[1..21], &caller);
    buf[21..53].* = P.u256ToBytes(salt);
    buf[53..85].* = P.keccak(initcode);
    const h = P.keccak(&buf);
    return h[12..32].*;
}

pub const CodeRef = struct { code: []const u8, hash: ?Hash };

/// An account's code and code hash (hash null when there is no code).
fn accountCode(st: *State, addr: Address) CodeRef {
    const a = st.get(addr) orelse return .{ .code = "", .hash = null };
    const c = st.codeOf(addr, a); // witness mode: bytecode not supplied is a hard read error
    if (c.len == 0) return .{ .code = "", .hash = null };
    return .{ .code = c, .hash = a.code_hash };
}

/// Zero bytes after the end of the code in a `padded` copy: enough for a
/// PUSH32 in the last byte plus the STOP it falls through to, so `run` needs
/// no end-of-code checks (an implicit STOP is a real 0x00 byte).
pub const code_pad = 33;

/// What `run` needs from a code analysis: the JUMPDEST bitmap and the code
/// followed by `code_pad` zero bytes.
const Analysis = struct { jumpdests: []const u64, code: [*]const u8 };

/// Code analyses keyed by code hash, shared by every `Evm` on the thread
/// (content-addressed, so valid across transactions, blocks and states).
/// Owned by the process-wide `smp_allocator`, independent of any `Evm`'s
/// allocator. Analyses are borrowed by live frames, so the cache is only
/// trimmed (dropped wholesale past `limit_bytes`) from `Evm.deinit`, when no
/// frame of that transaction runs any more.
const JumpdestCache = struct {
    map: std.AutoHashMapUnmanaged(Hash, Entry) = .empty,
    bytes: usize = 0,
    const limit_bytes = 64 << 20;
    const gpa = std.heap.smp_allocator;
    /// One allocation: bitmap words, then the padded code.
    const Entry = struct { an: Analysis, words: []u64 };

    fn get(c: *JumpdestCache, hash: Hash, code: []const u8) Allocator.Error!Analysis {
        if (c.map.get(hash)) |e| return e.an;
        const n = (code.len + 63) / 64;
        try c.map.ensureUnusedCapacity(gpa, 1);
        const w = try gpa.alloc(u64, n + (code.len + code_pad + 7) / 8);
        const bm = w[0..n];
        fillJumpdests(code, bm);
        const padded = std.mem.sliceAsBytes(w[n..]);
        @memcpy(padded[0..code.len], code);
        @memset(padded[code.len..], 0);
        const an: Analysis = .{ .jumpdests = bm, .code = padded.ptr };
        c.map.putAssumeCapacityNoClobber(hash, .{ .an = an, .words = w });
        c.bytes += w.len * 8;
        return an;
    }

    fn trim(c: *JumpdestCache) void {
        if (c.bytes > limit_bytes) c.clear();
    }

    fn clear(c: *JumpdestCache) void {
        var it = c.map.valueIterator();
        while (it.next()) |e| gpa.free(e.words);
        c.map.clearRetainingCapacity();
        c.bytes = 0;
    }
};

threadlocal var jumpdest_cache: JumpdestCache = .{};

fn analyzeJumpdests(gpa: Allocator, code: []const u8, out: *std.ArrayList(u64)) !void {
    out.clearRetainingCapacity();
    try out.appendNTimes(gpa, 0, (code.len + 63) / 64);
    fillJumpdests(code, out.items);
}

/// `out` = code followed by `code_pad` zero bytes.
fn padCode(gpa: Allocator, code: []const u8, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    try out.ensureTotalCapacity(gpa, code.len + code_pad);
    out.appendSliceAssumeCapacity(code);
    out.appendNTimesAssumeCapacity(0, code_pad);
}

/// Set bit i of `out` (zeroed by this function) iff code[i] is a JUMPDEST
/// that is not PUSH data.
fn fillJumpdests(code: []const u8, out: []u64) void {
    @memset(out, 0);
    var i: usize = 0;
    while (i < code.len) {
        const op = code[i];
        if (op == 0x5b) {
            out[i / 64] |= @as(u64, 1) << @intCast(i % 64);
        } else if (op >= 0x60 and op <= 0x7f) {
            i += op - 0x5f;
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Opcode metadata
// ---------------------------------------------------------------------------

/// Static gas and stack bounds of an opcode. The stack is valid for the op iff
/// `pops <= sp and sp - pops + pushes <= 1024`, folded into one wrapping
/// compare: `sp -% min_sp <= span` with `min_sp = pops`, `span = 1024 - pushes`.
/// Undefined opcodes get `min_sp = 0xffff`, which always fails (every failure
/// kind halts the frame the same way).
const OpInfo = struct {
    gas: u32 = 0, // u32: 8-byte entries, indexed with one scaled address

    min_sp: u16 = 0xffff,
    span: u16 = 0,

    fn of(gas: u16, pops: u16, pushes: u16) OpInfo {
        return .{ .gas = gas, .min_sp = pops, .span = 1024 - pushes };
    }

    inline fn stackOk(i: OpInfo, sp: usize) bool {
        return sp -% @as(usize, i.min_sp) <= i.span;
    }
};

fn opTable(fork: Fork) *const [256]OpInfo {
    return switch (fork) {
        .shanghai => &op_table_shanghai,
        .cancun, .prague => &op_table_prague,
        .osaka => &op_table_osaka,
        .glamsterdam_sim => &op_table_glam,
    };
}

const op_table_glam: [256]OpInfo = blk: {
    var t = op_table_osaka;
    t[0x4b] = .of(2, 0, 1); // SLOTNUM (EIP-7843)
    t[0xe6] = .of(3, 0, 1); // DUPN (EIP-8024); depth checked in the op
    t[0xe7] = .of(3, 0, 0); // SWAPN
    t[0xe8] = .of(3, 0, 0); // EXCHANGE
    t[0xf0].gas = glam.create_access; // CREATE: CREATE_ACCESS (EIP-8038) + state gas
    t[0xf5].gas = glam.create_access; // CREATE2
    break :blk t;
};

/// Cancun added BLOBHASH + BLOBBASEFEE (EIP-4844/7516), TLOAD + TSTORE (EIP-1153), MCOPY (EIP-5656).
const op_table_shanghai: [256]OpInfo = blk: {
    var t = op_table_prague;
    for ([_]u8{ 0x49, 0x4a, 0x5c, 0x5d, 0x5e }) |op| t[op] = .{};
    break :blk t;
};

const op_table_osaka: [256]OpInfo = blk: {
    var t = op_table_prague;
    t[0x1e] = .of(5, 1, 1); // CLZ (EIP-7939)
    break :blk t;
};

const op_table_prague: [256]OpInfo = blk: {
    var t: [256]OpInfo = @splat(.{});
    const D = struct {
        fn d(tab: *[256]OpInfo, op: u8, gas: u16, pops: u8, pushes: u8) void {
            tab[op] = .of(gas, pops, pushes);
        }
    };
    const d = D.d;
    d(&t, 0x00, 0, 0, 0); // STOP
    d(&t, 0x01, 3, 2, 1);
    d(&t, 0x02, 5, 2, 1);
    d(&t, 0x03, 3, 2, 1);
    d(&t, 0x04, 5, 2, 1);
    d(&t, 0x05, 5, 2, 1);
    d(&t, 0x06, 5, 2, 1);
    d(&t, 0x07, 5, 2, 1);
    d(&t, 0x08, 8, 3, 1);
    d(&t, 0x09, 8, 3, 1);
    d(&t, 0x0a, 10, 2, 1); // EXP
    d(&t, 0x0b, 5, 2, 1);
    for (0x10..0x1e) |op| d(&t, op, 3, 2, 1);
    d(&t, 0x15, 3, 1, 1); // ISZERO
    d(&t, 0x19, 3, 1, 1); // NOT
    d(&t, 0x20, 30, 2, 1); // KECCAK256
    d(&t, 0x30, 2, 0, 1); // ADDRESS
    d(&t, 0x31, 0, 1, 1); // BALANCE
    d(&t, 0x32, 2, 0, 1);
    d(&t, 0x33, 2, 0, 1);
    d(&t, 0x34, 2, 0, 1);
    d(&t, 0x35, 3, 1, 1); // CALLDATALOAD
    d(&t, 0x36, 2, 0, 1);
    d(&t, 0x37, 3, 3, 0); // CALLDATACOPY
    d(&t, 0x38, 2, 0, 1);
    d(&t, 0x39, 3, 3, 0); // CODECOPY
    d(&t, 0x3a, 2, 0, 1);
    d(&t, 0x3b, 0, 1, 1); // EXTCODESIZE
    d(&t, 0x3c, 0, 4, 0); // EXTCODECOPY
    d(&t, 0x3d, 2, 0, 1);
    d(&t, 0x3e, 3, 3, 0); // RETURNDATACOPY
    d(&t, 0x3f, 0, 1, 1); // EXTCODEHASH
    d(&t, 0x40, 20, 1, 1); // BLOCKHASH
    for (0x41..0x49) |op| d(&t, op, 2, 0, 1);
    d(&t, 0x47, 5, 0, 1); // SELFBALANCE
    d(&t, 0x49, 3, 1, 1); // BLOBHASH
    d(&t, 0x4a, 2, 0, 1); // BLOBBASEFEE
    d(&t, 0x50, 2, 1, 0); // POP
    d(&t, 0x51, 3, 1, 1);
    d(&t, 0x52, 3, 2, 0);
    d(&t, 0x53, 3, 2, 0);
    d(&t, 0x54, 0, 1, 1); // SLOAD
    d(&t, 0x55, 0, 2, 0); // SSTORE
    d(&t, 0x56, 8, 1, 0); // JUMP
    d(&t, 0x57, 10, 2, 0); // JUMPI
    d(&t, 0x58, 2, 0, 1);
    d(&t, 0x59, 2, 0, 1);
    d(&t, 0x5a, 2, 0, 1);
    d(&t, 0x5b, 1, 0, 0); // JUMPDEST
    d(&t, 0x5c, 100, 1, 1); // TLOAD
    d(&t, 0x5d, 100, 2, 0); // TSTORE
    d(&t, 0x5e, 3, 3, 0); // MCOPY
    d(&t, 0x5f, 2, 0, 1); // PUSH0
    for (0x60..0x80) |op| d(&t, op, 3, 0, 1);
    for (0x80..0x90) |op| d(&t, op, 3, op - 0x7f, op - 0x7f + 1);
    for (0x90..0xa0) |op| d(&t, op, 3, op - 0x8f + 1, op - 0x8f + 1);
    for (0xa0..0xa5) |op| d(&t, op, 375, op - 0xa0 + 2, 0);
    d(&t, 0xf0, 32000, 3, 1); // CREATE
    d(&t, 0xf1, 0, 7, 1); // CALL
    d(&t, 0xf2, 0, 7, 1); // CALLCODE
    d(&t, 0xf3, 0, 2, 0); // RETURN
    d(&t, 0xf4, 0, 6, 1); // DELEGATECALL
    d(&t, 0xf5, 32000, 4, 1); // CREATE2
    d(&t, 0xfa, 0, 6, 1); // STATICCALL
    d(&t, 0xfd, 0, 2, 0); // REVERT
    d(&t, 0xff, 5000, 1, 0); // SELFDESTRUCT
    break :blk t;
};

inline fn memCost(w: u64) u64 {
    return 3 * w + w * w / 512;
}

inline fn words(len: u64) u64 {
    return (len + 31) / 32;
}

fn byteLen(v: u256) u64 {
    return (256 - @as(u64, @clz(v)) + 7) / 8;
}

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------

const Expanded = struct { off: usize, gas: u64 };

/// Charge `gas` for and perform memory expansion to cover [off, off+len).
/// Returns `off` as usize (0 when len == 0) and the gas left.
fn expandMem(mem: *std.ArrayList(u8), gpa: Allocator, gas: u64, off: u256, len: u256) (Halt || Allocator.Error)!Expanded {
    if (len == 0) return .{ .off = 0, .gas = gas };
    if (off > max_mem or len > max_mem) return error.OutOfGas;
    const end: u64 = @as(u64, @intCast(off)) + @as(u64, @intCast(len));
    const cur_words = mem.items.len / 32;
    const new_words = words(end);
    var g = gas;
    if (new_words > cur_words) {
        try chargeGas(&g, memCost(new_words) - memCost(cur_words));
        try mem.appendNTimes(gpa, 0, (new_words - cur_words) * 32);
    }
    return .{ .off = @intCast(off), .gas = g };
}

// Stack and gas primitives. `run` applies them to locals (inlined, so the
// counters stay in registers); the out-of-line ops (`opCall`, `sstore`, ...)
// see them through `Frame.sp` / `Frame.gas`, which `run` syncs around them.
inline fn chargeGas(gas: *u64, n: u64) Halt!void {
    if (gas.* < n) return error.OutOfGas;
    gas.* -= n;
}

inline fn sPop(stack: *[1024]u256, sp: *usize) u256 {
    sp.* -= 1;
    return stack[sp.*];
}

inline fn sPush(stack: *[1024]u256, sp: *usize, v: u256) void {
    stack[sp.*] = v;
    sp.* += 1;
}

inline fn sTop(stack: *[1024]u256, sp: usize) *u256 {
    return &stack[sp - 1];
}

const Frame = struct {
    evm: *Evm,
    msg: *const Message,
    code: []const u8,
    /// `code` followed by `code_pad` zero bytes.
    padded: [*]const u8,
    jumpdests: []const u64,
    stack: *[1024]u256,
    /// Valid only across the out-of-line ops; `run` keeps its own copy.
    sp: usize = 0,
    mem: *std.ArrayList(u8),
    /// Return data of the last call or create: the child's output, borrowed
    /// (it lives in the child depth's memory buffer or `Evm.pre_out`, which
    /// only another call from this frame can reuse, and that call replaces
    /// `ret` first).
    ret: []const u8 = "",
    /// Valid only across the out-of-line ops; `run` keeps its own copy.
    gas: u64,
    /// glamsterdam_sim (EIP-8037): `state_gas_from_gas_left` and `state_gas_baseline`.
    sgl: u64 = 0,
    baseline: u64 = 0,
    /// glamsterdam_sim: pc and opcode of an exceptional halt (trace only).
    err_pc: u64 = 0,
    err_op: u8 = 0,

    /// EIP-8037 state-gas charge on `gas.*` (reservoir first).
    fn chargeState(f: *Frame, gas: *u64, n: u64) Halt!void {
        const evm = f.evm;
        const r = @min(evm.reservoir, n);
        if (gas.* < n - r) return error.OutOfGas;
        evm.reservoir -= r;
        gas.* -= n - r;
        f.sgl += n - r;
        evm.state_used += @intCast(n);
    }

    /// EIP-8037 LIFO state-gas refill: `gas_left` up to `sgl`, the rest to the reservoir.
    fn refillState(f: *Frame, gas: *u64, n: u64) void {
        const c = @min(n, f.sgl);
        gas.* += c;
        f.sgl -= c;
        f.evm.reservoir += n - c;
        f.evm.state_used -= @intCast(n);
    }

    /// EIP-8037: merge a successful child's outstanding state gas, then move what the
    /// reservoir holds back to `gas_left` up to the frame's outstanding amount.
    fn mergeChild(f: *Frame, child_sgl: u64) void {
        f.sgl += child_sgl;
        const d = @min(f.evm.reservoir, f.sgl);
        f.gas += d;
        f.evm.reservoir -= d;
        f.sgl -= d;
    }

    inline fn coldAccount(comptime fork: Fork) u64 {
        return if (fork == .glamsterdam_sim) glam.cold_account else 2600;
    }

    inline fn accessCostC(f: *Frame, comptime fork: Fork, addr: Address) !u64 {
        return if (try f.evm.state.warmAddress(addr)) 100 else coldAccount(fork);
    }

    inline fn useGas(f: *Frame, n: u64) Halt!void {
        return chargeGas(&f.gas, n);
    }

    inline fn pop(f: *Frame) u256 {
        return sPop(f.stack, &f.sp);
    }

    inline fn push(f: *Frame, v: u256) void {
        sPush(f.stack, &f.sp, v);
    }

    /// Charge for (on `f.gas`) and perform memory expansion to cover
    /// [off, off+len). Returns `off` as usize (0 when len == 0).
    fn expand(f: *Frame, off: u256, len: u256) (Halt || Allocator.Error)!usize {
        return f.expandG(&f.gas, off, len);
    }

    /// `expand` charging `gas.*` instead of `f.gas`.
    inline fn expandG(f: *Frame, gas: *u64, off: u256, len: u256) (Halt || Allocator.Error)!usize {
        const r = try expandMem(f.mem, f.evm.gpa, gas.*, off, len);
        gas.* = r.gas;
        return r.off;
    }

    /// `expandG(gas, off, n)` for a fixed-size access, with the
    /// already-in-bounds case inlined (memory is always a whole number of
    /// words, so an access ending within it never expands).
    inline fn memAtG(f: *Frame, gas: *u64, off: u256, comptime n: usize) (Halt || Allocator.Error)!usize {
        const len = f.mem.items.len;
        if (off <= len -% n and len >= n) return @intCast(off);
        return f.expandG(gas, off, n);
    }

    fn isJumpdest(f: *Frame, dest: u256) bool {
        if (dest >= f.code.len) return false;
        const d: usize = @intCast(dest);
        return (f.jumpdests[d / 64] >> @intCast(d % 64)) & 1 == 1;
    }

    /// Account access cost (EIP-2929), warming the address.
    fn accessCost(f: *Frame, addr: Address) !u64 {
        return if (try f.evm.state.warmAddress(addr)) 100 else if (f.evm.block.fork == .glamsterdam_sim) glam.cold_account else 2600;
    }

    const RunError = Halt || Internal;

    fn run(f: *Frame, comptime fork: Fork) RunError!Result {
        const evm = f.evm;
        const st = evm.state;
        const msg = f.msg;
        const code = f.code;
        const self = msg.target;
        const ops = comptime opTable(fork);
        const stack = f.stack;
        var sp: usize = 0;
        var gas: u64 = f.gas;
        // Instruction pointer into the padded code: running off the end
        // reads the padding's 0x00 (STOP), and PUSH data never needs a bounds
        // check (at most 32 bytes past the last opcode byte, plus that STOP).
        const code0 = f.padded;
        var ip = code0;
        errdefer if (comptime fork == .glamsterdam_sim) {
            f.err_pc = @intFromPtr(ip) - @intFromPtr(code0);
            f.err_op = ip[0];
        };

        while (true) {
            const op: u8 = ip[0];
            const info = ops[op];
            if (!info.stackOk(sp)) return error.StackUnderflow;
            try chargeGas(&gas, info.gas);

            switch (op) {
                0x00 => return .{ .status = .success, .gas_left = gas },
                0x01 => {
                    const a = sPop(stack, &sp);
                    sTop(stack, sp).* +%= a;
                },
                0x02 => {
                    const a = sPop(stack, &sp);
                    sTop(stack, sp).* *%= a;
                },
                0x03 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = a -% b.*;
                },
                // Wide division goes through `bigint`: LLVM lowers >128-bit
                // division to a bit-serial loop (512 iterations for MULMOD).
                0x04 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = bigint.div(a, b.*);
                },
                0x05 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = bigint.sdiv(a, b.*);
                },
                0x06 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = bigint.mod(a, b.*);
                },
                0x07 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = bigint.smod(a, b.*);
                },
                0x08 => {
                    const a = sPop(stack, &sp);
                    const b = sPop(stack, &sp);
                    const n = sTop(stack, sp);
                    n.* = bigint.addmod(a, b, n.*);
                },
                0x09 => {
                    const a = sPop(stack, &sp);
                    const b = sPop(stack, &sp);
                    const n = sTop(stack, sp);
                    n.* = bigint.mulmod(a, b, n.*);
                },
                0x0a => {
                    var base = sPop(stack, &sp);
                    var e = sTop(stack, sp).*;
                    try chargeGas(&gas, 50 * byteLen(e));
                    var r: u256 = 1;
                    while (e != 0) : (e >>= 1) {
                        if (e & 1 == 1) r *%= base;
                        base *%= base;
                    }
                    sTop(stack, sp).* = r;
                },
                0x0b => {
                    const b = sPop(stack, &sp);
                    const x = sTop(stack, sp);
                    if (b < 31) {
                        const bit: u8 = @intCast(b * 8 + 7);
                        const mask = (@as(u256, 1) << bit) - 1;
                        x.* = if ((x.* >> bit) & 1 == 1) x.* | ~mask else x.* & mask;
                    }
                },
                0x10 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = @intFromBool(a < b.*);
                },
                0x11 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = @intFromBool(a > b.*);
                },
                0x12 => {
                    const a: i256 = @bitCast(sPop(stack, &sp));
                    const b = sTop(stack, sp);
                    b.* = @intFromBool(a < @as(i256, @bitCast(b.*)));
                },
                0x13 => {
                    const a: i256 = @bitCast(sPop(stack, &sp));
                    const b = sTop(stack, sp);
                    b.* = @intFromBool(a > @as(i256, @bitCast(b.*)));
                },
                0x14 => {
                    const a = sPop(stack, &sp);
                    const b = sTop(stack, sp);
                    b.* = @intFromBool(a == b.*);
                },
                0x15 => sTop(stack, sp).* = @intFromBool(sTop(stack, sp).* == 0),
                0x16 => {
                    const a = sPop(stack, &sp);
                    sTop(stack, sp).* &= a;
                },
                0x17 => {
                    const a = sPop(stack, &sp);
                    sTop(stack, sp).* |= a;
                },
                0x18 => {
                    const a = sPop(stack, &sp);
                    sTop(stack, sp).* ^= a;
                },
                0x19 => sTop(stack, sp).* = ~sTop(stack, sp).*,
                0x1a => {
                    const i = sPop(stack, &sp);
                    const x = sTop(stack, sp);
                    x.* = if (i >= 32) 0 else (x.* >> @intCast(248 - i * 8)) & 0xff;
                },
                0x1b => {
                    const s = sPop(stack, &sp);
                    const x = sTop(stack, sp);
                    x.* = if (s >= 256) 0 else x.* << @intCast(s);
                },
                0x1c => {
                    const s = sPop(stack, &sp);
                    const x = sTop(stack, sp);
                    x.* = if (s >= 256) 0 else x.* >> @intCast(s);
                },
                0x1d => {
                    const s = sPop(stack, &sp);
                    const x = sTop(stack, sp);
                    const xi: i256 = @bitCast(x.*);
                    x.* = if (s >= 256) (if (xi < 0) std.math.maxInt(u256) else 0) else @bitCast(xi >> @intCast(s));
                },
                0x1e => sTop(stack, sp).* = @clz(sTop(stack, sp).*),
                0x20 => {
                    const off = sPop(stack, &sp);
                    const len = sTop(stack, sp).*;
                    const o = try f.expandG(&gas, off, len);
                    const l: usize = @intCast(len);
                    try chargeGas(&gas, 6 * words(l));
                    sTop(stack, sp).* = P.u256FromBytes(&P.keccak(f.mem.items[o..][0..l]));
                },
                0x30 => sPush(stack, &sp, P.addressToU256(self)),
                0x31 => {
                    const a = P.u256ToAddress(sTop(stack, sp).*);
                    try chargeGas(&gas, try f.accessCostC(fork, a));
                    sTop(stack, sp).* = st.balance(a);
                },
                0x32 => sPush(stack, &sp, P.addressToU256(evm.tx.origin)),
                0x33 => sPush(stack, &sp, P.addressToU256(msg.caller)),
                0x34 => sPush(stack, &sp, msg.value),
                0x35 => {
                    const off = sTop(stack, sp).*;
                    var buf: [32]u8 = @splat(0);
                    copyPadded(&buf, msg.input, off);
                    sTop(stack, sp).* = P.u256FromBytes(&buf);
                },
                0x36 => sPush(stack, &sp, msg.input.len),
                0x37, 0x39, 0x3e => {
                    const dst = sPop(stack, &sp);
                    const src = sPop(stack, &sp);
                    const len = sPop(stack, &sp);
                    if (op == 0x3e) {
                        if (src > f.ret.len or len > f.ret.len - src) return error.ReturnDataOutOfBounds;
                    }
                    const d = try f.expandG(&gas, dst, len);
                    const l: usize = @intCast(len);
                    try chargeGas(&gas, 3 * words(l));
                    const source = switch (op) {
                        0x37 => msg.input,
                        0x39 => code,
                        else => f.ret,
                    };
                    if (l > 0) copyPadded(f.mem.items[d..][0..l], source, src);
                },
                0x38 => sPush(stack, &sp, code.len),
                0x3a => sPush(stack, &sp, evm.tx.gas_price),
                0x3b => {
                    const a = P.u256ToAddress(sTop(stack, sp).*);
                    try chargeGas(&gas, try f.accessCostC(fork, a));
                    if (comptime fork == .glamsterdam_sim) try chargeGas(&gas, 100); // EIP-8038 second read
                    sTop(stack, sp).* = st.code(a).len;
                },
                0x3c => {
                    const a = P.u256ToAddress(sPop(stack, &sp));
                    const dst = sPop(stack, &sp);
                    const src = sPop(stack, &sp);
                    const len = sPop(stack, &sp);
                    try chargeGas(&gas, try f.accessCostC(fork, a));
                    if (comptime fork == .glamsterdam_sim) try chargeGas(&gas, 100); // EIP-8038 second read
                    const d = try f.expandG(&gas, dst, len);
                    const l: usize = @intCast(len);
                    try chargeGas(&gas, 3 * words(l));
                    if (l > 0) copyPadded(f.mem.items[d..][0..l], st.code(a), src);
                },
                0x3d => sPush(stack, &sp, f.ret.len),
                0x3f => {
                    const a = P.u256ToAddress(sTop(stack, sp).*);
                    try chargeGas(&gas, try f.accessCostC(fork, a));
                    sTop(stack, sp).* = P.u256FromBytes(&st.codeHash(a));
                },
                0x40 => {
                    const n = sTop(stack, sp).*;
                    const cur = evm.block.number;
                    if (n >= cur or cur - n > 256) {
                        sTop(stack, sp).* = 0;
                    } else if (evm.block.block_hashes) |hs| {
                        const base = evm.block.block_hashes_base;
                        sTop(stack, sp).* = if (n >= base and n - base < hs.len) P.u256FromBytes(&hs[@intCast(n - base)]) else 0;
                    } else {
                        // State tests define BLOCKHASH(n) = keccak256(decimal(n)).
                        var nb: [24]u8 = undefined;
                        const s = std.fmt.bufPrint(&nb, "{d}", .{@as(u64, @intCast(n))}) catch unreachable;
                        sTop(stack, sp).* = P.u256FromBytes(&P.keccak(s));
                    }
                },
                0x41 => sPush(stack, &sp, P.addressToU256(evm.block.coinbase)),
                0x42 => sPush(stack, &sp, evm.block.timestamp),
                0x43 => sPush(stack, &sp, evm.block.number),
                0x44 => sPush(stack, &sp, P.u256FromBytes(&evm.block.prevrandao)),
                0x45 => sPush(stack, &sp, evm.block.gas_limit),
                0x46 => sPush(stack, &sp, evm.block.chain_id),
                0x47 => sPush(stack, &sp, st.balance(self)),
                0x48 => sPush(stack, &sp, evm.block.base_fee),
                0x49 => {
                    const i = sTop(stack, sp).*;
                    const hs = evm.tx.blob_hashes;
                    sTop(stack, sp).* = if (i < hs.len) P.u256FromBytes(&hs[@intCast(i)]) else 0;
                },
                0x4a => sPush(stack, &sp, evm.block.blob_base_fee),
                // glamsterdam_sim only (the other tables leave these undefined).
                0x4b => {
                    evm.new_ops += 1;
                    sPush(stack, &sp, evm.block.slot_number);
                },
                0xe6, 0xe7, 0xe8 => {
                    evm.new_ops += 1;
                    const x: usize = ip[1];
                    switch (op) {
                        0xe6 => {
                            if (x > 90 and x < 128) return error.InvalidOpcode;
                            const n: usize = (x + 145) % 256;
                            if (n > sp) return error.StackUnderflow;
                            if (sp >= 1024) return error.StackOverflow;
                            sPush(stack, &sp, stack[sp - n]);
                        },
                        0xe7 => {
                            if (x > 90 and x < 128) return error.InvalidOpcode;
                            const n: usize = (x + 145) % 256;
                            if (n + 1 > sp) return error.StackUnderflow;
                            const t = stack[sp - 1];
                            stack[sp - 1] = stack[sp - 1 - n];
                            stack[sp - 1 - n] = t;
                        },
                        else => {
                            if (x > 81 and x < 128) return error.InvalidOpcode;
                            const k = x ^ 143;
                            const q = k / 16;
                            const rr = k % 16;
                            const n: usize = if (q < rr) q + 1 else rr + 1;
                            const m: usize = if (q < rr) rr + 1 else 29 - q;
                            if (m + 1 > sp) return error.StackUnderflow;
                            const t = stack[sp - 1 - n];
                            stack[sp - 1 - n] = stack[sp - 1 - m];
                            stack[sp - 1 - m] = t;
                        },
                    }
                    ip += 1;
                },
                0x50 => _ = sPop(stack, &sp),
                0x51 => {
                    const o = try f.memAtG(&gas, sTop(stack, sp).*, 32);
                    sTop(stack, sp).* = P.u256FromBytes(f.mem.items[o..][0..32]);
                },
                0x52 => {
                    const off = sPop(stack, &sp);
                    const v = sPop(stack, &sp);
                    const o = try f.memAtG(&gas, off, 32);
                    f.mem.items[o..][0..32].* = P.u256ToBytes(v);
                },
                0x53 => {
                    const off = sPop(stack, &sp);
                    const v = sPop(stack, &sp);
                    const o = try f.memAtG(&gas, off, 1);
                    f.mem.items[o] = @truncate(v);
                },
                0x54 => {
                    const key = sTop(stack, sp).*;
                    try chargeGas(&gas, if (try st.warmSlot(self, key)) 100 else 2100);
                    sTop(stack, sp).* = st.sload(self, key);
                },
                0x55 => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.sstore();
                    sp = f.sp;
                    gas = f.gas;
                },
                0x56 => {
                    const dest = sPop(stack, &sp);
                    if (!f.isJumpdest(dest)) return error.InvalidJump;
                    ip = code0 + @as(usize, @intCast(dest));
                    continue;
                },
                0x57 => {
                    const dest = sPop(stack, &sp);
                    const cond = sPop(stack, &sp);
                    if (cond != 0) {
                        if (!f.isJumpdest(dest)) return error.InvalidJump;
                        ip = code0 + @as(usize, @intCast(dest));
                        continue;
                    }
                },
                0x58 => sPush(stack, &sp, @intFromPtr(ip) - @intFromPtr(code0)),
                0x59 => sPush(stack, &sp, f.mem.items.len),
                0x5a => sPush(stack, &sp, gas),
                0x5b => {},
                0x5c => sTop(stack, sp).* = st.tload(self, sTop(stack, sp).*),
                0x5d => {
                    if (msg.is_static) return error.StaticViolation;
                    const key = sPop(stack, &sp);
                    const v = sPop(stack, &sp);
                    try st.tstore(self, key, v);
                },
                0x5e => {
                    const dst = sPop(stack, &sp);
                    const src = sPop(stack, &sp);
                    const len = sPop(stack, &sp);
                    if (len != 0) {
                        const hi = if (dst > src) dst else src;
                        _ = try f.expandG(&gas, hi, len);
                        const l: usize = @intCast(len);
                        try chargeGas(&gas, 3 * words(l));
                        const d: usize = @intCast(dst);
                        const s: usize = @intCast(src);
                        const m = f.mem.items;
                        if (d < s) std.mem.copyForwards(u8, m[d..][0..l], m[s..][0..l]) else std.mem.copyBackwards(u8, m[d..][0..l], m[s..][0..l]);
                    }
                },
                0x5f => sPush(stack, &sp, 0),
                inline 0x60...0x7f => |o| {
                    const n: usize = o - 0x5f;
                    sPush(stack, &sp, std.mem.readInt(@Int(.unsigned, n * 8), ip[1..][0..n], .big));
                    ip += n;
                },
                inline 0x80...0x8f => |o| {
                    const n: usize = o - 0x7f;
                    sPush(stack, &sp, stack[sp - n]);
                },
                inline 0x90...0x9f => |o| {
                    const n: usize = o - 0x8f;
                    // Not std.mem.swap: LLVM keeps that out of line here.
                    const t = stack[sp - 1];
                    stack[sp - 1] = stack[sp - 1 - n];
                    stack[sp - 1 - n] = t;
                },
                0xa0...0xa4 => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.opLog(op - 0xa0);
                    sp = f.sp;
                    gas = f.gas;
                },
                0xf0, 0xf5 => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.opCreate(op == 0xf5);
                    sp = f.sp;
                    gas = f.gas;
                },
                0xf1 => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.opCall(.call);
                    sp = f.sp;
                    gas = f.gas;
                },
                0xf2 => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.opCall(.callcode);
                    sp = f.sp;
                    gas = f.gas;
                },
                0xf4 => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.opCall(.delegatecall);
                    sp = f.sp;
                    gas = f.gas;
                },
                0xfa => {
                    f.sp = sp;
                    f.gas = gas;
                    try f.opCall(.staticcall);
                    sp = f.sp;
                    gas = f.gas;
                },
                0xf3, 0xfd => {
                    const off = sPop(stack, &sp);
                    const len = sPop(stack, &sp);
                    const o = try f.expandG(&gas, off, len);
                    const l: usize = @intCast(len);
                    return .{
                        .status = if (op == 0xf3) .success else .revert,
                        .gas_left = gas,
                        .output = f.mem.items[o..][0..l],
                    };
                },
                0xff => {
                    if (msg.is_static) return error.StaticViolation;
                    const ben = P.u256ToAddress(sPop(stack, &sp));
                    if (!(try st.warmAddress(ben))) try chargeGas(&gas, coldAccount(fork));
                    const bal = st.balance(self);
                    if (comptime fork == .glamsterdam_sim) {
                        if (bal != 0 and st.isDead(ben)) {
                            try chargeGas(&gas, glam.account_write);
                            try f.chargeState(&gas, glam.new_account);
                        }
                    } else if (bal != 0 and st.isDead(ben)) try chargeGas(&gas, 25000);
                    try st.subBalance(self, bal);
                    try st.addBalance(ben, bal);
                    if (comptime fork == .glamsterdam_sim) {
                        if (bal != 0 and !std.mem.eql(u8, &ben, &self)) try transferLog(st, self, ben, bal);
                    }
                    // EIP-6780 (Cancun): only accounts created in this tx are destroyed;
                    // before it every SELFDESTRUCT deletes the account at the end of the tx.
                    if (fork == .shanghai or st.createdInTx(self)) {
                        try st.markDestructed(self);
                        // Balance sent to self is burned (not since EIP-8246; its
                        // end-of-tx "clear but keep the balance" is not modelled).
                        if (comptime fork != .glamsterdam_sim) {
                            if (std.mem.eql(u8, &ben, &self)) try st.subBalance(self, st.balance(self));
                        }
                    }
                    return .{ .status = .success, .gas_left = gas };
                },
                else => return error.InvalidOpcode,
            }
            ip += 1;
        }
    }

    fn opLog(f: *Frame, ntopics: usize) RunError!void {
        if (f.msg.is_static) return error.StaticViolation;
        const off = f.pop();
        const len = f.pop();
        var topics: [4]Hash = undefined;
        for (0..ntopics) |i| topics[i] = P.u256ToBytes(f.pop());
        const o = try f.expand(off, len);
        const l: usize = @intCast(len);
        try f.useGas(375 * @as(u64, ntopics) + 8 * @as(u64, l));
        try f.evm.state.addLog(f.msg.target, topics[0..ntopics], f.mem.items[o..][0..l]);
    }

    fn sstore(f: *Frame) RunError!void {
        if (f.evm.block.fork == .glamsterdam_sim) return f.sstoreGlam();
        const st = f.evm.state;
        const self = f.msg.target;
        if (f.msg.is_static) return error.StaticViolation;
        // EIP-2200 sentry: fail if only the call stipend remains.
        if (f.gas <= 2300) return error.OutOfGas;
        const key = f.pop();
        const new = f.pop();
        var cost: u64 = if (try st.warmSlot(self, key)) 0 else 2100;
        const current = st.sload(self, key);
        // = st.originalValue(self, key), without its second sload.
        const original = st.original.get(.{ .addr = self, .key = key }) orelse current;
        if (current == new) {
            cost += 100;
        } else if (original == current) {
            if (original == 0) {
                cost += 20000;
            } else {
                cost += 2900;
                if (new == 0) try st.addRefund(4800);
            }
        } else {
            cost += 100;
            if (original != 0) {
                if (current == 0) {
                    try st.addRefund(-4800);
                } else if (new == 0) try st.addRefund(4800);
            }
            if (original == new) {
                try st.addRefund(if (original == 0) 19900 else 2800);
            }
        }
        try f.useGas(cost);
        try st.sstore(self, key, new);
    }

    /// EIP-8038 SSTORE (access + write + EIP-8037 state gas) and refunds.
    fn sstoreGlam(f: *Frame) RunError!void {
        const st = f.evm.state;
        const self = f.msg.target;
        if (f.msg.is_static) return error.StaticViolation;
        if (f.gas <= 2300) return error.OutOfGas; // gas_left only
        const key = f.pop();
        const new = f.pop();
        var cost: u64 = if (try st.warmSlot(self, key)) 100 else 2100;
        const current = st.sload(self, key);
        const original = st.original.get(.{ .addr = self, .key = key }) orelse current;
        if (new != current and current == original) cost += glam.storage_write;
        if (original != 0 and current != 0 and new == 0) try st.addRefund(glam.clear_refund);
        if (original != 0 and current == 0 and new != 0) try st.addRefund(-glam.clear_refund);
        if (new == original and new != current) try st.addRefund(@intCast(glam.storage_write));
        try f.useGas(cost);
        if (original == 0 and current == 0 and new != 0) try f.chargeState(&f.gas, glam.storage_set);
        if (original == 0 and current != 0 and new == 0) f.refillState(&f.gas, glam.storage_set);
        try st.sstore(self, key, new);
    }

    /// CREATE/CREATE2 under glamsterdam_sim: EIP-7954 initcode limit, EIP-8037
    /// conditional new-account state gas before the 63/64 split.
    fn opCreateGlam(f: *Frame, is_create2: bool) RunError!void {
        const evm = f.evm;
        const st = evm.state;
        if (f.msg.is_static) return error.StaticViolation;
        const value = f.pop();
        const off = f.pop();
        const len = f.pop();
        const salt: ?u256 = if (is_create2) f.pop() else null;
        if (len > glam.max_initcode_size) return error.OutOfGas;
        const o = try f.expand(off, len);
        const l: usize = @intCast(len);
        try f.useGas((if (is_create2) @as(u64, 8) else 2) * words(l));
        f.ret = "";
        if (f.msg.depth + 1 > max_depth or st.balance(f.msg.target) < value or st.nonce(f.msg.target) == std.math.maxInt(u64)) {
            f.push(0);
            return;
        }
        const initcode = f.mem.items[o..][0..l];
        const addr = if (salt) |sv| create2Address(f.msg.target, sv, initcode) else createAddress(f.msg.target, st.nonce(f.msg.target));
        const charged = if (st.get(addr)) |a| a.isEmpty() else true;
        if (charged) try f.chargeState(&f.gas, glam.new_account);
        const child_gas = f.gas - f.gas / 64;
        f.gas -= child_gas;
        evm.pend_req = 0;
        evm.pend_avail = 0;
        const r = try evm.create(f.msg.target, value, initcode, child_gas, f.msg.depth + 1, salt);
        f.gas += r.gas_left;
        if (r.status == .success) {
            f.mergeChild(r.state_gas);
        } else if (charged) f.refillState(&f.gas, glam.new_account);
        if (r.status == .revert) f.ret = r.output;
        f.push(if (r.status == .success) P.addressToU256(r.created) else 0);
    }

    fn opCreate(f: *Frame, is_create2: bool) RunError!void {
        if (f.evm.block.fork == .glamsterdam_sim) return f.opCreateGlam(is_create2);
        const evm = f.evm;
        const st = evm.state;
        if (f.msg.is_static) return error.StaticViolation;
        const value = f.pop();
        const off = f.pop();
        const len = f.pop();
        const salt: ?u256 = if (is_create2) f.pop() else null;
        if (len > max_initcode_size) return error.OutOfGas;
        const o = try f.expand(off, len);
        const l: usize = @intCast(len);
        try f.useGas((if (is_create2) @as(u64, 8) else 2) * words(l));
        f.ret = "";

        const child_gas = f.gas - f.gas / 64;
        if (f.msg.depth + 1 > max_depth or st.balance(f.msg.target) < value or st.nonce(f.msg.target) == std.math.maxInt(u64)) {
            f.push(0);
            return;
        }
        f.gas -= child_gas;
        const r = try evm.create(f.msg.target, value, f.mem.items[o..][0..l], child_gas, f.msg.depth + 1, salt);
        f.gas += r.gas_left;
        if (r.status == .revert) f.ret = r.output;
        f.push(if (r.status == .success) P.addressToU256(r.created) else 0);
    }

    fn opCall(f: *Frame, kind: CallKind) RunError!void {
        const evm = f.evm;
        const st = evm.state;
        const self = f.msg.target;
        const gas_req = f.pop();
        const addr = P.u256ToAddress(f.pop());
        const value: u256 = if (kind == .call or kind == .callcode) f.pop() else 0;
        const in_off = f.pop();
        const in_len = f.pop();
        const out_off = f.pop();
        const out_len = f.pop();

        if (kind == .call and value != 0 and f.msg.is_static) return error.StaticViolation;

        const i = try f.expand(in_off, in_len);
        const o = try f.expand(out_off, out_len);

        // Pay the access (and value-transfer) cost before the target is read,
        // and the delegate's access cost before the delegate is read, as revm
        // does (transfer cost, then `skip_cold_load` when the gas left cannot
        // cover the cold surcharge; geth charges the cold cost before any read
        // but checks emptiness before the 9000): a CALL that runs out of gas
        // there never reads the account, so reth's stateless witness holds no
        // proof for it (mainnet 26367202 tx 120, 26367222 tx 96). Charging in
        // parts is unobservable: out of gas consumes the whole frame anyway.
        // Simulated Glamsterdam: CALL_VALUE = ACCOUNT_WRITE + CALL_STIPEND, and a
        // new account costs state gas (charged below) instead of 25000.
        const sim = evm.block.fork == .glamsterdam_sim;
        const value_cost: u64 = if (value == 0) 0 else if (sim) glam.account_write + 2300 else 9000;
        const pay = try f.accessCost(addr) + value_cost;
        try f.useGas(pay);
        var cost: u64 = 0;
        var new_acct = false;
        if (value != 0 and kind == .call and st.isDead(addr)) {
            if (sim) new_acct = true else cost += 25000;
        }
        const pre = precompiles.index(evm.block.fork, addr);
        var code = accountCode(st, addr);
        const deleg = if (evm.block.fork.atLeast(.prague)) state_mod.delegationTarget(code.code) else null; // EIP-7702
        if (deleg) |d| {
            try f.useGas(try f.accessCost(d));
            code = accountCode(st, d);
        }
        try f.useGas(cost);
        if (new_acct) try f.chargeState(&f.gas, glam.new_account);

        const avail = f.gas - f.gas / 64;
        var child_gas: u64 = if (gas_req > avail) avail else @intCast(gas_req);
        f.gas -= child_gas;
        if (value != 0) child_gas += 2300;
        evm.pend_req = if (gas_req > std.math.maxInt(u64)) std.math.maxInt(u64) else @intCast(gas_req);
        evm.pend_avail = avail;

        f.ret = "";
        if (f.msg.depth + 1 > max_depth or (value != 0 and st.balance(self) < value)) {
            f.gas += child_gas;
            if (new_acct) f.refillState(&f.gas, glam.new_account);
            f.push(0);
            return;
        }

        const il: usize = @intCast(in_len);
        const msg: Message = .{
            .kind = kind,
            .caller = if (kind == .delegatecall) f.msg.caller else self,
            .target = if (kind == .call or kind == .staticcall) addr else self,
            .precompile = pre,
            .code = code.code,
            .code_hash = code.hash,
            .value = if (kind == .delegatecall) f.msg.value else value,
            .input = f.mem.items[i..][0..il],
            .gas = child_gas,
            .depth = f.msg.depth + 1,
            .is_static = f.msg.is_static or kind == .staticcall,
            .code_addr = deleg orelse addr,
        };
        const r = try evm.call(msg);
        f.gas += r.gas_left;
        if (sim) {
            if (r.status == .success) {
                f.mergeChild(r.state_gas);
            } else if (new_acct) f.refillState(&f.gas, glam.new_account);
        }
        f.ret = r.output;
        const n = @min(@as(usize, @intCast(out_len)), r.output.len);
        if (n > 0) @memcpy(f.mem.items[o..][0..n], r.output[0..n]);
        f.push(@intFromBool(r.status == .success));
    }
};

/// Copy `src[off..]` into `dst`, zero-filling past the end of `src`.
fn copyPadded(dst: []u8, src: []const u8, off: u256) void {
    if (off >= src.len) {
        @memset(dst, 0);
        return;
    }
    const o: usize = @intCast(off);
    const n = @min(dst.len, src.len - o);
    @memcpy(dst[0..n], src[o..][0..n]);
    @memset(dst[n..], 0);
}

test {
    _ = bigint;
}

const Expansion = union(enum) { ok: struct { off: usize, gas: u64, mem_len: usize }, err: anyerror };

fn expansionVia(fast: bool, mem0: []const u8, gas0: u64, off: u256, comptime n: usize) !Expansion {
    const gpa = std.testing.allocator;
    var mem: std.ArrayList(u8) = .empty;
    defer mem.deinit(gpa);
    try mem.appendSlice(gpa, mem0);
    var evm: Evm = .{ .gpa = gpa, .state = undefined, .block = undefined, .tx = undefined };
    var f: Frame = .{ .evm = &evm, .msg = undefined, .code = "", .padded = undefined, .jumpdests = &.{}, .stack = undefined, .mem = &mem, .gas = 0 };
    var gas = gas0;
    const o = (if (fast) f.memAtG(&gas, off, n) else f.expandG(&gas, off, n)) catch |e| return .{ .err = e };
    return .{ .ok = .{ .off = o, .gas = gas, .mem_len = mem.items.len } };
}

test "memAtG (inline in-bounds path) agrees with expandMem" {
    var prng = std.Random.DefaultPrng.init(0x6d656d);
    const rng = prng.random();
    var buf: [8 * 32]u8 = @splat(0);
    var fast_hits: usize = 0;
    for (0..20_000) |_| {
        const len = 32 * rng.uintAtMost(usize, 8);
        const big = [_]u256{ max_mem - 1, max_mem, max_mem + 1, 1 << 64, (1 << 64) - 1, std.math.maxInt(u256), 1 << 255 };
        const off: u256 = switch (rng.uintLessThan(u8, 5)) {
            // Around the current end and word boundaries (len - 32, len - 1, len, ...).
            0 => @as(u256, len) +% @as(u256, @bitCast(@as(i256, rng.intRangeAtMost(i8, -40, 40)))),
            1 => 32 * @as(u256, rng.uintAtMost(u8, 9)) +% @as(u256, @bitCast(@as(i256, rng.intRangeAtMost(i8, -2, 2)))),
            2 => rng.uintAtMost(u256, 300),
            3 => big[rng.uintLessThan(usize, big.len)],
            else => rng.int(u256),
        };
        const gas: u64 = switch (rng.uintLessThan(u8, 3)) {
            0 => rng.uintAtMost(u64, 40),
            // Bounded so expansions stay small (≤ ~700 KB at 1M gas).
            1 => rng.uintAtMost(u64, 100_000),
            else => 1_000_000,
        };
        inline for (.{ 1, 32 }) |n| {
            const slow = try expansionVia(false, buf[0..len], gas, off, n);
            const fast = try expansionVia(true, buf[0..len], gas, off, n);
            try std.testing.expectEqualDeep(slow, fast);
            if (slow == .ok and slow.ok.mem_len == len) fast_hits += 1;
        }
    }
    try std.testing.expect(fast_hits > 5_000);
}

const TestRun = struct { status: Status, gas_used: u64, output: []const u8 };

/// Run `code` as the code of a called account, analysed through the hash
/// cache (`hashed`) or as unhashed code (initcode path). Output is copied
/// into `out`.
fn testRun(code: []const u8, hashed: bool, out: []u8) !TestRun {
    const gpa = std.testing.allocator;
    var st = State.init(gpa);
    defer st.deinit();
    const target: Address = @splat(0xcc);
    _ = try st.getOrCreate(target);
    var evm = Evm.init(gpa, &st, .{
        .coinbase = @splat(0),
        .number = 1,
        .timestamp = 1,
        .gas_limit = 30_000_000,
        .prevrandao = @splat(0),
        .base_fee = 0,
        .blob_base_fee = 1,
        .chain_id = 1,
    }, .{ .origin = @splat(0xaa), .gas_price = 0 });
    defer evm.deinit();
    const gas = 100_000;
    const r = try evm.call(.{
        .kind = .call,
        .caller = @splat(0xaa),
        .target = target,
        .code = code,
        .code_hash = if (hashed) P.keccak(code) else null,
        .value = 0,
        .input = "",
        .gas = gas,
        .depth = 0,
        .is_static = false,
    });
    @memcpy(out[0..r.output.len], r.output);
    return .{ .status = r.status, .gas_used = gas - r.gas_left, .output = out[0..r.output.len] };
}

test "run: end of code, truncated PUSH, jumps and PC on padded code" {
    const Case = struct { code: []const u8, status: Status, gas: u64, out: ?u256 = null };
    const cases = [_]Case{
        // PUSH1 42 PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
        .{ .code = &.{ 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3 }, .status = .success, .gas = 18, .out = 42 },
        // Running off the end is STOP.
        .{ .code = &.{ 0x60, 0x01 }, .status = .success, .gas = 3 },
        // Truncated PUSH32 / PUSH2 at the end: missing bytes are zero, then STOP.
        .{ .code = &.{ 0x7f, 0x01 }, .status = .success, .gas = 3 },
        .{ .code = &.{0x61}, .status = .success, .gas = 3 },
        .{ .code = &.{ 0x61, 0x01 }, .status = .success, .gas = 3 },
        // PUSH1 3 JUMP JUMPDEST (the last byte).
        .{ .code = &.{ 0x60, 0x03, 0x56, 0x5b }, .status = .success, .gas = 12 },
        // PUSH1 4 JUMP JUMPDEST: destination = code length (padding) is invalid.
        .{ .code = &.{ 0x60, 0x04, 0x56, 0x5b }, .status = .failure, .gas = 100_000 },
        // PUSH1 4 JUMP PUSH1 0x5b: 0x5b inside PUSH data is not a JUMPDEST.
        .{ .code = &.{ 0x60, 0x04, 0x56, 0x60, 0x5b }, .status = .failure, .gas = 100_000 },
        // JUMPDEST PC PC ADD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN → 1 + 2.
        .{ .code = &.{ 0x5b, 0x58, 0x58, 0x01, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3 }, .status = .success, .gas = 1 + 2 + 2 + 3 + 3 + 3 + 3 + 3 + 3, .out = 3 },
        // PUSH1 1 PUSH1 2 SWAP1 SUB (top − next = 1 − 2) PUSH1 0 MSTORE ... RETURN.
        .{ .code = &.{ 0x60, 0x01, 0x60, 0x02, 0x90, 0x03, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3 }, .status = .success, .gas = 27, .out = std.math.maxInt(u256) },
        // MSTORE8 0xff at 31 (expands), MLOAD 0 and MSTORE 0 (in bounds) → 0xff.
        .{ .code = &.{ 0x60, 0xff, 0x60, 0x1f, 0x53, 0x60, 0x00, 0x51, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3 }, .status = .success, .gas = 30, .out = 0xff },
    };
    var out: [64]u8 = undefined;
    for (cases) |c| for ([_]bool{ false, true }) |hashed| {
        const r = try testRun(c.code, hashed, &out);
        try std.testing.expectEqual(c.status, r.status);
        try std.testing.expectEqual(c.gas, r.gas_used);
        if (c.out) |v| try std.testing.expectEqual(v, P.u256FromBytes(r.output[0..32]));
    };
}

/// Witness-mode state for the CALL read tests: `caller` (a contract), `deleg`
/// (an EIP-7702 EOA delegating to `target`), and `target` (an EOA with a
/// balance) whose account leaf is left out of the witness, so any read of
/// `target` is an unprovable read (`State.read_error`).
const CallWitness = struct {
    const caller: Address = @splat(0xc1);
    const deleg: Address = @splat(0xd1);
    const target: Address = @splat(0xe1);
    const other: Address = @splat(0xf1);
    full: State,
    w: State,
    nodes: mpt.NodeMap = .empty,
    codes: state_mod.CodeMap = .empty,

    fn init(cw: *CallWitness, gpa: Allocator, ar: Allocator) !void {
        cw.* = .{ .full = State.init(gpa), .w = State.init(gpa) };
        const designator = state_mod.delegation_prefix ++ target;
        try cw.full.addBalance(caller, 1_000_000);
        try cw.full.setCode(caller, "\x00");
        try cw.full.setNonce(deleg, 1);
        try cw.full.setCode(deleg, &designator);
        try cw.full.addBalance(target, 5);
        for (0..16) |i| { // a fuller trie
            var a = other;
            a[0] = @as(u8, @intCast(i)) << 4;
            try cw.full.addBalance(a, 1);
        }
        cw.full.endTx();
        try cw.full.enableTracking();
        try cw.full.account_trie.?.exportNodes(&cw.nodes, ar);
        const root = try cw.full.commitRoot();
        // Drop a node only the target's proof needs (its leaf).
        const key = P.keccak(&target);
        var hs: std.ArrayList(Hash) = .empty;
        var it = cw.nodes.keyIterator();
        while (it.next()) |h| try hs.append(ar, h.*);
        var dropped = false;
        for (hs.items) |h| {
            if (std.mem.eql(u8, &h, &root)) continue;
            const v = cw.nodes.get(h).?;
            _ = cw.nodes.remove(h);
            const others_ok = for ([_]Address{ caller, deleg }) |a| {
                _ = mpt.lookup(&cw.nodes, root, &P.keccak(&a)) catch break false;
            } else true;
            if (others_ok) if (mpt.lookup(&cw.nodes, root, &key)) |_| {} else |er| if (er == error.MissingTrieNode) {
                dropped = true;
                break;
            };
            try cw.nodes.put(ar, h, v);
        }
        if (!dropped) return error.NoSuchNode;
        try cw.codes.put(ar, P.keccak(&designator), try ar.dupe(u8, &designator));
        try cw.w.enableWitnessTracking(root, &cw.nodes, &cw.codes);
    }

    fn deinit(cw: *CallWitness) void {
        cw.w.deinit();
        cw.full.deinit();
    }

    /// Run `code` as `caller` with `gas`; the frame's status and whether it read `target`.
    fn run(cw: *CallWitness, gpa: Allocator, code: []const u8, gas: u64) !struct { status: Status, read_target: bool } {
        var evm = Evm.init(gpa, &cw.w, .{
            .coinbase = @splat(0),
            .number = 1,
            .timestamp = 1,
            .gas_limit = 30_000_000,
            .prevrandao = @splat(0),
            .base_fee = 0,
            .blob_base_fee = 1,
            .chain_id = 1,
        }, .{ .origin = @splat(0xaa), .gas_price = 0 });
        defer evm.deinit();
        const r = try evm.call(.{ .kind = .call, .caller = @splat(0xaa), .target = caller, .code = code, .value = 0, .input = "", .gas = gas, .depth = 0, .is_static = false });
        const re = cw.w.read_error;
        if (re) |e| try std.testing.expectEqual(target, e.addr);
        return .{ .status = r.status, .read_target = re != null };
    }
};

/// PUSH1 0 ×4 (ret/args), PUSH1 value, PUSH20 to, PUSH1 0 (gas), CALL, STOP: 21 gas before CALL.
fn callCode(to: Address, value: u8) [35]u8 {
    return .{ 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, value, 0x73 } ++ to ++ .{ 0x60, 0, 0xf1, 0x00 };
}

test "CALL reads its target only after the access (and value) cost is paid (revm/geth parity, stateless witnesses)" {
    // reth's `debug_executionWitness` holds no proof for the target of a CALL
    // that runs out of gas on the access (+ transfer) cost: revm skips that
    // cold load (`skip_cold_load`). Mainnet 26367202 (cold target, 1,782 gas
    // left) and 26367222 (value call, 4,504 gas left) depend on it. Each
    // case: one gas short → out of gas, no read; exact → the target is read.
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const Case = struct { to: Address, value: u8, need: u64 };
    const cases = [_]Case{
        .{ .to = CallWitness.target, .value = 0, .need = 21 + 2600 }, // cold target
        .{ .to = CallWitness.target, .value = 1, .need = 21 + 2600 + 9000 }, // + value transfer
        .{ .to = CallWitness.deleg, .value = 0, .need = 21 + 2600 + 2600 }, // EIP-7702: cold delegate
    };
    for (cases) |c| for ([_]bool{ false, true }) |enough| {
        var cw: CallWitness = undefined;
        try cw.init(gpa, arena.allocator());
        defer cw.deinit();
        const code = callCode(c.to, c.value);
        const r = try cw.run(gpa, &code, if (enough) c.need else c.need - 1);
        try std.testing.expectEqual(enough, r.read_target);
        if (!enough) try std.testing.expectEqual(Status.failure, r.status);
    };
}
