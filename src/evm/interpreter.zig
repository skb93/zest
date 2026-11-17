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
};

pub const Internal = error{ OutOfMemory, NotImplemented };

// ---------------------------------------------------------------------------
// Tracing hooks (debug_trace*; the tracers live in `tracer.zig`)
// ---------------------------------------------------------------------------
//
// Zero cost when off: `Evm.tracer == null` runs the untraced instantiation of
// `run` (the per-opcode code is unchanged); what remains is one null check per
// message call, create, CALL*/CREATE* opcode and LOG — never per opcode.

/// Why a frame (or an opcode) failed, in geth's terms (`core/vm/errors.go`).
pub const TraceError = enum {
    out_of_gas,
    stack_underflow,
    stack_overflow,
    invalid_jump,
    invalid_opcode,
    write_protection,
    return_data_out_of_bounds,
    reverted,
    depth,
    insufficient_balance,
    nonce_overflow,
    collision,
    code_store_out_of_gas,
    max_code_size,
    invalid_code,

    /// geth's error text (stack and opcode errors get details in the tracers).
    pub fn message(e: TraceError) []const u8 {
        return switch (e) {
            .out_of_gas => "out of gas",
            .stack_underflow => "stack underflow",
            .stack_overflow => "stack limit reached",
            .invalid_jump => "invalid jump destination",
            .invalid_opcode => "invalid opcode",
            .write_protection => "write protection",
            .return_data_out_of_bounds => "return data out of bounds",
            .reverted => "execution reverted",
            .depth => "max call depth exceeded",
            .insufficient_balance => "insufficient balance for transfer",
            .nonce_overflow => "nonce uint64 overflow",
            .collision => "contract address collision",
            .code_store_out_of_gas => "contract creation code storage out of gas",
            .max_code_size => "max code size exceeded",
            .invalid_code => "invalid code: must not begin with 0xef",
        };
    }
};

pub const FrameType = enum { call, callcode, delegatecall, staticcall, create, create2, selfdestruct };

/// One opcode, before it executes (geth `OnOpcode`): the stack, memory and
/// return data are the frame's live buffers (copy what you keep).
pub const Step = struct {
    pc: u64,
    op: u8,
    /// Gas before the opcode.
    gas: u64,
    /// geth's depth: 1 for the transaction's frame.
    depth: u16,
    stack: []const u256,
    memory: []const u8,
    ret: []const u8,
    /// The frame's account (storage / balance context).
    addr: Address,
    evm: *Evm,
};

pub const Enter = struct {
    kind: FrameType,
    /// 0 = the transaction's frame.
    depth: u16,
    from: Address,
    to: Address,
    input: []const u8,
    gas: u64,
    value: u256,
    /// STATICCALL has no value (geth passes nil).
    has_value: bool = true,
};

pub const Exit = struct {
    depth: u16,
    output: []const u8,
    gas_used: u64,
    err: ?TraceError,
    /// Details of a stack / invalid-opcode failure (`err` of the same kind).
    detail: StepFault = .{ .err = .out_of_gas },
};

/// A fault geth records on the opcode itself (it happened before the opcode
/// ran: out of gas, stack checks), with the details of geth's text ("stack
/// underflow (len <=> required)", "stack limit reached len (limit)",
/// "invalid opcode: NAME").
pub const StepFault = struct {
    err: TraceError,
    op: u8 = 0,
    stack_len: usize = 0,
    limit: usize = 0,
};

pub const Tracer = struct {
    ctx: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        /// Before the transaction touches the state (geth `OnTxStart`).
        tx_start: ?*const fn (ctx: *anyopaque, evm: *Evm, tx: *const @import("transaction.zig").Tx) Allocator.Error!void = null,
        /// After refunds and fees (`gas_used` = the receipt's).
        tx_end: ?*const fn (ctx: *anyopaque, evm: *Evm, gas_used: u64) Allocator.Error!void = null,
        step: ?*const fn (ctx: *anyopaque, s: *const Step) Allocator.Error!void = null,
        /// The last `step`'s gas cost (geth `cost`: static + dynamic, incl. the
        /// gas a CALL forwards, excl. a CREATE's) and its fault, if any.
        /// `depth` = the step's (a CALL's step ends after its child frame's steps).
        step_end: ?*const fn (ctx: *anyopaque, depth: u16, cost: u64, fault: ?StepFault) void = null,
        enter: ?*const fn (ctx: *anyopaque, e: *const Enter) Allocator.Error!void = null,
        exit: ?*const fn (ctx: *anyopaque, e: *const Exit) Allocator.Error!void = null,
        /// After a LOG (index = position in the state's log list).
        log: ?*const fn (ctx: *anyopaque, l: *const state_mod.Log, index: usize) Allocator.Error!void = null,
    };

    pub fn enter(t: *const Tracer, e: Enter) Allocator.Error!void {
        if (t.vt.enter) |f| try f(t.ctx, &e);
    }
    pub fn exit(t: *const Tracer, e: Exit) Allocator.Error!void {
        if (t.vt.exit) |f| try f(t.ctx, &e);
    }
};

/// The last gas charge that failed (needed / available), for a traced
/// opcode's cost on out of gas. Written only on the failure path.
threadlocal var trace_oog: struct { need: u64 = 0, have: u64 = 0, set: bool = false } = .{};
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
    /// Execution tracer (null: untraced, the fast path).
    tracer: ?*const Tracer = null,
    /// Traced runs: why the last failed frame failed.
    trace_err: TraceError = .out_of_gas,
    trace_fault: StepFault = .{ .err = .out_of_gas },
    /// Traced runs: the code address of the CALLCODE/DELEGATECALL being entered.
    trace_to: Address = P.zero_address,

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
        if (evm.tracer != null) return evm.callTraced(msg);
        return @call(.always_inline, callInner, .{ evm, msg });
    }

    fn callTraced(evm: *Evm, msg: Message) Internal!Result {
        const t = evm.tracer.?;
        const kind: FrameType = switch (msg.kind) {
            .call => .call,
            .callcode => .callcode,
            .delegatecall => .delegatecall,
            .staticcall => .staticcall,
        };
        // geth: from = the calling contract, to = the code's address.
        const to = if (msg.kind == .callcode or msg.kind == .delegatecall) evm.trace_to else msg.target;
        const from = if (msg.kind == .delegatecall) msg.target else msg.caller;
        try t.enter(.{ .kind = kind, .depth = msg.depth, .from = from, .to = to, .input = msg.input, .gas = msg.gas, .value = msg.value, .has_value = msg.kind != .staticcall });
        const r = try evm.callInner(msg);
        const err: ?TraceError = switch (r.status) {
            .success => null,
            .revert => .reverted,
            .failure => if (msg.precompile != null) .out_of_gas else evm.trace_err,
        };
        try t.exit(.{ .depth = msg.depth, .output = r.output, .gas_used = msg.gas - r.gas_left, .err = err, .detail = evm.trace_fault });
        return r;
    }

    fn callInner(evm: *Evm, msg: Message) Internal!Result {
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
            } else r = .{ .status = .failure, .gas_left = 0 };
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
        if (evm.tracer != null) return evm.createTraced(caller, value, initcode, gas, depth, salt);
        return @call(.always_inline, createInner, .{ evm, caller, value, initcode, gas, depth, salt });
    }

    fn createTraced(evm: *Evm, caller: Address, value: u256, initcode: []const u8, gas: u64, depth: u16, salt: ?u256) Internal!Result {
        const t = evm.tracer.?;
        const addr = if (salt) |s| create2Address(caller, s, initcode) else createAddress(caller, evm.state.nonce(caller));
        try t.enter(.{ .kind = if (salt != null) .create2 else .create, .depth = depth, .from = caller, .to = addr, .input = initcode, .gas = gas, .value = value });
        const r = try evm.createInner(caller, value, initcode, gas, depth, salt);
        const err: ?TraceError = switch (r.status) {
            .success => null,
            .revert => .reverted,
            .failure => evm.trace_err,
        };
        // geth's create output is the deployed code (`createInner` returns none).
        const out = if (r.status == .success) evm.state.code(addr) else r.output;
        try t.exit(.{ .depth = depth, .output = out, .gas_used = gas - r.gas_left, .err = err, .detail = evm.trace_fault });
        return r;
    }

    fn createInner(evm: *Evm, caller: Address, value: u256, initcode: []const u8, gas: u64, depth: u16, salt: ?u256) Internal!Result {
        const st = evm.state;
        const n = st.nonce(caller);
        try st.setNonce(caller, n + 1);
        const addr = if (salt) |s| create2Address(caller, s, initcode) else createAddress(caller, n);
        _ = try st.warmAddress(addr);

        if (st.get(addr)) |a| {
            if (a.nonce != 0 or !std.mem.eql(u8, &a.code_hash, &P.empty_code_hash) or st.hasStorage(addr)) {
                evm.trace_err = .collision;
                return .{ .status = .failure, .gas_left = 0 };
            }
        }

        const cp = st.checkpoint();
        try st.setNonce(addr, 1);
        try st.markCreated(addr);
        try st.subBalance(caller, value);
        try st.addBalance(addr, value);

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
        var r = try evm.execute(&msg);
        switch (r.status) {
            .success => {
                const out = r.output;
                const deposit = 200 * @as(u64, out.len);
                if (out.len > max_code_size or (out.len > 0 and out[0] == 0xef) or r.gas_left < deposit) {
                    // geth's order: 0xEF prefix, deposit gas, size.
                    evm.trace_err = if (out.len > 0 and out[0] == 0xef) .invalid_code else if (r.gas_left < deposit) .code_store_out_of_gas else .max_code_size;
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
        // One copy of `run` per fork, so the opcode table is a constant
        // address (one register fewer in the dispatch loop), and never
        // inlined here (more live values make LLVM spill `gas`/`sp`/`ip`).
        if (evm.tracer != null) return evm.executeTraced(&f);
        const res = switch (evm.block.fork) {
            inline else => |fork| @call(.never_inline, Frame.run, .{ &f, fork, false }),
        };
        return res catch |e| switch (e) {
            error.OutOfMemory, error.NotImplemented => |ie| return ie,
            else => return .{ .status = .failure, .gas_left = 0 },
        };
    }

    /// `execute` with the traced instantiation of `run`: resolves the last
    /// step's cost/fault and records why the frame failed.
    noinline fn executeTraced(evm: *Evm, f: *Frame) Internal!Result {
        const res = switch (evm.block.fork) {
            inline else => |fork| @call(.never_inline, Frame.run, .{ f, fork, true }),
        };
        if (res) |r| {
            f.traceResolve(r.gas_left, null);
            return r;
        } else |e| switch (e) {
            error.OutOfMemory, error.NotImplemented => |ie| return ie,
            else => |h| {
                evm.trace_err = f.traceFault(h);
                return .{ .status = .failure, .gas_left = 0 };
            },
        }
    }
};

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
        _ = jumpdest_live_bytes.fetchAdd(w.len * 8, .monotonic);
        return an;
    }

    fn trim(c: *JumpdestCache) void {
        if (c.bytes > limit_bytes) c.clear();
    }

    fn clear(c: *JumpdestCache) void {
        var it = c.map.valueIterator();
        while (it.next()) |e| gpa.free(e.words);
        c.map.clearRetainingCapacity();
        _ = jumpdest_live_bytes.fetchSub(c.bytes, .monotonic);
        c.bytes = 0;
    }
};

threadlocal var jumpdest_cache: JumpdestCache = .{};

/// Bytes held by every thread's jumpdest cache (metrics: `zest_jumpdest_cache_bytes`).
pub var jumpdest_live_bytes: std.atomic.Value(usize) = .init(0);

/// Free this thread's jumpdest cache. Every thread that runs EVM code and then exits must call
/// it last (`defer`): a thread-local cache is not freed when its thread ends, so the prefetch
/// workers (8 per payload) and RPC connection threads leaked up to 64 MiB each — the mainnet
/// soak's ~1 GB/h of anonymous memory (2026-11-17). No frame of this thread may still run.
pub fn releaseThreadCache() void {
    jumpdest_cache.clear();
    jumpdest_cache.map.deinit(JumpdestCache.gpa);
    jumpdest_cache = .{};
}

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
    };
}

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

/// `chargeGas` for `run`: the traced instantiation also records a failed
/// charge (for the step's cost on out of gas). Not in `chargeGas` itself: even
/// a store on its failure path cost +2.8 % instructions on mainnet-50 (the
/// thread-local address in every inlined site upsets the dispatch loop).
inline fn chargeT(comptime traced: bool, gas: *u64, n: u64) Halt!void {
    if (traced and gas.* < n) trace_oog = .{ .need = n, .have = gas.*, .set = true };
    return chargeGas(gas, n);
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
    // Traced runs: the current step (gas before it, opcode, stack length) and
    // its cost when the opcode fixed it (CALL*, CREATE*).
    trace_pending: bool = false,
    trace_gas: u64 = 0,
    trace_op: u8 = 0,
    trace_sp: usize = 0,
    trace_cost: ?u64 = null,

    /// Traced runs: report opcode `op` at `pc` (resolving the previous step).
    noinline fn traceStep(f: *Frame, op: u8, pc: usize, gas: u64, sp: usize) Internal!void {
        const t = f.evm.tracer.?;
        f.traceResolve(gas, null);
        f.trace_pending = true;
        f.trace_gas = gas;
        f.trace_op = op;
        f.trace_sp = sp;
        f.trace_cost = null;
        trace_oog.set = false;
        if (t.vt.step) |h| try h(t.ctx, &.{
            .pc = pc,
            .op = op,
            .gas = gas,
            .depth = f.msg.depth + 1,
            .stack = f.stack[0..sp],
            .memory = f.mem.items,
            .ret = f.ret,
            .addr = f.msg.target,
            .evm = f.evm,
        });
    }

    /// Close the pending step: cost = the gas it took (`gas_now` = gas at the
    /// next step / frame end) unless the opcode fixed it.
    fn traceResolve(f: *Frame, gas_now: u64, fault: ?StepFault) void {
        if (!f.trace_pending) return;
        f.trace_pending = false;
        const t = f.evm.tracer.?;
        const cost = f.trace_cost orelse f.trace_gas -| gas_now;
        if (t.vt.step_end) |h| h(t.ctx, f.msg.depth + 1, cost, fault);
    }

    /// The frame halted with `h` at the pending step: geth's error for the
    /// frame, and the step's cost/fault (static cost for stack errors, the
    /// attempted total for out of gas; geth does not record failures inside
    /// an opcode on its step).
    fn traceFault(f: *Frame, h: RunError) TraceError {
        const info = opTable(f.evm.block.fork)[f.trace_op];
        const e: TraceError = switch (h) {
            error.OutOfGas => .out_of_gas,
            error.StackUnderflow, error.StackOverflow => if (info.min_sp == 0xffff)
                .invalid_opcode // undefined opcodes fail the stack check
            else if (f.trace_sp < info.min_sp) .stack_underflow else .stack_overflow,
            error.InvalidJump => .invalid_jump,
            error.InvalidOpcode => .invalid_opcode,
            error.StaticViolation => .write_protection,
            error.ReturnDataOutOfBounds => .return_data_out_of_bounds,
            error.OutOfMemory, error.NotImplemented => unreachable, // handled by the caller
        };
        const fault: StepFault = switch (e) {
            .stack_underflow => .{ .err = e, .op = f.trace_op, .stack_len = f.trace_sp, .limit = info.min_sp },
            .stack_overflow => .{ .err = e, .op = f.trace_op, .stack_len = f.trace_sp, .limit = @as(usize, info.min_sp) + info.span },
            else => .{ .err = e, .op = f.trace_op },
        };
        f.evm.trace_fault = fault;
        if (!f.trace_pending) return e;
        switch (e) {
            .out_of_gas => {
                if (f.trace_cost == null) f.trace_cost = if (trace_oog.set) f.trace_gas - trace_oog.have + trace_oog.need else info.gas;
                f.traceResolve(0, fault);
            },
            .stack_underflow, .stack_overflow => {
                f.trace_cost = info.gas;
                f.traceResolve(0, fault);
            },
            .invalid_opcode => {
                f.trace_cost = 0;
                f.traceResolve(0, null);
            },
            else => {
                if (f.trace_cost == null) f.trace_cost = info.gas;
                f.traceResolve(0, null);
            },
        }
        return e;
    }

    inline fn useGas(f: *Frame, n: u64) Halt!void {
        if (f.gas < n) {
            if (f.evm.tracer != null) trace_oog = .{ .need = n, .have = f.gas, .set = true };
            return error.OutOfGas;
        }
        f.gas -= n;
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
        return if (try f.evm.state.warmAddress(addr)) 100 else 2600;
    }

    const RunError = Halt || Internal;

    fn run(f: *Frame, comptime fork: Fork, comptime traced: bool) RunError!Result {
        // 256 inline prongs, each with the comptime `traced` checks.
        @setEvalBranchQuota(4000);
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

        // Threaded dispatch: `inline else` gives every opcode its own copy of
        // the loop tail, so each handler ends in its own indirect jump
        // (`continue :dispatch`) and the stack bounds + static gas are
        // compile-time constants of the handler.
        dispatch: switch (ip[0]) {
            inline else => |op| {
                if (traced) try f.traceStep(op, @intFromPtr(ip) - @intFromPtr(code0), gas, sp);
                const info = comptime ops[op];
                if (!info.stackOk(sp)) return error.StackUnderflow;
                if (info.gas != 0) try chargeT(traced, &gas, info.gas);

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
                        try chargeT(traced, &gas, 50 * byteLen(e));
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
                        try chargeT(traced, &gas, 6 * words(l));
                        sTop(stack, sp).* = P.u256FromBytes(&P.keccak(f.mem.items[o..][0..l]));
                    },
                    0x30 => sPush(stack, &sp, P.addressToU256(self)),
                    0x31 => {
                        const a = P.u256ToAddress(sTop(stack, sp).*);
                        try chargeT(traced, &gas, try f.accessCost(a));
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
                        try chargeT(traced, &gas, 3 * words(l));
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
                        try chargeT(traced, &gas, try f.accessCost(a));
                        sTop(stack, sp).* = st.code(a).len;
                    },
                    0x3c => {
                        const a = P.u256ToAddress(sPop(stack, &sp));
                        const dst = sPop(stack, &sp);
                        const src = sPop(stack, &sp);
                        const len = sPop(stack, &sp);
                        try chargeT(traced, &gas, try f.accessCost(a));
                        const d = try f.expandG(&gas, dst, len);
                        const l: usize = @intCast(len);
                        try chargeT(traced, &gas, 3 * words(l));
                        if (l > 0) copyPadded(f.mem.items[d..][0..l], st.code(a), src);
                    },
                    0x3d => sPush(stack, &sp, f.ret.len),
                    0x3f => {
                        const a = P.u256ToAddress(sTop(stack, sp).*);
                        try chargeT(traced, &gas, try f.accessCost(a));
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
                        try chargeT(traced, &gas, if (try st.warmSlot(self, key)) 100 else 2100);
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
                        continue :dispatch ip[0];
                    },
                    0x57 => {
                        const dest = sPop(stack, &sp);
                        const cond = sPop(stack, &sp);
                        if (cond != 0) {
                            if (!f.isJumpdest(dest)) return error.InvalidJump;
                            ip = code0 + @as(usize, @intCast(dest));
                            continue :dispatch ip[0];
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
                            try chargeT(traced, &gas, 3 * words(l));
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
                        if (!(try st.warmAddress(ben))) try chargeT(traced, &gas, 2600);
                        const bal = st.balance(self);
                        if (bal != 0 and st.isDead(ben)) try chargeT(traced, &gas, 25000);
                        try st.subBalance(self, bal);
                        try st.addBalance(ben, bal);
                        // EIP-6780 (Cancun): only accounts created in this tx are destroyed;
                        // before it every SELFDESTRUCT deletes the account at the end of the tx.
                        if (fork == .shanghai or st.createdInTx(self)) {
                            try st.markDestructed(self);
                            // Balance sent to self is burned.
                            if (std.mem.eql(u8, &ben, &self)) try st.subBalance(self, st.balance(self));
                        }
                        if (traced) {
                            const t = evm.tracer.?;
                            try t.enter(.{ .kind = .selfdestruct, .depth = msg.depth + 1, .from = self, .to = ben, .input = "", .gas = 0, .value = bal });
                            try t.exit(.{ .depth = msg.depth + 1, .output = "", .gas_used = 0, .err = null });
                        }
                        return .{ .status = .success, .gas_left = gas };
                    },
                    else => return error.InvalidOpcode,
                }
                ip += 1;
                continue :dispatch ip[0];
            },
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
        if (f.evm.tracer) |t| if (t.vt.log) |h| {
            const logs = f.evm.state.logs.items;
            try h(t.ctx, &logs[logs.len - 1], logs.len - 1);
        };
    }

    fn sstore(f: *Frame) RunError!void {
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

    fn opCreate(f: *Frame, is_create2: bool) RunError!void {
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
        if (evm.tracer != null) f.trace_cost = f.trace_gas - f.gas;
        if (f.msg.depth + 1 > max_depth or st.balance(f.msg.target) < value or st.nonce(f.msg.target) == std.math.maxInt(u64)) {
            if (evm.tracer) |t| { // geth enters the frame before these checks
                const self = f.msg.target;
                const err: TraceError = if (f.msg.depth + 1 > max_depth) .depth else if (st.balance(self) < value) .insufficient_balance else .nonce_overflow;
                const initcode = f.mem.items[o..][0..l];
                const addr = if (salt) |s| create2Address(self, s, initcode) else createAddress(self, st.nonce(self));
                try t.enter(.{ .kind = if (salt != null) .create2 else .create, .depth = f.msg.depth + 1, .from = self, .to = addr, .input = initcode, .gas = child_gas, .value = value });
                try t.exit(.{ .depth = f.msg.depth + 1, .output = "", .gas_used = 0, .err = err });
            }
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
        const pay = try f.accessCost(addr) + @as(u64, if (value != 0) 9000 else 0);
        try f.useGas(pay);
        var cost: u64 = 0;
        if (value != 0 and kind == .call and st.isDead(addr)) cost += 25000;
        const pre = precompiles.index(evm.block.fork, addr);
        var code = accountCode(st, addr);
        const deleg = if (evm.block.fork.atLeast(.prague)) state_mod.delegationTarget(code.code) else null; // EIP-7702
        if (deleg) |d| {
            try f.useGas(try f.accessCost(d));
            code = accountCode(st, d);
        }
        try f.useGas(cost);

        const avail = f.gas - f.gas / 64;
        var child_gas: u64 = if (gas_req > avail) avail else @intCast(gas_req);
        f.gas -= child_gas;
        if (value != 0) child_gas += 2300;

        f.ret = "";
        if (evm.tracer != null) {
            f.trace_cost = f.trace_gas - f.gas;
            evm.trace_to = addr;
        }
        if (f.msg.depth + 1 > max_depth or (value != 0 and st.balance(self) < value)) {
            if (evm.tracer) |t| { // geth enters the frame before these checks
                const fk: FrameType = switch (kind) {
                    .call => .call,
                    .callcode => .callcode,
                    .delegatecall => .delegatecall,
                    .staticcall => .staticcall,
                };
                const inp = f.mem.items[i..][0..@as(usize, @intCast(in_len))];
                try t.enter(.{ .kind = fk, .depth = f.msg.depth + 1, .from = self, .to = addr, .input = inp, .gas = child_gas, .value = if (kind == .delegatecall) f.msg.value else value, .has_value = kind != .staticcall });
                try t.exit(.{ .depth = f.msg.depth + 1, .output = "", .gas_used = 0, .err = if (f.msg.depth + 1 > max_depth) .depth else .insufficient_balance });
            }
            f.gas += child_gas;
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
        };
        const r = try evm.call(msg);
        f.gas += r.gas_left;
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

test "a thread that ran EVM code frees its jumpdest cache with releaseThreadCache (soak leak 2026-11-17)" {
    const Worker = struct {
        fn run(release: bool, held: *usize) void {
            if (release) {
                defer releaseThreadCache();
                body(held);
            } else body(held);
        }
        fn body(held: *usize) void {
            var out: [64]u8 = undefined;
            const before = jumpdest_live_bytes.load(.monotonic);
            // Distinct code per run so the analysis is new: PUSH1 n, PUSH1 0, MSTORE, STOP.
            const code = [_]u8{ 0x60, @truncate(@intFromPtr(held)), 0x60, 0x00, 0x52, 0x00 };
            _ = testRun(&code, true, &out) catch unreachable;
            held.* = jumpdest_live_bytes.load(.monotonic) - before;
        }
    };
    var held: usize = 0;
    const base = jumpdest_live_bytes.load(.monotonic);
    // Without the release, the exited thread's analysis stays allocated (the leak).
    const t0 = try std.Thread.spawn(.{}, Worker.run, .{ false, &held });
    t0.join();
    try std.testing.expect(held > 0);
    try std.testing.expect(jumpdest_live_bytes.load(.monotonic) >= base + held);
    // (That memory is now unreachable; account for it so the next check is exact.)
    const leaked = jumpdest_live_bytes.load(.monotonic) - base;
    // With it, the thread gives everything back before it ends.
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{ true, &held });
    t1.join();
    try std.testing.expect(held > 0);
    try std.testing.expectEqual(base + leaked, jumpdest_live_bytes.load(.monotonic));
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
