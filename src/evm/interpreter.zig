//! EVM interpreter (Prague rules).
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
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

pub const max_depth = 1024;
pub const max_code_size = 24576;
pub const max_initcode_size = 2 * max_code_size;
const max_mem: u64 = 1 << 32;

pub const Fork = enum(u8) {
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
    ret: std.ArrayList(u8) = .empty,
    jumpdests: std.ArrayList(u64) = .empty,
};

pub const Evm = struct {
    gpa: Allocator,
    state: *State,
    block: BlockEnv,
    tx: TxEnv,
    bufs: std.ArrayList(*Bufs) = .empty,
    pre_out: std.ArrayList(u8) = .empty,

    pub fn init(gpa: Allocator, state: *State, block: BlockEnv, tx: TxEnv) Evm {
        return .{ .gpa = gpa, .state = state, .block = block, .tx = tx };
    }

    pub fn deinit(evm: *Evm) void {
        for (evm.bufs.items) |b| {
            b.mem.deinit(evm.gpa);
            b.ret.deinit(evm.gpa);
            b.jumpdests.deinit(evm.gpa);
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
                if (!st.exists(msg.target) and msg.precompile == null and msg.value == 0) {
                    return .{ .status = .success, .gas_left = msg.gas };
                }
                // A zero-value call leaves the caller alone (geth: SubBalance(0) is a
                // no-op). Every caller is non-empty (it runs code or sent the tx)
                // except SYSTEM_ADDRESS in system calls, whose state is never read:
                // stateless witnesses carry no proof for it.
                if (msg.value != 0) try st.subBalance(msg.caller, msg.value);
                try st.addBalance(msg.target, msg.value);
            },
            // A zero-value touch, kept for EIP-161 parity with other clients.
            .staticcall => try st.addBalance(msg.target, 0),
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
        b.ret.clearRetainingCapacity();
        const jd: []const u64 = if (msg.code_hash) |h| try jumpdest_cache.get(h, msg.code) else blk: {
            try analyzeJumpdests(evm.gpa, msg.code, &b.jumpdests);
            break :blk b.jumpdests.items;
        };
        var f: Frame = .{
            .evm = evm,
            .msg = msg,
            .code = msg.code,
            .jumpdests = jd,
            .stack = &b.stack,
            .mem = &b.mem,
            .ret = &b.ret,
            .gas = msg.gas,
        };
        return f.run() catch |e| switch (e) {
            error.OutOfMemory, error.NotImplemented => |ie| return ie,
            else => return .{ .status = .failure, .gas_left = 0 },
        };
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

/// Jumpdest bitmaps keyed by code hash, shared by every `Evm` on the thread
/// (content-addressed, so valid across transactions, blocks and states).
/// Owned by the process-wide `smp_allocator`, independent of any `Evm`'s
/// allocator. Bitmaps are borrowed by live frames, so the cache is only
/// trimmed (dropped wholesale past `limit_bytes`) from `Evm.deinit`, when no
/// frame of that transaction runs any more.
const JumpdestCache = struct {
    map: std.AutoHashMapUnmanaged(Hash, []u64) = .empty,
    bytes: usize = 0,
    const limit_bytes = 64 << 20;
    const gpa = std.heap.smp_allocator;

    fn get(c: *JumpdestCache, hash: Hash, code: []const u8) Allocator.Error![]const u64 {
        if (c.map.get(hash)) |bm| return bm;
        const n = (code.len + 63) / 64;
        try c.map.ensureUnusedCapacity(gpa, 1);
        const bm = try gpa.alloc(u64, n);
        fillJumpdests(code, bm);
        c.map.putAssumeCapacityNoClobber(hash, bm);
        c.bytes += n * 8;
        return bm;
    }

    fn trim(c: *JumpdestCache) void {
        if (c.bytes > limit_bytes) c.clear();
    }

    fn clear(c: *JumpdestCache) void {
        var it = c.map.valueIterator();
        while (it.next()) |bm| gpa.free(bm.*);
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
    gas: u16 = 0,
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
        .prague => &op_table_prague,
        .osaka => &op_table_osaka,
    };
}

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

const Frame = struct {
    evm: *Evm,
    msg: *const Message,
    code: []const u8,
    jumpdests: []const u64,
    stack: *[1024]u256,
    sp: usize = 0,
    mem: *std.ArrayList(u8),
    ret: *std.ArrayList(u8),
    gas: u64,

    inline fn useGas(f: *Frame, n: u64) Halt!void {
        if (f.gas < n) return error.OutOfGas;
        f.gas -= n;
    }

    inline fn pop(f: *Frame) u256 {
        f.sp -= 1;
        return f.stack[f.sp];
    }

    inline fn push(f: *Frame, v: u256) void {
        f.stack[f.sp] = v;
        f.sp += 1;
    }

    inline fn top(f: *Frame) *u256 {
        return &f.stack[f.sp - 1];
    }

    /// Charge for and perform memory expansion to cover [off, off+len).
    /// Returns `off` as usize (0 when len == 0).
    fn expand(f: *Frame, off: u256, len: u256) (Halt || Allocator.Error)!usize {
        if (len == 0) return 0;
        if (off > max_mem or len > max_mem) return error.OutOfGas;
        const end: u64 = @as(u64, @intCast(off)) + @as(u64, @intCast(len));
        const cur_words = f.mem.items.len / 32;
        const new_words = words(end);
        if (new_words > cur_words) {
            try f.useGas(memCost(new_words) - memCost(cur_words));
            try f.mem.appendNTimes(f.evm.gpa, 0, (new_words - cur_words) * 32);
        }
        return @intCast(off);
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

    fn run(f: *Frame) RunError!Result {
        const evm = f.evm;
        const st = evm.state;
        const msg = f.msg;
        const code = f.code;
        const self = msg.target;
        const ops = opTable(evm.block.fork);
        var pc: usize = 0;

        while (true) {
            const op: u8 = if (pc < code.len) code[pc] else 0x00;
            const info = ops[op];
            if (!info.stackOk(f.sp)) return error.StackUnderflow;
            try f.useGas(info.gas);

            switch (op) {
                0x00 => return .{ .status = .success, .gas_left = f.gas },
                0x01 => {
                    const a = f.pop();
                    f.top().* +%= a;
                },
                0x02 => {
                    const a = f.pop();
                    f.top().* *%= a;
                },
                0x03 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = a -% b.*;
                },
                // Wide division goes through `bigint`: LLVM lowers >128-bit
                // division to a bit-serial loop (512 iterations for MULMOD).
                0x04 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = bigint.div(a, b.*);
                },
                0x05 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = bigint.sdiv(a, b.*);
                },
                0x06 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = bigint.mod(a, b.*);
                },
                0x07 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = bigint.smod(a, b.*);
                },
                0x08 => {
                    const a = f.pop();
                    const b = f.pop();
                    const n = f.top();
                    n.* = bigint.addmod(a, b, n.*);
                },
                0x09 => {
                    const a = f.pop();
                    const b = f.pop();
                    const n = f.top();
                    n.* = bigint.mulmod(a, b, n.*);
                },
                0x0a => {
                    var base = f.pop();
                    var e = f.top().*;
                    try f.useGas(50 * byteLen(e));
                    var r: u256 = 1;
                    while (e != 0) : (e >>= 1) {
                        if (e & 1 == 1) r *%= base;
                        base *%= base;
                    }
                    f.top().* = r;
                },
                0x0b => {
                    const b = f.pop();
                    const x = f.top();
                    if (b < 31) {
                        const bit: u8 = @intCast(b * 8 + 7);
                        const mask = (@as(u256, 1) << bit) - 1;
                        x.* = if ((x.* >> bit) & 1 == 1) x.* | ~mask else x.* & mask;
                    }
                },
                0x10 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = @intFromBool(a < b.*);
                },
                0x11 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = @intFromBool(a > b.*);
                },
                0x12 => {
                    const a: i256 = @bitCast(f.pop());
                    const b = f.top();
                    b.* = @intFromBool(a < @as(i256, @bitCast(b.*)));
                },
                0x13 => {
                    const a: i256 = @bitCast(f.pop());
                    const b = f.top();
                    b.* = @intFromBool(a > @as(i256, @bitCast(b.*)));
                },
                0x14 => {
                    const a = f.pop();
                    const b = f.top();
                    b.* = @intFromBool(a == b.*);
                },
                0x15 => f.top().* = @intFromBool(f.top().* == 0),
                0x16 => {
                    const a = f.pop();
                    f.top().* &= a;
                },
                0x17 => {
                    const a = f.pop();
                    f.top().* |= a;
                },
                0x18 => {
                    const a = f.pop();
                    f.top().* ^= a;
                },
                0x19 => f.top().* = ~f.top().*,
                0x1a => {
                    const i = f.pop();
                    const x = f.top();
                    x.* = if (i >= 32) 0 else (x.* >> @intCast(248 - i * 8)) & 0xff;
                },
                0x1b => {
                    const s = f.pop();
                    const x = f.top();
                    x.* = if (s >= 256) 0 else x.* << @intCast(s);
                },
                0x1c => {
                    const s = f.pop();
                    const x = f.top();
                    x.* = if (s >= 256) 0 else x.* >> @intCast(s);
                },
                0x1d => {
                    const s = f.pop();
                    const x = f.top();
                    const xi: i256 = @bitCast(x.*);
                    x.* = if (s >= 256) (if (xi < 0) std.math.maxInt(u256) else 0) else @bitCast(xi >> @intCast(s));
                },
                0x1e => f.top().* = @clz(f.top().*),
                0x20 => {
                    const off = f.pop();
                    const len = f.top().*;
                    const o = try f.expand(off, len);
                    const l: usize = @intCast(len);
                    try f.useGas(6 * words(l));
                    f.top().* = P.u256FromBytes(&P.keccak(f.mem.items[o..][0..l]));
                },
                0x30 => f.push(P.addressToU256(self)),
                0x31 => {
                    const a = P.u256ToAddress(f.top().*);
                    try f.useGas(try f.accessCost(a));
                    f.top().* = st.balance(a);
                },
                0x32 => f.push(P.addressToU256(evm.tx.origin)),
                0x33 => f.push(P.addressToU256(msg.caller)),
                0x34 => f.push(msg.value),
                0x35 => {
                    const off = f.top().*;
                    var buf: [32]u8 = @splat(0);
                    copyPadded(&buf, msg.input, off);
                    f.top().* = P.u256FromBytes(&buf);
                },
                0x36 => f.push(msg.input.len),
                0x37, 0x39, 0x3e => {
                    const dst = f.pop();
                    const src = f.pop();
                    const len = f.pop();
                    if (op == 0x3e) {
                        if (src > f.ret.items.len or len > f.ret.items.len - src) return error.ReturnDataOutOfBounds;
                    }
                    const d = try f.expand(dst, len);
                    const l: usize = @intCast(len);
                    try f.useGas(3 * words(l));
                    const source = switch (op) {
                        0x37 => msg.input,
                        0x39 => code,
                        else => f.ret.items,
                    };
                    if (l > 0) copyPadded(f.mem.items[d..][0..l], source, src);
                },
                0x38 => f.push(code.len),
                0x3a => f.push(evm.tx.gas_price),
                0x3b => {
                    const a = P.u256ToAddress(f.top().*);
                    try f.useGas(try f.accessCost(a));
                    f.top().* = st.code(a).len;
                },
                0x3c => {
                    const a = P.u256ToAddress(f.pop());
                    const dst = f.pop();
                    const src = f.pop();
                    const len = f.pop();
                    try f.useGas(try f.accessCost(a));
                    const d = try f.expand(dst, len);
                    const l: usize = @intCast(len);
                    try f.useGas(3 * words(l));
                    if (l > 0) copyPadded(f.mem.items[d..][0..l], st.code(a), src);
                },
                0x3d => f.push(f.ret.items.len),
                0x3f => {
                    const a = P.u256ToAddress(f.top().*);
                    try f.useGas(try f.accessCost(a));
                    f.top().* = P.u256FromBytes(&st.codeHash(a));
                },
                0x40 => {
                    const n = f.top().*;
                    const cur = evm.block.number;
                    if (n >= cur or cur - n > 256) {
                        f.top().* = 0;
                    } else if (evm.block.block_hashes) |hs| {
                        const base = evm.block.block_hashes_base;
                        f.top().* = if (n >= base and n - base < hs.len) P.u256FromBytes(&hs[@intCast(n - base)]) else 0;
                    } else {
                        // State tests define BLOCKHASH(n) = keccak256(decimal(n)).
                        var nb: [24]u8 = undefined;
                        const s = std.fmt.bufPrint(&nb, "{d}", .{@as(u64, @intCast(n))}) catch unreachable;
                        f.top().* = P.u256FromBytes(&P.keccak(s));
                    }
                },
                0x41 => f.push(P.addressToU256(evm.block.coinbase)),
                0x42 => f.push(evm.block.timestamp),
                0x43 => f.push(evm.block.number),
                0x44 => f.push(P.u256FromBytes(&evm.block.prevrandao)),
                0x45 => f.push(evm.block.gas_limit),
                0x46 => f.push(evm.block.chain_id),
                0x47 => f.push(st.balance(self)),
                0x48 => f.push(evm.block.base_fee),
                0x49 => {
                    const i = f.top().*;
                    const hs = evm.tx.blob_hashes;
                    f.top().* = if (i < hs.len) P.u256FromBytes(&hs[@intCast(i)]) else 0;
                },
                0x4a => f.push(evm.block.blob_base_fee),
                0x50 => _ = f.pop(),
                0x51 => {
                    const o = try f.expand(f.top().*, 32);
                    f.top().* = P.u256FromBytes(f.mem.items[o..][0..32]);
                },
                0x52 => {
                    const off = f.pop();
                    const v = f.pop();
                    const o = try f.expand(off, 32);
                    f.mem.items[o..][0..32].* = P.u256ToBytes(v);
                },
                0x53 => {
                    const off = f.pop();
                    const v = f.pop();
                    const o = try f.expand(off, 1);
                    f.mem.items[o] = @truncate(v);
                },
                0x54 => {
                    const key = f.top().*;
                    try f.useGas(if (try st.warmSlot(self, key)) 100 else 2100);
                    f.top().* = st.sload(self, key);
                },
                0x55 => try f.sstore(),
                0x56 => {
                    const dest = f.pop();
                    if (!f.isJumpdest(dest)) return error.InvalidJump;
                    pc = @intCast(dest);
                    continue;
                },
                0x57 => {
                    const dest = f.pop();
                    const cond = f.pop();
                    if (cond != 0) {
                        if (!f.isJumpdest(dest)) return error.InvalidJump;
                        pc = @intCast(dest);
                        continue;
                    }
                },
                0x58 => f.push(pc),
                0x59 => f.push(f.mem.items.len),
                0x5a => f.push(f.gas),
                0x5b => {},
                0x5c => f.top().* = st.tload(self, f.top().*),
                0x5d => {
                    if (msg.is_static) return error.StaticViolation;
                    const key = f.pop();
                    const v = f.pop();
                    try st.tstore(self, key, v);
                },
                0x5e => {
                    const dst = f.pop();
                    const src = f.pop();
                    const len = f.pop();
                    if (len != 0) {
                        const hi = if (dst > src) dst else src;
                        _ = try f.expand(hi, len);
                        const l: usize = @intCast(len);
                        try f.useGas(3 * words(l));
                        const d: usize = @intCast(dst);
                        const s: usize = @intCast(src);
                        const m = f.mem.items;
                        if (d < s) std.mem.copyForwards(u8, m[d..][0..l], m[s..][0..l]) else std.mem.copyBackwards(u8, m[d..][0..l], m[s..][0..l]);
                    }
                },
                0x5f => f.push(0),
                inline 0x60...0x7f => |o| {
                    const n: usize = o - 0x5f;
                    const start = pc + 1;
                    if (start + n <= code.len) {
                        f.push(std.mem.readInt(@Int(.unsigned, n * 8), code[start..][0..n], .big));
                    } else {
                        // Truncated at the end of the code: missing bytes are zero.
                        var buf: [32]u8 = @splat(0);
                        if (start < code.len) {
                            const avail = code.len - start;
                            @memcpy(buf[32 - n ..][0..avail], code[start..][0..avail]);
                        }
                        f.push(P.u256FromBytes(&buf));
                    }
                    pc += n;
                },
                inline 0x80...0x8f => |o| {
                    const n: usize = o - 0x7f;
                    f.push(f.stack[f.sp - n]);
                },
                inline 0x90...0x9f => |o| {
                    const n: usize = o - 0x8f;
                    std.mem.swap(u256, &f.stack[f.sp - 1], &f.stack[f.sp - 1 - n]);
                },
                0xa0...0xa4 => {
                    if (msg.is_static) return error.StaticViolation;
                    const ntopics: usize = op - 0xa0;
                    const off = f.pop();
                    const len = f.pop();
                    var topics: [4]Hash = undefined;
                    for (0..ntopics) |i| topics[i] = P.u256ToBytes(f.pop());
                    const o = try f.expand(off, len);
                    const l: usize = @intCast(len);
                    try f.useGas(375 * @as(u64, ntopics) + 8 * @as(u64, l));
                    try st.addLog(self, topics[0..ntopics], f.mem.items[o..][0..l]);
                },
                0xf0, 0xf5 => try f.opCreate(op == 0xf5),
                0xf1 => try f.opCall(.call),
                0xf2 => try f.opCall(.callcode),
                0xf4 => try f.opCall(.delegatecall),
                0xfa => try f.opCall(.staticcall),
                0xf3, 0xfd => {
                    const off = f.pop();
                    const len = f.pop();
                    const o = try f.expand(off, len);
                    const l: usize = @intCast(len);
                    return .{
                        .status = if (op == 0xf3) .success else .revert,
                        .gas_left = f.gas,
                        .output = f.mem.items[o..][0..l],
                    };
                },
                0xff => {
                    if (msg.is_static) return error.StaticViolation;
                    const ben = P.u256ToAddress(f.pop());
                    if (!(try st.warmAddress(ben))) try f.useGas(2600);
                    const bal = st.balance(self);
                    if (bal != 0 and st.isDead(ben)) try f.useGas(25000);
                    try st.subBalance(self, bal);
                    try st.addBalance(ben, bal);
                    // EIP-6780: only accounts created in this tx are destroyed.
                    if (st.createdInTx(self)) {
                        try st.markDestructed(self);
                        // Balance sent to self is burned.
                        if (std.mem.eql(u8, &ben, &self)) try st.subBalance(self, st.balance(self));
                    }
                    return .{ .status = .success, .gas_left = f.gas };
                },
                else => return error.InvalidOpcode,
            }
            pc += 1;
        }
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
        const original = st.originalValue(self, key);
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
        f.ret.clearRetainingCapacity();

        const child_gas = f.gas - f.gas / 64;
        if (f.msg.depth + 1 > max_depth or st.balance(f.msg.target) < value or st.nonce(f.msg.target) == std.math.maxInt(u64)) {
            f.push(0);
            return;
        }
        f.gas -= child_gas;
        const r = try evm.create(f.msg.target, value, f.mem.items[o..][0..l], child_gas, f.msg.depth + 1, salt);
        f.gas += r.gas_left;
        if (r.status == .revert) try f.ret.appendSlice(evm.gpa, r.output);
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

        var cost = try f.accessCost(addr);
        if (value != 0) {
            cost += 9000;
            if (kind == .call and st.isDead(addr)) cost += 25000;
        }
        const pre = precompiles.index(evm.block.fork, addr);
        var code = accountCode(st, addr);
        if (state_mod.delegationTarget(code.code)) |d| {
            cost += try f.accessCost(d);
            code = accountCode(st, d);
        }
        try f.useGas(cost);

        const avail = f.gas - f.gas / 64;
        var child_gas: u64 = if (gas_req > avail) avail else @intCast(gas_req);
        f.gas -= child_gas;
        if (value != 0) child_gas += 2300;

        f.ret.clearRetainingCapacity();
        if (f.msg.depth + 1 > max_depth or (value != 0 and st.balance(self) < value)) {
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
        try f.ret.appendSlice(evm.gpa, r.output);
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
