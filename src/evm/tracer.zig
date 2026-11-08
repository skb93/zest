//! `debug_trace*` tracers over the interpreter's hooks (`interpreter.Tracer`),
//! each producing geth's JSON (go-ethereum `eth/tracers`, master 2026-11):
//!
//!  * `StructLogger` — the default tracer of `debug_traceTransaction`
//!    (`{gas, failed, returnValue, structLogs: [{pc, op, gas, gasCost, depth,
//!    error?, stack?, returnData?, memory?, storage?, refund?}]}`; options
//!    enableMemory, disableStack, disableStorage, enableReturnData, limit).
//!  * `CallTracer` — `callTracer` (nested frames `{type, from, gas, gasUsed,
//!    to?, input, output?, error?, revertReason?, calls?, logs?, value?}`;
//!    options onlyTopCall, withLog).
//!  * `PrestateTracer` — `prestateTracer` (pre-state of every touched
//!    account; options diffMode, disableCode, disableStorage, includeEmpty).
//!
//! Each owns an arena (`ar`); `tracer()` gives the `interpreter.Tracer` to pass
//! to `transaction.applyTraced` (or `chain/trace.zig` for a historical tx);
//! `writeJson` prints the result. Known differences from geth: an opcode that
//! fails *inside* (write protection, return data out of bounds) reports its
//! static cost as `gasCost` (geth: static + dynamic); a precompile that fails
//! is reported as "out of gas" (geth: the precompile's own error text for
//! malformed input); dynamic-gas overflow is "out of gas" (geth appends the
//! overflow detail).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const P = @import("../primitives.zig");
const interp = @import("interpreter.zig");
const state_mod = @import("state.zig");
const txm = @import("transaction.zig");
const Address = P.Address;
const Hash = P.Hash;
const Tracer = interp.Tracer;

// ---------------------------------------------------------------------------
// Shared formatting
// ---------------------------------------------------------------------------

/// geth `OpCode.String()` (core/vm/opcodes.go, go-ethereum master 2026-11-08); null = "opcode 0x.. not defined".
pub const op_names = blk: {
    @setEvalBranchQuota(100_000);
    var t: [256]?[]const u8 = @splat(null);
    const named = .{
        .{ 0x00, "STOP" },         .{ 0x01, "ADD" },            .{ 0x02, "MUL" },            .{ 0x03, "SUB" },
        .{ 0x04, "DIV" },          .{ 0x05, "SDIV" },           .{ 0x06, "MOD" },            .{ 0x07, "SMOD" },
        .{ 0x08, "ADDMOD" },       .{ 0x09, "MULMOD" },         .{ 0x0a, "EXP" },            .{ 0x0b, "SIGNEXTEND" },
        .{ 0x10, "LT" },           .{ 0x11, "GT" },             .{ 0x12, "SLT" },            .{ 0x13, "SGT" },
        .{ 0x14, "EQ" },           .{ 0x15, "ISZERO" },         .{ 0x16, "AND" },            .{ 0x17, "OR" },
        .{ 0x18, "XOR" },          .{ 0x19, "NOT" },            .{ 0x1a, "BYTE" },           .{ 0x1b, "SHL" },
        .{ 0x1c, "SHR" },          .{ 0x1d, "SAR" },            .{ 0x1e, "CLZ" },            .{ 0x20, "KECCAK256" },
        .{ 0x30, "ADDRESS" },      .{ 0x31, "BALANCE" },        .{ 0x32, "ORIGIN" },         .{ 0x33, "CALLER" },
        .{ 0x34, "CALLVALUE" },    .{ 0x35, "CALLDATALOAD" },   .{ 0x36, "CALLDATASIZE" },   .{ 0x37, "CALLDATACOPY" },
        .{ 0x38, "CODESIZE" },     .{ 0x39, "CODECOPY" },       .{ 0x3a, "GASPRICE" },       .{ 0x3b, "EXTCODESIZE" },
        .{ 0x3c, "EXTCODECOPY" },  .{ 0x3d, "RETURNDATASIZE" }, .{ 0x3e, "RETURNDATACOPY" }, .{ 0x3f, "EXTCODEHASH" },
        .{ 0x40, "BLOCKHASH" },    .{ 0x41, "COINBASE" },       .{ 0x42, "TIMESTAMP" },      .{ 0x43, "NUMBER" },
        .{ 0x44, "DIFFICULTY" },   .{ 0x45, "GASLIMIT" },       .{ 0x46, "CHAINID" },        .{ 0x47, "SELFBALANCE" },
        .{ 0x48, "BASEFEE" },      .{ 0x49, "BLOBHASH" },       .{ 0x4a, "BLOBBASEFEE" },    .{ 0x4b, "SLOTNUM" },
        .{ 0x50, "POP" },          .{ 0x51, "MLOAD" },          .{ 0x52, "MSTORE" },         .{ 0x53, "MSTORE8" },
        .{ 0x54, "SLOAD" },        .{ 0x55, "SSTORE" },         .{ 0x56, "JUMP" },           .{ 0x57, "JUMPI" },
        .{ 0x58, "PC" },           .{ 0x59, "MSIZE" },          .{ 0x5a, "GAS" },            .{ 0x5b, "JUMPDEST" },
        .{ 0x5c, "TLOAD" },        .{ 0x5d, "TSTORE" },         .{ 0x5e, "MCOPY" },          .{ 0x5f, "PUSH0" },
        .{ 0xa0, "LOG0" },         .{ 0xa1, "LOG1" },           .{ 0xa2, "LOG2" },           .{ 0xa3, "LOG3" },
        .{ 0xa4, "LOG4" },         .{ 0xd0, "DATALOAD" },       .{ 0xd1, "DATALOADN" },      .{ 0xd2, "DATASIZE" },
        .{ 0xd3, "DATACOPY" },     .{ 0xe0, "RJUMP" },          .{ 0xe1, "RJUMPI" },         .{ 0xe2, "RJUMPV" },
        .{ 0xe3, "CALLF" },        .{ 0xe4, "RETF" },           .{ 0xe5, "JUMPF" },          .{ 0xe6, "DUPN" },
        .{ 0xe7, "SWAPN" },        .{ 0xe8, "EXCHANGE" },       .{ 0xec, "EOFCREATE" },      .{ 0xee, "RETURNCONTRACT" },
        .{ 0xf0, "CREATE" },       .{ 0xf1, "CALL" },           .{ 0xf2, "CALLCODE" },       .{ 0xf3, "RETURN" },
        .{ 0xf4, "DELEGATECALL" }, .{ 0xf5, "CREATE2" },        .{ 0xf7, "RETURNDATALOAD" }, .{ 0xf8, "EXTCALL" },
        .{ 0xf9, "EXTDELEGATECALL" }, .{ 0xfa, "STATICCALL" },  .{ 0xfb, "EXTSTATICCALL" },  .{ 0xfd, "REVERT" },
        .{ 0xfe, "INVALID" },      .{ 0xff, "SELFDESTRUCT" },
    };
    for (named) |n| t[n[0]] = n[1];
    for (1..33) |i| t[0x5f + i] = std.fmt.comptimePrint("PUSH{d}", .{i});
    for (1..17) |i| t[0x7f + i] = std.fmt.comptimePrint("DUP{d}", .{i});
    for (1..17) |i| t[0x8f + i] = std.fmt.comptimePrint("SWAP{d}", .{i});
    break :blk t;
};

pub fn writeOpName(w: *Writer, op: u8) Writer.Error!void {
    if (op_names[op]) |n| return w.writeAll(n);
    try w.print("opcode 0x{x} not defined", .{op});
}

/// geth's error text for a frame or step fault.
pub fn writeError(w: *Writer, e: interp.TraceError, d: interp.StepFault) Writer.Error!void {
    switch (e) {
        .stack_underflow => try w.print("stack underflow ({d} <=> {d})", .{ d.stack_len, d.limit }),
        .stack_overflow => try w.print("stack limit reached {d} ({d})", .{ d.stack_len, d.limit }),
        .invalid_opcode => {
            try w.writeAll("invalid opcode: ");
            try writeOpName(w, d.op);
        },
        else => try w.writeAll(e.message()),
    }
}

fn errorText(ar: Allocator, e: interp.TraceError, d: interp.StepFault) Allocator.Error![]const u8 {
    var out: Writer.Allocating = .init(ar);
    writeError(&out.writer, e, d) catch return error.OutOfMemory;
    return out.written();
}

fn hexWord(w: *Writer, v: u256) Writer.Error!void {
    try w.print("\"0x{x}\"", .{&P.u256ToBytes(v)});
}

fn hexBytes(w: *Writer, b: []const u8) Writer.Error!void {
    try w.print("\"0x{x}\"", .{b});
}

/// geth `abi.UnpackRevert`: Error(string) or Panic(uint256); null if neither.
pub fn unpackRevert(ar: Allocator, data: []const u8) Allocator.Error!?[]const u8 {
    if (data.len < 4) return null;
    const sel = data[0..4];
    const body = data[4..];
    if (std.mem.eql(u8, sel, &.{ 0x08, 0xc3, 0x79, 0xa0 })) {
        if (body.len < 32) return null;
        const off = P.u256FromBytes(body[0..32]);
        if (off > body.len or body.len - off < 32) return null;
        const o: usize = @intCast(off);
        const len = P.u256FromBytes(body[o..][0..32]);
        if (len > body.len - o - 32) return null;
        return try ar.dupe(u8, body[o + 32 ..][0..@intCast(len)]);
    }
    if (std.mem.eql(u8, sel, &.{ 0x4e, 0x48, 0x7b, 0x71 })) {
        if (body.len < 32) return null;
        const code = P.u256FromBytes(body[0..32]);
        const known: ?[]const u8 = switch (code) {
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
        if (known) |k| return k;
        return try std.fmt.allocPrint(ar, "unknown panic code: 0x{x}", .{code});
    }
    return null;
}

// ---------------------------------------------------------------------------
// Struct logger
// ---------------------------------------------------------------------------

pub const StructLogger = struct {
    ar: Allocator,
    cfg: Config = .{},
    entries: std.ArrayList(Entry) = .empty,
    /// Slots seen per contract (SLOAD value / SSTORE new value), as geth keeps them.
    storage: std.AutoHashMapUnmanaged(Address, std.AutoArrayHashMapUnmanaged(u256, u256)) = .empty,
    gas_used: u64 = 0,
    output: []const u8 = "",
    err: ?interp.TraceError = null,
    /// Output bytes so far (for `cfg.limit`, geth's `Limit`: stop recording past it).
    size: usize = 0,
    /// The pending step's storage access (applied when it did not fault).
    pend: ?struct { addr: Address, key: u256, value: ?u256 } = null,
    evm: ?*interp.Evm = null,
    /// Per depth: the entry of the step still open there (a CALL's step
    /// closes after its child's steps).
    open: [interp.max_depth + 2]?usize = @splat(null),

    pub const Config = struct {
        enable_memory: bool = false,
        disable_stack: bool = false,
        disable_storage: bool = false,
        enable_return_data: bool = false,
        /// Stop recording once the output exceeds this many bytes (0: no limit).
        limit: usize = 0,
    };

    const Entry = struct {
        pc: u64,
        op: u8,
        gas: u64,
        cost: u64 = 0,
        depth: u16,
        refund: u64,
        stack: ?[]const u256,
        memory: ?[]const u8,
        ret: ?[]const u8,
        storage: ?[]const [2]u256 = null,
        fault: ?interp.StepFault = null,
    };

    const vt: Tracer.VTable = .{ .tx_end = txEnd, .step = step, .step_end = stepEnd, .exit = exit };

    pub fn tracer(l: *StructLogger) Tracer {
        return .{ .ctx = l, .vt = &vt };
    }

    fn txEnd(ctx: *anyopaque, _: *interp.Evm, gas_used: u64) Allocator.Error!void {
        const l: *StructLogger = @ptrCast(@alignCast(ctx));
        l.gas_used = gas_used;
    }

    fn step(ctx: *anyopaque, s: *const interp.Step) Allocator.Error!void {
        const l: *StructLogger = @ptrCast(@alignCast(ctx));
        l.evm = s.evm;
        l.pend = null;
        l.open[s.depth] = null;
        if (l.cfg.limit != 0 and l.size > l.cfg.limit) return;
        l.open[s.depth] = l.entries.items.len;
        const ar = l.ar;
        const st = s.evm.state;
        try l.entries.append(ar, .{
            .pc = s.pc,
            .op = s.op,
            .gas = s.gas,
            .depth = s.depth,
            .refund = @intCast(@max(st.refund, 0)),
            .stack = if (l.cfg.disable_stack) null else try ar.dupe(u256, s.stack),
            .memory = if (l.cfg.enable_memory) try ar.dupe(u8, s.memory) else null,
            .ret = if (l.cfg.enable_return_data) try ar.dupe(u8, s.ret) else null,
        });
        l.size += 64 + 70 * s.stack.len + (if (l.cfg.enable_memory) s.memory.len * 2 + s.memory.len / 32 * 6 else 0);
        if (!l.cfg.disable_storage) {
            const n = s.stack.len;
            if (s.op == 0x54 and n >= 1) l.pend = .{ .addr = s.addr, .key = s.stack[n - 1], .value = null };
            if (s.op == 0x55 and n >= 2) l.pend = .{ .addr = s.addr, .key = s.stack[n - 1], .value = s.stack[n - 2] };
        }
    }

    fn stepEnd(ctx: *anyopaque, depth: u16, cost: u64, fault: ?interp.StepFault) void {
        const l: *StructLogger = @ptrCast(@alignCast(ctx));
        const idx = l.open[depth] orelse return;
        l.open[depth] = null;
        const e = &l.entries.items[idx];
        e.cost = cost;
        e.fault = fault;
        const p = l.pend orelse return;
        l.pend = null;
        if (fault != null) return; // geth captures storage only for a step without error
        // SLOAD: the value at the step (the state is unchanged by SLOAD itself).
        const v = p.value orelse l.evm.?.state.sload(p.addr, p.key);
        l.recordSlot(e, p.addr, p.key, v) catch {}; // out of memory: the step keeps no storage
    }

    fn recordSlot(l: *StructLogger, e: *Entry, addr: Address, key: u256, v: u256) Allocator.Error!void {
        const gop = try l.storage.getOrPut(l.ar, addr);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.put(l.ar, key, v);
        const snap = try l.ar.alloc([2]u256, gop.value_ptr.count());
        for (gop.value_ptr.keys(), gop.value_ptr.values(), snap) |k, x, *o| o.* = .{ k, x };
        std.sort.pdq([2]u256, snap, {}, struct {
            fn f(_: void, a: [2]u256, b: [2]u256) bool {
                return a[0] < b[0];
            }
        }.f);
        e.storage = snap;
    }

    fn exit(ctx: *anyopaque, x: *const interp.Exit) Allocator.Error!void {
        const l: *StructLogger = @ptrCast(@alignCast(ctx));
        if (x.depth != 0) return;
        l.output = try l.ar.dupe(u8, x.output);
        l.err = x.err;
    }

    pub fn writeJson(l: *const StructLogger, w: *Writer) Writer.Error!void {
        const failed = l.err != null;
        const ret: []const u8 = if (failed and l.err.? != .reverted) "" else l.output;
        try w.print("{{\"gas\":{d},\"failed\":{},\"returnValue\":", .{ l.gas_used, failed });
        try hexBytes(w, ret);
        try w.writeAll(",\"structLogs\":[");
        for (l.entries.items, 0..) |*e, i| {
            if (i > 0) try w.writeByte(',');
            try writeEntry(w, e);
        }
        try w.writeAll("]}");
    }

    fn writeEntry(w: *Writer, e: *const Entry) Writer.Error!void {
        try w.print("{{\"pc\":{d},\"op\":\"", .{e.pc});
        try writeOpName(w, e.op);
        try w.print("\",\"gas\":{d},\"gasCost\":{d},\"depth\":{d}", .{ e.gas, e.cost, e.depth });
        if (e.fault) |f| {
            try w.writeAll(",\"error\":\"");
            try writeError(w, f.err, f);
            try w.writeByte('"');
        }
        if (e.stack) |s| {
            try w.writeAll(",\"stack\":[");
            for (s, 0..) |v, i| {
                if (i > 0) try w.writeByte(',');
                try w.print("\"0x{x}\"", .{v});
            }
            try w.writeByte(']');
        }
        if (e.ret) |r| if (r.len > 0) {
            try w.writeAll(",\"returnData\":");
            try hexBytes(w, r);
        };
        if (e.memory) |m| if (m.len > 0) {
            try w.writeAll(",\"memory\":[");
            var i: usize = 0;
            while (i < m.len) : (i += 32) {
                if (i > 0) try w.writeByte(',');
                var word: [32]u8 = @splat(0);
                const n = @min(32, m.len - i);
                @memcpy(word[0..n], m[i..][0..n]);
                try hexBytes(w, &word);
            }
            try w.writeByte(']');
        };
        if (e.storage) |s| {
            try w.writeAll(",\"storage\":{");
            for (s, 0..) |kv, i| {
                if (i > 0) try w.writeByte(',');
                try hexWord(w, kv[0]);
                try w.writeByte(':');
                try hexWord(w, kv[1]);
            }
            try w.writeByte('}');
        }
        if (e.refund != 0) try w.print(",\"refund\":{d}", .{e.refund});
        try w.writeByte('}');
    }
};

// ---------------------------------------------------------------------------
// callTracer
// ---------------------------------------------------------------------------

pub const CallTracer = struct {
    ar: Allocator,
    cfg: Config = .{},
    stack: std.ArrayList(*Frame) = .empty,
    root: ?*Frame = null,
    gas_limit: u64 = 0,
    /// Index of the transaction's first log in its block (geth's `log.Index`).
    log_base: usize = 0,
    /// Depth of the frame running now (0 = the transaction's).
    depth: u16 = 0,

    pub const Config = struct { only_top_call: bool = false, with_log: bool = false };

    pub const Log = struct { address: Address, topics: []const Hash, data: []const u8, index: usize, position: usize };

    pub const Frame = struct {
        kind: interp.FrameType,
        from: Address,
        to: ?Address,
        input: []const u8,
        output: []const u8 = "",
        gas: u64,
        gas_used: u64 = 0,
        err: ?[]const u8 = null,
        revert_reason: ?[]const u8 = null,
        calls: std.ArrayList(*Frame) = .empty,
        logs: std.ArrayList(Log) = .empty,
        value: ?u256,
        /// The frame failed (its state changes were reverted).
        failed: bool = false,
    };

    const vt: Tracer.VTable = .{ .tx_start = txStart, .tx_end = txEnd, .enter = enter, .exit = exit, .log = log };

    pub fn tracer(c: *CallTracer) Tracer {
        return .{ .ctx = c, .vt = &vt };
    }

    fn txStart(ctx: *anyopaque, _: *interp.Evm, tx: *const txm.Tx) Allocator.Error!void {
        const c: *CallTracer = @ptrCast(@alignCast(ctx));
        c.gas_limit = tx.gas_limit;
    }

    fn txEnd(ctx: *anyopaque, _: *interp.Evm, gas_used: u64) Allocator.Error!void {
        const c: *CallTracer = @ptrCast(@alignCast(ctx));
        const r = c.root orelse return;
        r.gas_used = gas_used;
        if (c.cfg.with_log) clearFailedLogs(r, false);
    }

    fn clearFailedLogs(f: *Frame, parent_failed: bool) void {
        const failed = f.failed or parent_failed;
        if (failed) f.logs.clearRetainingCapacity();
        for (f.calls.items) |x| clearFailedLogs(x, failed);
    }

    fn enter(ctx: *anyopaque, e: *const interp.Enter) Allocator.Error!void {
        const c: *CallTracer = @ptrCast(@alignCast(ctx));
        c.depth = e.depth;
        if (c.cfg.only_top_call and e.depth > 0) return;
        const f = try c.ar.create(Frame);
        f.* = .{
            .kind = e.kind,
            .from = e.from,
            .to = e.to,
            .input = try c.ar.dupe(u8, e.input),
            .gas = if (e.depth == 0) c.gas_limit else e.gas,
            .value = if (e.has_value) e.value else null,
        };
        if (e.depth == 0) c.root = f;
        try c.stack.append(c.ar, f);
    }

    fn exit(ctx: *anyopaque, x: *const interp.Exit) Allocator.Error!void {
        const c: *CallTracer = @ptrCast(@alignCast(ctx));
        if (x.depth > 0) c.depth = x.depth - 1;
        if (c.cfg.only_top_call and x.depth > 0) return;
        const f = c.stack.pop() orelse return;
        if (x.depth > 0) f.gas_used = x.gas_used;
        try c.processOutput(f, x);
        if (x.depth > 0) if (c.stack.items.len > 0) try c.stack.items[c.stack.items.len - 1].calls.append(c.ar, f);
    }

    /// geth `callFrame.processOutput`.
    fn processOutput(c: *CallTracer, f: *Frame, x: *const interp.Exit) Allocator.Error!void {
        const e = x.err orelse {
            f.output = try c.ar.dupe(u8, x.output);
            return;
        };
        f.err = try errorText(c.ar, e, x.detail);
        f.failed = true;
        if (f.kind == .create or f.kind == .create2) f.to = null;
        if (e != .reverted or x.output.len == 0) return;
        f.output = try c.ar.dupe(u8, x.output);
        f.revert_reason = try unpackRevert(c.ar, x.output);
    }

    fn log(ctx: *anyopaque, l: *const state_mod.Log, index: usize) Allocator.Error!void {
        const c: *CallTracer = @ptrCast(@alignCast(ctx));
        if (!c.cfg.with_log) return;
        if (c.cfg.only_top_call and c.depth > 0) return;
        if (c.stack.items.len == 0) return;
        const f = c.stack.items[c.stack.items.len - 1];
        try f.logs.append(c.ar, .{
            .address = l.address,
            .topics = try c.ar.dupe(Hash, l.topics),
            .data = try c.ar.dupe(u8, l.data),
            .index = c.log_base + index,
            .position = f.calls.items.len,
        });
    }

    pub fn writeJson(c: *const CallTracer, w: *Writer) Writer.Error!void {
        if (c.root) |r| try writeFrame(w, r) else try w.writeAll("null");
    }

    fn writeFrame(w: *Writer, f: *const Frame) Writer.Error!void {
        const ty = switch (f.kind) {
            .call => "CALL",
            .callcode => "CALLCODE",
            .delegatecall => "DELEGATECALL",
            .staticcall => "STATICCALL",
            .create => "CREATE",
            .create2 => "CREATE2",
            .selfdestruct => "SELFDESTRUCT",
        };
        try w.print("{{\"from\":\"0x{x}\",\"gas\":\"0x{x}\",\"gasUsed\":\"0x{x}\"", .{ &f.from, f.gas, f.gas_used });
        if (f.to) |t| try w.print(",\"to\":\"0x{x}\"", .{&t});
        try w.writeAll(",\"input\":");
        try hexBytes(w, f.input);
        if (f.output.len > 0) {
            try w.writeAll(",\"output\":");
            try hexBytes(w, f.output);
        }
        if (f.err) |e| {
            try w.writeAll(",\"error\":");
            try std.json.Stringify.value(e, .{}, w);
        }
        if (f.revert_reason) |r| if (r.len > 0) {
            try w.writeAll(",\"revertReason\":");
            try std.json.Stringify.value(r, .{}, w);
        };
        if (f.calls.items.len > 0) {
            try w.writeAll(",\"calls\":[");
            for (f.calls.items, 0..) |x, i| {
                if (i > 0) try w.writeByte(',');
                try writeFrame(w, x);
            }
            try w.writeByte(']');
        }
        if (f.logs.items.len > 0) {
            try w.writeAll(",\"logs\":[");
            for (f.logs.items, 0..) |l, i| {
                if (i > 0) try w.writeByte(',');
                try w.print("{{\"address\":\"0x{x}\",\"topics\":[", .{&l.address});
                for (l.topics, 0..) |t, j| {
                    if (j > 0) try w.writeByte(',');
                    try hexBytes(w, &t);
                }
                try w.writeAll("],\"data\":");
                try hexBytes(w, l.data);
                try w.print(",\"index\":\"0x{x}\",\"position\":\"0x{x}\"}}", .{ l.index, l.position });
            }
            try w.writeByte(']');
        }
        if (f.value) |v| try w.print(",\"value\":\"0x{x}\"", .{v});
        try w.print(",\"type\":\"{s}\"}}", .{ty});
    }
};

// ---------------------------------------------------------------------------
// prestateTracer
// ---------------------------------------------------------------------------

pub const PrestateTracer = struct {
    ar: Allocator,
    cfg: Config = .{},
    pre: std.AutoArrayHashMapUnmanaged(Address, Account) = .empty,
    post: std.AutoArrayHashMapUnmanaged(Address, Account) = .empty,
    created: std.AutoHashMapUnmanaged(Address, void) = .empty,
    deleted: std.AutoHashMapUnmanaged(Address, void) = .empty,
    evm: ?*interp.Evm = null,
    /// Lookups of the pending step (applied unless it faulted, like geth's
    /// `OnOpcode` which skips steps with an error).
    pend: [2]?Lookup = .{ null, null },

    pub const Config = struct {
        diff_mode: bool = false,
        disable_code: bool = false,
        disable_storage: bool = false,
        include_empty: bool = false,
    };

    pub const Account = struct {
        balance: ?u256 = null,
        code: ?[]const u8 = null,
        code_hash: ?Hash = null,
        nonce: u64 = 0,
        storage: std.AutoArrayHashMapUnmanaged(Hash, Hash) = .empty,
        empty: bool = false,
    };

    const Lookup = union(enum) {
        account: struct { addr: Address, acc: Account },
        slot: struct { addr: Address, key: Hash, value: Hash },
        created: Address,
        deleted: Address,
    };

    const vt: Tracer.VTable = .{ .tx_start = txStart, .tx_end = txEnd, .step = step, .step_end = stepEnd };

    pub fn tracer(t: *PrestateTracer) Tracer {
        return .{ .ctx = t, .vt = &vt };
    }

    fn readAccount(t: *PrestateTracer, addr: Address) Allocator.Error!Account {
        const st = t.evm.?.state;
        const code = st.code(addr);
        var a: Account = .{ .balance = st.balance(addr), .nonce = st.nonce(addr) };
        if (code.len > 0) a.code = try t.ar.dupe(u8, code);
        const ch = st.codeHash(addr);
        if (!std.mem.eql(u8, &ch, &P.zero_hash) and !std.mem.eql(u8, &ch, &P.empty_code_hash)) a.code_hash = ch;
        a.empty = !(a.nonce > 0 or code.len > 0 or a.balance.? != 0);
        if (t.cfg.disable_code) a.code = null;
        return a;
    }

    fn lookupAccount(t: *PrestateTracer, addr: Address) Allocator.Error!void {
        if (t.pre.contains(addr)) return;
        try t.pre.put(t.ar, addr, try t.readAccount(addr));
    }

    fn txStart(ctx: *anyopaque, evm: *interp.Evm, tx: *const txm.Tx) Allocator.Error!void {
        const t: *PrestateTracer = @ptrCast(@alignCast(ctx));
        t.evm = evm;
        const st = evm.state;
        const prague = evm.block.fork.atLeast(.prague);
        const to = if (tx.to) |x| x else blk: {
            const a = interp.createAddress(tx.sender, st.nonce(tx.sender));
            try t.created.put(t.ar, a, {});
            break :blk a;
        };
        if (tx.to != null and prague) if (state_mod.delegationTarget(st.code(to))) |d| try t.lookupAccount(d);
        try t.lookupAccount(tx.sender);
        try t.lookupAccount(to);
        try t.lookupAccount(evm.block.coinbase);
        if (tx.authorizations) |auths| for (auths) |*a| {
            if (txm.authorityOf(a)) |who| try t.lookupAccount(who);
        };
    }

    fn step(ctx: *anyopaque, s: *const interp.Step) Allocator.Error!void {
        const t: *PrestateTracer = @ptrCast(@alignCast(ctx));
        t.evm = s.evm;
        // The previous step got past its checks (a fault ends the step first),
        // e.g. a CALL whose child is now running: keep its lookups.
        for (t.pend) |p| if (p) |x| try t.apply(x);
        t.pend = .{ null, null };
        const st = s.evm.state;
        const n = s.stack.len;
        const op = s.op;
        switch (op) {
            0x54, 0x55 => if (n >= 1 and !t.cfg.disable_storage) {
                const key = P.u256ToBytes(s.stack[n - 1]);
                const have = if (t.pre.getPtr(s.addr)) |a| a.storage.contains(key) else false;
                if (!have) t.pend[0] = .{ .slot = .{ .addr = s.addr, .key = key, .value = P.u256ToBytes(st.sload(s.addr, s.stack[n - 1])) } };
            },
            0x3c, 0x3f, 0x3b, 0x31, 0xff => if (n >= 1) {
                const a = P.u256ToAddress(s.stack[n - 1]);
                if (!t.pre.contains(a)) t.pend[0] = .{ .account = .{ .addr = a, .acc = try t.readAccount(a) } };
                if (op == 0xff) {
                    if (!s.evm.block.fork.atLeast(.cancun) or t.created.contains(s.addr)) t.pend[1] = .{ .deleted = s.addr };
                }
            },
            0xf4, 0xf1, 0xfa, 0xf2 => if (n >= 5) {
                const a = P.u256ToAddress(s.stack[n - 2]);
                if (!t.pre.contains(a)) t.pend[0] = .{ .account = .{ .addr = a, .acc = try t.readAccount(a) } };
                if (s.evm.block.fork.atLeast(.prague)) if (state_mod.delegationTarget(st.code(a))) |d| {
                    if (!t.pre.contains(d)) t.pend[1] = .{ .account = .{ .addr = d, .acc = try t.readAccount(d) } };
                };
            },
            0xf0 => {
                const a = interp.createAddress(s.addr, st.nonce(s.addr));
                if (!t.pre.contains(a)) t.pend[0] = .{ .account = .{ .addr = a, .acc = try t.readAccount(a) } };
                t.pend[1] = .{ .created = a };
            },
            0xf5 => if (n >= 4) {
                const off = s.stack[n - 2];
                const size = s.stack[n - 3];
                // geth `GetMemoryCopyPadded`: the initcode, zero-padded past memory.
                if (size > 1 << 32 or off > 1 << 40) return;
                const init = try t.ar.alloc(u8, @intCast(size));
                @memset(init, 0);
                const o: usize = @intCast(off);
                if (o < s.memory.len) {
                    const k = @min(init.len, s.memory.len - o);
                    @memcpy(init[0..k], s.memory[o..][0..k]);
                }
                const a = interp.create2Address(s.addr, s.stack[n - 4], init);
                if (!t.pre.contains(a)) t.pend[0] = .{ .account = .{ .addr = a, .acc = try t.readAccount(a) } };
                t.pend[1] = .{ .created = a };
            },
            else => {},
        }
    }

    fn stepEnd(ctx: *anyopaque, _: u16, _: u64, fault: ?interp.StepFault) void {
        const t: *PrestateTracer = @ptrCast(@alignCast(ctx));
        const pend = t.pend;
        t.pend = .{ null, null };
        if (fault != null) return;
        for (pend) |p| if (p) |x| t.apply(x) catch {};
    }

    fn apply(t: *PrestateTracer, x: Lookup) Allocator.Error!void {
        switch (x) {
            .account => |a| if (!t.pre.contains(a.addr)) try t.pre.put(t.ar, a.addr, a.acc),
            .slot => |s| if (t.pre.getPtr(s.addr)) |a| {
                if (!a.storage.contains(s.key)) try a.storage.put(t.ar, s.key, s.value);
            },
            .created => |a| try t.created.put(t.ar, a, {}),
            .deleted => |a| try t.deleted.put(t.ar, a, {}),
        }
    }

    fn txEnd(ctx: *anyopaque, evm: *interp.Evm, _: u64) Allocator.Error!void {
        const t: *PrestateTracer = @ptrCast(@alignCast(ctx));
        t.evm = evm;
        if (t.cfg.diff_mode) try t.processDiff();
        if (t.cfg.include_empty) return;
        var i: usize = 0;
        while (i < t.pre.count()) {
            if (t.pre.values()[i].empty) t.pre.swapRemoveAt(i) else i += 1;
        }
    }

    /// geth `processDiffState`.
    fn processDiff(t: *PrestateTracer) Allocator.Error!void {
        const st = t.evm.?.state;
        var i: usize = 0;
        while (i < t.pre.count()) {
            const addr = t.pre.keys()[i];
            const pre = &t.pre.values()[i];
            if (t.deleted.contains(addr)) {
                i += 1;
                continue;
            }
            var modified = false;
            var post: Account = .{};
            const nb = st.balance(addr);
            if (nb != pre.balance.?) {
                modified = true;
                post.balance = nb;
            }
            const nn = st.nonce(addr);
            if (nn != pre.nonce) {
                modified = true;
                post.nonce = nn;
            }
            const nch = st.codeHash(addr);
            const prev_ch = pre.code_hash orelse P.empty_code_hash;
            if (!std.mem.eql(u8, &nch, &prev_ch)) {
                modified = true;
                post.code_hash = nch;
            }
            if (!t.cfg.disable_code) {
                const nc = st.code(addr);
                const pc = pre.code orelse "";
                if (!std.mem.eql(u8, nc, pc)) {
                    modified = true;
                    post.code = try t.ar.dupe(u8, nc);
                }
            }
            if (!t.cfg.disable_storage) {
                var j: usize = 0;
                while (j < pre.storage.count()) {
                    const key = pre.storage.keys()[j];
                    const val = pre.storage.values()[j];
                    const nv = P.u256ToBytes(st.sload(addr, P.u256FromBytes(&key)));
                    var drop = std.mem.eql(u8, &val, &P.zero_hash);
                    if (std.mem.eql(u8, &val, &nv)) {
                        drop = true;
                    } else {
                        modified = true;
                        if (!std.mem.eql(u8, &nv, &P.zero_hash)) try post.storage.put(t.ar, key, nv);
                    }
                    if (drop) pre.storage.swapRemoveAt(j) else j += 1;
                }
            }
            if (modified) {
                try t.post.put(t.ar, addr, post);
                i += 1;
            } else t.pre.swapRemoveAt(i);
        }
    }

    /// Sorts the maps in place (geth's key order).
    pub fn writeJson(t: *PrestateTracer, w: *Writer) Writer.Error!void {
        if (t.cfg.diff_mode) {
            try w.writeAll("{\"post\":");
            try writeMap(w, &t.post);
            try w.writeAll(",\"pre\":");
            try writeMap(w, &t.pre);
            try w.writeByte('}');
        } else try writeMap(w, &t.pre);
    }

    fn writeMap(w: *Writer, m: *std.AutoArrayHashMapUnmanaged(Address, Account)) Writer.Error!void {
        // geth marshals maps with sorted keys.
        m.sort(struct {
            keys: []const Address,
            pub fn lessThan(c: @This(), a: usize, b: usize) bool {
                return std.mem.order(u8, &c.keys[a], &c.keys[b]) == .lt;
            }
        }{ .keys = m.keys() });
        try w.writeByte('{');
        for (m.keys(), m.values(), 0..) |k, *a, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("\"0x{x}\":", .{&k});
            try writeAccount(w, a);
        }
        try w.writeByte('}');
    }

    fn writeAccount(w: *Writer, a: *Account) Writer.Error!void {
        try w.writeByte('{');
        var first = true;
        if (a.balance) |b| {
            try w.print("\"balance\":\"0x{x}\"", .{b});
            first = false;
        }
        if (a.code) |c| {
            if (!first) try w.writeByte(',');
            try w.writeAll("\"code\":");
            try hexBytes(w, c);
            first = false;
        }
        if (a.code_hash) |h| {
            if (!first) try w.writeByte(',');
            try w.writeAll("\"codeHash\":");
            try hexBytes(w, &h);
            first = false;
        }
        if (a.nonce != 0) {
            if (!first) try w.writeByte(',');
            try w.print("\"nonce\":{d}", .{a.nonce});
            first = false;
        }
        if (a.storage.count() > 0) {
            if (!first) try w.writeByte(',');
            try w.writeAll("\"storage\":{");
            a.storage.sort(struct {
                keys: []const Hash,
                pub fn lessThan(c: @This(), x: usize, y: usize) bool {
                    return std.mem.order(u8, &c.keys[x], &c.keys[y]) == .lt;
                }
            }{ .keys = a.storage.keys() });
            for (a.storage.keys(), a.storage.values(), 0..) |k, v, i| {
                if (i > 0) try w.writeByte(',');
                try hexBytes(w, &k);
                try w.writeByte(':');
                try hexBytes(w, &v);
            }
            try w.writeByte('}');
        }
        try w.writeByte('}');
    }
};

// ---------------------------------------------------------------------------
// Tests: hand-checked programs (gas worked out by hand from the EIP-2929 /
// EIP-2200 tables and the memory formula, not taken from zest's own output)
// ---------------------------------------------------------------------------

const testing = std.testing;
const sender: Address = @splat(0x10);
const contract_a: Address = @splat(0xaa);
const contract_b: Address = @splat(0xbb);

fn runProgram(gpa: Allocator, code_a: []const u8, code_b: []const u8, gas_limit: u64, t: *const Tracer) !txm.Outcome {
    var st = state_mod.State.init(gpa);
    defer st.deinit();
    (try st.getOrCreate(sender)).balance = 1 << 80;
    for ([_]struct { a: Address, c: []const u8 }{ .{ .a = contract_a, .c = code_a }, .{ .a = contract_b, .c = code_b } }) |x| {
        if (x.c.len == 0) continue;
        const acc = try st.getOrCreate(x.a);
        acc.code = x.c;
        acc.code_hash = P.keccak(x.c);
        acc.nonce = 1;
    }
    st.endTx();
    const env: interp.BlockEnv = .{ .fork = .cancun, .coinbase = @splat(0xcc), .number = 1, .timestamp = 1, .gas_limit = 30_000_000, .prevrandao = @splat(0), .base_fee = 0, .blob_base_fee = 1, .chain_id = 1 };
    const tx: txm.Tx = .{ .sender = sender, .to = contract_a, .nonce = 0, .gas_limit = gas_limit, .value = 0, .data = "", .gas_price = 0 };
    return txm.applyTraced(gpa, &st, env, &tx, t);
}

fn render(ar: Allocator, x: anytype) ![]const u8 {
    var out: Writer.Allocating = .init(ar);
    try x.writeJson(&out.writer);
    return out.written();
}

fn has(hay: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, hay, needle) == null) {
        std.debug.print("missing: {s}\nin: {s}\n", .{ needle, hay });
        return error.TestExpectedSubstring;
    }
}

test "struct logger: SSTORE/SLOAD/MSTORE/RETURN, hand-checked gas" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    // PUSH1 0x2a PUSH1 0 SSTORE PUSH1 0 SLOAD PUSH1 0 MSTORE PUSH1 0x20 PUSH1 0 RETURN
    const code = [_]u8{ 0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3 };
    var l: StructLogger = .{ .ar = ar };
    const t = l.tracer();
    _ = try runProgram(testing.allocator, &code, "", 100_000, &t);
    const s0 = "\"storage\":{\"0x0000000000000000000000000000000000000000000000000000000000000000\":\"0x000000000000000000000000000000000000000000000000000000000000002a\"}";
    // 100000 - 21000 = 79000 for the frame; SSTORE cold 0→x = 2100 + 20000; SLOAD warm 100;
    // MSTORE 3 + one word of memory 3; RETURN within memory 0. Used: 21000 + 79000 - 56776.
    const want = "{\"gas\":43224,\"failed\":false,\"returnValue\":\"0x000000000000000000000000000000000000000000000000000000000000002a\",\"structLogs\":[" ++
        "{\"pc\":0,\"op\":\"PUSH1\",\"gas\":79000,\"gasCost\":3,\"depth\":1,\"stack\":[]}," ++
        "{\"pc\":2,\"op\":\"PUSH1\",\"gas\":78997,\"gasCost\":3,\"depth\":1,\"stack\":[\"0x2a\"]}," ++
        "{\"pc\":4,\"op\":\"SSTORE\",\"gas\":78994,\"gasCost\":22100,\"depth\":1,\"stack\":[\"0x2a\",\"0x0\"]," ++ s0 ++ "}," ++
        "{\"pc\":5,\"op\":\"PUSH1\",\"gas\":56894,\"gasCost\":3,\"depth\":1,\"stack\":[]}," ++
        "{\"pc\":7,\"op\":\"SLOAD\",\"gas\":56891,\"gasCost\":100,\"depth\":1,\"stack\":[\"0x0\"]," ++ s0 ++ "}," ++
        "{\"pc\":8,\"op\":\"PUSH1\",\"gas\":56791,\"gasCost\":3,\"depth\":1,\"stack\":[\"0x2a\"]}," ++
        "{\"pc\":10,\"op\":\"MSTORE\",\"gas\":56788,\"gasCost\":6,\"depth\":1,\"stack\":[\"0x2a\",\"0x0\"]}," ++
        "{\"pc\":11,\"op\":\"PUSH1\",\"gas\":56782,\"gasCost\":3,\"depth\":1,\"stack\":[]}," ++
        "{\"pc\":13,\"op\":\"PUSH1\",\"gas\":56779,\"gasCost\":3,\"depth\":1,\"stack\":[\"0x20\"]}," ++
        "{\"pc\":15,\"op\":\"RETURN\",\"gas\":56776,\"gasCost\":0,\"depth\":1,\"stack\":[\"0x20\",\"0x0\"]}]}";
    try testing.expectEqualStrings(want, try render(ar, &l));

    // enableMemory + disableStack + disableStorage: memory appears after the MSTORE.
    var m: StructLogger = .{ .ar = ar, .cfg = .{ .enable_memory = true, .disable_stack = true, .disable_storage = true } };
    const tm = m.tracer();
    _ = try runProgram(testing.allocator, &code, "", 100_000, &tm);
    const js = try render(ar, &m);
    try has(js, "{\"pc\":11,\"op\":\"PUSH1\",\"gas\":56782,\"gasCost\":3,\"depth\":1,\"memory\":[\"0x000000000000000000000000000000000000000000000000000000000000002a\"]}");
    try testing.expect(std.mem.indexOf(u8, js, "stack") == null and std.mem.indexOf(u8, js, "storage") == null);
}

fn callerOfB(ar: Allocator) ![]const u8 {
    // A: 5×PUSH1 0, PUSH20 B, PUSH2 0x1000, CALL, STOP.
    var a: std.ArrayList(u8) = .empty;
    for (0..5) |_| try a.appendSlice(ar, &.{ 0x60, 0x00 });
    try a.append(ar, 0x73);
    try a.appendSlice(ar, &contract_b);
    try a.appendSlice(ar, &.{ 0x61, 0x10, 0x00, 0xf1, 0x00 });
    return a.items;
}

test "struct logger: CALL cost includes the forwarded gas; child steps at depth 2; faults" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const a = try callerOfB(ar);
    const b = [_]u8{ 0x60, 0x01, 0x60, 0x00, 0xfd }; // PUSH1 1 PUSH1 0 REVERT
    var l: StructLogger = .{ .ar = ar, .cfg = .{ .enable_return_data = true } };
    const t = l.tracer();
    _ = try runProgram(testing.allocator, a, &b, 100_000, &t);
    const js = try render(ar, &l);
    // 79000 - 7 pushes = 78979; CALL = 2600 (cold B) + 0x1000 forwarded.
    try has(js, "{\"pc\":34,\"op\":\"CALL\",\"gas\":78979,\"gasCost\":6696,\"depth\":1,");
    try has(js, "{\"pc\":0,\"op\":\"PUSH1\",\"gas\":4096,\"gasCost\":3,\"depth\":2,\"stack\":[]}");
    // REVERT expands one word (3).
    try has(js, "{\"pc\":4,\"op\":\"REVERT\",\"gas\":4090,\"gasCost\":3,\"depth\":2,");
    // Back in A: 78979 - 6696 + (4096 - 9) = 76370 left; the child's 1-byte revert data is the return data.
    try has(js, "{\"pc\":35,\"op\":\"STOP\",\"gas\":76370,\"gasCost\":0,\"depth\":1,\"stack\":[\"0x0\"],\"returnData\":\"0x00\"}");

    // Out of gas at SSTORE: frame gas 2310 → 2304 left, 22100 attempted; no storage captured.
    var o: StructLogger = .{ .ar = ar };
    const to = o.tracer();
    _ = try runProgram(testing.allocator, &.{ 0x60, 0x01, 0x60, 0x00, 0x55 }, "", 21000 + 2310, &to);
    const jo = try render(ar, &o);
    try testing.expect(std.mem.startsWith(u8, jo, "{\"gas\":23310,\"failed\":true,\"returnValue\":\"0x\","));
    try has(jo, "{\"pc\":4,\"op\":\"SSTORE\",\"gas\":2304,\"gasCost\":22100,\"depth\":1,\"error\":\"out of gas\",\"stack\":[\"0x1\",\"0x0\"]}");

    // Stack underflow: ADD on an empty stack (static cost, geth's text); an undefined opcode.
    var u: StructLogger = .{ .ar = ar };
    const tu = u.tracer();
    _ = try runProgram(testing.allocator, &.{0x01}, "", 30_000, &tu);
    try has(try render(ar, &u), "{\"pc\":0,\"op\":\"ADD\",\"gas\":9000,\"gasCost\":3,\"depth\":1,\"error\":\"stack underflow (0 <=> 2)\",\"stack\":[]}");
    var v: StructLogger = .{ .ar = ar };
    const tv = v.tracer();
    _ = try runProgram(testing.allocator, &.{0x0c}, "", 30_000, &tv);
    try has(try render(ar, &v), "{\"pc\":0,\"op\":\"opcode 0xc not defined\",\"gas\":9000,\"gasCost\":0,\"depth\":1,\"stack\":[]}");
}

test "callTracer: nested CALL with revert reason, gas, value" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const a = try callerOfB(ar);
    // B reverts with Error("no"): selector, offset 0x20, length 2, "no".
    const b = [_]u8{
        0x63, 0x08, 0xc3, 0x79, 0xa0, 0x60, 0xe0, 0x1b, 0x60, 0x00, 0x52, // mem[0..4] = selector
        0x60, 0x20, 0x60, 0x04, 0x52, // mem[4..36] = 0x20
        0x60, 0x02, 0x60, 0x24, 0x52, // mem[36..68] = 2
        0x61, 0x6e, 0x6f, 0x60, 0xf0, 0x1b, 0x60, 0x44, 0x52, // mem[68..70] = "no"
        0x60, 0x64, 0x60, 0x00, 0xfd, // REVERT(0, 100)
    };
    var c: CallTracer = .{ .ar = ar };
    const t = c.tracer();
    const out = try runProgram(testing.allocator, a, &b, 100_000, &t);
    const js = try render(ar, &c);
    try testing.expect(std.mem.startsWith(u8, js, "{\"from\":\"0x1010101010101010101010101010101010101010\",\"gas\":\"0x186a0\",\"gasUsed\":\"0x"));
    try testing.expectEqual(out.ok.gas_used, c.root.?.gas_used);
    const child = c.root.?.calls.items[0];
    try testing.expectEqual(@as(u64, 0x1000), child.gas);
    try testing.expectEqualStrings("no", child.revert_reason.?);
    // B: 10 PUSH (30) + PUSH4 + PUSH2 (6) + 2 SHL (6) + 4 MSTORE (12) + memory to 4 words (12) + REVERT (0, within memory) = 66.
    try testing.expectEqual(@as(u64, 66), child.gas_used);
    try has(js, ",\"calls\":[{\"from\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"gas\":\"0x1000\",\"gasUsed\":\"0x42\",\"to\":\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"input\":\"0x\",\"output\":\"0x08c379a0");
    try has(js, ",\"error\":\"execution reverted\",\"revertReason\":\"no\",\"value\":\"0x0\",\"type\":\"CALL\"}]");
    try testing.expect(std.mem.endsWith(u8, js, ",\"value\":\"0x0\",\"type\":\"CALL\"}"));
}
