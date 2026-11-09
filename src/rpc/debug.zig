//! `debug_` trace methods of the user port (served only with `--http.api
//! …,debug`, `eth.Options.apis.debug`; never on the Engine API port). Cores:
//! `evm/tracer.zig` (struct logger, callTracer, prestateTracer), the tracer
//! hooks of `evm/interpreter.zig`, `chain/trace.zig` (historical replay).
//!
//! Methods (geth's names, params and result objects):
//!  * `debug_traceTransaction(txHash, config?)`: the canonical block holding
//!    the tx (`chaindata` tx index; a pooled or unknown tx → -32000
//!    "transaction not found"); the working state is checked out at the
//!    block's parent (`Tree.checkout`), `chain.trace.traceTx` runs the
//!    block-start system calls + txs 0 … i-1 untraced and tx i under the
//!    tracer, then `State.rollbackBlock` and the state goes back to the head.
//!  * `debug_traceBlockByNumber(block, config?)` / `ByHash(hash, config?)`:
//!    every tx of the block in one pass (`chain.trace.blockStart`, then
//!    `transaction.applyTraced` per tx, each with a fresh tracer) →
//!    `[{txHash, result}]`; unknown → -32000 "block #N not found" / "block
//!    0x… not found"; the chain's base block → -32000 "genesis is not
//!    traceable"; a block without txs → `[]`.
//!  * `debug_traceCall(args, block?, config?)`: eth_call's rules (`call.zig`:
//!    same arguments, block parameter, gas default + cap, `stateOverrides` in
//!    the config; `blockOverrides` → -32602) through `call.executeTraced`.
//!  * config (geth `TraceConfig`): `tracer` absent / "" = struct logger
//!    (`enableMemory`, `disableStack`, `disableStorage`, `enableReturnData`,
//!    `limit`), "callTracer" (`tracerConfig`: `onlyTopCall`, `withLog`),
//!    "prestateTracer" (`diffMode`, `disableCode`, `disableStorage`,
//!    `includeEmpty`); another name → -32000 "tracer not found"; `timeout`
//!    (Go duration: "500ms", "2s", "1.5m") lowers the time limit, never raises
//!    it; `reexec` ignored. Wrong field types → -32602.
//!
//! Limits (`eth.Options`): time = `call_timeout_ms` (5 s, as estimateGas; geth's
//! default trace timeout is 5 s too), checked every 256 opcodes inside the
//! traced execution (the tracer guard aborts the run) and between the txs of
//! a block → -32000 "execution timeout"; gas = eth_call's (`gas_cap`, 2^24
//! under Osaka) for traceCall, the block's for historical txs. Size: per
//! request ≤ `trace_max_entries` struct-log entries and ≤ `trace_max_bytes`
//! of result (struct logs by the logger's size estimate, call frames / logs /
//! prestate accounts and slots by the guard's, all while tracing, so the run
//! stops early; then the JSON itself through a capped writer) → -32005
//! "trace too large …". A user `limit` (struct logger) truncates silently as
//! in geth and keeps the entries under it.
//!
//! State: in memory any block of the tree (snapshot + re-execution); disk
//! mode (`State.backend`) holds only the head's state, so historical txs and
//! blocks → -32000 "historical state not available" (unwinding the store for
//! a read would be wrong); traceCall at the head works there.
//!
//! Lock: every call runs under `Node.mutex` (the user port's `userCall`):
//! a trace delays newPayload by at most the time limit.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const P = @import("../primitives.zig");
const blk = @import("../chain/block.zig");
const tree_mod = @import("../chain/tree.zig");
const chain_trace = @import("../chain/trace.zig");
const interp = @import("../evm/interpreter.zig");
const txm = @import("../evm/transaction.zig");
const tr = @import("../evm/tracer.zig");
const state_mod = @import("../evm/state.zig");
const rpc = @import("jsonrpc.zig");
const eth = @import("eth.zig");
const call_mod = @import("call.zig");
const engine = @import("engine.zig");
const Node = engine.Node;
const Hash = P.Hash;
const Outcome = rpc.Outcome;

pub const Method = enum {
    debug_traceTransaction,
    debug_traceBlockByNumber,
    debug_traceBlockByHash,
    debug_traceCall,
};

/// Null: not a debug method. Lock held.
pub fn dispatch(n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) !?Outcome {
    const m = std.meta.stringToEnum(Method, method) orelse return null;
    return switch (m) {
        .debug_traceTransaction => try traceTransaction(n, ar, params),
        .debug_traceBlockByNumber => try traceBlock(n, ar, params, .number),
        .debug_traceBlockByHash => try traceBlock(n, ar, params, .hash),
        .debug_traceCall => try traceCall(n, ar, params),
    };
}

// ---------------------------------------------------------------------------
// Config

pub const Kind = enum { struct_logger, call, prestate };

pub const TraceConfig = struct {
    kind: Kind = .struct_logger,
    logger: tr.StructLogger.Config = .{},
    call: tr.CallTracer.Config = .{},
    prestate: tr.PrestateTracer.Config = .{},
    timeout_ms: ?u64 = null,
    /// debug_traceCall: `stateOverrides` (eth_call's format).
    overrides: json.Value = .null,
};

const ParsedConfig = union(enum) { cfg: TraceConfig, err: Outcome };

fn boolField(o: json.ObjectMap, name: []const u8, out: *bool) bool {
    const v = o.get(name) orelse return true;
    switch (v) {
        .bool => |b| out.* = b,
        .null => {},
        else => return false,
    }
    return true;
}

/// Go `time.ParseDuration` for one number + unit ("500ms", "2s", "1.5m", "1h").
pub fn parseDurationMs(s: []const u8) ?u64 {
    var i: usize = 0;
    while (i < s.len and (std.ascii.isDigit(s[i]) or s[i] == '.')) i += 1;
    if (i == 0 or i == s.len) return null;
    const x = std.fmt.parseFloat(f64, s[0..i]) catch return null;
    const unit = s[i..];
    const ms_per: f64 = if (std.mem.eql(u8, unit, "ns")) 1e-6 else if (std.mem.eql(u8, unit, "us") or std.mem.eql(u8, unit, "µs")) 1e-3 else if (std.mem.eql(u8, unit, "ms")) 1 else if (std.mem.eql(u8, unit, "s")) 1e3 else if (std.mem.eql(u8, unit, "m")) 60e3 else if (std.mem.eql(u8, unit, "h")) 3600e3 else return null;
    const ms = x * ms_per;
    if (!(ms >= 0) or ms > 1e15) return null;
    return @intFromFloat(ms);
}

fn parseConfig(v: ?json.Value, for_call: bool) ParsedConfig {
    var c: TraceConfig = .{};
    const val = v orelse return .{ .cfg = c };
    if (val == .null) return .{ .cfg = c };
    if (val != .object) return .{ .err = eth.bad() };
    const o = val.object;
    if (o.get("tracer")) |t| switch (t) {
        .null => {},
        .string => |name| {
            if (name.len == 0) {
                c.kind = .struct_logger;
            } else if (std.mem.eql(u8, name, "callTracer")) {
                c.kind = .call;
            } else if (std.mem.eql(u8, name, "prestateTracer")) {
                c.kind = .prestate;
            } else return .{ .err = eth.serverError("tracer not found") };
        },
        else => return .{ .err = eth.bad() },
    };
    if (!boolField(o, "enableMemory", &c.logger.enable_memory) or !boolField(o, "disableStack", &c.logger.disable_stack) or
        !boolField(o, "disableStorage", &c.logger.disable_storage) or !boolField(o, "enableReturnData", &c.logger.enable_return_data))
        return .{ .err = eth.bad() };
    if (o.get("limit")) |l| switch (l) {
        .null => {},
        .integer => |x| c.logger.limit = if (x < 0) return .{ .err = eth.bad() } else @intCast(x),
        else => return .{ .err = eth.bad() },
    };
    if (o.get("timeout")) |t| switch (t) {
        .null => {},
        .string => |s| c.timeout_ms = parseDurationMs(s) orelse return .{ .err = eth.badMsg("invalid timeout") },
        else => return .{ .err = eth.bad() },
    };
    if (o.get("tracerConfig")) |tc| switch (tc) {
        .null => {},
        .object => |to| switch (c.kind) {
            .call => if (!boolField(to, "onlyTopCall", &c.call.only_top_call) or !boolField(to, "withLog", &c.call.with_log)) return .{ .err = eth.bad() },
            .prestate => if (!boolField(to, "diffMode", &c.prestate.diff_mode) or !boolField(to, "disableCode", &c.prestate.disable_code) or
                !boolField(to, "disableStorage", &c.prestate.disable_storage) or !boolField(to, "includeEmpty", &c.prestate.include_empty)) return .{ .err = eth.bad() },
            .struct_logger => {},
        },
        else => return .{ .err = eth.bad() },
    };
    if (for_call) {
        if (o.get("stateOverrides")) |so| c.overrides = so;
        if (o.get("blockOverrides")) |bo| if (bo != .null) return .{ .err = eth.badMsg("block overrides are not supported") };
    }
    return .{ .cfg = c };
}

// ---------------------------------------------------------------------------
// One transaction's tracer

const Active = struct {
    sl: ?*tr.StructLogger = null,
    ct: ?*tr.CallTracer = null,
    pt: ?*tr.PrestateTracer = null,

    fn init(ar: Allocator, c: *const TraceConfig) Allocator.Error!Active {
        switch (c.kind) {
            .struct_logger => {
                const x = try ar.create(tr.StructLogger);
                x.* = .{ .ar = ar, .cfg = c.logger };
                return .{ .sl = x };
            },
            .call => {
                const x = try ar.create(tr.CallTracer);
                x.* = .{ .ar = ar, .cfg = c.call };
                return .{ .ct = x };
            },
            .prestate => {
                const x = try ar.create(tr.PrestateTracer);
                x.* = .{ .ar = ar, .cfg = c.prestate };
                return .{ .pt = x };
            },
        }
    }

    fn tracer(a: Active) interp.Tracer {
        if (a.sl) |x| return x.tracer();
        if (a.ct) |x| return x.tracer();
        return a.pt.?.tracer();
    }

    fn writeJson(a: Active, w: *Writer) Writer.Error!void {
        if (a.sl) |x| return x.writeJson(w);
        if (a.ct) |x| return x.writeJson(w);
        return a.pt.?.writeJson(w);
    }
};

// ---------------------------------------------------------------------------
// Guard: time + size limits while tracing

/// Wraps the active tracer: forwards every hook, checks the clock every 256
/// opcodes and the trace size after each hook; past a limit it records why
/// and fails the hook with `error.OutOfMemory`, which aborts the execution
/// (the caller rolls the state back and answers from `tripped`).
pub const Guard = struct {
    io: std.Io,
    deadline: i96,
    max_entries: usize,
    max_bytes: usize,
    inner: interp.Tracer = undefined,
    act: Active = .{},
    /// Entries / bytes of the request's earlier transactions (a block).
    base_entries: usize = 0,
    base_bytes: usize = 0,
    /// The guard's own estimate (call frames, logs, prestate accounts + slots).
    bytes: usize = 0,
    pre_seen: usize = 0,
    post_seen: usize = 0,
    steps: u32 = 0,
    tripped: ?enum { timeout, too_large } = null,

    const vt: interp.Tracer.VTable = .{ .tx_start = txStart, .tx_end = txEnd, .step = step, .step_end = stepEnd, .enter = enter, .exit = exit, .log = log };

    pub fn tracer(g: *Guard) interp.Tracer {
        return .{ .ctx = g, .vt = &vt };
    }

    fn set(g: *Guard, a: Active) void {
        g.act = a;
        g.inner = a.tracer();
        g.pre_seen = 0;
        g.post_seen = 0;
    }

    /// Fold the finished transaction into the request totals.
    fn finishTx(g: *Guard) void {
        if (g.act.sl) |l| {
            g.base_entries += l.entries.items.len;
            g.base_bytes += l.size;
        }
    }

    fn entries(g: *const Guard) usize {
        return g.base_entries + if (g.act.sl) |l| l.entries.items.len else 0;
    }

    fn total(g: *const Guard) usize {
        return g.base_bytes + g.bytes + if (g.act.sl) |l| l.size else 0;
    }

    fn prestateBytes(g: *Guard) void {
        const t = g.act.pt orelse return;
        // (tx end may remove entries: then only the count follows)
        for (t.pre.values()[@min(g.pre_seen, t.pre.count())..]) |a| g.bytes += 300 + if (a.code) |c| c.len * 2 else 0;
        g.pre_seen = t.pre.count();
        for (t.post.values()[@min(g.post_seen, t.post.count())..]) |a| g.bytes += 300 + if (a.code) |c| c.len * 2 else 0;
        g.post_seen = t.post.count();
    }

    fn check(g: *Guard) Allocator.Error!void {
        if (g.tripped != null) return error.OutOfMemory;
        if (g.entries() > g.max_entries or g.total() > g.max_bytes) {
            g.tripped = .too_large;
            return error.OutOfMemory;
        }
    }

    fn txStart(ctx: *anyopaque, evm: *interp.Evm, tx: *const txm.Tx) Allocator.Error!void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        if (g.inner.vt.tx_start) |h| try h(g.inner.ctx, evm, tx);
        g.prestateBytes();
        try g.check();
    }

    fn txEnd(ctx: *anyopaque, evm: *interp.Evm, gas_used: u64) Allocator.Error!void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        if (g.inner.vt.tx_end) |h| try h(g.inner.ctx, evm, gas_used);
        g.prestateBytes();
        try g.check();
    }

    fn step(ctx: *anyopaque, s: *const interp.Step) Allocator.Error!void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        g.steps +%= 1;
        if (g.steps & 255 == 0 and std.Io.Clock.awake.now(g.io).nanoseconds > g.deadline) {
            g.tripped = .timeout;
            return error.OutOfMemory;
        }
        if (g.inner.vt.step) |h| try h(g.inner.ctx, s);
        if (g.act.pt != null) {
            if (s.op == 0x54 or s.op == 0x55) g.bytes += 140;
            g.prestateBytes();
        }
        try g.check();
    }

    fn stepEnd(ctx: *anyopaque, depth: u16, cost: u64, fault: ?interp.StepFault) void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        if (g.inner.vt.step_end) |h| h(g.inner.ctx, depth, cost, fault);
    }

    fn enter(ctx: *anyopaque, e: *const interp.Enter) Allocator.Error!void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        if (g.inner.vt.enter) |h| try h(g.inner.ctx, e);
        if (g.act.ct != null) g.bytes += 300 + e.input.len * 2;
        try g.check();
    }

    fn exit(ctx: *anyopaque, e: *const interp.Exit) Allocator.Error!void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        if (g.inner.vt.exit) |h| try h(g.inner.ctx, e);
        if (g.act.ct != null) g.bytes += 100 + e.output.len * 2;
        try g.check();
    }

    fn log(ctx: *anyopaque, l: *const state_mod.Log, index: usize) Allocator.Error!void {
        const g: *Guard = @ptrCast(@alignCast(ctx));
        if (g.inner.vt.log) |h| try h(g.inner.ctx, l, index);
        if (g.act.ct != null) g.bytes += 200 + l.data.len * 2 + l.topics.len * 70;
        try g.check();
    }
};

fn guardFor(n: *Node, c: *const TraceConfig) Guard {
    const ms = @min(c.timeout_ms orelse n.user_opts.call_timeout_ms, n.user_opts.call_timeout_ms);
    return .{
        .io = n.io,
        .deadline = eth.nowNs(n.io) + @as(i96, ms) * std.time.ns_per_ms,
        .max_entries = n.user_opts.trace_max_entries,
        .max_bytes = n.user_opts.trace_max_bytes,
    };
}

fn tooLarge(n: *Node, ar: Allocator) !Outcome {
    return .{ .err = .{ .code = rpc.limit_exceeded, .message = try std.fmt.allocPrint(ar, "trace too large (max {d} struct log entries / {d} bytes): use `limit`, disableStack or a call tracer", .{ n.user_opts.trace_max_entries, n.user_opts.trace_max_bytes }) } };
}

/// A failed traced run: the guard's reason, else an internal error.
fn traceError(n: *Node, ar: Allocator, g: *const Guard, e: anyerror) !Outcome {
    if (g.tripped) |why| return switch (why) {
        .timeout => eth.serverError(eth.timeout_message),
        .too_large => tooLarge(n, ar),
    };
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => eth.internal(e),
    };
}

// ---------------------------------------------------------------------------
// Capped output

/// A writer into an `Allocating` that fails (`error.WriteFailed`, `exceeded`)
/// before the result would pass `cap` bytes.
const Capped = struct {
    inner: Writer.Allocating,
    cap: usize,
    exceeded: bool = false,
    buf: [16 << 10]u8 = undefined,
    w: Writer,

    const vtable: Writer.VTable = .{ .drain = drain };

    fn init(c: *Capped, ar: Allocator, cap: usize) void {
        c.* = .{ .inner = .init(ar), .cap = cap, .w = .{ .vtable = &vtable, .buffer = undefined } };
        c.w.buffer = &c.buf;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const c: *Capped = @fieldParentPtr("w", w);
        var add: usize = w.end;
        for (data[0 .. data.len - 1]) |d| add += d.len;
        add += data[data.len - 1].len * splat;
        if (c.inner.written().len + add > c.cap) {
            c.exceeded = true;
            return error.WriteFailed;
        }
        const iw = &c.inner.writer;
        try iw.writeAll(w.buffer[0..w.end]);
        w.end = 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try iw.writeAll(d);
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try iw.writeAll(last);
        return consumed + last.len * splat;
    }

    /// The result text, or null if it passed the cap.
    fn finish(c: *Capped) ?[]const u8 {
        c.w.flush() catch return null;
        if (c.exceeded) return null;
        return c.inner.written();
    }
};

// ---------------------------------------------------------------------------
// Historical state

const AtParent = struct { cfg: blk.Config, hashes: []const Hash, base: u64 };

/// Move the working state to the parent of `node` (lock held): null + `err`
/// when the block cannot be traced here. The caller rolls back the replay and
/// calls `eth.restore`.
fn atParent(n: *Node, ar: Allocator, node: *const tree_mod.Node, err: *Outcome) !?AtParent {
    if (n.st.backend != null) {
        err.* = eth.serverError("historical state not available");
        return null;
    }
    const cfg = n.spec.configAt(node.header.timestamp) orelse {
        err.* = eth.serverError("the block's fork is not supported");
        return null;
    };
    const parent = node.header.parent_hash;
    if (n.tree.get(parent) == null) {
        err.* = eth.serverError("historical state not available");
        return null;
    }
    try n.tree.checkout(parent);
    const anc = try n.tree.ancestry(ar, parent);
    return .{ .cfg = cfg, .hashes = anc.hashes, .base = anc.base };
}

// ---------------------------------------------------------------------------
// Methods

fn traceTransaction(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len < 1 or params.len > 2) return eth.bad();
    const hash = eth.hashParam(params[0]) orelse return eth.bad();
    const c = switch (parseConfig(if (params.len > 1) params[1] else null, false)) {
        .cfg => |x| x,
        .err => |o| return o,
    };
    const loc = try eth.canonicalTx(n, ar, hash) orelse return eth.serverError("transaction not found");
    const b = &loc.node.block.?;
    var g = guardFor(n, &c);
    const act = try Active.init(ar, &c);
    g.set(act);

    var why: Outcome = undefined;
    const at = (atParent(n, ar, loc.node, &why) catch |e| {
        eth.restore(n);
        return e;
    }) orelse return why;
    defer eth.restore(n);
    const t = g.tracer();
    const res = chain_trace.traceTx(n.gpa, ar, &at.cfg, n.st, b, at.hashes, at.base, loc.index, &t, if (act.ct) |x| &x.log_base else null);
    n.st.rollbackBlock() catch return error.StateStore;
    const o = res catch |e| return traceError(n, ar, &g, e);
    if (o == .invalid) return eth.serverError("transaction invalid on its parent state");

    var cw: Capped = undefined;
    cw.init(ar, n.user_opts.trace_max_bytes);
    act.writeJson(&cw.w) catch {};
    const text = cw.finish() orelse return tooLarge(n, ar);
    return .{ .result = text };
}

const BlockKey = enum { number, hash };

fn traceBlock(n: *Node, ar: Allocator, params: []const json.Value, key: BlockKey) !Outcome {
    if (params.len < 1 or params.len > 2) return eth.bad();
    const c = switch (parseConfig(if (params.len > 1) params[1] else null, false)) {
        .cfg => |x| x,
        .err => |o| return o,
    };
    const hash: Hash = switch (key) {
        .hash => blk2: {
            const h = eth.hashParam(params[0]) orelse return eth.bad();
            if (n.blockNode(h) == null) return eth.serverError(try std.fmt.allocPrint(ar, "block 0x{x} not found", .{&h}));
            break :blk2 h;
        },
        .number => blk2: {
            const ref = eth.parseBlockRef(params[0]) orelse return eth.bad();
            if (ref == .hash or params[0] == .object) return eth.bad();
            break :blk2 switch (try eth.resolve(n, ref)) {
                .hash => |h| h,
                .missing => |m| return switch (ref) {
                    .number => |x| eth.serverError(try std.fmt.allocPrint(ar, "block #{d} not found", .{x})),
                    else => eth.missingError(m),
                },
            };
        },
    };
    const node = n.blockNode(hash).?;
    const b = &(node.block orelse return eth.serverError("genesis is not traceable"));
    if (b.txs.len == 0) return .{ .result = "[]" };
    // Log indices are block-wide (callTracer withLog): from the stored receipts.
    const rs = try eth.blockReceipts(n, ar, node) orelse return eth.serverError("receipts not found");

    var g = guardFor(n, &c);
    var why: Outcome = undefined;
    const at = (atParent(n, ar, node, &why) catch |e| {
        eth.restore(n);
        return e;
    }) orelse return why;
    defer eth.restore(n);
    var rolled = false;
    defer if (!rolled) n.st.rollbackBlock() catch |e| std.log.err("debug trace: rollback: {t}", .{e});

    var cw: Capped = undefined;
    cw.init(ar, n.user_opts.trace_max_bytes);
    const w = &cw.w;
    const env = chain_trace.blockStart(n.gpa, ar, &at.cfg, n.st, b, at.hashes, at.base) catch |e| return traceError(n, ar, &g, e);
    w.writeByte('[') catch {};
    var log_base: usize = 0;
    for (b.txs, 0..) |*d, i| {
        if (eth.nowNs(n.io) > g.deadline) return eth.serverError(eth.timeout_message);
        const act = try Active.init(ar, &c);
        if (act.ct) |x| x.log_base = log_base;
        g.set(act);
        const t = g.tracer();
        const o = txm.applyTraced(n.gpa, n.st, env, &d.tx, &t) catch |e| return traceError(n, ar, &g, e);
        if (o == .invalid) return eth.serverError("transaction invalid on its parent state");
        g.finishTx();
        log_base += rs[i].logs.len;
        w.print("{s}{{\"txHash\":\"0x{x}\",\"result\":", .{ if (i == 0) "" else ",", &d.hash }) catch {};
        act.writeJson(w) catch {};
        w.writeByte('}') catch {};
        if (cw.exceeded) return tooLarge(n, ar);
    }
    w.writeByte(']') catch {};
    rolled = true;
    n.st.rollbackBlock() catch return error.StateStore;
    const text = cw.finish() orelse return tooLarge(n, ar);
    return .{ .result = text };
}

fn traceCall(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
    if (params.len < 1 or params.len > 3) return eth.bad();
    const c = switch (parseConfig(if (params.len > 2) params[2] else null, true)) {
        .cfg => |x| x,
        .err => |o| return o,
    };
    const sub = [3]json.Value{ params[0], if (params.len > 1) params[1] else .null, c.overrides };
    var err: ?Outcome = null;
    var p = try eth.prepare(n, ar, &sub, 3, &err) orelse return err.?;
    defer if (p.moved) eth.restore(n);
    p.args.gas = eth.defaultGas(n, &p.ctx.env, p.gas);
    var g = guardFor(n, &c);
    const act = try Active.init(ar, &c);
    g.set(act);
    const t = g.tracer();
    const r = p.ctx.runTraced(&p.args, &t) catch |e| return traceError(n, ar, &g, e);
    switch (r) {
        .invalid => |why| return eth.serverError(try eth.invalidMessage(ar, n.st, &p.args, why)),
        .done => {},
    }
    var cw: Capped = undefined;
    cw.init(ar, n.user_opts.trace_max_bytes);
    act.writeJson(&cw.w) catch {};
    const text = cw.finish() orelse return tooLarge(n, ar);
    return .{ .result = text };
}

// ---------------------------------------------------------------------------

test "debug: durations" {
    try std.testing.expectEqual(@as(?u64, 500), parseDurationMs("500ms"));
    try std.testing.expectEqual(@as(?u64, 2000), parseDurationMs("2s"));
    try std.testing.expectEqual(@as(?u64, 90000), parseDurationMs("1.5m"));
    try std.testing.expectEqual(@as(?u64, null), parseDurationMs("5"));
    try std.testing.expectEqual(@as(?u64, null), parseDurationMs("s"));
    try std.testing.expectEqual(@as(?u64, null), parseDurationMs("1d"));
}
