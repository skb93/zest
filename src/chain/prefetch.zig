//! Disk mode: warm the page cache for a block about to be executed.
//!
//! On the live mainnet store (198 GB, 11-09) a newPayload spent ~70 % of its execution in
//! point reads of accounts / slots / code that missed both the state cache and the page
//! cache (~0.2 ms each, one at a time: 1.5–6k per block), and the state root most of the rest
//! in branch-record pages faulted in by two walker threads. The reads are latency-bound,
//! not bandwidth-bound: the NVMe serves many in parallel.
//!
//! `Prefetch.start` runs worker threads beside the executor. Each takes the block's
//! transactions from a shared counter and executes them speculatively on its own throwaway
//! `State`, reading the last commit (the parent state) through its own LMDB read transaction
//! (`statedb.read_txn`). Nothing it computes is used: the point is that the pages the real
//! execution will read are in memory by the time it gets there (it then takes minor faults
//! only). The sender's nonce is set to the tx's and its balance topped up, so later txs of
//! the same sender, executed out of order, still run. Once the executor is past the
//! transactions (`txsDone`), a worker touches the branch-record paths of everything its
//! state loaded (`statedb.Db.touchRecordPath`), which the root walks read next.
//!
//! The workers run SCHED_IDLE: they only get CPU the executor and the root threads leave
//! idle (they are mostly blocked on page faults anyway). Results never reach the chain: a
//! wrong guess costs only I/O. `finish` stops and joins them (before the block's memory or
//! the store's write transaction can go away).

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("block.zig");
const txdec = @import("tx.zig");
const State = @import("../evm/state.zig").State;
const interp = @import("../evm/interpreter.zig");
const evm_tx = @import("../evm/transaction.zig");
const statedb = @import("../db/statedb.zig");

const payload = @import("payload.zig");

pub const max_threads = 16;

/// Prefetch for the next `payload.newPayloadIn` on this thread: `arm` before it (the
/// workers start when it has decoded and header-checked the block, `payload.before_execute`,
/// and stop speculating when its transactions are done, `blk.on_txs_done`), `disarm`
/// right after it (joins them; the block's memory must still be alive).
pub const Armed = struct {
    gpa: Allocator,
    db: *statedb.Db,
    cfg: *const blk.Config,
    hashes: []const P.Hash,
    hashes_base: u64,
    threads: usize,
    pf: ?*Prefetch = null,

    pub fn arm(a: *Armed) void {
        if (a.threads == 0) return;
        payload.before_execute = .{ .ctx = a, .f = before };
    }

    fn before(ctx: *anyopaque, b: *const blk.Block) void {
        const a: *Armed = @ptrCast(@alignCast(ctx));
        a.pf = Prefetch.start(a.gpa, a.db, a.cfg, b, a.hashes, a.hashes_base, a.threads);
        if (a.pf) |p| blk.on_txs_done = .{ .ctx = p, .f = Prefetch.txsDone };
    }

    pub fn disarm(a: *Armed) Stats {
        payload.before_execute = null;
        blk.on_txs_done = null;
        const p = a.pf orelse return .{};
        a.pf = null;
        return p.finish();
    }
};

pub const Stats = struct {
    /// Transactions executed speculatively.
    txs: u64 = 0,
    /// Account / slot record paths touched.
    records: u64 = 0,
};

pub const Prefetch = struct {
    gpa: Allocator,
    db: *statedb.Db,
    /// The block's transactions (memory owned by the caller until `finish`).
    txs: []const txdec.Decoded,
    env: interp.BlockEnv,
    hashes: []P.Hash,
    next: std.atomic.Value(usize) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    /// The executor is past the transactions: no more speculative execution, records only.
    txs_done: std.atomic.Value(bool) = .init(false),
    threads: [max_threads]?std.Thread = @splat(null),
    txs_run: std.atomic.Value(u64) = .init(0),
    records: std.atomic.Value(u64) = .init(0),

    /// Start `nthreads` workers for `block` (its parent's state = the store's last commit).
    /// Null if there is nothing to do or no thread could start. The block's transactions
    /// must stay alive until `finish` (the `Block` itself is not referenced).
    pub fn start(gpa: Allocator, db: *statedb.Db, cfg: *const blk.Config, block: *const blk.Block, hashes: []const P.Hash, hashes_base: u64, nthreads: usize) ?*Prefetch {
        if (nthreads == 0 or block.txs.len == 0) return null;
        const p = gpa.create(Prefetch) catch return null;
        const hs = gpa.dupe(P.Hash, hashes) catch {
            gpa.destroy(p);
            return null;
        };
        p.* = .{ .gpa = gpa, .db = db, .txs = block.txs, .env = blk.blockEnv(cfg, &block.header, hs, hashes_base), .hashes = hs };
        var started: usize = 0;
        for (p.threads[0..@min(nthreads, max_threads)]) |*t| {
            t.* = std.Thread.spawn(.{ .stack_size = 256 << 20 }, worker, .{p}) catch null; // the interpreter recurses (stacks as the RPC threads)
            if (t.* != null) started += 1;
        }
        if (started == 0) {
            gpa.free(hs);
            gpa.destroy(p);
            return null;
        }
        return p;
    }

    /// The executor finished the transactions (`blk.on_txs_done`).
    pub fn txsDone(ctx: *anyopaque) void {
        const p: *Prefetch = @ptrCast(@alignCast(ctx));
        p.txs_done.store(true, .release);
    }

    /// Stop the workers (each finishes the transaction it is in), join them, free. Returns
    /// what they did.
    pub fn finish(p: *Prefetch) Stats {
        p.stop.store(true, .release);
        for (p.threads) |t| if (t) |x| x.join();
        const s: Stats = .{ .txs = p.txs_run.load(.monotonic), .records = p.records.load(.monotonic) };
        p.gpa.free(p.hashes);
        p.gpa.destroy(p);
        return s;
    }

    fn worker(p: *Prefetch) void {
        defer interp.releaseThreadCache(); // runs EVM code, then exits (one thread per payload)
        if (@import("builtin").os.tag == .linux) {
            const param: std.os.linux.sched_param = .{ .priority = 0 };
            _ = std.os.linux.sched_setscheduler(0, .{ .mode = .IDLE }, &param);
        }
        const rt = p.db.env.begin(true) catch return;
        defer rt.abort();
        statedb.read_txn = rt;
        defer statedb.read_txn = null;
        var st = State.init(p.gpa);
        defer st.deinit();
        st.attach(p.db);
        var arena = std.heap.ArenaAllocator.init(p.gpa);
        defer arena.deinit();
        while (!p.stop.load(.acquire) and !p.txs_done.load(.acquire)) {
            const i = p.next.fetchAdd(1, .monotonic);
            if (i >= p.txs.len) break;
            const tx = &p.txs[i].tx;
            const a = st.getOrCreate(tx.sender) catch break;
            a.nonce = tx.nonce;
            if (a.balance < (1 << 120)) a.balance = 1 << 120;
            if (tx.to) |to| _ = st.get(to); // the callee (and its code) even if the tx fails early
            _ = evm_tx.applyWithLogs(p.gpa, &st, p.env, tx, null, arena.allocator()) catch {};
            _ = arena.reset(.retain_capacity);
            _ = p.txs_run.fetchAdd(1, .monotonic);
        }
        // The state root reads the branch records along every changed key next.
        var n: u64 = 0;
        var it = st.accounts.iterator();
        while (it.next()) |kv| {
            if (p.stop.load(.acquire)) break;
            const ak = P.keccak(&kv.key_ptr.*);
            p.db.touchRecordPath(rt, null, &ak, 8);
            n += 1;
            var sit = kv.value_ptr.storage.keyIterator();
            while (sit.next()) |k| {
                const sk = P.keccak(&P.u256ToBytes(k.*));
                p.db.touchRecordPath(rt, &ak, &sk, 6);
                n += 1;
            }
        }
        _ = p.records.fetchAdd(n, .monotonic);
    }
};
