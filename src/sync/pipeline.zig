//! Pipelined full sync: verified blocks from the downloader (or any block source) go into a
//! bounded queue; one executor thread takes them in order, executes each on the disk state
//! and commits it with its chain data (`Tree.commitBlock`, header + body + receipts + state
//! in ONE LMDB transaction, `.make_head`). The chain DB is the downloader's `Store` and the
//! serving side's `serve.Provider`.
//!
//!   downloader (main thread)                        decoder thread   executor thread
//!   headers/bodies, two-peer confirmation  ──put──▶ queue ──▶ decode ──▶ validateHeader →
//!   commit point = last block queued        ◀room──  (≤ queue_blocks,  execute →
//!                                                    ≤ queue_bytes)   Tree.commitBlock(.make_head)
//!                                                                     every finalize_every: setForkChoice
//!   session threads ──serve.Provider──▶ chaindb.Reader.begin (read-only LMDB snapshot)
//!
//! Bounded memory: the downloader creates header tasks only `lookahead` blocks above its
//! commit point (= the last block queued); `room()` is 0 while the queue is full, so the
//! commit point — and with it everything the downloader holds — stops `lookahead +
//! queue_blocks` blocks above the executed head. Executed blocks stay decoded in the tree
//! (it keeps the blocks above its root for reorgs/BLOCKHASH) until the next fork-choice
//! update finalizes `head − finalize_lag`; block memory is kept in per-`chunk_blocks` arenas
//! and an arena is freed once every block in it is below the tree's root.
//!
//! Threads: the store's write transaction is bound to the thread that began it, so between
//! `start` and `stop`/`finish` only the executor uses `tree` / `db` (the caller's thread must
//! not, e.g. no `tree.header` of a moving head, no `Db` calls); session threads read through
//! their own read-only snapshots. The decoder thread decodes queued blocks in order ahead of
//! the executor (RLP + every transaction's sender recovery: work the executor would otherwise
//! do between blocks) into the per-chunk arenas; it touches neither `tree` nor `db`. The
//! executor takes a block only once it is decoded; a decode error is reported by the
//! executor at that block (stage `decode`), in order, like any other failure.
//!
//! Resumable: everything executed is committed (state + chain data, same transaction); after
//! a crash or restart `Tree.open` restores the tree at the stored head and the downloader
//! starts at head + 1 (`Store.head()` = the executed head before the first `put`).
//!
//! Faults: a block that fails decoding, header rules or execution stops the pipeline
//! (`failure()`: number, hash, stage, error; the state is rolled back to its parent, the
//! store stays at the parent) and every later `put` fails with error.PipelineFailed. The
//! blocks it is given were confirmed by two peers, so a failure is a zest bug or a network
//! split, not something to retry around.

const std = @import("std");
const blk = @import("../chain/block.zig");
const spec_mod = @import("../chain/spec.zig");
const Tree = @import("../chain/tree.zig").Tree;
const chaindb = @import("../db/chaindb.zig");
const statedb = @import("../db/statedb.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const serve = @import("../p2p/serve.zig");
const eth = @import("../p2p/eth.zig");
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Hash = [32]u8;

pub const Options = struct {
    queue_blocks: usize = 1024,
    queue_bytes: usize = 128 << 20,
    /// Fork-choice update (head, safe = finalized = head − finalize_lag) every this many blocks:
    /// prunes the tree (memory) and the changesets. `chaindb.prune` scans the whole block
    /// index, so not every block.
    finalize_every: u64 = 2048,
    finalize_lag: u64 = 64,
    /// Blocks per arena of decoded block memory.
    chunk_blocks: u64 = 256,
    /// Test hook, called on the executor thread after each committed block.
    on_commit: ?*const fn (ctx: ?*anyopaque, number: u64) void = null,
    on_commit_ctx: ?*anyopaque = null,
    /// Shared tree (the `zest` node: the Engine API uses it too): taken around each block on
    /// the executor thread; `leave` must close the store's write transaction (it is bound to
    /// the thread). Without it the executor owns `tree` / `db` between `start` and `stop`.
    lock: ?Lock = null,
    /// A block whose execution needs a bytecode the store lacks (`State.missingCode`: a
    /// snap-synced store missing a body): instead of failing, the executor reports the hash
    /// (`want`, called without the lock) and executes the same block again once `have` says
    /// the code is there (polled every `code_poll_ms`; the `zest` node: its sync driver
    /// fetches it). Without it such a block is a failure like any other.
    code_hook: ?CodeHook = null,
    code_poll_ms: u64 = 250,
};

pub const CodeHook = struct {
    ctx: *anyopaque,
    want: *const fn (ctx: *anyopaque, hash: [32]u8) void,
    have: *const fn (ctx: *anyopaque, hash: [32]u8) bool,
};

pub const Lock = struct {
    ctx: *anyopaque,
    enter: *const fn (ctx: *anyopaque) void,
    leave: *const fn (ctx: *anyopaque) void,
};

pub const Stage = enum { decode, header, execute, commit, forkchoice };

pub const Failure = struct { number: u64, hash: Hash, stage: Stage, err: anyerror };

pub const Stats = struct {
    blocks: u64 = 0,
    /// Blocks that waited for a bytecode missing from the store (`Options.code_hook`).
    code_waits: u64 = 0,
    txs: u64 = 0,
    gas: u64 = 0,
    /// Decoder thread (overlaps the executor).
    decode_ns: u64 = 0,
    /// Executor: header rules + ancestry.
    header_ns: u64 = 0,
    exec_ns: u64 = 0,
    commit_ns: u64 = 0,
    fc_ns: u64 = 0,
    /// Executor waiting for blocks (queue empty or the next block not decoded yet).
    idle_ns: u64 = 0,
    fc_updates: u64 = 0,
    queue_max: usize = 0,
    /// Times `room()` answered 0 (the downloader held back).
    full: u64 = 0,
    chunks_freed: u64 = 0,
    /// `rewind`s (reorgs below the executed head while following).
    rewinds: u64 = 0,
};

const Item = struct {
    number: u64,
    hash: Hash,
    raw: []u8,
    /// Set by the decoder thread (the block lives in a chunk arena), or `err`.
    block: ?*const blk.Block = null,
    err: ?anyerror = null,

    fn ready(it: *const Item) bool {
        return it.block != null or it.err != null;
    }
};
const Chunk = struct { first: u64, last: u64, arena: *std.heap.ArenaAllocator };

pub const Pipeline = struct {
    gpa: Allocator,
    io: Io,
    spec: *const spec_mod.ChainSpec,
    tree: *Tree,
    db: *statedb.Db,
    opts: Options,
    mu: Io.Mutex = .init,
    cond: Io.Condition = .init,
    queue: std.ArrayList(Item) = .empty,
    qhead: usize = 0,
    qbytes: usize = 0,
    /// Next number `put` accepts and the hash of the last block put (or the executed head).
    put_next: u64,
    put_hash: Hash,
    /// Executed head (what we serve and announce).
    exec: serve.Head,
    failed: ?Failure = null,
    closing: bool = false,
    stopping: bool = false,
    thread: ?std.Thread = null,
    decoder: ?std.Thread = null,
    /// Next block number the decoder takes.
    dec_next: u64,
    stats: Stats = .{},
    /// Decoded block memory: arenas are created by the decoder (`chunkFor`) and freed by the
    /// executor (`finalize`); the list is guarded by `chunk_mu`.
    chunk_mu: Io.Mutex = .init,
    chunks: std.ArrayList(Chunk) = .empty,
    // Executor-thread only:
    scratch: std.heap.ArenaAllocator,
    since_fc: u64 = 0,
    stage: Stage = .decode,
    /// Executor thread: the bytecode the last failed block lacked (`State.missingCode`).
    missing_code: ?[32]u8 = null,

    /// `tree` is open on the disk store (`Tree.init` after `commitBase`, or `Tree.open`), its
    /// state at the head. Heap-allocated (threads keep a pointer).
    pub fn init(gpa: Allocator, io: Io, spec: *const spec_mod.ChainSpec, tree: *Tree, opts: Options) !*Pipeline {
        const db = tree.st.backend orelse return error.NeedsDiskStore;
        if (!std.mem.eql(u8, &tree.at, &tree.head)) return error.StateNotAtHead;
        const h = tree.header(tree.head).?;
        const r = try chaindb.Reader.begin(db);
        const base = (try r.base()) orelse {
            r.end();
            return error.NoChainData;
        };
        r.end();
        const p = try gpa.create(Pipeline);
        p.* = .{
            .gpa = gpa,
            .io = io,
            .spec = spec,
            .tree = tree,
            .db = db,
            .opts = opts,
            .put_next = h.number + 1,
            .put_hash = h.hash,
            .dec_next = h.number + 1,
            .exec = .{ .earliest = base.number, .number = h.number, .hash = h.hash, .time = h.timestamp },
            .scratch = .init(gpa),
        };
        return p;
    }

    /// Call on the thread that used the store last: `Db` keeps one write transaction open,
    /// bound to the thread that began it (LMDB's writer lock), so it is closed here and from
    /// now on only the executor thread touches `db` / `tree`.
    pub fn start(self: *Pipeline) !void {
        // A dirty transaction here holds no block (the tree is at its committed head), only
        // e.g. a re-apply from `commitRoot`: discard it like `Tree.setForkChoice` does.
        if (self.db.txn != null) {
            if (self.db.dirty) try self.tree.st.rollbackBlock() else self.db.abort();
        }
        self.decoder = try std.Thread.spawn(.{}, decodeLoop, .{self});
        self.thread = std.Thread.spawn(.{}, run, .{self}) catch |e| {
            self.stop();
            return e;
        };
    }

    /// Stop now (queued blocks are dropped), join the executor. Idempotent.
    pub fn stop(self: *Pipeline) void {
        self.lock();
        self.stopping = true;
        self.cond.broadcast(self.io);
        self.unlock();
        if (self.thread) |t| t.join();
        self.thread = null;
        if (self.decoder) |t| t.join();
        self.decoder = null;
    }

    /// Following the head: the network replaced the blocks above `to` (a block of the tree,
    /// an ancestor of the head). Stop both threads (executor and decoder; queued blocks of
    /// the old branch dropped, decoded or not), move the state and the head back to `to`
    /// (`Tree.checkout`: changeset unwind; `setHead`: canonical index; the replaced blocks
    /// stay stored as side blocks until a finalization prunes them), reset the queue cursors
    /// (`put_next` and the decoder's `dec_next` = `to + 1`), restart. Call on the thread that
    /// drives the store. Decoded blocks of the old branch stay in their chunk arenas (the
    /// tree may still reference executed ones) until `finalize` frees the arena.
    pub fn rewind(self: *Pipeline, to: Hash) !void {
        self.stop(); // joins the executor and the decoder
        if (self.failure() != null) return error.PipelineFailed;
        const t = self.tree;
        const h = (t.header(to) orelse return error.UnknownBlock).*;
        if (self.db.txn != null) {
            if (self.db.dirty) try t.st.rollbackBlock() else self.db.abort();
        }
        try t.checkout(to);
        try t.setHead(to);
        self.lock();
        for (self.queue.items[self.qhead..]) |it| self.gpa.free(it.raw);
        self.queue.clearRetainingCapacity();
        self.qhead = 0;
        self.qbytes = 0;
        self.put_next = h.number + 1;
        self.put_hash = to;
        self.dec_next = h.number + 1; // else the decoder waits for a number past the new blocks
        self.exec = .{ .earliest = self.exec.earliest, .number = h.number, .hash = to, .time = h.timestamp };
        self.stopping = false;
        self.closing = false;
        self.stats.rewinds += 1;
        self.unlock();
        try self.start();
    }

    /// Execute everything queued, then stop. Returns the failure, if any.
    pub fn finish(self: *Pipeline) ?Failure {
        self.lock();
        self.closing = true;
        self.cond.broadcast(self.io);
        self.unlock();
        if (self.thread) |t| t.join();
        self.thread = null;
        // The executor is gone (drained, failed or stopped): release the decoder.
        self.lock();
        self.stopping = true;
        self.cond.broadcast(self.io);
        self.unlock();
        if (self.decoder) |t| t.join();
        self.decoder = null;
        return self.failure();
    }

    pub fn deinit(self: *Pipeline) void {
        self.stop();
        for (self.queue.items[self.qhead..]) |it| self.gpa.free(it.raw);
        self.queue.deinit(self.gpa);
        for (self.chunks.items) |c| {
            c.arena.deinit();
            self.gpa.destroy(c.arena);
        }
        self.chunks.deinit(self.gpa);
        self.scratch.deinit();
        self.gpa.destroy(self);
    }

    fn lock(self: *Pipeline) void {
        self.mu.lockUncancelable(self.io);
    }
    fn unlock(self: *Pipeline) void {
        self.mu.unlock(self.io);
    }

    pub fn failure(self: *Pipeline) ?Failure {
        self.lock();
        defer self.unlock();
        return self.failed;
    }

    pub fn head(self: *Pipeline) serve.Head {
        self.lock();
        defer self.unlock();
        return self.exec;
    }

    pub fn snapshot(self: *Pipeline) struct { stats: Stats, queued: usize, queued_bytes: usize, head: serve.Head } {
        self.lock();
        defer self.unlock();
        return .{ .stats = self.stats, .queued = self.queue.items.len - self.qhead, .queued_bytes = self.qbytes, .head = self.exec };
    }

    /// Shared tree, called with its lock held: when nothing is queued, restart `put` at the
    /// tree's head (after blocks were imported or the head moved outside the pipeline).
    /// Returns false (nothing changed) while blocks are queued.
    pub fn resync(self: *Pipeline) bool {
        const h = self.tree.header(self.tree.head).?;
        self.lock();
        defer self.unlock();
        if (self.queue.items.len != self.qhead or self.failed != null) return false;
        self.put_next = h.number + 1;
        self.put_hash = h.hash;
        // The decoder too (as `rewind`): left at the old head + 1 it waited forever for a block
        // the queue no longer starts with — a backfill after Engine API imports never ran.
        self.dec_next = h.number + 1;
        self.exec = .{ .earliest = self.exec.earliest, .number = h.number, .hash = h.hash, .time = h.timestamp };
        return true;
    }

    /// Queued blocks not yet taken by the executor.
    pub fn queued(self: *Pipeline) usize {
        self.lock();
        defer self.unlock();
        return self.queue.items.len - self.qhead;
    }

    /// Block until the executor has taken everything queued (or failed / stopped) or `ms`.
    pub fn waitDrained(self: *Pipeline, ms: i64) void {
        self.lock();
        defer self.unlock();
        if (self.queue.items.len > self.qhead and self.failed == null and !self.stopping) {
            const to: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
            self.cond.waitTimeout(self.io, &self.mu, to) catch {};
        }
    }

    // --- Store (downloader side) -------------------------------------------------------------

    pub fn store(self: *Pipeline) Store {
        return .{ .ptr = self, .vt = &.{ .put = sPut, .head = sHead, .get = sGet, .flush = sFlush, .room = sRoom } };
    }

    fn sPut(p: *anyopaque, number: u64, hash: Hash, block: []const u8) anyerror!void {
        const self: *Pipeline = @ptrCast(@alignCast(p));
        const copy = try self.gpa.dupe(u8, block);
        errdefer self.gpa.free(copy);
        self.lock();
        defer self.unlock();
        if (self.failed != null) return error.PipelineFailed;
        if (self.stopping or self.closing) return error.PipelineStopped;
        if (number != self.put_next) return error.OutOfOrder;
        try self.queue.append(self.gpa, .{ .number = number, .hash = hash, .raw = copy });
        self.qbytes += copy.len;
        self.put_next += 1;
        self.put_hash = hash;
        self.stats.queue_max = @max(self.stats.queue_max, self.queue.items.len - self.qhead);
        self.cond.broadcast(self.io);
    }

    fn sHead(p: *anyopaque) ?store_mod.Head {
        const self: *Pipeline = @ptrCast(@alignCast(p));
        self.lock();
        defer self.unlock();
        return .{ .number = self.put_next - 1, .hash = self.put_hash };
    }

    fn sRoom(p: *anyopaque) usize {
        const self: *Pipeline = @ptrCast(@alignCast(p));
        self.lock();
        defer self.unlock();
        if (self.failed != null) return 1; // let the next put report the failure
        const n = self.queue.items.len - self.qhead;
        if (n >= self.opts.queue_blocks or self.qbytes >= self.opts.queue_bytes) {
            self.stats.full += 1;
            return 0;
        }
        return self.opts.queue_blocks - n;
    }

    /// A canonical, executed block's RLP (from the chain DB).
    fn sGet(p: *anyopaque, gpa: Allocator, number: u64) anyerror!?[]u8 {
        const self: *Pipeline = @ptrCast(@alignCast(p));
        const r = try chaindb.Reader.begin(self.db);
        defer r.end();
        const hash = try r.canonicalHash(number) orelse return null;
        return try blockRlp(gpa, r, &hash);
    }

    fn sFlush(_: *anyopaque) anyerror!void {}

    // --- executor ----------------------------------------------------------------------------

    fn run(self: *Pipeline) void {
        while (true) {
            self.lock();
            const t0 = Io.Clock.awake.now(self.io);
            while (!self.stopping and (if (self.queue.items.len == self.qhead) !self.closing else !self.queue.items[self.qhead].ready())) {
                const to: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };
                self.cond.waitTimeout(self.io, &self.mu, to) catch {};
            }
            self.stats.idle_ns += nsSince(self.io, t0);
            if (self.stopping or self.queue.items.len == self.qhead) {
                // Leave no transaction bound to this thread (with `lock`, `leave` closed it).
                if (self.opts.lock == null) self.db.abort();
                self.cond.broadcast(self.io);
                self.unlock();
                return;
            }
            const it = self.queue.items[self.qhead];
            self.qhead += 1;
            self.qbytes -= it.raw.len;
            if (self.qhead == self.queue.items.len) {
                self.queue.clearRetainingCapacity();
                self.qhead = 0;
            } else if (self.qhead >= 1024 and self.qhead * 2 >= self.queue.items.len) {
                const rest = self.queue.items.len - self.qhead;
                std.mem.copyForwards(Item, self.queue.items[0..rest], self.queue.items[self.qhead..]);
                self.queue.shrinkRetainingCapacity(rest);
                self.qhead = 0;
            }
            self.cond.broadcast(self.io);
            self.unlock();
            defer self.gpa.free(it.raw);
            var res = self.execLocked(it);
            // A bytecode missing from the store: wait for it (the node fetches it), then again.
            while (self.opts.code_hook != null and (if (res) |_| false else |e| e == error.StateStore)) {
                const h = self.missing_code orelse break;
                const hk = self.opts.code_hook.?;
                hk.want(hk.ctx, h);
                self.lock();
                self.stats.code_waits += 1;
                self.unlock();
                while (!hk.have(hk.ctx, h)) {
                    if (self.isStopping()) return;
                    self.io.sleep(.fromMilliseconds(@intCast(self.opts.code_poll_ms)), .awake) catch {};
                }
                res = self.execLocked(it);
            }
            res catch |e| {
                self.lock();
                if (self.failed == null) self.failed = .{ .number = it.number, .hash = it.hash, .stage = self.stage, .err = e };
                self.cond.broadcast(self.io);
                self.unlock();
                return;
            };
        }
    }

    /// Decoder thread: decode the queued blocks in order, ahead of the executor.
    fn decodeLoop(self: *Pipeline) void {
        self.lock();
        defer self.unlock();
        while (true) {
            while (!self.stopping and self.failed == null and self.decodable() == null) {
                if (self.closing and self.queue.items.len == self.qhead) return;
                const to: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };
                self.cond.waitTimeout(self.io, &self.mu, to) catch {};
            }
            if (self.stopping or self.failed != null) return;
            // `it.raw` stays valid while unlocked: the executor frees it only after taking
            // the item, which waits until the item is decoded.
            const it = self.queue.items[self.decodable().?];
            self.unlock();
            const t0 = Io.Clock.awake.now(self.io);
            const res = self.decodeOne(it);
            const dt = nsSince(self.io, t0);
            self.lock();
            const slot = &self.queue.items[self.decodable().?]; // the queue may have moved: same number
            if (res) |b| slot.block = b else |e| slot.err = e;
            self.dec_next += 1;
            self.stats.decode_ns += dt;
            self.cond.broadcast(self.io);
            if (slot.err != null) return; // the executor reports it at this block
        }
    }

    /// Queue index of block `dec_next`, if it is queued (under `mu`).
    fn decodable(self: *Pipeline) ?usize {
        if (self.queue.items.len == self.qhead) return null;
        const first = self.queue.items[self.qhead].number;
        if (self.dec_next < first) return null;
        const i = self.qhead + (self.dec_next - first);
        return if (i < self.queue.items.len) i else null;
    }

    fn decodeOne(self: *Pipeline, it: Item) !*const blk.Block {
        // The whole decode allocates from the chunk's arena: hold `chunk_mu` so `finalize`
        // cannot free that arena underneath it (review 2026-11-12 #2: the Engine API may move
        // the tree's root past blocks the decoder is still working on).
        self.chunk_mu.lockUncancelable(self.io);
        defer self.chunk_mu.unlock(self.io);
        const ba = try self.chunkForLocked(it.number);
        const raw = try ba.dupe(u8, it.raw);
        const b = try ba.create(blk.Block);
        b.* = try blk.decodeBlock(ba, raw, self.spec.chain_id);
        if (!std.mem.eql(u8, &b.header.hash, &it.hash)) return error.HashMismatch;
        if (b.header.number != it.number) return error.WrongNumber;
        return b;
    }

    fn chunkForLocked(self: *Pipeline, n: u64) !Allocator {
        if (self.chunks.items.len > 0) {
            const c = &self.chunks.items[self.chunks.items.len - 1];
            // After a `rewind`, numbers repeat: never lower `last` (an arena is freed once its
            // `last` is below the tree's root, and it may hold higher blocks of the old branch).
            if (n >= c.first and n < c.first + self.opts.chunk_blocks) {
                c.last = @max(c.last, n);
                return c.arena.allocator();
            }
        }
        const a = try self.gpa.create(std.heap.ArenaAllocator);
        a.* = .init(self.gpa);
        errdefer self.gpa.destroy(a);
        try self.chunks.append(self.gpa, .{ .first = n, .last = n, .arena = a });
        return a.allocator();
    }

    /// `execOne` under the shared lock (if any); a failed block's writes are discarded (the
    /// state was rolled back already).
    fn execLocked(self: *Pipeline, it: Item) !void {
        if (self.opts.lock) |l| l.enter(l.ctx);
        defer if (self.opts.lock) |l| l.leave(l.ctx);
        const res = self.execOne(it);
        self.missing_code = null;
        if (res) |_| {} else |_| {
            self.db.abort();
            self.missing_code = self.tree.st.missingCode(); // read under the lock
        }
        return res;
    }

    fn isStopping(self: *Pipeline) bool {
        self.lock();
        defer self.unlock();
        return self.stopping;
    }

    fn execOne(self: *Pipeline, it: Item) !void {
        const t = self.tree;
        const st = t.st;
        _ = self.scratch.reset(.retain_capacity);
        const ar = self.scratch.allocator();
        self.stage = .decode;
        const t0 = Io.Clock.awake.now(self.io);
        if (it.err) |e| return e;
        const block = it.block.?;
        const raw_len = it.raw.len;
        self.stage = .header;
        if (t.get(block.header.hash) != null) {
            // Imported meanwhile through the shared tree (the Engine API): make it the head.
            // …unless the Engine API already moved the head past it: never move it backwards (review #2).
            const head_n = if (t.header(t.head)) |hh| hh.number else 0;
            if (!std.mem.eql(u8, &t.head, &block.header.hash) and block.header.number > head_n) try t.setHead(block.header.hash);
            self.lock();
            self.exec = .{ .earliest = self.exec.earliest, .number = block.header.number, .hash = block.header.hash, .time = block.header.timestamp };
            self.unlock();
            return;
        }
        const parent = (t.header(block.header.parent_hash) orelse return error.UnknownParent).*;
        // Shared tree: the state may have been moved (e.g. a side payload); bring it back.
        if (!std.mem.eql(u8, &parent.hash, &t.at)) {
            if (self.opts.lock == null) return error.NotOnHead;
            try t.checkout(parent.hash);
        }
        const cfg = self.spec.configAt(block.header.timestamp) orelse return error.UnsupportedFork;
        try blk.validateHeader(&cfg, &block.header, &parent);
        const anc = try t.ancestry(ar, parent.hash);
        const t1 = Io.Clock.awake.now(self.io);
        self.stage = .execute;
        blk.execute(self.gpa, ar, &cfg, st, block, anc.hashes, anc.base, raw_len) catch |e| {
            st.rollbackBlock() catch {};
            return e;
        };
        const t2 = Io.Clock.awake.now(self.io);
        self.stage = .commit;
        try t.commitBlock(block, raw_len, st.last_receipts, .{ .make_head = true });
        const t3 = Io.Clock.awake.now(self.io);
        self.since_fc += 1;
        var fc_ns: u64 = 0;
        if (self.since_fc >= self.opts.finalize_every and block.header.number > self.opts.finalize_lag) {
            self.stage = .forkchoice;
            self.since_fc = 0;
            try self.finalize(block.header.number - self.opts.finalize_lag);
            fc_ns = nsSince(self.io, t3);
        }
        self.lock();
        self.exec = .{ .earliest = self.exec.earliest, .number = block.header.number, .hash = block.header.hash, .time = block.header.timestamp };
        self.stats.blocks += 1;
        self.stats.txs += block.txs.len;
        self.stats.gas += block.header.gas_used;
        self.stats.header_ns += @intCast(t0.durationTo(t1).nanoseconds);
        self.stats.exec_ns += @intCast(t1.durationTo(t2).nanoseconds);
        self.stats.commit_ns += @intCast(t2.durationTo(t3).nanoseconds);
        self.stats.fc_ns += fc_ns;
        self.unlock();
        if (self.opts.on_commit) |f| f(self.opts.on_commit_ctx, block.header.number);
    }

    /// Fork choice (head, fin, fin): the tree drops everything below `fin`, `chaindb.prune`
    /// the changesets ≤ fin. Then free the arenas whose blocks are all below the root.
    fn finalize(self: *Pipeline, fin_n: u64) !void {
        const t = self.tree;
        var h = t.header(t.head).?;
        while (h.number > fin_n) h = t.header(h.parent_hash) orelse return; // root reached
        const fin = h.hash;
        try t.setForkChoice(t.head, fin, fin);
        const root_n = t.header(t.base).?.number;
        self.chunk_mu.lockUncancelable(self.io);
        defer self.chunk_mu.unlock(self.io);
        // Queued blocks not executed yet still point into their chunk: keep those chunks even
        // when the root moved past them (lock order: chunk_mu, then mu).
        self.lock();
        const keep_from = if (self.qhead < self.queue.items.len) @min(root_n, self.queue.items[self.qhead].number) else root_n;
        self.unlock();
        var keep: usize = 0;
        for (self.chunks.items) |c| {
            if (c.last < keep_from) {
                c.arena.deinit();
                self.gpa.destroy(c.arena);
                self.stats.chunks_freed += 1;
            } else {
                self.chunks.items[keep] = c;
                keep += 1;
            }
        }
        self.chunks.shrinkRetainingCapacity(keep);
        self.lock();
        self.stats.fc_updates += 1;
        self.unlock();
    }

    // --- serving (session threads) -----------------------------------------------------------

    pub fn provider(self: *Pipeline) serve.Provider {
        return .{ .ptr = self, .vt = &.{ .head = pHead, .begin = pBegin } };
    }

    fn pHead(p: *anyopaque) ?serve.Head {
        const self: *Pipeline = @ptrCast(@alignCast(p));
        return self.head();
    }

    fn pBegin(p: *anyopaque) anyerror!serve.View {
        const self: *Pipeline = @ptrCast(@alignCast(p));
        return ChainView.begin(self.gpa, self.db);
    }
};

fn nsSince(io: Io, t0: Io.Timestamp) u64 {
    return @intCast(t0.durationTo(Io.Clock.awake.now(io)).nanoseconds);
}

const empty_body_w = [_]u8{ 0xc3, 0xc0, 0xc0, 0xc0 };
const empty_body = [_]u8{ 0xc2, 0xc0, 0xc0 };

/// The block RLP of a stored block (base: with the empty body its header commits to).
pub fn blockRlp(gpa: Allocator, r: chaindb.Reader, hash: *const Hash) !?[]u8 {
    const hraw = try r.headerRaw(hash) orelse return null;
    const braw = (try r.bodyRaw(hash)) orelse (try baseBody(hraw)) orelse return error.BodyMissing;
    const body = try rlp.decode(braw);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try out.appendSlice(gpa, hraw);
    try out.appendSlice(gpa, body.payload);
    rlp.endList(&out, m);
    return try out.toOwnedSlice(gpa);
}

/// The base block has no stored body: if its header commits to an empty one, that.
fn baseBody(hraw: []const u8) !?[]const u8 {
    const h = try eth.parseHeader(try rlp.decode(hraw));
    if (!std.mem.eql(u8, &h.transactions_root, &trie.empty_root) or !std.mem.eql(u8, &h.ommers_hash, &blk.empty_ommers_hash)) return null;
    if (h.withdrawals_root) |w| {
        if (!std.mem.eql(u8, &w, &trie.empty_root)) return null;
        return &empty_body_w;
    }
    return &empty_body;
}

/// `serve.View` over a read-only chain DB snapshot (`chaindb.Reader.begin`: any thread).
pub const ChainView = struct {
    gpa: Allocator,
    r: chaindb.Reader,
    /// Re-encoded receipt entries (format-v4 values are stored compact), freed at `end`.
    arena: std.heap.ArenaAllocator,

    pub fn begin(gpa: Allocator, db: *statedb.Db) !serve.View {
        const v = try gpa.create(ChainView);
        errdefer gpa.destroy(v);
        v.* = .{ .gpa = gpa, .r = try chaindb.Reader.begin(db), .arena = .init(gpa) };
        return .{ .ptr = v, .vt = &.{ .canonicalHash = vCanon, .header = vHeader, .body = vBody, .receipts = vRcpt, .end = vEnd } };
    }

    fn of(p: *anyopaque) *ChainView {
        return @ptrCast(@alignCast(p));
    }
    fn vCanon(p: *anyopaque, n: u64) anyerror!?Hash {
        return of(p).r.canonicalHash(n);
    }
    fn vHeader(p: *anyopaque, h: *const Hash) anyerror!?[]const u8 {
        return of(p).r.headerRaw(h);
    }
    fn vBody(p: *anyopaque, h: *const Hash) anyerror!?[]const u8 {
        const v = of(p);
        if (try v.r.bodyRaw(h)) |b| return b;
        const hraw = try v.r.headerRaw(h) orelse return null;
        return baseBody(hraw);
    }
    fn vRcpt(p: *anyopaque, h: *const Hash) anyerror!?[]const u8 {
        const v = of(p);
        // serve.View wants the eth/68 Receipts entry (consensus encodings); a format-v4
        // value is stored compact (no blooms), so rebuild it (blooms recomputed).
        if (try v.r.t.get(v.r.d.rcpt, h)) |x| {
            const ar = v.arena.allocator();
            return try chaindb.encodeReceipts(ar, try chaindb.decodeStoredReceipts(ar, x));
        }
        const hraw = try v.r.headerRaw(h) orelse return null;
        // The base: no receipts stored; its header must commit to none.
        const full = try blk.decodeHeader(try rlp.decode(hraw));
        return if (std.mem.eql(u8, &full.receipts_root, &trie.empty_root)) "\xc0" else null;
    }
    fn vEnd(p: *anyopaque) void {
        const v = of(p);
        v.r.end();
        v.arena.deinit();
        v.gpa.destroy(v);
    }
};

// ---------------------------------------------------------------------------
// Tests: a real chain (withdrawal-only blocks sealed on an independent in-memory state)
// served by scripted peers over loopback RLPx, downloaded, executed and committed on disk.

const testing = std.testing;
const P = @import("../primitives.zig");
const State = @import("../evm/state.zig").State;
const p2p = @import("../p2p/p2p.zig");
const peers = p2p.peers;
const testpeer = p2p.testpeer;
const download = @import("download.zig");

const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
const test_spec: spec_mod.ChainSpec = .{ .chain_id = 1, .forks = &osaka_only };

fn addRequestContracts(st: *State) !void {
    for ([_]P.Address{ blk.withdrawal_request_address, blk.consolidation_request_address }) |addr| {
        const a = try st.getOrCreate(addr);
        a.code = &.{0x00};
        a.code_hash = P.keccak(a.code);
    }
    st.endTx();
}

const TestChain = struct {
    arena: std.heap.ArenaAllocator,
    headers: []blk.Header,
    /// Block RLPs, block 0 = genesis with its empty body.
    rlps: [][]const u8,

    fn init(n: usize) !TestChain {
        return initFork(n, n + 1, 0);
    }

    /// The same blocks below `fork_at`; from it on the withdrawals carry `salt` more gwei
    /// (another branch: other states, other hashes).
    fn initFork(n: usize, fork_at: usize, salt: u64) !TestChain {
        const gpa = testing.allocator;
        var c: TestChain = .{ .arena = .init(gpa), .headers = undefined, .rlps = undefined };
        errdefer c.arena.deinit();
        const ar = c.arena.allocator();
        var ref = State.init(gpa);
        defer ref.deinit();
        try addRequestContracts(&ref);
        try ref.enableTracking();
        var g = std.mem.zeroes(blk.Header);
        g.ommers_hash = blk.empty_ommers_hash;
        g.state_root = try ref.stateRoot(gpa);
        g.transactions_root = trie.empty_root;
        g.receipts_root = trie.empty_root;
        g.withdrawals_root = trie.empty_root;
        g.gas_limit = 30_000_000;
        g.base_fee = 7;
        g.extra_data = "";
        std.crypto.hash.sha2.Sha256.hash("", &g.requests_hash, .{});
        g.hash = P.keccak(try blk.encodeHeader(ar, &g));
        c.headers = try ar.alloc(blk.Header, n + 1);
        c.rlps = try ar.alloc([]const u8, n + 1);
        c.headers[0] = g;
        var hashes: std.ArrayList(Hash) = .empty;
        try hashes.append(ar, g.hash);
        for (0..n + 1) |i| {
            var b: blk.Block = .{ .header = c.headers[if (i == 0) 0 else i - 1], .txs = &.{}, .withdrawals = &.{}, .withdrawals_raw = &.{} };
            if (i > 0) {
                const parent = c.headers[i - 1];
                const to: P.Address = @splat(@as(u8, @truncate(i % 7)) + 1);
                const gwei: u64 = 1000 + i + (if (i >= fork_at) salt else 0);
                var w_raw: std.ArrayList(u8) = .empty;
                const m = try rlp.beginList(&w_raw, ar);
                try rlp.appendUint(&w_raw, ar, @as(u64, i));
                try rlp.appendUint(&w_raw, ar, @as(u64, 0));
                try rlp.appendBytes(&w_raw, ar, &to);
                try rlp.appendUint(&w_raw, ar, gwei);
                rlp.endList(&w_raw, m);
                const ws = try ar.dupe(blk.Withdrawal, &.{.{ .index = i, .validator_index = 0, .address = to, .amount_gwei = gwei }});
                const ws_raw = try ar.dupe([]const u8, &.{w_raw.items});
                var h = parent;
                h.parent_hash = parent.hash;
                h.number = parent.number + 1;
                h.timestamp = parent.timestamp + 12;
                h.base_fee = blk.baseFee(&parent);
                h.excess_blob_gas = blk.excessBlobGas(&test_spec.configAt(h.timestamp).?, &parent);
                h.withdrawals_root = try trie.orderedRoot(ar, ws_raw);
                h.parent_beacon_block_root = @splat(@truncate(i));
                b = .{ .header = h, .txs = &.{}, .withdrawals = ws, .withdrawals_raw = ws_raw };
                const cfg = test_spec.configAt(h.timestamp).?;
                const lo = hashes.items.len -| 256;
                var scratch = try ref.clone();
                defer scratch.deinit();
                try testing.expectError(error.InvalidStateRoot, blk.execute(gpa, ar, &cfg, &scratch, &b, hashes.items[lo..], lo, 1000));
                b.header.state_root = try scratch.stateRoot(gpa);
                b.header.hash = P.keccak(try blk.encodeHeader(ar, &b.header));
                try blk.execute(gpa, ar, &cfg, &ref, &b, hashes.items[lo..], lo, 1000);
                try ref.finalizeBlock();
                c.headers[i] = b.header;
                try hashes.append(ar, b.header.hash);
            }
            const hdr = try blk.encodeHeader(ar, &b.header);
            const body = try chaindb.encodeBody(ar, &b);
            var out: std.ArrayList(u8) = .empty;
            const m = try rlp.beginList(&out, ar);
            try out.appendSlice(ar, hdr);
            try out.appendSlice(ar, (try rlp.decode(body)).payload);
            rlp.endList(&out, m);
            c.rlps[i] = out.items;
        }
        return c;
    }

    fn deinit(c: *TestChain) void {
        c.arena.deinit();
    }
};

/// A node on a disk store: fresh (genesis as base) or reopened (`Tree.open`).
const Node = struct {
    path: [:0]const u8,
    db: statedb.Db = undefined,
    st: State = undefined,
    tree: Tree = undefined,
    pl: *Pipeline = undefined,
    is_open: bool = false,

    fn open(n: *Node, c: *const TestChain, opts: Options) !void {
        const gpa = testing.allocator;
        n.db = try statedb.Db.open(gpa, n.path, .{ .record_min = 2, .ref_min = 2, .threads = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
        n.st = State.init(gpa);
        n.st.attach(&n.db);
        try n.st.enableTracking();
        if (try n.db.getHead() == null) {
            try addRequestContracts(&n.st);
            try testing.expectEqualSlices(u8, &c.headers[0].state_root, &(try n.st.commitRoot()));
            try Tree.commitBase(&n.st, &c.headers[0]);
            n.tree = try Tree.init(gpa, &test_spec, &n.st, c.headers[0], 0);
        } else n.tree = try Tree.open(gpa, &test_spec, &n.st, .{});
        n.pl = try Pipeline.init(gpa, testing.io, &test_spec, &n.tree, opts);
        n.is_open = true;
    }

    /// For `defer`: a failing test still stops the executor and closes the store.
    fn closeIfOpen(n: *Node) void {
        if (n.is_open) n.close();
    }

    fn close(n: *Node) void {
        n.is_open = false;
        n.pl.deinit();
        n.tree.deinit();
        n.st.deinit();
        n.db.close();
    }
};

fn mgrCfg(chain: *const testpeer.Chain, prov: ?serve.Provider) peers.Config {
    return .{
        .net = chain.network(),
        .sk = @splat(0x71),
        .allow_private = true,
        .dial_interval_ms = 0,
        .dial_timeout_ms = 2000,
        .redial_min_ms = 200,
        .request_timeout_ms = 2000,
        .ping_interval_ms = 1000,
        .provider = prov,
        .range_update_ms = 0,
        .range_update_blocks = 32,
    };
}

fn nowMs() i64 {
    return @intCast(@divFloor(Io.Clock.awake.now(testing.io).nanoseconds, std.time.ns_per_ms));
}

/// Download `..last` from `servers` into `n` (stop early once the executed head reaches
/// `stop_at`, dropping whatever is queued — an abrupt stop). Returns the executed head.
fn syncTo(n: *Node, pchain: *const testpeer.Chain, servers: []const *testpeer.Server, last: u64, stop_at: ?u64) !u64 {
    const gpa = testing.allocator;
    try n.pl.start();
    const m = try peers.Manager.init(gpa, testing.io, mgrCfg(pchain, n.pl.provider()));
    defer m.deinit();
    for (servers) |s| _ = m.addCandidate(s.node(), 1);
    var dl = download.Downloader.init(gpa, testing.io, m, n.pl.store(), .{ .genesis_hash = pchain.genesis(), .last = last, .lookahead = 64, .header_batch = 32, .body_batch = 16 });
    defer dl.deinit();
    const deadline = nowMs() + 30_000;
    while (nowMs() < deadline) {
        if (n.pl.failure() != null) return error.PipelineFailed;
        if (stop_at) |s| if (n.pl.head().number >= s) {
            n.pl.stop();
            m.stop();
            return n.pl.head().number;
        };
        if (dl.done()) break;
        _ = dl.step(20) catch |e| {
            if (n.pl.failure() != null) return error.PipelineFailed;
            return e;
        };
    }
    try testing.expect(dl.done());
    if (n.pl.finish() != null) return error.PipelineFailed;
    m.stop();
    return n.pl.head().number;
}

fn expectAt(n: *Node, c: *const TestChain, num: u64) !void {
    try testing.expectEqualSlices(u8, &c.headers[num].hash, &n.tree.head);
    try testing.expectEqualSlices(u8, &c.headers[num].hash, &n.tree.at);
    try testing.expectEqualSlices(u8, &c.headers[num].state_root, &(try n.st.commitRoot()));
    try testing.expectEqualSlices(u8, &c.headers[num].state_root, &(try n.st.stateRoot(testing.allocator)));
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const v = try chaindb.verify(&n.db, arena.allocator(), .{});
    try testing.expectEqual(num, v.state_head.number);
    // Every canonical block is stored byte for byte as served.
    const r = try chaindb.Reader.begin(&n.db);
    defer r.end();
    for (0..num + 1) |i| {
        const got = (try blockRlp(testing.allocator, r, &c.headers[i].hash)).?;
        defer testing.allocator.free(got);
        try testing.expectEqualSlices(u8, c.rlps[i], got);
        try testing.expectEqualSlices(u8, &c.headers[i].hash, &(try r.canonicalHash(i)).?);
    }
}

test "pipeline: download → execute → commit on disk; abrupt stop; reopen resumes at the head" {
    const gpa = testing.allocator;
    var c = try TestChain.init(300);
    defer c.deinit();
    var pchain = try testpeer.Chain.fromBlocks(gpa, c.rlps);
    defer pchain.deinit();
    var servers: [2]*testpeer.Server = undefined;
    for (&servers, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, testing.io, &pchain, .{}, @intCast(0x90 + i));
    defer for (servers) |s| s.stop();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    var n: Node = .{ .path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) };
    // Small chunks + frequent finalization: arenas are freed and the tree pruned on the way.
    const opts: Options = .{ .queue_blocks = 8, .finalize_every = 16, .finalize_lag = 8, .chunk_blocks = 8 };
    defer n.closeIfOpen();

    // 1. From genesis, stopped abruptly once ≥ 120 blocks are executed (queue dropped).
    try n.open(&c, opts);
    try testing.expectEqual(@as(u64, 0), n.pl.store().head().?.number);
    const h1 = try syncTo(&n, &pchain, &servers, 300, 120);
    try testing.expect(h1 >= 120 and h1 < 300);
    try testing.expect(n.pl.stats.fc_updates >= 5);
    try testing.expect(n.pl.stats.chunks_freed >= 10);
    try testing.expect(n.pl.stats.queue_max <= opts.queue_blocks);
    try testing.expect(n.pl.stats.full > 0); // backpressure held the downloader
    n.close();

    // 2. Reopen: the tree is restored at the stored head, the downloader starts above it.
    try n.open(&c, opts);
    try testing.expectEqual(h1, n.tree.header(n.tree.head).?.number);
    try testing.expectEqual(h1, n.pl.store().head().?.number);
    try expectAt(&n, &c, h1);
    const h2 = try syncTo(&n, &pchain, &servers, 300, null);
    try testing.expectEqual(@as(u64, 300), h2);
    try expectAt(&n, &c, 300);
    n.close();

    // 3. Reopen at the end: nothing to do, same head.
    try n.open(&c, opts);
    try expectAt(&n, &c, 300);
    n.close();
}

test "pipeline: a block that fails execution stops the pipeline at its parent" {
    const gpa = testing.allocator;
    var c = try TestChain.init(40);
    defer c.deinit();
    // Block 25 with a wrong state root (re-hashed; peers serve 0..25 only).
    const ar = c.arena.allocator();
    var bad = c.headers[25];
    bad.state_root[0] ^= 1;
    var rl: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&rl, ar);
    try rl.appendSlice(ar, try blk.encodeHeader(ar, &bad));
    var it = try (try rlp.decode(c.rlps[25])).list();
    _ = try it.next();
    while (try it.next()) |x| try rl.appendSlice(ar, x.raw);
    rlp.endList(&rl, m);
    c.rlps[25] = rl.items;
    var pchain = try testpeer.Chain.fromBlocks(gpa, c.rlps[0..26]);
    defer pchain.deinit();
    var servers: [2]*testpeer.Server = undefined;
    for (&servers, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, testing.io, &pchain, .{}, @intCast(0xa0 + i));
    defer for (servers) |s| s.stop();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    var n: Node = .{ .path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) };
    try n.open(&c, .{});
    defer n.close();
    try testing.expectError(error.PipelineFailed, syncTo(&n, &pchain, &servers, 25, null));
    const f = n.pl.failure().?;
    try testing.expectEqual(@as(u64, 25), f.number);
    try testing.expectEqual(Stage.execute, f.stage);
    try testing.expectEqual(error.InvalidStateRoot, f.err);
    try testing.expectError(error.PipelineFailed, n.pl.store().put(26, @splat(0), "\xc0"));
    try expectAt(&n, &c, 24);
}

test "pipeline: decode failures (decoder thread) stop the pipeline at the parent, in order" {
    var c = try TestChain.init(30);
    defer c.deinit();
    for ([_]bool{ false, true }) |garbage| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var pbuf: [128]u8 = undefined;
        var n: Node = .{ .path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) };
        try n.open(&c, .{});
        defer n.closeIfOpen();
        try n.pl.start();
        const s = n.pl.store();
        for (1..20) |i| try s.put(i, c.headers[i].hash, c.rlps[i]);
        // Block 20: announced under a wrong hash, or bytes that are no block; blocks behind it
        // are queued (the decoder must not run past the failure, the executor must stop at 19).
        var h20 = c.headers[20].hash;
        if (!garbage) h20[0] ^= 1;
        try s.put(20, h20, if (garbage) "\xc2\xc0\xc0" else c.rlps[20]);
        for (21..26) |i| s.put(i, c.headers[i].hash, c.rlps[i]) catch |e| {
            try testing.expectEqual(error.PipelineFailed, e); // the failure may already be known
            break;
        };
        const f = n.pl.finish().?;
        try testing.expectEqual(@as(u64, 20), f.number);
        try testing.expectEqualSlices(u8, &h20, &f.hash);
        try testing.expectEqual(Stage.decode, f.stage);
        if (!garbage) try testing.expectEqual(error.HashMismatch, f.err);
        try testing.expectError(error.PipelineFailed, s.put(26, c.headers[26].hash, c.rlps[26]));
        try expectAt(&n, &c, 19);
        n.close();
    }
}

/// `on_commit` hook that holds the executor after block `at` (once) until the pipeline stops.
const Hold = struct {
    pl: ?*Pipeline = null,
    at: u64,
    held: std.atomic.Value(bool) = .init(false),

    fn hook(ctx: ?*anyopaque, number: u64) void {
        const h: *Hold = @ptrCast(@alignCast(ctx.?));
        if (number != h.at or h.held.load(.acquire)) return;
        h.held.store(true, .release);
        const p = h.pl.?;
        while (true) {
            p.lock();
            const s = p.stopping;
            p.unlock();
            if (s) return;
            testing.io.sleep(.fromMilliseconds(2), .awake) catch {};
        }
    }
};

test "pipeline: rewind while the decoder holds decoded blocks of the old branch" {
    var a = try TestChain.init(40);
    defer a.deinit();
    var b = try TestChain.initFork(40, 19, 7); // another block 19 and branch
    defer b.deinit();
    try testing.expectEqualSlices(u8, &a.headers[18].hash, &b.headers[18].hash);
    try testing.expect(!std.mem.eql(u8, &a.headers[19].hash, &b.headers[19].hash));
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    var n: Node = .{ .path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) };
    var hold: Hold = .{ .at = 20 };
    // Small arenas: the old branch's decoded blocks span several chunks.
    try n.open(&a, .{ .on_commit = Hold.hook, .on_commit_ctx = &hold, .chunk_blocks = 4, .finalize_every = 8, .finalize_lag = 4 });
    defer n.closeIfOpen();
    hold.pl = n.pl;
    try n.pl.start();
    const s = n.pl.store();
    for (1..31) |i| try s.put(i, a.headers[i].hash, a.rlps[i]);
    // The executor sits after block 20; the decoder runs ahead through 21..30 (old branch).
    const deadline = nowMs() + 20_000;
    while (true) {
        n.pl.lock();
        const dn = n.pl.dec_next;
        n.pl.unlock();
        if (hold.held.load(.acquire) and dn == 31) break;
        if (nowMs() > deadline) return error.Timeout;
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(@as(u64, 20), n.pl.head().number);
    {
        n.pl.lock();
        defer n.pl.unlock();
        const q = n.pl.queue.items[n.pl.qhead..];
        try testing.expectEqual(@as(usize, 10), q.len);
        for (q, 21..) |it, i| {
            try testing.expectEqual(@as(u64, i), it.number);
            try testing.expect(it.block != null); // decoded, waiting for the executor
        }
    }
    // The network switched to branch b at 19: undo 19..20 (executed), drop 21..30 (decoded).
    try n.pl.rewind(a.headers[18].hash);
    try testing.expectEqual(@as(u64, 18), n.pl.head().number);
    try testing.expectEqual(@as(u64, 18), s.head().?.number);
    try testing.expectEqualSlices(u8, &a.headers[18].hash, &s.head().?.hash);
    for (19..41) |i| try s.put(i, b.headers[i].hash, b.rlps[i]);
    while (n.pl.head().number < 40) {
        if (n.pl.failure() != null) return error.PipelineFailed;
        if (nowMs() > deadline) {
            n.pl.stop();
            return error.Timeout; // e.g. the decoder still waiting for a number of the old branch
        }
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    if (n.pl.finish() != null) return error.PipelineFailed;
    try testing.expectEqual(@as(u64, 1), n.pl.stats.rewinds);
    try testing.expect(n.pl.stats.fc_updates >= 2 and n.pl.stats.chunks_freed >= 2);
    try expectAt(&n, &b, 40);
    // The old branch's executed blocks are side blocks (pruned once finalized past them).
    const r = try chaindb.Reader.begin(&n.db);
    defer r.end();
    try testing.expect(try r.hasBlock(&a.headers[20].hash) or n.tree.pruned > 0);
    try testing.expectEqualSlices(u8, &b.headers[20].hash, &(try r.canonicalHash(20)).?);
}

test "serving: Status announces the executed head; headers/bodies/receipts from the chain DB; BlockRangeUpdate" {
    const gpa = testing.allocator;
    var c = try TestChain.init(200);
    defer c.deinit();
    var pchain = try testpeer.Chain.fromBlocks(gpa, c.rlps);
    defer pchain.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    var n: Node = .{ .path = try std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) };
    try n.open(&c, .{ .queue_blocks = 16 });
    defer n.close();
    // Sync 0..200 from two honest peers; they see range updates as our head moves.
    var servers: [2]*testpeer.Server = undefined;
    for (&servers, 0..) |*s, i| s.* = try testpeer.Server.start(gpa, testing.io, &pchain, .{}, @intCast(0xb0 + i));
    defer for (servers) |s| s.stop();
    try testing.expectEqual(@as(u64, 200), try syncTo(&n, &pchain, &servers, 200, null));
    var updates: u32 = 0;
    for (servers) |s| {
        const st = s.stats();
        updates += st.range_updates;
        try testing.expectEqual(@as(u64, 0), st.client_status.?.latest); // we started at genesis
        if (st.range_updates > 0) try testing.expect(st.last_range[1] >= 32 and st.last_range[1] <= 200 and st.last_range[0] == 0);
    }
    try testing.expect(updates > 0);

    // A requesting peer: scripted GetBlockHeaders / Bodies / Receipts after Status.
    const e = p2p.eth;
    const q = struct {
        fn h(id: u64, req: e.HeadersRequest) !testpeer.ScriptMsg {
            return .{ .code = e.Code.get_block_headers, .payload = try e.encodeGetBlockHeaders(testing.allocator, id, req) };
        }
        fn b(code: u64, id: u64, hs: []const [32]u8) !testpeer.ScriptMsg {
            return .{ .code = code, .payload = try e.encodeGetBlockBodies(testing.allocator, id, hs) };
        }
    };
    const script = [_]testpeer.ScriptMsg{
        try q.h(1, .{ .origin = .{ .number = 0 }, .limit = 5 }),
        try q.h(2, .{ .origin = .{ .hash = c.headers[200].hash }, .limit = 3, .skip = 9, .reverse = true }),
        try q.h(3, .{ .origin = .{ .number = 199 }, .limit = 10 }),
        try q.h(4, .{ .origin = .{ .hash = @splat(0x33) }, .limit = 10 }),
        try q.h(5, .{ .origin = .{ .number = 0 }, .limit = 5000 }),
        try q.b(e.Code.get_block_bodies, 6, &.{ c.headers[0].hash, c.headers[7].hash, c.headers[150].hash }),
        try q.b(e.Code.get_block_bodies, 7, &.{ c.headers[3].hash, @splat(0x44), c.headers[4].hash }),
        try q.b(e.Code.get_receipts, 8, &.{ c.headers[0].hash, c.headers[9].hash }),
    };
    defer for (script) |s| gpa.free(s.payload);
    const asker = try testpeer.Server.start(gpa, testing.io, &pchain, .{ .script = &script }, 0xbe);
    defer asker.stop();
    const m = try peers.Manager.init(gpa, testing.io, mgrCfg(&pchain, n.pl.provider()));
    defer m.deinit();
    _ = m.addCandidate(asker.node(), 1);
    const deadline = nowMs() + 10_000;
    while (nowMs() < deadline) {
        m.tick();
        asker.mu.lockUncancelable(testing.io);
        const got = asker.answers.items.len;
        asker.mu.unlock(testing.io);
        if (got == script.len) break;
        try testing.io.sleep(.fromMilliseconds(20), .awake);
    }
    m.stop();
    const st = asker.stats();
    try testing.expectEqual(@as(u64, 200), st.client_status.?.latest);
    try testing.expectEqualSlices(u8, &c.headers[200].hash, &st.client_status.?.latest_hash);
    const ans = asker.answers.items;
    try testing.expectEqual(script.len, ans.len);
    const nums = struct {
        fn of(payload: []const u8, want_id: u64) ![]u64 {
            var d = try e.decodeResponse(payload);
            try testing.expectEqual(want_id, d.id);
            const out = try testing.allocator.alloc(u64, d.count);
            errdefer testing.allocator.free(out);
            for (out) |*o| o.* = (try e.parseHeader((try d.items.next()).?)).number;
            return out;
        }
    };
    const want_h = [_][]const u64{ &.{ 0, 1, 2, 3, 4 }, &.{ 200, 190, 180 }, &.{ 199, 200 }, &.{} };
    for (want_h, 0..) |w, i| {
        const got = try nums.of(ans[i].payload, i + 1);
        defer gpa.free(got);
        try testing.expectEqualSlices(u64, w, got);
    }
    {
        const got = try nums.of(ans[4].payload, 5);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, 201), got.len); // all we have (< 1024)
        for (got, 0..) |x, i| try testing.expectEqual(@as(u64, i), x);
    }
    // Bodies: the served bytes are the bodies of the blocks (genesis: its empty body).
    var d6 = try e.decodeResponse(ans[5].payload);
    try testing.expectEqual(@as(usize, 3), d6.count);
    for ([_]usize{ 0, 7, 150 }) |i| try testing.expectEqualSlices(u8, pchain.bodies[i], (try d6.items.next()).?.raw);
    const d7 = try e.decodeResponse(ans[6].payload);
    try testing.expectEqual(@as(usize, 1), d7.count); // stops at the unknown hash
    var d8 = try e.decodeResponse(ans[7].payload);
    try testing.expectEqual(@as(u64, e.Code.receipts), ans[7].code);
    try testing.expectEqual(@as(usize, 2), d8.count);
    while (try d8.items.next()) |x| try testing.expectEqual(@as(usize, 0), try (try x.list()).count()); // withdrawal-only blocks
    try testing.expect(m.stats.served[0] == 5 and m.stats.served[1] == 2 and m.stats.served[2] == 1);
}
