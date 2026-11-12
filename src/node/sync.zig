//! Sync driver of the `zest` node: one thread that moves the chain toward a target using the
//! peer manager and the sync pipeline (`sync/pipeline.zig`: executor thread, chain DB), sharing
//! the Engine API node's tree under its lock (`engine.Node.enter/leave`, pipeline `Options.lock`).
//!
//! Two modes (`--sync-target`):
//!
//!   * `latest` (no CL): follow the peers' best — the forward downloader (`sync/download.zig`:
//!     headers by number from the executed head, two-peer confirmation) with its last block
//!     raised to the highest eth/69 `latest` any session announces. The pre-node behaviour.
//!
//!   * `cl` (default; a consensus client drives): the Engine API decides. State machine:
//!
//!        ┌────────┐ fcU(unknown head H) / newPayload(unknown parent P)  ┌──────────────┐
//!        │ synced │ ───────────────── hook.target(H or P) ────────────▶ │ skeleton     │
//!        │ (idle) │                                                     │ GetBlockHeaders│
//!        └────────┘ ◀── target executed: kept payloads imported ─┐      │ by hash, reverse│
//!            ▲                                                   │      │ from the target │
//!            │                                                   │      └──────┬───────┘
//!            │                                         gap > skeleton_max      │ a header's parent
//!            │                                        (no link yet)  │         │ is in our tree (L)
//!            │                                                   ▼   ▼         ▼
//!            │      ┌────────────┐  forward downloader to    ┌─────────────────────────┐
//!            │      │ forward    │──lowest−1, executed; its ─▶│ bodies: GetBlockBodies   │
//!            │      │ (by number,│  tip must be lowest.parent │ (verified vs headers) →  │
//!            │      │ 2 peers)   │                            │ pipeline put, in order   │
//!            │      └────────────┘                            └───────────┬─────────────┘
//!            │                                                            ▼
//!            └──────────────────────────────── executing: pipeline head = target
//!
//!     While syncing, the Engine API answers SYNCING (unknown head / parent) and keeps payloads
//!     with unknown parents; once the target (the parent of the newest kept payload, or the
//!     fcU head) is executed, `drainPending` imports the kept payloads (VALID from then on) and
//!     the next fcU to them is VALID. A newer target while still walking headers restarts the
//!     walk from it; a newer one during bodies / execution becomes the next job. A target whose
//!     chain meets ours below the tree's root (finalized / head − 128) cannot be reorged to: the
//!     job fails (logged) and the target is dropped. The headers walked from the CL's hash are
//!     trusted by hash linkage (no two-peer confirmation): the CL vouches for the head; bodies
//!     are checked against their headers; execution checks everything else.
//!
//! The executor commits each block as the head (`.make_head`), so the canonical chain follows
//! the sync; the CL's forkchoiceUpdated then sets safe / finalized.

const std = @import("std");
const p2p = @import("../p2p/p2p.zig");
const eth = p2p.eth;
const peers = p2p.peers;
const rlp = @import("../rlp.zig");
const engine = @import("../rpc/engine.zig");
const pipeline = @import("../sync/pipeline.zig");
const download = @import("../sync/download.zig");
const log = @import("log.zig").scoped("sync");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Hash = [32]u8;

pub const Mode = enum { cl, latest };

pub const Options = struct {
    mode: Mode = .cl,
    genesis_hash: Hash,
    /// Headers held by the backward walk before switching to the forward downloader.
    skeleton_max: u64 = 65_536,
    header_batch: u64 = 192,
    body_batch: usize = 128,
    /// Bodies fetched at most this many blocks ahead of the next block fed to the pipeline.
    body_window: usize = 4096,
    /// Forward downloader (latest mode and long gaps).
    confirm: bool = true,
    lookahead: u64 = 4096,
    /// latest mode: stop at this block (null: follow the peers forever).
    max_block: ?u64 = null,
    request_timeout_ms: i64 = 30_000,
    avoid_ms: i64 = 3_000,
};

pub const State = enum { idle, skeleton, forward, bodies, executing, synced, failed };

pub const Stats = struct {
    jobs: u64 = 0,
    jobs_done: u64 = 0,
    jobs_failed: u64 = 0,
    retargets: u64 = 0,
    header_reqs: u64 = 0,
    headers: u64 = 0,
    body_reqs: u64 = 0,
    bodies: u64 = 0,
    fed: u64 = 0,
    bad: u64 = 0,
    empty: u64 = 0,
    timeouts: u64 = 0,
    code_reqs: u64 = 0,
    codes: u64 = 0,
};

const Target = struct { hash: Hash, number: ?u64 };

const tag_base: u64 = 1 << 62; // the forward downloader's tags start at 1

const Req = struct {
    kind: union(enum) { headers: Hash, bodies: []u32, codes: []Hash },
    slot: u32,
    gen: u32,
    key: peers.Id,
    started: i64,
};

const empty_trie = p2p.hex.bytes(32, "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
const empty_ommers = p2p.hex.bytes(32, "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");
const empty_body_w = [_]u8{ 0xc3, 0xc0, 0xc0, 0xc0 };
const empty_body = [_]u8{ 0xc2, 0xc0, 0xc0 };

fn bodyIsEmpty(h: *const eth.Header) bool {
    return std.mem.eql(u8, &h.transactions_root, &empty_trie) and std.mem.eql(u8, &h.ommers_hash, &empty_ommers) and
        (h.withdrawals_root == null or std.mem.eql(u8, &h.withdrawals_root.?, &empty_trie));
}

/// One CL target being synced to.
const Job = struct {
    target: Target,
    seq: u64,
    phase: enum { skeleton, forward, bodies, executing } = .skeleton,
    /// Walked headers, newest first (raws owned).
    hs: std.ArrayList(eth.Header) = .empty,
    cursor: Hash,
    /// The block in our tree the lowest header's parent is (set when linked).
    link: ?Hash = null,
    // bodies phase (indices into `hs`, fed from the end = lowest number)
    next_req: usize = 0, // count of headers (from the lowest) whose bodies were requested / are empty
    next_feed: usize = 0, // count fed to the pipeline
    bodies: std.AutoHashMapUnmanaged(u32, []u8) = .empty,
    retry: std.ArrayList([]u32) = .empty,
    resynced: bool = false,

    fn idx(j: *const Job, k: usize) u32 {
        return @intCast(j.hs.items.len - 1 - k); // k-th lowest
    }
};

pub const Driver = struct {
    gpa: Allocator,
    io: Io,
    node: *engine.Node,
    mgr: *peers.Manager,
    pl: *pipeline.Pipeline,
    opts: Options,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    // Target from the Engine API hook (under `tmu`; the hook runs with the node lock held).
    tmu: Io.Mutex = .init,
    target: ?Target = null,
    target_seq: u64 = 0,
    // Driver thread only:
    job: ?Job = null,
    dl: ?download.Downloader = null,
    inflight: std.AutoHashMapUnmanaged(u64, Req) = .empty,
    avoid: std.AutoHashMapUnmanaged(peers.Id, i64) = .empty,
    next_tag: u64 = tag_base,
    done_buf: std.ArrayList(peers.Completion) = .empty,
    fail_logged: bool = false,
    /// Public, read by metrics (atomics).
    state: std.atomic.Value(u8) = .init(@intFromEnum(State.idle)),
    stats: Stats = .{},

    pub fn init(gpa: Allocator, io: Io, node: *engine.Node, mgr: *peers.Manager, pl: *pipeline.Pipeline, opts: Options) Driver {
        return .{ .gpa = gpa, .io = io, .node = node, .mgr = mgr, .pl = pl, .opts = opts };
    }

    /// Register as the Engine API's sync hook (call with the node not locked by this thread).
    pub fn attach(self: *Driver) void {
        self.node.enter();
        defer self.node.leave();
        self.node.sync_hook = .{ .ctx = self, .target = onTarget };
    }

    pub fn start(self: *Driver) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    pub fn stop(self: *Driver) void {
        self.stop_flag.store(true, .release);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    pub fn deinit(self: *Driver) void {
        self.stop();
        self.node.enter();
        self.node.sync_hook = null;
        self.node.leave();
        if (self.job) |*j| self.freeJob(j);
        if (self.dl) |*d| d.deinit();
        var it = self.inflight.valueIterator();
        while (it.next()) |r| switch (r.kind) {
            .bodies => |x| self.gpa.free(x),
            .codes => |x| self.gpa.free(x),
            .headers => {},
        };
        self.inflight.deinit(self.gpa);
        self.avoid.deinit(self.gpa);
        self.done_buf.deinit(self.gpa);
    }

    pub fn getState(self: *const Driver) State {
        return @enumFromInt(self.state.load(.monotonic));
    }

    fn setState(self: *Driver, s: State) void {
        const old = self.getState();
        if (old == s) return;
        self.state.store(@intFromEnum(s), .monotonic);
        log.debug("state", .{ .from = old, .to = s });
    }

    fn onTarget(ctx: *anyopaque, hash: Hash, number: ?u64) void {
        const self: *Driver = @ptrCast(@alignCast(ctx));
        self.tmu.lockUncancelable(self.io);
        defer self.tmu.unlock(self.io);
        if (self.target) |t| if (std.mem.eql(u8, &t.hash, &hash)) return;
        self.target = .{ .hash = hash, .number = number };
        self.target_seq += 1;
    }

    fn currentTarget(self: *Driver) ?struct { t: Target, seq: u64 } {
        self.tmu.lockUncancelable(self.io);
        defer self.tmu.unlock(self.io);
        const t = self.target orelse return null;
        return .{ .t = t, .seq = self.target_seq };
    }

    fn clearTarget(self: *Driver, seq: u64) void {
        self.tmu.lockUncancelable(self.io);
        defer self.tmu.unlock(self.io);
        if (self.target_seq == seq) self.target = null;
    }

    fn nowMs(self: *const Driver) i64 {
        return @intCast(@divFloor(Io.Clock.awake.now(self.io).nanoseconds, std.time.ns_per_ms));
    }

    fn run(self: *Driver) void {
        while (!self.stop_flag.load(.acquire)) {
            const r = switch (self.opts.mode) {
                .latest => self.latestStep(),
                .cl => self.clStep(),
            };
            r catch |e| {
                log.err("sync step failed", .{ .err = e });
                if (self.job) |*j| self.failJob(j, e);
                self.io.sleep(.fromMilliseconds(500), .awake) catch {};
            };
        }
    }

    // --- latest mode ---------------------------------------------------------------------

    fn latestStep(self: *Driver) !void {
        try self.codeStep();
        if (self.pl.failure()) |f| {
            if (!self.fail_logged) log.err("pipeline stopped", .{ .number = f.number, .hash = f.hash, .stage = f.stage, .err = f.err });
            self.fail_logged = true;
            self.setState(.failed);
            self.mgr.tick();
            try self.drain(200);
            return;
        }
        if (self.dl == null) {
            self.node.enter();
            const ok = self.pl.resync();
            self.node.leave();
            if (!ok) return self.drain(50);
            const head = self.pl.head();
            self.dl = download.Downloader.init(self.gpa, self.io, self.mgr, self.pl.store(), .{ .genesis_hash = self.opts.genesis_hash, .last = head.number, .confirm = self.opts.confirm, .lookahead = self.opts.lookahead });
            self.node.sync_start.store(head.number, .monotonic);
        }
        const dl = &self.dl.?;
        var best: u64 = 0;
        for (0..self.mgr.slots.len) |i| {
            const s = self.mgr.slotCopy(i);
            if (s.used and s.eth_version >= 69 and s.latest != std.math.maxInt(u64)) best = @max(best, s.latest);
        }
        if (self.opts.max_block) |m| best = @min(best, m);
        if (best > dl.cfg.last) {
            dl.cfg.last = best;
            self.node.sync_highest.store(best, .monotonic);
        }
        const head = self.pl.head().number;
        self.setState(if (head >= dl.cfg.last and best > 0) .synced else .forward);
        _ = try dl.step(100);
    }

    // --- cl mode ---------------------------------------------------------------------------

    fn clStep(self: *Driver) !void {
        self.mgr.tick();
        try self.codeStep();
        const cur = self.currentTarget();
        if (self.job == null) {
            const ct = cur orelse {
                if (self.getState() != .failed) self.setState(if (self.stats.jobs_done > 0) .synced else .idle);
                return self.drain(100);
            };
            // Already have it (executed meanwhile, or imported through the Engine API)?
            self.node.enter();
            const have = self.node.tree.get(ct.t.hash) != null;
            if (have) self.node.drainPendingLocked();
            self.node.leave();
            if (have) {
                self.clearTarget(ct.seq);
                return self.drain(20);
            }
            self.job = .{ .target = ct.t, .seq = ct.seq, .cursor = ct.t.hash };
            _ = @atomicRmw(u64, &self.stats.jobs, .Add, 1, .monotonic);
            self.fail_logged = false;
            log.info("sync target", .{ .hash = ct.t.hash, .number = ct.t.number });
            if (ct.t.number) |n| self.node.sync_highest.store(n, .monotonic);
            self.node.sync_start.store(self.pl.head().number, .monotonic);
        }
        const j = &self.job.?;
        // A newer target while still walking headers: walk from it instead.
        if (cur) |ct| if (ct.seq != j.seq and j.phase == .skeleton) {
            self.stats.retargets += 1;
            self.freeJob(j);
            self.job = .{ .target = ct.t, .seq = ct.seq, .cursor = ct.t.hash };
            log.debug("retarget", .{ .hash = ct.t.hash });
            return self.drain(10);
        };
        switch (j.phase) {
            .skeleton => {
                self.setState(.skeleton);
                try self.assignHeaders(j);
                try self.drain(100);
            },
            .forward => {
                self.setState(.forward);
                try self.forwardStep(j);
            },
            .bodies => {
                self.setState(.bodies);
                try self.bodiesStep(j);
            },
            .executing => {
                self.setState(.executing);
                if (self.pl.failure()) |f| return self.failJob(j, f.err);
                const h = self.pl.head();
                if (std.mem.eql(u8, &h.hash, &j.target.hash)) {
                    self.node.enter();
                    self.node.drainPendingLocked();
                    self.node.leave();
                    log.info("sync target reached", .{ .number = h.number, .hash = h.hash, .headers = j.hs.items.len });
                    self.stats.jobs_done += 1;
                    self.clearTarget(j.seq);
                    self.freeJob(j);
                    self.job = null;
                    self.setState(.synced);
                    return;
                }
                self.pl.waitDrained(50);
                try self.drain(20);
            },
        }
    }

    // --- bytecodes missing from the store -----------------------------------------------------

    /// A snap-synced store can lack bytecodes (mainnet 11-09: a heal-round code never fetched);
    /// a block that needs one is kept (Engine API) or waits (pipeline) while the node lists the
    /// hash (`Node.wantCode`). Ask a snap peer for them (GetByteCodes, one request at a time);
    /// `Node.codesArrived` checks each code against a wanted hash, stores it and imports
    /// what waited. Unanswered hashes stay wanted and go to the next peer.
    fn codeStep(self: *Driver) !void {
        var it = self.inflight.valueIterator();
        while (it.next()) |r| if (r.kind == .codes) return;
        var want: [64]Hash = undefined;
        self.node.enter();
        const hs = self.node.takeMissingCodes(&want);
        self.node.leave();
        if (hs.len == 0) return;
        var buf: [64]peers.PeerInfo = undefined;
        const now = self.nowMs();
        for (self.mgr.idlePeers(&buf)) |p| {
            if (!p.snap or self.avoided(&p.key, now)) continue;
            const tag = self.next_tag;
            self.next_tag += 1;
            const owned = try self.gpa.dupe(Hash, hs);
            if (!self.mgr.submit(p.slot, p.gen, tag, .{ .snap = .{ .byte_codes = .{ .hashes = owned, .bytes = 2 << 20 } } })) {
                self.gpa.free(owned);
                continue;
            }
            try self.inflight.put(self.gpa, tag, .{ .kind = .{ .codes = owned }, .slot = p.slot, .gen = p.gen, .key = p.key, .started = now });
            self.stats.code_reqs += 1;
            return;
        }
    }

    fn onCodes(self: *Driver, r: Req, payload: []const u8) !void {
        defer self.gpa.free(r.kind.codes);
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const resp = p2p.snap.decodeBytesResponse(arena.allocator(), payload) catch {
            self.stats.bad += 1;
            self.mgr.report(r.slot, r.gen, .bad, 0);
            return;
        };
        self.node.enter();
        const n = self.node.codesArrived(resp.items) catch |e| blk: {
            log.err("storing fetched bytecodes", .{ .err = e });
            break :blk 0;
        };
        self.node.leave();
        self.stats.codes += n;
        if (n > 0) {
            log.info("bytecodes fetched", .{ .stored = n, .asked = r.kind.codes.len });
            self.mgr.report(r.slot, r.gen, .good, 0);
        } else {
            self.stats.empty += 1;
            try self.avoid.put(self.gpa, r.key, self.nowMs() + self.opts.avoid_ms);
        }
    }

    fn freeJob(self: *Driver, j: *Job) void {
        for (j.hs.items) |h| self.gpa.free(h.raw);
        j.hs.deinit(self.gpa);
        var it = j.bodies.valueIterator();
        while (it.next()) |b| self.gpa.free(b.*);
        j.bodies.deinit(self.gpa);
        for (j.retry.items) |r| self.gpa.free(r);
        j.retry.deinit(self.gpa);
        if (self.dl) |*d| {
            d.deinit();
            self.dl = null;
        }
    }

    fn failJob(self: *Driver, j: *Job, e: anyerror) void {
        log.err("sync job failed", .{ .target = j.target.hash, .phase = j.phase, .err = e });
        _ = @atomicRmw(u64, &self.stats.jobs_failed, .Add, 1, .monotonic);
        self.clearTarget(j.seq);
        self.freeJob(j);
        self.job = null;
        self.setState(.failed);
    }

    fn avoided(self: *Driver, key: *const peers.Id, now: i64) bool {
        const until = self.avoid.get(key.*) orelse return false;
        return now < until;
    }

    fn headersInflight(self: *Driver) bool {
        var it = self.inflight.valueIterator();
        while (it.next()) |r| if (r.kind == .headers) return true;
        return false;
    }

    /// The backward walk: one request at a time (each needs the previous answer's parent).
    fn assignHeaders(self: *Driver, j: *Job) !void {
        if (self.headersInflight()) return;
        var buf: [64]peers.PeerInfo = undefined;
        const now = self.nowMs();
        for (self.mgr.idlePeers(&buf)) |p| {
            if (self.avoided(&p.key, now)) continue;
            const tag = self.next_tag;
            self.next_tag += 1;
            const req: eth.HeadersRequest = .{ .origin = .{ .hash = j.cursor }, .limit = self.opts.header_batch, .reverse = true };
            if (!self.mgr.submit(p.slot, p.gen, tag, .{ .headers = req })) continue;
            try self.inflight.put(self.gpa, tag, .{ .kind = .{ .headers = j.cursor }, .slot = p.slot, .gen = p.gen, .key = p.key, .started = now });
            self.stats.header_reqs += 1;
            return;
        }
    }

    /// Wait for completions (≤ `ms`) and handle them; sweep requests past the timeout.
    fn drain(self: *Driver, ms: i64) !void {
        self.done_buf.clearRetainingCapacity();
        try self.mgr.waitCompletions(&self.done_buf, ms);
        for (self.done_buf.items) |c| {
            defer if (c.result == .ok) self.gpa.free(c.result.ok.payload);
            try self.handle(c);
        }
        self.done_buf.clearRetainingCapacity();
        const now = self.nowMs();
        var late: std.ArrayList(u64) = .empty;
        defer late.deinit(self.gpa);
        var it = self.inflight.iterator();
        while (it.next()) |e| if (now - e.value_ptr.started > self.opts.request_timeout_ms) try late.append(self.gpa, e.key_ptr.*);
        for (late.items) |tag| {
            const r = self.inflight.fetchRemove(tag).?.value;
            self.stats.timeouts += 1;
            self.mgr.report(r.slot, r.gen, .timeout, 0);
            try self.requeue(r);
        }
    }

    fn requeue(self: *Driver, r: Req) !void {
        try self.avoid.put(self.gpa, r.key, self.nowMs() + self.opts.avoid_ms);
        switch (r.kind) {
            .headers => {}, // re-asked by assignHeaders
            .bodies => |idxs| {
                if (self.job) |*j| if (j.phase == .bodies) return j.retry.append(self.gpa, idxs);
                self.gpa.free(idxs);
            },
            .codes => |hs| self.gpa.free(hs), // still wanted: asked again by `codeStep`
        }
    }

    fn handle(self: *Driver, c: peers.Completion) !void {
        if (c.tag < tag_base) return; // a forward-downloader request from an earlier phase
        const kv = self.inflight.fetchRemove(c.tag) orelse return;
        const r = kv.value;
        switch (c.result) {
            .gone => return self.requeue(r),
            .timeout => {
                self.stats.timeouts += 1;
                self.mgr.report(c.slot, c.gen, .timeout, 0);
                return self.requeue(r);
            },
            .ok => |ok| {
                if (r.kind == .codes) return self.onCodes(r, ok.payload);
                const j = if (self.job) |*jj| jj else return self.requeue(r);
                switch (r.kind) {
                    .headers => |cursor| {
                        if (j.phase != .skeleton or !std.mem.eql(u8, &cursor, &j.cursor)) return; // stale
                        try self.onHeaders(j, r, ok.payload, ok.latency_ms);
                    },
                    .bodies => |idxs| {
                        if (j.phase != .bodies) {
                            self.gpa.free(idxs);
                            return;
                        }
                        try self.onBodies(j, r, idxs, ok.payload, ok.latency_ms);
                    },
                    .codes => unreachable,
                }
            },
        }
    }

    fn onHeaders(self: *Driver, j: *Job, r: Req, payload: []const u8, latency: i64) !void {
        const req: eth.HeadersRequest = .{ .origin = .{ .hash = j.cursor }, .limit = self.opts.header_batch, .reverse = true };
        var hs: std.ArrayList(eth.Header) = .empty;
        defer {
            for (hs.items) |h| self.gpa.free(h.raw);
            hs.deinit(self.gpa);
        }
        parse: {
            var resp = eth.decodeResponse(payload) catch break :parse;
            while (resp.items.next() catch break :parse) |item| {
                var h = eth.parseHeader(item) catch break :parse;
                h.raw = try self.gpa.dupe(u8, item.raw);
                try hs.append(self.gpa, h);
            }
            eth.verifyHeaders(req, hs.items) catch break :parse;
            if (hs.items.len == 0) {
                // The target may simply be too new for this peer: no penalty for it.
                if (!std.mem.eql(u8, &j.cursor, &j.target.hash)) {
                    self.mgr.report(r.slot, r.gen, .empty, 0);
                    self.stats.empty += 1;
                }
                try self.avoid.put(self.gpa, r.key, self.nowMs() + self.opts.avoid_ms);
                return;
            }
            // Link: the first header whose parent is in our tree.
            self.mgr.report(r.slot, r.gen, .good, latency);
            self.stats.headers += hs.items.len;
            self.node.enter();
            defer self.node.leave();
            const root_n = self.node.tree.header(self.node.tree.base).?.number;
            if (j.hs.items.len == 0) {
                const top = hs.items[0];
                self.node.sync_highest.store(top.number, .monotonic);
                if (j.target.number == null) j.target.number = top.number;
            }
            var used: usize = 0;
            var unreachable_fork = false;
            for (hs.items) |h| {
                try j.hs.ensureUnusedCapacity(self.gpa, 1);
                used += 1;
                j.hs.appendAssumeCapacity(h);
                if (self.node.tree.get(h.parent_hash) != null) {
                    j.link = h.parent_hash;
                    break;
                }
                if (h.number <= root_n + 1) {
                    // Below our tree's root and still not linked: a fork we cannot reach.
                    unreachable_fork = true;
                    break;
                }
            }
            // Ownership of the used headers moved to the job; the rest is freed by the defer.
            const rest = hs.items[used..];
            std.mem.copyForwards(eth.Header, hs.items[0..rest.len], rest);
            hs.shrinkRetainingCapacity(rest.len);
            if (unreachable_fork) return error.TargetForksBelowFinalized;
            const low = j.hs.items[j.hs.items.len - 1];
            j.cursor = low.parent_hash;
            if (j.link != null) {
                log.info("headers linked", .{ .from = low.number, .to = j.hs.items[0].number, .link = j.link.? });
                j.phase = .bodies;
            } else if (j.hs.items.len >= self.opts.skeleton_max) {
                log.info("long gap: forward sync below the walked headers", .{ .lowest = low.number, .headers = j.hs.items.len });
                j.phase = .forward;
            }
            return;
        }
        // Malformed / inconsistent answer.
        self.stats.bad += 1;
        self.mgr.report(r.slot, r.gen, .bad, 0);
    }

    /// Long gap: the forward downloader (by number, two-peer confirmation) brings the chain to
    /// just below the walked headers; its tip must be the lowest walked header's parent.
    fn forwardStep(self: *Driver, j: *Job) !void {
        const low = j.hs.items[j.hs.items.len - 1];
        const last = low.number - 1;
        if (self.dl == null) {
            if (self.pl.queued() > 0) return self.drain(20);
            self.node.enter();
            const ok = self.pl.resync();
            self.node.leave();
            if (!ok) return self.drain(20);
            self.dl = download.Downloader.init(self.gpa, self.io, self.mgr, self.pl.store(), .{ .genesis_hash = self.opts.genesis_hash, .last = last, .confirm = self.opts.confirm, .lookahead = self.opts.lookahead });
        }
        if (self.pl.failure()) |f| return self.failJob(j, f.err);
        const d = &self.dl.?;
        if (!d.done()) {
            _ = try d.step(100);
            return;
        }
        const h = self.pl.head();
        if (h.number < last) {
            self.mgr.tick();
            self.pl.waitDrained(50);
            return self.drain(20);
        }
        d.deinit();
        self.dl = null;
        if (!std.mem.eql(u8, &h.hash, &low.parent_hash)) return self.failJob(j, error.PeersChainDiffersFromCl);
        j.link = h.hash;
        j.phase = .bodies;
    }

    fn bodiesStep(self: *Driver, j: *Job) !void {
        const n_hs = j.hs.items.len;
        if (!j.resynced) {
            // The pipeline continues from the link block: make it the head (a reorg if our
            // head is on another branch), then restart `put` there.
            if (self.pl.queued() > 0) return self.drain(20);
            self.node.enter();
            defer self.node.leave();
            const link = j.link.?;
            if (!std.mem.eql(u8, &self.node.tree.head, &link)) {
                self.node.tree.checkout(link) catch |e| return self.failJob(j, e);
                self.node.tree.setHead(link) catch |e| return self.failJob(j, e);
            } else if (!std.mem.eql(u8, &self.node.tree.at, &link)) {
                self.node.tree.checkout(link) catch |e| return self.failJob(j, e);
            }
            if (!self.pl.resync()) return;
            j.resynced = true;
        }
        // Requests: retries first, then new batches within the window.
        var buf: [64]peers.PeerInfo = undefined;
        const now = self.nowMs();
        for (self.mgr.idlePeers(&buf)) |p| {
            if (self.avoided(&p.key, now)) continue;
            var idxs: []u32 = undefined;
            if (j.retry.items.len > 0) {
                idxs = j.retry.pop().?;
            } else {
                var list: std.ArrayList(u32) = .empty;
                errdefer list.deinit(self.gpa);
                while (j.next_req < n_hs and j.next_req < j.next_feed + self.opts.body_window and list.items.len < self.opts.body_batch) : (j.next_req += 1) {
                    const i = j.idx(j.next_req);
                    if (bodyIsEmpty(&j.hs.items[i])) continue;
                    try list.append(self.gpa, i);
                }
                if (list.items.len == 0) {
                    list.deinit(self.gpa);
                    break;
                }
                idxs = try list.toOwnedSlice(self.gpa);
            }
            const hashes = try self.gpa.alloc([32]u8, idxs.len);
            defer self.gpa.free(hashes);
            for (idxs, hashes) |i, *h| h.* = j.hs.items[i].hash;
            const tag = self.next_tag;
            self.next_tag += 1;
            if (!self.mgr.submit(p.slot, p.gen, tag, .{ .bodies = hashes })) {
                try j.retry.append(self.gpa, idxs);
                continue;
            }
            try self.inflight.put(self.gpa, tag, .{ .kind = .{ .bodies = idxs }, .slot = p.slot, .gen = p.gen, .key = p.key, .started = now });
            self.stats.body_reqs += 1;
        }
        try self.drain(50);
        // Feed in order while the pipeline has room.
        var block: std.ArrayList(u8) = .empty;
        defer block.deinit(self.gpa);
        const s = self.pl.store();
        while (j.next_feed < n_hs and s.room() > 0) {
            const i = j.idx(j.next_feed);
            const h = &j.hs.items[i];
            const body: []const u8 = if (bodyIsEmpty(h))
                (if (h.withdrawals_root != null) &empty_body_w else &empty_body)
            else
                j.bodies.get(i) orelse break;
            const b = try rlp.decode(body);
            block.clearRetainingCapacity();
            const m = try rlp.beginList(&block, self.gpa);
            try block.appendSlice(self.gpa, h.raw);
            try block.appendSlice(self.gpa, b.payload);
            rlp.endList(&block, m);
            s.put(h.number, h.hash, block.items) catch |e| return self.failJob(j, e);
            if (j.bodies.fetchRemove(i)) |kv| self.gpa.free(kv.value);
            j.next_feed += 1;
            self.stats.fed += 1;
        }
        if (j.next_feed == n_hs) j.phase = .executing;
    }

    fn onBodies(self: *Driver, j: *Job, r: Req, idxs: []u32, payload: []const u8, latency: i64) !void {
        var ok_n: usize = 0;
        parse: {
            var resp = eth.decodeResponse(payload) catch break :parse;
            if (resp.count > idxs.len) break :parse;
            while (ok_n < resp.count) : (ok_n += 1) {
                const item = (resp.items.next() catch break :parse) orelse break :parse;
                const i = idxs[ok_n];
                _ = eth.verifyBody(self.gpa, &j.hs.items[i], item) catch break :parse;
                const gop = try j.bodies.getOrPut(self.gpa, i);
                if (gop.found_existing) self.gpa.free(gop.value_ptr.*);
                gop.value_ptr.* = try self.gpa.dupe(u8, item.raw);
            }
            self.stats.bodies += ok_n;
            if (ok_n == 0) {
                self.stats.empty += 1;
                self.mgr.report(r.slot, r.gen, .empty, 0);
                try self.avoid.put(self.gpa, r.key, self.nowMs() + self.opts.avoid_ms);
            } else self.mgr.report(r.slot, r.gen, .good, latency);
            if (ok_n < idxs.len) {
                try j.retry.append(self.gpa, try self.gpa.dupe(u32, idxs[ok_n..]));
            }
            self.gpa.free(idxs);
            return;
        }
        self.stats.bad += 1;
        self.mgr.report(r.slot, r.gen, .bad, 0);
        try self.avoid.put(self.gpa, r.key, std.math.maxInt(i64));
        if (ok_n < idxs.len) try j.retry.append(self.gpa, try self.gpa.dupe(u32, idxs[ok_n..]));
        self.gpa.free(idxs);
    }
};

test {
    _ = @import("synctest.zig");
}
