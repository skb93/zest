//! Header + body downloader (no skeleton): headers `start..last` forward in batches of
//! `header_batch` (192) from every idle peer in parallel, then bodies for the verified headers,
//! then complete blocks into a `Store` in order.
//!
//! Verification:
//!   * every BlockHeaders answer: canonical RLP, count ≤ limit, numbers as requested, parent
//!     links inside the answer (`eth.verifyHeaders`); block 0 must hash to the genesis hash;
//!   * segments are linked from genesis (or the store head): the first header of the next
//!     segment must name the last linked hash as parent;
//!   * a linked block is *confirmed* once a segment from a different peer links on top of it
//!     (two peers agree on its hash), or another peer returns the same hash for the last linked
//!     header (asked whenever the tail is unconfirmed and such a peer is idle); only confirmed blocks are committed (`confirm = false` skips this for single-peer
//!     runs). Bodies are fetched (and verified) ahead of confirmation and dropped on a
//!     rollback. The unconfirmed tail is always from one peer;
//!   * every body against its header: transactions root, ommers hash, withdrawals root
//!     (`eth.verifyBody`); blocks whose header commits to empty lists are not fetched.
//!
//! Faults: bad data → `report(.bad)` (the manager disconnects and bans the peer), the task goes
//! back to the queue avoiding that peer; an empty answer → `.empty`, requeued; a timeout →
//! `.timeout`, requeued; a short answer keeps the verified prefix and requeues the rest. A
//! segment that does not link onto a confirmed chain is bad. One that does not link onto the
//! unconfirmed tail (or a tip header that differs) is a dissent: the first is only noted, a
//! second dissenting peer rolls the tail back (its peer is banned) and refetches it; if the tail
//! gets confirmed instead, the dissenters are banned.
//!
//! Following (`Config.follow`, the snap → full-sync hand-off then the head): post-merge
//! there is no NewBlock / NewBlockHashes gossip to wait for, so the head is *polled*: once
//! every header up to `last` has a task, an idle peer (round robin) is asked at most every
//! `probe_ms` for GetBlockHeaders(`last + 1`, `probe_limit`); a non-empty answer becomes the
//! segment at `last + 1` (linked and two-peer confirmed like any other: the tip confirmation
//! asks a second peer for the newest header) and `last` moves to its end; an empty answer
//! means the peer has nothing newer (not scored). The caller may also raise `last` to the
//! best announced head (eth/69 Status / BlockRangeUpdate) to catch up faster. Announced
//! heads lag the tip, so in follow mode requests are not filtered by them (an empty answer
//! near the tip requeues without a score penalty). A segment that does not link onto the
//! committed chain counts as a tip fork (`Stats.tip_forks`), no ban. Once two distinct peers
//! did that, one of them is asked for `reorg_depth` headers backwards from the parent its
//! chain names; the newest one whose parent is our committed block at that height gives the
//! fork point F: `reorg` = F, nothing is committed until the caller has moved its store back
//! to F (`Pipeline.rewind`) and called `rewind(F)`, which drops everything above F; the new
//! branch is then downloaded and two-peer confirmed like any other. Without a consensus client
//! "the network's head" = what the peers serve (their fork choice), the longest-linked chain
//! two of them agree on. No fork point within `reorg_depth` (64; follow mode keeps that many
//! committed headers) → `deep_forks`, nothing undone. In follow mode the unconfirmed-tail
//! dissent logic drops instead of banning (a dissenter may be on the other side of a fork).

const std = @import("std");
const p2p = @import("../p2p/p2p.zig");
const eth = p2p.eth;
const peers = p2p.peers;
const rlp = @import("../rlp.zig");
const store_mod = @import("store.zig");
const Store = store_mod.Store;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Id = peers.Id;

pub const Config = struct {
    genesis_hash: [32]u8,
    /// Download blocks up to and including this number.
    last: u64,
    header_batch: u64 = 192,
    body_batch: usize = 128,
    /// Header tasks are created at most this far ahead of the commit point.
    lookahead: u64 = 8192,
    confirm: bool = true,
    /// How long a task avoids the peer that failed it.
    avoid_ms: i64 = 10_000,
    /// Safety net on top of the manager's request timeout.
    inflight_timeout_ms: i64 = 30_000,
    /// Follow the network head (see "Following" in the file comment): `last` grows from
    /// head probes; tip requests ignore the peers' announced heads; empty answers near the
    /// tip are not scored; a segment that does not link onto a confirmed chain is a tip fork
    /// (`Stats.tip_forks`), not a ban.
    follow: bool = false,
    /// Follow mode: one probe (GetBlockHeaders from `last + 1`) at most every this often.
    probe_ms: i64 = 1000,
    probe_limit: u64 = 64,
    /// Follow mode: pause after an empty tip confirmation before asking again.
    confirm_retry_ms: i64 = 200,
    /// Follow mode: deepest reorg below the committed head that is followed (committed
    /// headers kept for the fork-point search; one reverse request of this many headers).
    reorg_depth: u64 = 64,
};

pub const Stats = struct {
    header_reqs: u64 = 0,
    body_reqs: u64 = 0,
    headers_ok: u64 = 0,
    bodies_ok: u64 = 0,
    bodies_skipped_empty: u64 = 0,
    timeouts: u64 = 0,
    gone: u64 = 0,
    empty: u64 = 0,
    bad_headers: u64 = 0,
    bad_bodies: u64 = 0,
    link_fail: u64 = 0,
    rollbacks: u64 = 0,
    confirms: u64 = 0,
    short: u64 = 0,
    requeued: u64 = 0,
    txs: u64 = 0,
    withdrawals: u64 = 0,
    payload_bytes: u64 = 0,
    /// Follow mode: head probes sent, headers they returned (beyond `last`), segments that
    /// did not link onto the confirmed chain (a reorg below our head, or a lying peer).
    probes: u64 = 0,
    probe_headers: u64 = 0,
    tip_forks: u64 = 0,
    /// Follow mode: reorgs below the committed head found (fork point located) and the
    /// deepest (blocks undone); fork searches that found no fork point within `reorg_depth`.
    reorgs: u64 = 0,
    reorg_depth_max: u64 = 0,
    deep_forks: u64 = 0,
    last_bad: ?anyerror = null,
};

const HTask = struct { start: u64, count: u64, avoid: ?Id = null, avoid_until: i64 = 0 };
const BTask = struct { nums: []u64, avoid: ?Id = null, avoid_until: i64 = 0 };
const Seg = struct { start: u64, hs: []eth.Header, peer: Id };
const LinkedSeg = struct { start: u64, len: u64, peer: Id };

const Inflight = struct {
    kind: union(enum) { headers: HTask, bodies: BTask, confirm: struct { num: u64, hash: [32]u8 }, probe: u64, fork: [32]u8 },
    /// `Downloader.epoch` when sent: body answers from before a rollback are discarded.
    epoch: u32,
    slot: u32,
    gen: u32,
    peer: Id,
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

pub const Downloader = struct {
    gpa: Allocator,
    io: Io,
    mgr: *peers.Manager,
    store: Store,
    cfg: Config,
    /// Linked headers from `base` (raws owned).
    linked: std.ArrayList(eth.Header) = .empty,
    base: u64,
    last_hash: [32]u8,
    linked_segs: std.ArrayList(LinkedSeg) = .empty,
    confirmed_end: u64,
    committed: u64,
    next_task: u64,
    body_next: u64,
    htasks: std.ArrayList(HTask) = .empty,
    btasks: std.ArrayList(BTask) = .empty,
    segs: std.AutoHashMapUnmanaged(u64, Seg) = .empty,
    /// Peers whose answers did not continue the current unconfirmed tail (distinct).
    dissent: std.ArrayList(Id) = .empty,
    bodies: std.AutoHashMapUnmanaged(u64, []const u8) = .empty,
    inflight: std.AutoHashMapUnmanaged(u64, Inflight) = .empty,
    next_tag: u64 = 1,
    confirm_inflight: bool = false,
    // Follow mode.
    probe_inflight: bool = false,
    next_probe_ms: i64 = 0,
    probe_rr: usize = 0,
    confirm_wait_until: i64 = 0,
    /// Distinct peers whose segment did not link onto the committed chain, and the parent
    /// the last one named (the start of the fork-point search).
    fork_peers: std.ArrayList(Id) = .empty,
    fork_parent: [32]u8 = @splat(0),
    fork_inflight: bool = false,
    /// A fork point below the committed head was found: the caller rewinds its store to it,
    /// then calls `rewind` (nothing is committed meanwhile).
    reorg: ?store_mod.Head = null,
    epoch: u32 = 0,
    stats: Stats = .{},
    done_buf: std.ArrayList(peers.Completion) = .empty,

    pub fn init(gpa: Allocator, io: Io, mgr: *peers.Manager, store: Store, cfg: Config) Downloader {
        std.debug.assert(cfg.body_batch > 0 and cfg.body_batch <= 1024 and cfg.header_batch > 0 and cfg.header_batch <= eth.max_headers);
        const head = store.head();
        const start: u64 = if (head) |h| h.number + 1 else 0;
        return .{
            .gpa = gpa,
            .io = io,
            .mgr = mgr,
            .store = store,
            .cfg = cfg,
            .base = start,
            .last_hash = if (head) |h| h.hash else @splat(0),
            .confirmed_end = start,
            .committed = start,
            .next_task = start,
            .body_next = start,
        };
    }

    pub fn deinit(self: *Downloader) void {
        for (self.linked.items) |h| self.gpa.free(h.raw);
        self.linked.deinit(self.gpa);
        self.linked_segs.deinit(self.gpa);
        self.htasks.deinit(self.gpa);
        for (self.btasks.items) |t| self.gpa.free(t.nums);
        self.btasks.deinit(self.gpa);
        var si = self.segs.valueIterator();
        while (si.next()) |s| self.freeSeg(s.*);
        self.segs.deinit(self.gpa);
        self.dissent.deinit(self.gpa);
        self.fork_peers.deinit(self.gpa);
        var bi = self.bodies.valueIterator();
        while (bi.next()) |b| self.freeBody(b.*);
        self.bodies.deinit(self.gpa);
        var ii = self.inflight.valueIterator();
        while (ii.next()) |f| if (f.kind == .bodies) self.gpa.free(f.kind.bodies.nums);
        self.inflight.deinit(self.gpa);
        for (self.done_buf.items) |c| if (c.result == .ok) self.gpa.free(c.result.ok.payload);
        self.done_buf.deinit(self.gpa);
    }

    fn freeSeg(self: *Downloader, s: Seg) void {
        for (s.hs) |h| self.gpa.free(h.raw);
        self.gpa.free(s.hs);
    }

    fn freeBody(self: *Downloader, b: []const u8) void {
        if (b.ptr != &empty_body_w and b.ptr != &empty_body) self.gpa.free(b);
    }

    pub fn nowMs(self: *const Downloader) i64 {
        return @intCast(@divFloor(Io.Clock.awake.now(self.io).nanoseconds, std.time.ns_per_ms));
    }

    pub fn done(self: *const Downloader) bool {
        return self.committed > self.cfg.last;
    }

    pub fn linkedEnd(self: *const Downloader) u64 {
        return self.base + self.linked.items.len;
    }

    fn header(self: *const Downloader, n: u64) *const eth.Header {
        return &self.linked.items[n - self.base];
    }

    /// One scheduler round: manager tick, tasks, assignments, completions (waiting up to
    /// `wait_ms`), linking, commits. Returns `done()`.
    pub fn step(self: *Downloader, wait_ms: i64) !bool {
        self.mgr.tick();
        try self.makeHeaderTasks();
        try self.probe();
        try self.assign();
        self.done_buf.clearRetainingCapacity();
        try self.mgr.waitCompletions(&self.done_buf, wait_ms);
        for (self.done_buf.items) |c| {
            defer if (c.result == .ok) self.gpa.free(c.result.ok.payload);
            try self.handle(c);
        }
        self.done_buf.clearRetainingCapacity();
        try self.link();
        try self.resolveFork();
        try self.makeBodyTasks();
        try self.commit();
        try self.sweep();
        return self.done();
    }

    /// `step` until done or `deadline_ms` (awake clock).
    pub fn run(self: *Downloader, deadline_ms: i64) !bool {
        while (!self.done() and self.nowMs() < deadline_ms) _ = try self.step(100);
        try self.store.flush();
        return self.done();
    }

    // --- tasks -----------------------------------------------------------------------------

    fn makeHeaderTasks(self: *Downloader) !void {
        while (self.next_task <= self.cfg.last and self.next_task < self.committed + self.cfg.lookahead) {
            const n = @min(self.cfg.header_batch, self.cfg.last + 1 - self.next_task);
            try self.htasks.append(self.gpa, .{ .start = self.next_task, .count = n });
            self.next_task += n;
        }
    }

    /// Follow mode: once every header up to `last` has a task, ask one idle peer (round
    /// robin) for the headers after it. A non-empty answer becomes the segment at
    /// `next_task` (linked + confirmed like any other) and moves `last` up.
    fn probe(self: *Downloader) !void {
        if (!self.cfg.follow or self.probe_inflight) return;
        if (self.next_task <= self.cfg.last or self.next_task >= self.committed + self.cfg.lookahead) return;
        const now = self.nowMs();
        if (now < self.next_probe_ms) return;
        var buf: [64]peers.PeerInfo = undefined;
        const idle = self.mgr.idlePeers(&buf);
        if (idle.len == 0) return;
        const p = idle[self.probe_rr % idle.len];
        self.probe_rr +%= 1;
        const tag = self.next_tag;
        self.next_tag += 1;
        if (!self.mgr.submit(p.slot, p.gen, tag, .{ .headers = .{ .origin = .{ .number = self.next_task }, .limit = self.cfg.probe_limit } })) return;
        try self.inflight.put(self.gpa, tag, .{ .kind = .{ .probe = self.next_task }, .slot = p.slot, .gen = p.gen, .peer = p.key, .started = now, .epoch = self.epoch });
        self.probe_inflight = true;
        self.next_probe_ms = now + self.cfg.probe_ms;
        self.stats.probes += 1;
    }

    /// Could peer `p` serve block `n`? Its eth/69 range, except in follow mode, where
    /// announced heads lag the tip (BlockRangeUpdate every few dozen blocks): any peer may be
    /// asked for blocks above its announced head (an empty answer just requeues).
    fn serves(self: *const Downloader, p: *const peers.PeerInfo, first: u64, last: u64) bool {
        if (p.earliest > first) return false;
        return p.latest >= last or self.cfg.follow;
    }

    /// Follow mode: an empty answer for a block near the tip is the peer not having it yet,
    /// not a fault: not scored.
    fn reportEmpty(self: *Downloader, inf: Inflight, first: u64) void {
        if (self.cfg.follow and first + 2 * self.cfg.probe_limit > self.cfg.last) return;
        self.mgr.report(inf.slot, inf.gen, .empty, 0);
    }

    fn onProbe(self: *Downloader, inf: Inflight, origin: u64, payload: []const u8, latency: i64) !void {
        self.probe_inflight = false;
        const hs = self.parseHeaders(payload, .{ .origin = .{ .number = origin }, .limit = self.cfg.probe_limit }) catch |e| {
            self.stats.bad_headers += 1;
            return self.bad(inf, e);
        };
        if (hs.len == 0) {
            self.gpa.free(hs);
            return; // at our head (or behind): nothing new
        }
        self.mgr.report(inf.slot, inf.gen, .good, latency);
        // Superseded (`last` moved meanwhile and header tasks cover `origin`).
        if (origin != self.next_task or self.segs.contains(origin)) {
            self.freeSeg(.{ .start = origin, .hs = hs, .peer = inf.peer });
            return;
        }
        self.stats.probe_headers += hs.len;
        self.stats.headers_ok += hs.len;
        self.cfg.last = @max(self.cfg.last, origin + hs.len - 1);
        self.next_task = origin + hs.len;
        try self.segs.put(self.gpa, origin, .{ .start = origin, .hs = hs, .peer = inf.peer });
        if (hs.len == self.cfg.probe_limit) self.next_probe_ms = 0; // more behind it: ask again now
    }

    fn insertHTask(self: *Downloader, t: HTask) !void {
        self.stats.requeued += 1;
        var i: usize = 0;
        while (i < self.htasks.items.len and self.htasks.items[i].start < t.start) i += 1;
        try self.htasks.insert(self.gpa, i, t);
    }

    fn insertBTask(self: *Downloader, t: BTask) !void {
        self.stats.requeued += 1;
        var i: usize = 0;
        while (i < self.btasks.items.len and self.btasks.items[i].nums[0] < t.nums[0]) i += 1;
        try self.btasks.insert(self.gpa, i, t);
    }

    fn makeBodyTasks(self: *Downloader) !void {
        var nums: std.ArrayList(u64) = .empty;
        defer nums.deinit(self.gpa);
        while (self.body_next < self.linkedEnd()) : (self.body_next += 1) {
            const n = self.body_next;
            if (self.bodies.contains(n)) continue;
            const h = self.header(n);
            if (bodyIsEmpty(h)) {
                try self.bodies.put(self.gpa, n, if (h.withdrawals_root != null) &empty_body_w else &empty_body);
                self.stats.bodies_skipped_empty += 1;
                continue;
            }
            try nums.append(self.gpa, n);
            if (nums.items.len == self.cfg.body_batch) {
                try self.btasks.append(self.gpa, .{ .nums = try nums.toOwnedSlice(self.gpa) });
            }
        }
        if (nums.items.len > 0) try self.btasks.append(self.gpa, .{ .nums = try nums.toOwnedSlice(self.gpa) });
    }

    fn avoids(avoid: ?Id, until: i64, now: i64, key: *const Id) bool {
        return avoid != null and now < until and std.mem.eql(u8, &avoid.?, key);
    }

    fn tailPeer(self: *const Downloader) ?Id {
        if (self.linked_segs.items.len == 0) return null;
        const t = self.linked_segs.items[self.linked_segs.items.len - 1];
        return if (t.start + t.len > self.confirmed_end) t.peer else null;
    }

    fn assign(self: *Downloader) !void {
        var buf: [64]peers.PeerInfo = undefined;
        const idle = self.mgr.idlePeers(&buf);
        const now = self.nowMs();
        for (idle) |p| {
            // Confirmation of the unconfirmed tail by a second peer: its last header by number.
            if (self.cfg.confirm and !self.confirm_inflight and self.confirmed_end < self.linkedEnd() and now >= self.confirm_wait_until) {
                const num = self.linkedEnd() - 1;
                if (self.tailPeer()) |tp| if (!std.mem.eql(u8, &tp, &p.key) and !self.dissented(&p.key) and self.serves(&p, num, num)) {
                    const tag = self.next_tag;
                    self.next_tag += 1;
                    if (self.mgr.submit(p.slot, p.gen, tag, .{ .headers = .{ .origin = .{ .number = num }, .limit = 1 } })) {
                        try self.inflight.put(self.gpa, tag, .{ .kind = .{ .confirm = .{ .num = num, .hash = self.header(num).hash } }, .slot = p.slot, .gen = p.gen, .peer = p.key, .started = now, .epoch = self.epoch });
                        self.confirm_inflight = true;
                        self.stats.header_reqs += 1;
                        continue;
                    }
                };
            }
            // Bodies first (they move the commit point), then headers.
            var picked = false;
            for (self.btasks.items, 0..) |t, i| {
                if (avoids(t.avoid, t.avoid_until, now, &p.key)) continue;
                if (!self.serves(&p, t.nums[0], t.nums[t.nums.len - 1])) continue;
                const tag = self.next_tag;
                self.next_tag += 1;
                const hashes = try self.hashesOf(t.nums);
                defer self.gpa.free(hashes);
                if (!self.mgr.submit(p.slot, p.gen, tag, .{ .bodies = hashes })) break;
                _ = self.btasks.orderedRemove(i);
                try self.inflight.put(self.gpa, tag, .{ .kind = .{ .bodies = t }, .slot = p.slot, .gen = p.gen, .peer = p.key, .started = now, .epoch = self.epoch });
                self.stats.body_reqs += 1;
                picked = true;
                break;
            }
            if (picked) continue;
            for (self.htasks.items, 0..) |t, i| {
                if (avoids(t.avoid, t.avoid_until, now, &p.key)) continue;
                if (!self.serves(&p, t.start, t.start + t.count - 1)) continue;
                const tag = self.next_tag;
                self.next_tag += 1;
                if (!self.mgr.submit(p.slot, p.gen, tag, .{ .headers = .{ .origin = .{ .number = t.start }, .limit = t.count } })) break;
                _ = self.htasks.orderedRemove(i);
                try self.inflight.put(self.gpa, tag, .{ .kind = .{ .headers = t }, .slot = p.slot, .gen = p.gen, .peer = p.key, .started = now, .epoch = self.epoch });
                self.stats.header_reqs += 1;
                break;
            }
        }
    }

    /// Hashes of the headers `nums` (caller frees; `submit` copies them).
    fn hashesOf(self: *Downloader, nums: []const u64) ![][32]u8 {
        const out = try self.gpa.alloc([32]u8, nums.len);
        for (nums, out) |n, *o| o.* = self.header(n).hash;
        return out;
    }

    // --- completions -----------------------------------------------------------------------

    fn requeue(self: *Downloader, inf: Inflight, avoid: bool) !void {
        const until = self.nowMs() + self.cfg.avoid_ms;
        switch (inf.kind) {
            .headers => |t| try self.insertHTask(.{ .start = t.start, .count = t.count, .avoid = if (avoid) inf.peer else null, .avoid_until = until }),
            .bodies => |t| try self.insertBTask(.{ .nums = t.nums, .avoid = if (avoid) inf.peer else null, .avoid_until = until }),
            .confirm => self.confirm_inflight = false,
            .probe => self.probe_inflight = false,
            .fork => self.fork_inflight = false,
        }
    }

    fn handle(self: *Downloader, c: peers.Completion) !void {
        const kv = self.inflight.fetchRemove(c.tag) orelse return; // swept already
        const inf = kv.value;
        if (inf.kind == .bodies and inf.epoch != self.epoch) {
            self.gpa.free(inf.kind.bodies.nums); // asked before a rollback: refetched anyway
            return;
        }
        switch (c.result) {
            .gone => {
                self.stats.gone += 1;
                try self.requeue(inf, false);
            },
            .timeout => {
                self.stats.timeouts += 1;
                self.mgr.report(c.slot, c.gen, .timeout, 0);
                try self.requeue(inf, true);
            },
            .ok => |r| {
                self.stats.payload_bytes += r.payload.len;
                switch (inf.kind) {
                    .headers => |t| try self.onHeaders(inf, t, r.payload, r.latency_ms),
                    .bodies => |t| try self.onBodies(inf, t, r.payload, r.latency_ms),
                    .confirm => |x| try self.onConfirm(inf, x.num, x.hash, r.payload, r.latency_ms),
                    .probe => |o| try self.onProbe(inf, o, r.payload, r.latency_ms),
                    .fork => |p| try self.onFork(inf, p, r.payload, r.latency_ms),
                }
            },
        }
    }

    fn bad(self: *Downloader, inf: Inflight, e: anyerror) !void {
        self.stats.last_bad = e;
        self.mgr.report(inf.slot, inf.gen, .bad, 0);
        try self.dropPeerSegs(inf.peer);
        try self.requeue(inf, true);
    }

    /// Parse + verify a BlockHeaders payload against `req`; raws copied (gpa).
    fn parseHeaders(self: *Downloader, payload: []const u8, req: eth.HeadersRequest) ![]eth.Header {
        var r = try eth.decodeResponse(payload);
        const hs = try self.gpa.alloc(eth.Header, r.count);
        var n: usize = 0;
        errdefer {
            for (hs[0..n]) |h| self.gpa.free(h.raw);
            self.gpa.free(hs);
        }
        while (n < hs.len) : (n += 1) {
            const item = (r.items.next() catch return error.BadMessage) orelse return error.BadMessage;
            var h = try eth.parseHeader(item);
            h.raw = try self.gpa.dupe(u8, item.raw);
            hs[n] = h;
        }
        try eth.verifyHeaders(req, hs);
        return hs;
    }

    fn onHeaders(self: *Downloader, inf: Inflight, t: HTask, payload: []const u8, latency: i64) !void {
        const hs = self.parseHeaders(payload, .{ .origin = .{ .number = t.start }, .limit = t.count }) catch |e| {
            self.stats.bad_headers += 1;
            return self.bad(inf, e);
        };
        if (hs.len == 0) {
            self.gpa.free(hs);
            self.stats.empty += 1;
            self.reportEmpty(inf, t.start);
            return self.requeue(inf, true);
        }
        if (t.start == 0 and !std.mem.eql(u8, &hs[0].hash, &self.cfg.genesis_hash)) {
            self.freeSeg(.{ .start = 0, .hs = hs, .peer = inf.peer });
            self.stats.bad_headers += 1;
            return self.bad(inf, error.WrongGenesis);
        }
        self.mgr.report(inf.slot, inf.gen, .good, latency);
        self.stats.headers_ok += hs.len;
        if (hs.len < t.count) {
            self.stats.short += 1;
            try self.insertHTask(.{ .start = t.start + hs.len, .count = t.count - hs.len });
        }
        const gop = try self.segs.getOrPut(self.gpa, t.start);
        if (gop.found_existing) {
            self.freeSeg(.{ .start = t.start, .hs = hs, .peer = inf.peer });
            return;
        }
        gop.value_ptr.* = .{ .start = t.start, .hs = hs, .peer = inf.peer };
    }

    fn onBodies(self: *Downloader, inf: Inflight, t: BTask, payload: []const u8, latency: i64) !void {
        var r = eth.decodeResponse(payload) catch |e| {
            self.stats.bad_bodies += 1;
            return self.bad(inf, e);
        };
        if (r.count > t.nums.len) {
            self.stats.bad_bodies += 1;
            return self.bad(inf, error.TooMany);
        }
        if (r.count == 0) {
            self.stats.empty += 1;
            self.reportEmpty(inf, t.nums[0]);
            return self.requeue(inf, true);
        }
        // Verify all first: one bad body condemns the whole answer.
        var infos: [1024]eth.BodyInfo = undefined;
        var items: [1024][]const u8 = undefined;
        for (0..r.count) |i| {
            const item = (r.items.next() catch null) orelse {
                self.stats.bad_bodies += 1;
                return self.bad(inf, error.BadMessage);
            };
            infos[i] = eth.verifyBody(self.gpa, self.header(t.nums[i]), item) catch |e| {
                self.stats.bad_bodies += 1;
                return self.bad(inf, e);
            };
            items[i] = item.raw;
        }
        self.mgr.report(inf.slot, inf.gen, .good, latency);
        for (0..r.count) |i| {
            try self.bodies.put(self.gpa, t.nums[i], try self.gpa.dupe(u8, items[i]));
            self.stats.txs += infos[i].txs;
            self.stats.withdrawals += infos[i].withdrawals;
        }
        self.stats.bodies_ok += r.count;
        if (r.count < t.nums.len) {
            self.stats.short += 1;
            const rest = try self.gpa.dupe(u64, t.nums[r.count..]);
            try self.insertBTask(.{ .nums = rest });
        }
        self.gpa.free(t.nums);
    }

    fn onConfirm(self: *Downloader, inf: Inflight, num: u64, want: [32]u8, payload: []const u8, latency: i64) !void {
        self.confirm_inflight = false;
        const hs = self.parseHeaders(payload, .{ .origin = .{ .number = num }, .limit = 1 }) catch |e| {
            self.stats.bad_headers += 1;
            return self.bad(inf, e);
        };
        defer self.freeSeg(.{ .start = num, .hs = hs, .peer = inf.peer });
        if (hs.len == 0) {
            self.stats.empty += 1;
            self.reportEmpty(inf, num);
            if (self.cfg.follow) self.confirm_wait_until = self.nowMs() + self.cfg.confirm_retry_ms;
            return;
        }
        self.mgr.report(inf.slot, inf.gen, .good, latency);
        // Rolled back meanwhile (or already confirmed further): nothing to learn.
        if (num >= self.linkedEnd() or num < self.confirmed_end or !std.mem.eql(u8, &self.header(num).hash, &want)) return;
        if (std.mem.eql(u8, &hs[0].hash, &want)) {
            self.confirmed_end = num + 1;
            self.stats.confirms += 1;
            try self.tailConfirmed(inf.peer);
        } else try self.disagreement(inf.peer);
    }

    // --- linking ---------------------------------------------------------------------------

    fn link(self: *Downloader) !void {
        while (self.segs.fetchRemove(self.linkedEnd())) |kv| {
            const seg = kv.value;
            const at = seg.start;
            const ok = if (at == 0)
                std.mem.eql(u8, &seg.hs[0].hash, &self.cfg.genesis_hash)
            else
                std.mem.eql(u8, &seg.hs[0].parent_hash, &self.last_hash);
            if (!ok) {
                self.stats.link_fail += 1;
                const len = seg.hs.len;
                const named_parent = seg.hs[0].parent_hash;
                self.freeSeg(seg);
                try self.insertHTask(.{ .start = at, .count = len, .avoid = seg.peer, .avoid_until = self.nowMs() + self.cfg.avoid_ms });
                if (self.tailPeer() == null and self.cfg.follow) {
                    // Following: the chain below is confirmed and maybe already executed, so
                    // either this peer is wrong or the network reorganized below our head
                    // (`resolveFork` looks for the fork point once two peers say so). Not a ban.
                    self.stats.tip_forks += 1;
                    self.fork_parent = named_parent;
                    var seen = false;
                    for (self.fork_peers.items) |k| seen = seen or std.mem.eql(u8, &k, &seg.peer);
                    if (!seen) try self.fork_peers.append(self.gpa, seg.peer);
                } else if (self.tailPeer() == null) {
                    // Everything below is confirmed by two peers: this segment is wrong.
                    self.stats.bad_headers += 1;
                    try self.banKey(seg.peer);
                } else try self.disagreement(seg.peer);
                continue;
            }
            try self.linked.appendSlice(self.gpa, seg.hs);
            self.gpa.free(seg.hs);
            self.last_hash = self.linked.items[self.linked.items.len - 1].hash;
            const prev = if (self.linked_segs.items.len > 0) self.linked_segs.items[self.linked_segs.items.len - 1] else null;
            try self.linked_segs.append(self.gpa, .{ .start = at, .len = self.linkedEnd() - at, .peer = seg.peer });
            if (!self.cfg.confirm) {
                self.confirmed_end = self.linkedEnd();
            } else if (prev) |p| if (!std.mem.eql(u8, &p.peer, &seg.peer)) {
                // Another peer's chain continues ours: everything below this segment is agreed.
                self.confirmed_end = @max(self.confirmed_end, at);
                try self.tailConfirmed(seg.peer);
            };
            // Keep only the segments that can still matter.
            if (self.linked_segs.items.len > 64) _ = self.linked_segs.orderedRemove(0);
        }
    }

    fn dissented(self: *const Downloader, key: *const Id) bool {
        for (self.dissent.items) |d| if (std.mem.eql(u8, &d, key)) return true;
        return false;
    }

    /// `peer` answered something that does not continue our unconfirmed tail. A second,
    /// different peer doing so rolls the tail back.
    fn disagreement(self: *Downloader, peer: Id) !void {
        if (self.dissented(&peer)) return;
        try self.dissent.append(self.gpa, peer);
        if (self.dissent.items.len < 2) return;
        const tp = self.tailPeer() orelse return;
        try self.rollback(tp);
    }

    /// The former tail is now agreed by two peers: whoever disagreed with it (other than the
    /// confirming peer) served a different chain.
    fn tailConfirmed(self: *Downloader, by: Id) !void {
        // Following, a dissenter may just be on the other side of a tip fork: no ban.
        if (!self.cfg.follow) for (self.dissent.items) |d| if (!std.mem.eql(u8, &d, &by)) {
            self.stats.bad_headers += 1;
            try self.banKey(d);
        };
        self.dissent.clearRetainingCapacity();
    }

    /// Drop the unconfirmed tail (all from `tail_peer`), ban that peer, refetch.
    fn rollback(self: *Downloader, tail_peer: Id) !void {
        self.stats.rollbacks += 1;
        self.dissent.clearRetainingCapacity();
        const keep = self.confirmed_end;
        while (self.linked_segs.items.len > 0) {
            const s = self.linked_segs.items[self.linked_segs.items.len - 1];
            if (s.start < keep) break;
            _ = self.linked_segs.pop();
            try self.insertHTask(.{ .start = s.start, .count = s.len, .avoid = tail_peer, .avoid_until = std.math.maxInt(i64) });
        }
        // Bodies are fetched ahead of confirmation: drop those above `keep`, and every body
        // request (queued or in flight), then let makeBodyTasks start over from the commit point.
        self.epoch +%= 1;
        for (self.btasks.items) |t| self.gpa.free(t.nums);
        self.btasks.clearRetainingCapacity();
        var drop: std.ArrayList(u64) = .empty;
        defer drop.deinit(self.gpa);
        var bit = self.bodies.iterator();
        while (bit.next()) |e| if (e.key_ptr.* >= keep) try drop.append(self.gpa, e.key_ptr.*);
        for (drop.items) |n| self.freeBody(self.bodies.fetchRemove(n).?.value);
        self.body_next = self.committed;
        // A segment straddling `keep` (confirmed_end moved into it via the tip check) stays.
        const n = keep - self.base;
        if (n < self.linked.items.len) {
            for (self.linked.items[n..]) |h| self.gpa.free(h.raw);
            self.linked.shrinkRetainingCapacity(n);
        }
        self.last_hash = if (self.linked.items.len > 0) self.linked.items[self.linked.items.len - 1].hash else (self.store.head() orelse store_mod.Head{ .number = 0, .hash = @splat(0) }).hash;
        if (self.cfg.follow) try self.dropPeerSegs(tail_peer) else try self.banKey(tail_peer);
    }

    /// Ban a peer by key (if still connected) and drop its unlinked segments.
    fn banKey(self: *Downloader, key: Id) !void {
        for (self.mgr.slots, 0..) |_, i| {
            const s = self.mgr.slotCopy(i);
            if (s.used and std.mem.eql(u8, &s.key, &key)) self.mgr.report(@intCast(i), s.gen, .bad, 0);
        }
        try self.dropPeerSegs(key);
    }

    fn dropPeerSegs(self: *Downloader, key: Id) !void {
        var drop: std.ArrayList(u64) = .empty;
        defer drop.deinit(self.gpa);
        var it = self.segs.iterator();
        while (it.next()) |e| if (std.mem.eql(u8, &e.value_ptr.peer, &key)) try drop.append(self.gpa, e.key_ptr.*);
        for (drop.items) |k| {
            const s = self.segs.fetchRemove(k).?.value;
            try self.insertHTask(.{ .start = s.start, .count = s.hs.len, .avoid = key, .avoid_until = std.math.maxInt(i64) });
            self.freeSeg(s);
        }
    }

    // --- commit ----------------------------------------------------------------------------

    fn commit(self: *Downloader) !void {
        var block: std.ArrayList(u8) = .empty;
        defer block.deinit(self.gpa);
        while (self.reorg == null and self.committed < self.confirmed_end and self.committed <= self.cfg.last and self.store.room() > 0) {
            const n = self.committed;
            const body = self.bodies.get(n) orelse break;
            const h = self.header(n);
            const b = try rlp.decode(body);
            block.clearRetainingCapacity();
            const m = try rlp.beginList(&block, self.gpa);
            try block.appendSlice(self.gpa, h.raw);
            try block.appendSlice(self.gpa, b.payload);
            rlp.endList(&block, m);
            try self.store.put(n, h.hash, block.items);
            _ = self.bodies.remove(n);
            self.freeBody(body);
            self.committed += 1;
        }
        // Drop committed headers from memory now and then (follow mode keeps the last
        // `reorg_depth` for the fork-point search).
        const drop = (self.committed - self.base) -| (if (self.cfg.follow) self.cfg.reorg_depth else 0);
        if (drop >= 4096) {
            for (self.linked.items[0..drop]) |h| self.gpa.free(h.raw);
            const rest = self.linked.items.len - drop;
            std.mem.copyForwards(eth.Header, self.linked.items[0..rest], self.linked.items[drop..]);
            self.linked.shrinkRetainingCapacity(rest);
            self.base += drop;
        }
    }

    /// Follow mode: two distinct peers offered a chain that does not link onto our
    /// committed one. Ask one of them for the headers below the parent its chain names
    /// (reverse, `reorg_depth`) to find where it leaves ours.
    fn resolveFork(self: *Downloader) !void {
        if (!self.cfg.follow or self.reorg != null or self.fork_inflight or self.fork_peers.items.len < 2) return;
        var buf: [64]peers.PeerInfo = undefined;
        for (self.mgr.idlePeers(&buf)) |p| {
            var is_fork_peer = false;
            for (self.fork_peers.items) |k| is_fork_peer = is_fork_peer or std.mem.eql(u8, &k, &p.key);
            if (!is_fork_peer) continue;
            const tag = self.next_tag;
            self.next_tag += 1;
            if (!self.mgr.submit(p.slot, p.gen, tag, .{ .headers = .{ .origin = .{ .hash = self.fork_parent }, .limit = self.cfg.reorg_depth, .reverse = true } })) continue;
            try self.inflight.put(self.gpa, tag, .{ .kind = .{ .fork = self.fork_parent }, .slot = p.slot, .gen = p.gen, .peer = p.key, .started = self.nowMs(), .epoch = self.epoch });
            self.fork_inflight = true;
            self.stats.header_reqs += 1;
            return;
        }
    }

    /// Hash of our committed block `n`: from the linked headers, or (after a restart they
    /// start at the store head) from the store; null if unknown.
    fn committedHash(self: *Downloader, n: u64) ?[32]u8 {
        if (n >= self.committed) return null;
        if (n >= self.base and n < self.linkedEnd()) return self.header(n).hash;
        const b = (self.store.get(self.gpa, n) catch return null) orelse return null;
        defer self.gpa.free(b);
        return store_mod.blockHash(b) catch null;
    }

    fn onFork(self: *Downloader, inf: Inflight, parent: [32]u8, payload: []const u8, latency: i64) !void {
        self.fork_inflight = false;
        const hs = self.parseHeaders(payload, .{ .origin = .{ .hash = parent }, .limit = self.cfg.reorg_depth, .reverse = true }) catch |e| {
            self.stats.bad_headers += 1;
            return self.bad(inf, e);
        };
        defer self.freeSeg(.{ .start = 0, .hs = hs, .peer = inf.peer });
        if (hs.len == 0) return; // asked again on the next tip fork
        self.mgr.report(inf.slot, inf.gen, .good, latency);
        // Newest first: the first header whose parent is our committed block at that height.
        for (hs) |h| {
            if (h.number == 0) break;
            const ours = self.committedHash(h.number - 1) orelse continue;
            if (!std.mem.eql(u8, &ours, &h.parent_hash)) continue;
            const f = h.number - 1;
            if (f + 1 >= self.committed) { // links onto our head after all: nothing to undo
                self.fork_peers.clearRetainingCapacity();
                return;
            }
            self.reorg = .{ .number = f, .hash = ours };
            self.stats.reorgs += 1;
            self.stats.reorg_depth_max = @max(self.stats.reorg_depth_max, self.committed - 1 - f);
            return;
        }
        self.stats.deep_forks += 1;
        self.fork_peers.clearRetainingCapacity();
    }

    /// Follow mode, after a `reorg`: the caller has moved its store back to `to` (the fork
    /// point); drop everything above it and continue from `to + 1`.
    pub fn rewind(self: *Downloader, to: store_mod.Head) void {
        const next = to.number + 1;
        if (next >= self.base) {
            const keep: usize = @intCast(@min(next - self.base, self.linked.items.len));
            for (self.linked.items[keep..]) |h| self.gpa.free(h.raw);
            self.linked.shrinkRetainingCapacity(keep);
        } else {
            for (self.linked.items) |h| self.gpa.free(h.raw);
            self.linked.clearRetainingCapacity();
            self.base = next;
        }
        self.linked_segs.clearRetainingCapacity();
        var si = self.segs.valueIterator();
        while (si.next()) |s| self.freeSeg(s.*);
        self.segs.clearRetainingCapacity();
        self.htasks.clearRetainingCapacity();
        for (self.btasks.items) |t| self.gpa.free(t.nums);
        self.btasks.clearRetainingCapacity();
        var bi = self.bodies.valueIterator();
        while (bi.next()) |b| self.freeBody(b.*);
        self.bodies.clearRetainingCapacity();
        // Answers to requests in flight are ignored (unknown tags).
        var ii = self.inflight.valueIterator();
        while (ii.next()) |f| if (f.kind == .bodies) self.gpa.free(f.kind.bodies.nums);
        self.inflight.clearRetainingCapacity();
        self.confirm_inflight = false;
        self.probe_inflight = false;
        self.fork_inflight = false;
        self.next_probe_ms = 0;
        self.dissent.clearRetainingCapacity();
        self.fork_peers.clearRetainingCapacity();
        self.epoch +%= 1;
        self.committed = next;
        self.confirmed_end = next;
        self.next_task = next;
        self.body_next = next;
        self.last_hash = to.hash;
        self.reorg = null;
    }

    fn sweep(self: *Downloader) !void {
        const now = self.nowMs();
        var late: std.ArrayList(u64) = .empty;
        defer late.deinit(self.gpa);
        var it = self.inflight.iterator();
        while (it.next()) |e| if (now - e.value_ptr.started > self.cfg.inflight_timeout_ms) try late.append(self.gpa, e.key_ptr.*);
        for (late.items) |tag| {
            const inf = self.inflight.fetchRemove(tag).?.value;
            if (inf.kind == .bodies and inf.epoch != self.epoch) {
                self.gpa.free(inf.kind.bodies.nums);
                continue;
            }
            self.stats.timeouts += 1;
            self.mgr.report(inf.slot, inf.gen, .timeout, 0);
            try self.requeue(inf, true);
        }
    }
};

// ---------------------------------------------------------------------------
// Tests: real sockets, real RLPx, scripted peers (`p2p/testpeer.zig`).

const testing = std.testing;
const testpeer = p2p.testpeer;
const secp = p2p.secp;
const keccak = @import("../keccak.zig").hash;

fn mgrConfig(chain: *const testpeer.Chain, seed: u8) peers.Config {
    return .{
        .net = chain.network(),
        .sk = @splat(seed),
        .allow_private = true,
        .dial_interval_ms = 0,
        .dial_timeout_ms = 2000,
        .redial_min_ms = 200,
        .too_many_backoff_ms = 200,
        .fail_backoff_ms = 200,
        .request_timeout_ms = 300,
        .frame_timeout_ms = 2000,
        .ping_interval_ms = 1000,
    };
}

const Rig = struct {
    servers: std.ArrayList(*testpeer.Server) = .empty,
    mgr: *peers.Manager,
    mem: store_mod.MemStore,
    dl: Downloader,

    fn deinit(self: *Rig) void {
        self.mgr.stop();
        for (self.servers.items) |s| s.stop();
        self.servers.deinit(testing.allocator);
        self.dl.deinit();
        self.mem.deinit();
        self.mgr.deinit();
    }
};

fn rig(r: *Rig, chain: *const testpeer.Chain, ss: []const struct { chain: ?*const testpeer.Chain = null, opts: testpeer.Options }, cfg: Config) !void {
    const gpa = testing.allocator;
    const io = testing.io;
    r.* = .{ .mgr = try peers.Manager.init(gpa, io, mgrConfig(chain, 0x70)), .mem = .init(gpa), .dl = undefined };
    for (ss) |s| try addServer(r, s.chain orelse chain, s.opts);
    r.dl = .init(gpa, io, r.mgr, r.mem.store(), cfg);
}

fn addServer(r: *Rig, chain: *const testpeer.Chain, opts: testpeer.Options) !void {
    const srv = try testpeer.Server.start(testing.allocator, testing.io, chain, opts, @intCast(0x80 + r.servers.items.len));
    try r.servers.append(testing.allocator, srv);
    _ = r.mgr.addCandidate(srv.node(), 1);
}

/// Step until `n` peers are established (≤ 5 s).
fn waitPeers(r: *Rig, n: u32) !void {
    const t0 = r.dl.nowMs();
    while (r.mgr.counts().established < n and r.dl.nowMs() - t0 < 5000) _ = try r.dl.step(20);
    try testing.expectEqual(n, r.mgr.counts().established);
}

fn expectChain(r: *Rig, chain: *const testpeer.Chain, last: u64) !void {
    try testing.expect(r.dl.done());
    try testing.expectEqual(last + 1, r.mem.blocks.items.len);
    for (0..last + 1) |i| {
        const want = try chain.blockRlp(testing.allocator, i);
        defer testing.allocator.free(want);
        try testing.expectEqualSlices(u8, want, r.mem.blocks.items[i]);
        try testing.expectEqualSlices(u8, &chain.headers[i].hash, &r.mem.hashes.items[i]);
    }
}

fn runFor(r: *Rig, ms: i64) !void {
    const deadline = r.dl.nowMs() + ms;
    _ = try r.dl.run(deadline);
}

test "download: three honest peers in parallel (eth/69 + eth/68), short answers, empty bodies skipped" {
    var chain = try testpeer.Chain.init(testing.allocator, 1000);
    defer chain.deinit();
    var r: Rig = undefined;
    try rig(&r, &chain, &.{
        .{ .opts = .{} },
        .{ .opts = .{ .eth68 = true } },
        .{ .opts = .{ .max_items = 50 } },
    }, .{ .genesis_hash = chain.genesis(), .last = 999, .body_batch = 64 });
    defer r.deinit();
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 999);
    var serving: usize = 0;
    for (r.servers.items) |s| {
        if (s.stats().header_reqs + s.stats().body_reqs > 0) serving += 1;
    }
    try testing.expect(serving >= 2);
    try testing.expect(r.dl.stats.short > 0);
    try testing.expect(r.dl.stats.bodies_skipped_empty > 0);
    try testing.expect(r.dl.stats.confirms >= 1);
    try testing.expectEqual(@as(u64, 0), r.dl.stats.bad_headers + r.dl.stats.bad_bodies);
}

test "download: broken parent link inside an answer → peer banned, batch refetched" {
    var chain = try testpeer.Chain.init(testing.allocator, 1000);
    defer chain.deinit();
    var r: Rig = undefined;
    try rig(&r, &chain, &.{
        .{ .opts = .{ .behavior = .bad_link, .bad_at = 100 } },
        .{ .opts = .{ .behavior = .bad_link, .bad_at = 300 } },
        .{ .opts = .{} },
        .{ .opts = .{} },
    }, .{ .genesis_hash = chain.genesis(), .last = 999 });
    defer r.deinit();
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 999);
    try testing.expect(r.dl.stats.bad_headers >= 1);
    try testing.expect(r.mgr.stats.bans >= 1);
}

test "download: wrong transactions root → peer banned, bodies refetched" {
    var chain = try testpeer.Chain.init(testing.allocator, 400);
    defer chain.deinit();
    var r: Rig = undefined;
    try rig(&r, &chain, &.{
        .{ .opts = .{ .behavior = .bad_body } },
        .{ .opts = .{ .behavior = .bad_body } },
        .{ .opts = .{} },
        .{ .opts = .{} }, // two honest peers: confirmation needs two
    }, .{ .genesis_hash = chain.genesis(), .last = 399, .body_batch = 16 });
    defer r.deinit();
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 399);
    try testing.expect(r.dl.stats.bad_bodies >= 1);
    try testing.expect(r.mgr.stats.bans >= 1);
}

test "download: silent and empty peers → timeouts / empty answers, work reassigned" {
    var chain = try testpeer.Chain.init(testing.allocator, 500);
    defer chain.deinit();
    var r: Rig = undefined;
    try rig(&r, &chain, &.{
        .{ .opts = .{ .behavior = .silent } },
        .{ .opts = .{ .behavior = .empty } },
    }, .{ .genesis_hash = chain.genesis(), .last = 499, .avoid_ms = 2000 });
    defer r.deinit();
    // Only the useless peers first: they get the first tasks for sure.
    try waitPeers(&r, 2);
    try addServer(&r, &chain, .{ .delay_ms = 20 });
    try addServer(&r, &chain, .{});
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 499);
    try testing.expect(r.dl.stats.timeouts >= 1);
    try testing.expect(r.dl.stats.empty >= 1);
    try testing.expect(r.dl.stats.requeued >= 2);
}

test "download: a consistent fork from block 50 is never committed (confirmation + rollback)" {
    const gpa = testing.allocator;
    var chain = try testpeer.Chain.init(gpa, 800);
    defer chain.deinit();
    var fork = try testpeer.Chain.initFork(gpa, 800, 50, 0x99);
    defer fork.deinit();
    try testing.expectEqualSlices(u8, &chain.headers[49].hash, &fork.headers[49].hash);
    try testing.expect(!std.mem.eql(u8, &chain.headers[50].hash, &fork.headers[50].hash));
    var r: Rig = undefined;
    try rig(&r, &chain, &.{
        .{ .chain = &fork, .opts = .{} },
    }, .{ .genesis_hash = chain.genesis(), .last = 799 });
    defer r.deinit();
    // The forked peer alone first: its chain is linked (unconfirmed) before anyone else joins.
    try waitPeers(&r, 1);
    const t0 = r.dl.nowMs();
    while (r.dl.linkedEnd() < 800 and r.dl.nowMs() - t0 < 5000) _ = try r.dl.step(20);
    try testing.expectEqual(@as(u64, 800), r.dl.linkedEnd());
    try testing.expectEqual(@as(u64, 0), r.dl.confirmed_end);
    try testing.expectEqual(@as(usize, 0), r.mem.blocks.items.len); // nothing committed unconfirmed
    // Bodies of the unconfirmed fork are fetched meanwhile (and must be dropped on rollback).
    while (r.dl.bodies.count() < 800 and r.dl.nowMs() - t0 < 5000) _ = try r.dl.step(20);
    try testing.expectEqual(@as(u32, 800), r.dl.bodies.count());
    try addServer(&r, &chain, .{});
    try addServer(&r, &chain, .{ .delay_ms = 10 });
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 799);
    try testing.expect(r.dl.stats.rollbacks >= 1);
    try testing.expect(r.mgr.stats.bans >= 1);
}

test "download: segments from two chains are never joined (parent link across answers)" {
    const gpa = testing.allocator;
    var chain = try testpeer.Chain.init(gpa, 800);
    defer chain.deinit();
    var fork = try testpeer.Chain.initFork(gpa, 800, 400, 0x77); // same as `chain` below 400
    defer fork.deinit();
    var r: Rig = undefined;
    // Two header tasks at a time ahead of the commit point.
    try rig(&r, &chain, &.{.{ .opts = .{} }}, .{ .genesis_hash = chain.genesis(), .last = 799, .lookahead = 384 });
    defer r.deinit();
    try waitPeers(&r, 1);
    const t0 = r.dl.nowMs();
    while (r.dl.linkedEnd() < 384 and r.dl.nowMs() - t0 < 5000) _ = try r.dl.step(20);
    try testing.expectEqual(@as(u64, 384), r.dl.linkedEnd());
    // The forked peer confirms 0..383 (same chain there); from 384 on, both serve segments of
    // their own chain in parallel: a fork segment must never be linked onto honest blocks or
    // the other way round.
    try addServer(&r, &fork, .{});
    try addServer(&r, &chain, .{ .delay_ms = 5 });
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 799);
}

fn testSeg(chain: *const testpeer.Chain, start: usize, n: usize, peer: u8) !Seg {
    const hs = try testing.allocator.alloc(eth.Header, n);
    for (hs, chain.headers[start .. start + n]) |*h, src| {
        h.* = src;
        h.raw = try testing.allocator.dupe(u8, src.raw);
    }
    return .{ .start = start, .hs = hs, .peer = @splat(peer) };
}

test "link: a segment whose first parent is not the linked tip is refused (no network)" {
    const gpa = testing.allocator;
    var chain = try testpeer.Chain.init(gpa, 600);
    defer chain.deinit();
    var fork = try testpeer.Chain.initFork(gpa, 600, 200, 0x55); // = chain below 200
    defer fork.deinit();
    const m = try peers.Manager.init(gpa, testing.io, mgrConfig(&chain, 0x71));
    defer m.deinit();
    var mem: store_mod.MemStore = .init(gpa);
    defer mem.deinit();
    var dl: Downloader = .init(gpa, testing.io, m, mem.store(), .{ .genesis_hash = chain.genesis(), .last = 599 });
    defer dl.deinit();
    try dl.segs.put(gpa, 0, try testSeg(&chain, 0, 192, 1));
    try dl.link();
    try testing.expectEqual(@as(u64, 192), dl.linkedEnd());
    // 192..383 of the fork: its parent at 192 is honest block 191 (fork starts at 200) → links.
    try dl.segs.put(gpa, 192, try testSeg(&fork, 192, 192, 2));
    try dl.link();
    try testing.expectEqual(@as(u64, 384), dl.linkedEnd());
    try testing.expectEqual(@as(u64, 192), dl.confirmed_end); // peer 2 continued peer 1's chain
    // Honest 384..575: its parent is honest 383, not the fork's 383 → refused, requeued.
    try dl.segs.put(gpa, 384, try testSeg(&chain, 384, 192, 3));
    try dl.link();
    try testing.expectEqual(@as(u64, 384), dl.linkedEnd());
    try testing.expectEqual(@as(u64, 1), dl.stats.link_fail);
    try testing.expectEqual(@as(usize, 1), dl.dissent.items.len);
    // A second peer saying the same rolls the unconfirmed fork tail back to 192.
    try dl.segs.put(gpa, 384, try testSeg(&chain, 384, 192, 4));
    try dl.link();
    try testing.expectEqual(@as(u64, 192), dl.linkedEnd());
    try testing.expectEqual(@as(u64, 1), dl.stats.rollbacks);
    // Refetched honest 192..383 then links, and so does 384..575.
    try dl.segs.put(gpa, 192, try testSeg(&chain, 192, 192, 3));
    try dl.segs.put(gpa, 384, try testSeg(&chain, 384, 192, 4));
    try dl.link();
    try testing.expectEqual(@as(u64, 576), dl.linkedEnd());
    try testing.expectEqualSlices(u8, &chain.headers[575].hash, &dl.last_hash);
}

test "download: resume from a store head" {
    const gpa = testing.allocator;
    var chain = try testpeer.Chain.init(gpa, 300);
    defer chain.deinit();
    var r: Rig = undefined;
    try rig(&r, &chain, &.{ .{ .opts = .{} }, .{ .opts = .{} } }, .{ .genesis_hash = chain.genesis(), .last = 299 });
    defer r.deinit();
    // Pre-fill blocks 0..99 and restart the downloader on top.
    for (0..100) |i| {
        const b = try chain.blockRlp(gpa, i);
        defer gpa.free(b);
        try r.mem.store().put(i, chain.headers[i].hash, b);
    }
    r.dl.deinit();
    r.dl = .init(gpa, testing.io, r.mgr, r.mem.store(), .{ .genesis_hash = chain.genesis(), .last = 299 });
    try testing.expectEqual(@as(u64, 100), r.dl.committed);
    try runFor(&r, 20_000);
    try expectChain(&r, &chain, 299);
}
