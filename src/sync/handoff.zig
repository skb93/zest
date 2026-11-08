//! Snap sync → full sync hand-off (PRODUCTION P3): turn a store whose state was snap-synced
//! at a pivot block (`snap.Syncer.finish`: state head = pivot number / hash / root, no chain
//! data) into a chain store whose base is the pivot, so the full-sync pipeline
//! (`pipeline.zig`) continues from pivot + 1 and then follows the head.
//!
//!   1. **Anchor headers**: GetBlockHeaders(origin = pivot hash, 257, reverse) from one peer:
//!      the pivot header and the 256 below it. The answer authenticates itself: the first
//!      header must hash to the pivot hash we already trust (two peers agreed on it when the
//!      pivot was chosen, and the snapped state verified against its root), every next one
//!      must be the previous one's parent (`eth.verifyHeaders`). 256 = the BLOCKHASH window:
//!      the first blocks above the pivot reach down to pivot − 255 (`Tree.ancestry` reads the
//!      canonical index below the tree's root). EIP-2935's 8,191-block history is in the state
//!      (the history contract's storage), nothing to fetch for it.
//!   2. **The pivot's body + receipts**: GetBlockBodies / GetReceipts for the pivot hash,
//!      checked against its transactions / withdrawals / receipts roots (eth/69 receipts are
//!      rebuilt into consensus encodings first, blooms from the logs). With them the pivot is
//!      a complete stored block: served to peers, its txs indexed, eth/69 `earliestBlock` =
//!      the pivot. Below it the chain DB has headers only (256) and nothing else — the
//!      "no history" mode: `historyRange()` = pivot..head, bodies/receipts below are absent.
//!   3. **Root check + commit**: the pivot header's state root must equal both the store
//!      head's root and the root of the state actually stored (`snap.localRootOf`: records +
//!      flat state). Then ONE transaction: `chaindb.putAnchoredBase` (base = pivot, anchors,
//!      body, receipts, canonical index, fork choice head = pivot) + the state's base commit
//!      (`Db.snapCommitBase`, same head). A crash before it leaves the store "snapped" (the
//!      hand-off reruns); after it, `Tree.open` restores the tree at the pivot.
//!
//! `status` tells what a store needs: `.empty` (no state: snap sync, maybe resuming from its
//! progress keys), `.snapped` (hand-off pending), `.ready` (a chain base: open the tree and
//! run the pipeline).
//!
//! Peers: bad data (wrong hash / broken links / root mismatch) → `report(.bad)` (ban); empty
//! or short → `.empty`, another peer is asked; timeouts → another peer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const p2p = @import("../p2p/p2p.zig");
const peers = p2p.peers;
const eth = p2p.eth;
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const blk = @import("../chain/block.zig");
const statedb = @import("../db/statedb.zig");
const chaindb = @import("../db/chaindb.zig");
const snap = @import("snap.zig");

pub const Hash = [32]u8;

pub const Status = enum { empty, snapped, ready };

/// What the store at `db` needs next (see the file comment).
pub fn status(db: *statedb.Db) !Status {
    _ = try db.getHead() orelse return .empty;
    const r = try chaindb.Reader.of(db);
    return if (try r.base() == null) .snapped else .ready;
}

pub const Options = struct {
    /// Headers below the pivot to store (the BLOCKHASH window).
    ancestors: u64 = 256,
    /// Fetch + store the pivot's own body and receipts.
    full_base: bool = true,
    timeout_ms: i64 = 120_000,
    verbose: bool = false,
};

pub const Stats = struct {
    header_reqs: u32 = 0,
    body_reqs: u32 = 0,
    receipt_reqs: u32 = 0,
    bad: u32 = 0,
    empty: u32 = 0,
    timeouts: u32 = 0,
    gone: u32 = 0,
    ms: i64 = 0,
    last_bad: ?anyerror = null,
};

/// The verified pieces (arena-owned).
pub const Anchor = struct {
    arena: std.heap.ArenaAllocator,
    pivot: blk.Header,
    /// Oldest first, ending at pivot − 1.
    ancestors: []blk.Header,
    block: ?blk.Block = null,
    raw_len: u64 = 0,
    /// Consensus encodings.
    receipts: []const []const u8 = &.{},

    pub fn deinit(a: *Anchor) void {
        a.arena.deinit();
    }
};

const Phase = enum { headers, body, receipts, done };

const Pending = struct { tag: u64, slot: u32, gen: u32, key: peers.Id, eth_version: u64, phase: Phase };

fn nowMs(io: Io) i64 {
    return @intCast(@divFloor(Io.Clock.awake.now(io).nanoseconds, std.time.ns_per_ms));
}

/// Fetch and verify the anchor headers, the pivot's body and receipts for state head `head`
/// from the manager's peers (the caller runs nothing else on `mgr` meanwhile).
pub fn fetch(gpa: Allocator, io: Io, mgr: *peers.Manager, head: statedb.Head, chain_id: u256, opts: Options, st: *Stats) !Anchor {
    var a: Anchor = .{ .arena = .init(gpa), .pivot = undefined, .ancestors = &.{} };
    errdefer a.deinit();
    const ar = a.arena.allocator();
    const t0 = nowMs(io);
    defer st.ms = nowMs(io) - t0;
    const deadline = t0 + opts.timeout_ms;
    var phase: Phase = .headers;
    var pending: ?Pending = null;
    var tag: u64 = 1 << 40;
    var rr: usize = 0;
    var done: std.ArrayList(peers.Completion) = .empty;
    defer {
        for (done.items) |c| if (c.result == .ok) gpa.free(c.result.ok.payload);
        done.deinit(gpa);
    }
    var pivot_eth: eth.Header = undefined;
    const n_hdr: u64 = @min(opts.ancestors + 1, head.number + 1);
    while (phase != .done) {
        if (nowMs(io) > deadline) return error.Timeout;
        mgr.tick();
        if (pending == null) {
            var buf: [64]peers.PeerInfo = undefined;
            const idle = mgr.idlePeers(&buf);
            if (idle.len > 0) {
                const p = idle[rr % idle.len];
                rr +%= 1;
                tag += 1;
                const h1 = [_]Hash{head.hash};
                const req: peers.Request = switch (phase) {
                    .headers => .{ .headers = .{ .origin = .{ .hash = head.hash }, .limit = n_hdr, .reverse = true } },
                    .body => .{ .bodies = &h1 },
                    .receipts => .{ .receipts = &h1 },
                    .done => unreachable,
                };
                if (mgr.submit(p.slot, p.gen, tag, req)) {
                    pending = .{ .tag = tag, .slot = p.slot, .gen = p.gen, .key = p.key, .eth_version = p.eth_version, .phase = phase };
                    switch (phase) {
                        .headers => st.header_reqs += 1,
                        .body => st.body_reqs += 1,
                        .receipts => st.receipt_reqs += 1,
                        .done => {},
                    }
                }
            }
        }
        for (done.items) |c| if (c.result == .ok) gpa.free(c.result.ok.payload);
        done.clearRetainingCapacity();
        try mgr.waitCompletions(&done, 200);
        for (done.items) |c| {
            const pd = pending orelse continue;
            if (c.tag != pd.tag) continue;
            pending = null;
            switch (c.result) {
                .gone => st.gone += 1,
                .timeout => {
                    st.timeouts += 1;
                    mgr.report(c.slot, c.gen, .timeout, 0);
                },
                .ok => |r| {
                    const ok = switch (pd.phase) {
                        .headers => onHeaders(ar, r.payload, head, n_hdr, &a, &pivot_eth),
                        .body => onBody(gpa, ar, r.payload, &pivot_eth, chain_id, &a),
                        .receipts => onReceipts(ar, r.payload, pd.eth_version, &a),
                        .done => unreachable,
                    };
                    if (ok) |got| {
                        if (!got) {
                            st.empty += 1;
                            mgr.report(c.slot, c.gen, .empty, 0);
                            continue;
                        }
                        mgr.report(c.slot, c.gen, .good, r.latency_ms);
                        phase = switch (pd.phase) {
                            .headers => if (opts.full_base) .body else .done,
                            .body => .receipts,
                            .receipts, .done => .done,
                        };
                        if (opts.verbose) std.debug.print("[handoff] {t} from slot {d} ok\n", .{ pd.phase, c.slot });
                    } else |e| {
                        st.bad += 1;
                        st.last_bad = e;
                        if (opts.verbose) std.debug.print("[handoff] {t} from slot {d}: {t} (banned)\n", .{ pd.phase, c.slot, e });
                        mgr.report(c.slot, c.gen, .bad, 0);
                    }
                },
            }
        }
    }
    return a;
}

/// Headers pivot, pivot − 1, … (reverse): true if complete and valid, false if empty/short.
fn onHeaders(ar: Allocator, payload: []const u8, head: statedb.Head, n: u64, a: *Anchor, pivot_eth: *eth.Header) !bool {
    var r = try eth.decodeResponse(payload);
    if (r.count == 0 or r.count < n) return false;
    if (r.count > n) return error.TooMany;
    const hs = try ar.alloc(eth.Header, r.count);
    for (hs) |*h| {
        const item = (try r.items.next()) orelse return error.BadMessage;
        h.* = try eth.parseHeader(item);
        h.raw = try ar.dupe(u8, item.raw);
    }
    try eth.verifyHeaders(.{ .origin = .{ .hash = head.hash }, .limit = n, .reverse = true }, hs);
    if (hs[0].number != head.number) return error.WrongNumber;
    const full = try ar.alloc(blk.Header, hs.len);
    for (hs, 0..) |h, i| {
        const d = try blk.decodeHeader(try rlp.validate(h.raw));
        if (!std.mem.eql(u8, &d.hash, &h.hash)) return error.BadHeader;
        full[hs.len - 1 - i] = d; // oldest first
    }
    const pivot = full[full.len - 1];
    if (!std.mem.eql(u8, &pivot.state_root, &head.state_root)) return error.PivotRootMismatch;
    a.pivot = pivot;
    a.ancestors = full[0 .. full.len - 1];
    pivot_eth.* = hs[0];
    return true;
}

fn onBody(gpa: Allocator, ar: Allocator, payload: []const u8, h: *const eth.Header, chain_id: u256, a: *Anchor) !bool {
    var r = try eth.decodeResponse(payload);
    if (r.count == 0) return false;
    if (r.count != 1) return error.TooMany;
    const item = (try r.items.next()) orelse return error.BadMessage;
    _ = try eth.verifyBody(gpa, h, item);
    // Block RLP = list(header ‖ the body's three items).
    var full: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&full, ar);
    try full.appendSlice(ar, h.raw);
    try full.appendSlice(ar, item.payload);
    rlp.endList(&full, m);
    const b = try blk.decodeBlock(ar, full.items, chain_id);
    if (!std.mem.eql(u8, &b.header.hash, &h.hash)) return error.BadBody;
    a.block = b;
    a.raw_len = full.items.len;
    return true;
}

fn onReceipts(ar: Allocator, payload: []const u8, eth_version: u64, a: *Anchor) !bool {
    var r = try eth.decodeResponse(payload);
    if (r.count == 0) return false;
    if (r.count != 1) return error.TooMany;
    const item = (try r.items.next()) orelse return error.BadMessage;
    var it = try item.list();
    const n = try it.count();
    const b = a.block.?;
    if (n != b.txs.len) return error.ReceiptCount;
    const out = try ar.alloc([]const u8, n);
    for (out) |*o| {
        const x = (try it.next()) orelse return error.BadMessage;
        o.* = if (eth_version >= 69)
            try chaindb.receiptFrom69(ar, x)
        else if (x.kind == .bytes) try ar.dupe(u8, x.payload) else try ar.dupe(u8, x.raw);
    }
    if (!std.mem.eql(u8, &(try trie.orderedRoot(ar, out)), &a.pivot.receipts_root)) return error.ReceiptsRootMismatch;
    a.receipts = out;
    return true;
}

/// Mutation switches for the tests (never set outside them).
pub const Unsafe = struct { skip_root_check: bool = false, skip_ancestors: bool = false };

/// Step 3: check the pivot's root against the store, commit the chain base (one txn).
pub fn commit(db: *statedb.Db, gpa: Allocator, a: *const Anchor, unsafe: Unsafe) !void {
    const h = try db.getHead() orelse return error.NoState;
    if (h.number != a.pivot.number or !std.mem.eql(u8, &h.hash, &a.pivot.hash)) return error.PivotMismatch;
    if (!unsafe.skip_root_check) {
        if (!std.mem.eql(u8, &h.state_root, &a.pivot.state_root)) return error.PivotRootMismatch;
        // The state actually stored (not just the head record) is the pivot's.
        if (!std.mem.eql(u8, &(try snap.localRootOf(db, gpa)), &a.pivot.state_root)) return error.PivotRootMismatch;
    }
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const full: ?chaindb.BaseBlock = if (a.block) |*b| .{ .block = b, .raw_len = a.raw_len, .receipts = a.receipts } else null;
    errdefer db.abort();
    try chaindb.putAnchoredBase(db, arena.allocator(), &a.pivot, if (unsafe.skip_ancestors) &.{} else a.ancestors, full);
    try db.snapCommitBase(h.number, h.hash, h.state_root);
}

/// `fetch` + `commit` if the store is `.snapped`; nothing if `.ready`.
pub fn run(gpa: Allocator, io: Io, mgr: *peers.Manager, db: *statedb.Db, chain_id: u256, opts: Options, st: *Stats) !void {
    switch (try status(db)) {
        .empty => return error.NoState,
        .ready => return,
        .snapped => {},
    }
    const head = (try db.getHead()).?;
    db.abort(); // no read transaction held across the network phase
    var a = try fetch(gpa, io, mgr, head, chain_id, opts, st);
    defer a.deinit();
    try commit(db, gpa, &a, .{});
}

test {
    _ = @import("handoff_test.zig");
}
