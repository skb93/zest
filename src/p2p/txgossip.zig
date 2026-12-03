//! eth/68 transaction gossip: NewPooledTransactionHashes (types, sizes, hashes) announcements,
//! GetPooledTransactions / PooledTransactions fetches and serving, Transactions broadcasts —
//! one `Gossip` per peer manager, driven from the session threads (`peers.zig`).
//!
//! Policy (go-ethereum `eth/handler.go` BroadcastTransactions + `eth/fetcher/tx_fetcher.go`):
//!   * every received tx goes through the pool (`TxPool.add` = `chain/pool.zig` `Pool.add`,
//!     incl. the blob pool's KZG checks) **before** it is passed on; only txs the pool accepted
//!     are propagated;
//!   * propagation of a newly pooled tx: to the peers that do not know it — ⌊√n⌋ of them get the
//!     full tx (a Transactions message; only plain txs ≤ `max_broadcast_size` 4 KiB), the rest
//!     an announcement; blob txs (type 3) and large txs are announced only;
//!   * a peer "knows" a hash once it announced it, sent it, or we sent / announced it to it:
//!     never re-announced to its source, never twice to a peer (bounded per-peer FIFO sets of
//!     `max_known` 32,768 hashes);
//!   * announcements: hashes we neither pool nor track nor recently finished are tracked with
//!     their announced type and size and every announcer (≤ 8); after `arrive_ms` (500 ms, time
//!     for a direct broadcast to arrive) a peer that announced them is asked —
//!     GetPooledTransactions ≤ 256 hashes / 128 KiB of announced size, one request in flight
//!     per peer, `fetch_timeout_ms` (5 s); not delivered / timed out → the next announcer;
//!     ≤ `max_peer_announces` (4,096) tracked hashes per peer, ≤ `max_tracked` (32,768) overall;
//!   * a delivered tx must have been requested and match the announced type and size (blob txs:
//!     the size of the network form incl. the sidecar), else the peer is in breach;
//!   * finished hashes (delivered, rejected, given up) are kept in a bounded `recent` set
//!     (16,384) so they are not fetched again right away (an underpriced or invalid tx is
//!     announced by every peer that has it);
//!   * GetPooledTransactions is served from the pool in request order, unknown hashes skipped,
//!     ≤ 256 txs / 2 MiB soft limit; blob txs in network form (with their sidecars);
//!   * a new session gets our pool's hashes announced (≤ 512, geth `syncTransactions`).
//! Penalties (applied by the session loop): malformed messages, unrequested deliveries,
//! type/size mismatches and blob txs in a Transactions message → `protocol_breach` + ban;
//! a tx the pool rejects for something that is the sender's fault (bad encoding, signature,
//! chain id, sidecar / KZG proof) → `Fault.bad_tx` (score −10). State-dependent rejections
//! (nonce too low, underpriced, pool full, insufficient funds …) are not the peer's fault.

const std = @import("std");
const rlp = @import("../rlp.zig");
const keccak = @import("../keccak.zig").hash;
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Hash = [32]u8;

pub const max_announce_items = 4096;
pub const max_broadcast_size = 4096;
pub const max_tx_packet = 100 * 1024;
pub const max_retrievals = 256;
pub const max_retrieval_size = 128 * 1024;
pub const max_serve_bytes = 2 << 20;
pub const max_serve_txs = 256;
pub const max_announcers = 8;

pub const Options = struct {
    arrive_ms: i64 = 500,
    fetch_timeout_ms: i64 = 5000,
    max_known: usize = 32768,
    max_peer_announces: usize = 4096,
    max_tracked: usize = 32768,
    max_recent: usize = 16384,
    /// Announce the pool's hashes to a new session.
    sync_on_connect: bool = true,
    /// Test switch (mutation checks): do not mark the source of a tx as knowing it.
    unsafe_forget_source: bool = false,
    /// Test switch (mutation checks): propagate txs the pool rejected.
    unsafe_skip_validation: bool = false,
};

// --- codecs ---------------------------------------------------------------------------------

pub const Error = error{BadMessage} || Allocator.Error;

pub const Announcement = struct { types: []const u8, sizes: []u32, hashes: []Hash };

/// eth/68 NewPooledTransactionHashes: `[types: B, [size: P, …], [hash: B_32, …]]`.
pub fn encodeAnnounce(gpa: Allocator, types: []const u8, sizes: []const u32, hashes: []const Hash) Error![]u8 {
    std.debug.assert(types.len == sizes.len and sizes.len == hashes.len);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendBytes(&out, gpa, types);
    const s = try rlp.beginList(&out, gpa);
    for (sizes) |x| try rlp.appendUint(&out, gpa, x);
    rlp.endList(&out, s);
    const h = try rlp.beginList(&out, gpa);
    for (hashes) |*x| try rlp.appendBytes(&out, gpa, x);
    rlp.endList(&out, h);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

fn nextItem(it: *rlp.Iterator) Error!rlp.Item {
    return (it.next() catch return error.BadMessage) orelse error.BadMessage;
}

pub fn decodeAnnounce(ar: Allocator, payload: []const u8) Error!Announcement {
    const top = rlp.decode(payload) catch return error.BadMessage;
    var it = top.list() catch return error.BadMessage;
    const types = (try nextItem(&it)).bytes() catch return error.BadMessage;
    var sit = (try nextItem(&it)).list() catch return error.BadMessage;
    var hit = (try nextItem(&it)).list() catch return error.BadMessage;
    if (it.rest.len != 0) return error.BadMessage;
    if (types.len > max_announce_items) return error.BadMessage;
    const n = types.len;
    const sizes = try ar.alloc(u32, n);
    const hashes = try ar.alloc(Hash, n);
    for (0..n) |i| {
        sizes[i] = (try nextItem(&sit)).uint(u32) catch return error.BadMessage;
        const h = (try nextItem(&hit)).bytes() catch return error.BadMessage;
        if (h.len != 32) return error.BadMessage;
        hashes[i] = h[0..32].*;
    }
    if (sit.rest.len != 0 or hit.rest.len != 0) return error.BadMessage;
    return .{ .types = types, .sizes = sizes, .hashes = hashes };
}

/// GetPooledTransactions `[id, [hash, …]]`.
pub fn encodeGetPooled(gpa: Allocator, id: u64, hashes: []const Hash) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const h = try rlp.beginList(&out, gpa);
    for (hashes) |*x| try rlp.appendBytes(&out, gpa, x);
    rlp.endList(&out, h);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

pub fn decodeGetPooled(ar: Allocator, payload: []const u8) Error!struct { id: u64, hashes: []Hash } {
    const top = rlp.decode(payload) catch return error.BadMessage;
    var it = top.list() catch return error.BadMessage;
    const id = (try nextItem(&it)).uint(u64) catch return error.BadMessage;
    var hit = (try nextItem(&it)).list() catch return error.BadMessage;
    if (it.rest.len != 0) return error.BadMessage;
    const n = hit.count() catch return error.BadMessage;
    if (n > payload.len / 33 + 1) return error.BadMessage;
    const hashes = try ar.alloc(Hash, n);
    for (hashes) |*x| {
        const h = (try nextItem(&hit)).bytes() catch return error.BadMessage;
        if (h.len != 32) return error.BadMessage;
        x.* = h[0..32].*;
    }
    return .{ .id = id, .hashes = hashes };
}

/// Append one tx in its wire form: a legacy tx is its RLP list, a typed tx (incl. a blob tx in
/// network form) the byte string `type ‖ payload`.
fn appendTx(out: *std.ArrayList(u8), gpa: Allocator, raw: []const u8) Allocator.Error!void {
    if (raw.len > 0 and raw[0] >= 0xc0) try out.appendSlice(gpa, raw) else try rlp.appendBytes(out, gpa, raw);
}

/// Transactions `[tx, …]`.
pub fn encodeTxs(gpa: Allocator, txs: []const []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    for (txs) |t| try appendTx(&out, gpa, t);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

/// PooledTransactions `[id, [tx, …]]`.
pub fn encodePooled(gpa: Allocator, id: u64, txs: []const []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendUint(&out, gpa, id);
    const l = try rlp.beginList(&out, gpa);
    for (txs) |t| try appendTx(&out, gpa, t);
    rlp.endList(&out, l);
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

/// The raw txs of a list (slices into `payload`): list items = legacy txs (their RLP), byte
/// strings = typed txs (`type ‖ payload`, type < 0x7f, ≥ 2 bytes).
fn txList(ar: Allocator, it0: rlp.Iterator) Error![]const []const u8 {
    var it = it0;
    const n = it.count() catch return error.BadMessage;
    if (n > max_announce_items) return error.BadMessage; // before allocating 16 bytes per item
    const out = try ar.alloc([]const u8, n);
    for (out) |*o| {
        const item = try nextItem(&it);
        o.* = switch (item.kind) {
            .list => item.raw,
            .bytes => blk: {
                const b = item.payload;
                if (b.len < 2 or b[0] >= 0x7f) return error.BadMessage;
                break :blk b;
            },
        };
    }
    return out;
}

pub fn decodeTxs(ar: Allocator, payload: []const u8) Error![]const []const u8 {
    const top = rlp.decode(payload) catch return error.BadMessage;
    const it = top.list() catch return error.BadMessage;
    return txList(ar, it);
}

pub fn decodePooled(ar: Allocator, payload: []const u8) Error!struct { id: u64, txs: []const []const u8 } {
    const top = rlp.decode(payload) catch return error.BadMessage;
    var it = top.list() catch return error.BadMessage;
    const id = (try nextItem(&it)).uint(u64) catch return error.BadMessage;
    const l = (try nextItem(&it)).list() catch return error.BadMessage;
    if (it.rest.len != 0) return error.BadMessage;
    return .{ .id = id, .txs = try txList(ar, l) };
}

/// Hash and type of a raw tx in wire form (no signature check): keccak of the canonical
/// encoding — a blob tx in network form hashes as `0x03 ‖ rlp(body)`.
pub fn txIdent(raw: []const u8) Error!struct { hash: Hash, ty: u8 } {
    if (raw.len == 0) return error.BadMessage;
    if (raw[0] >= 0xc0) return .{ .hash = keccak(raw), .ty = 0 };
    if (raw[0] == 0x03 and raw.len > 1) {
        const outer = rlp.decode(raw[1..]) catch return error.BadMessage;
        var it = outer.list() catch return error.BadMessage;
        const first = try nextItem(&it);
        if (first.kind == .list) {
            var h = std.crypto.hash.sha3.Keccak256.init(.{});
            h.update(&[_]u8{0x03});
            h.update(first.raw);
            var out: Hash = undefined;
            h.final(&out);
            return .{ .hash = out, .ty = 3 };
        }
    }
    return .{ .hash = keccak(raw), .ty = raw[0] };
}

// --- the pool behind the gossip ---------------------------------------------------------------

pub const AddResult = enum { added, known, rejected };

pub const AddOutcome = struct {
    result: AddResult,
    hash: Hash = @splat(0),
    /// Rejected for something that is the sender's fault (encoding, signature, sidecar).
    fault: bool = false,
    /// A blob tx without its sidecar or with a sidecar that does not match / verify: the
    /// deliverer is disconnected and the tx fetched from another announcer (geth).
    breach: bool = false,
    reason: []const u8 = "",
};

pub const TxInfo = struct { hash: Hash, ty: u8, size: u32 };

/// The node's tx pool, thread-safe (called from every session thread).
pub const TxPool = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        has: *const fn (ptr: *anyopaque, hash: *const Hash) bool,
        /// Validate + pool a raw tx in wire form (blob txs in network form).
        add: *const fn (ptr: *anyopaque, raw: []const u8) AddOutcome,
        /// The pooled tx in wire form (network form for blob txs), in `ar`; null if unknown.
        get: *const fn (ptr: *anyopaque, ar: Allocator, hash: *const Hash) ?[]const u8,
        /// Up to `out.len` pooled txs (for a new peer); returns how many were written.
        pending: *const fn (ptr: *anyopaque, out: []TxInfo) usize,
    };

    pub fn has(p: TxPool, h: *const Hash) bool {
        return p.vt.has(p.ptr, h);
    }
    pub fn add(p: TxPool, raw: []const u8) AddOutcome {
        return p.vt.add(p.ptr, raw);
    }
    pub fn get(p: TxPool, ar: Allocator, h: *const Hash) ?[]const u8 {
        return p.vt.get(p.ptr, ar, h);
    }
    pub fn pending(p: TxPool, out: []TxInfo) usize {
        return p.vt.pending(p.ptr, out);
    }
};

// --- bounded hash sets -----------------------------------------------------------------------

/// FIFO-bounded set of hashes.
pub const HashSet = struct {
    map: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    ring: []Hash = &.{},
    head: usize = 0,
    len: usize = 0,

    pub fn init(gpa: Allocator, cap: usize) !HashSet {
        const ring = try gpa.alloc(Hash, cap);
        var s: HashSet = .{ .ring = ring };
        try s.map.ensureTotalCapacity(gpa, @intCast(cap));
        return s;
    }

    pub fn deinit(s: *HashSet, gpa: Allocator) void {
        s.map.deinit(gpa);
        gpa.free(s.ring);
        s.* = .{};
    }

    pub fn contains(s: *const HashSet, h: *const Hash) bool {
        return s.map.contains(h.*);
    }

    pub fn clear(s: *HashSet) void {
        s.map.clearRetainingCapacity();
        s.head = 0;
        s.len = 0;
    }

    pub fn add(s: *HashSet, h: *const Hash) void {
        if (s.ring.len == 0 or s.map.contains(h.*)) return;
        if (s.len == s.ring.len) {
            _ = s.map.remove(s.ring[s.head]);
            s.ring[s.head] = h.*;
            s.head = (s.head + 1) % s.ring.len;
        } else {
            s.ring[(s.head + s.len) % s.ring.len] = h.*;
            s.len += 1;
        }
        s.map.putAssumeCapacity(h.*, {});
    }
};

// --- gossip state ----------------------------------------------------------------------------

pub const Fault = enum { none, breach, bad_tx };

pub const Stats = struct {
    ann_msgs_in: u64 = 0,
    ann_hashes_in: u64 = 0,
    /// Announced hashes we started tracking (not pooled / tracked / recent).
    ann_new: u64 = 0,
    ann_dropped: u64 = 0,
    /// Announcements of a hash this peer was already marked as knowing (re-announce to source).
    ann_dup_from_peer: u64 = 0,
    fetch_requests: u64 = 0,
    fetch_hashes: u64 = 0,
    fetch_timeouts: u64 = 0,
    delivered: u64 = 0,
    not_delivered: u64 = 0,
    unrequested: u64 = 0,
    mismatched: u64 = 0,
    txs_msgs_in: u64 = 0,
    txs_in: u64 = 0,
    blob_broadcasts: u64 = 0,
    added: u64 = 0,
    known: u64 = 0,
    rejected: u64 = 0,
    rejected_fault: u64 = 0,
    added_blobs: u64 = 0,
    ann_msgs_out: u64 = 0,
    ann_hashes_out: u64 = 0,
    txs_msgs_out: u64 = 0,
    txs_out: u64 = 0,
    serve_requests: u64 = 0,
    serve_txs: u64 = 0,
    serve_bytes: u64 = 0,
    breaches: u64 = 0,
};

const PeerRef = struct { slot: u32, gen: u32 };

const Tracked = struct {
    ty: u8,
    size: u32,
    first_ms: i64,
    announcers: [max_announcers]PeerRef = undefined,
    /// Each announcer's own claim (type, size): a delivery is checked against the claim of
    /// the peer that delivers it (geth keeps announcement metadata per peer).
    ann_ty: [max_announcers]u8 = undefined,
    ann_size: [max_announcers]u32 = undefined,
    n_ann: u8 = 0,
    /// Peer asked for it (null: waiting).
    fetching: ?PeerRef = null,

    /// The (type, size) `p` announced, if it is an announcer.
    fn claimOf(t: *const Tracked, p: PeerRef) ?struct { ty: u8, size: u32 } {
        for (t.announcers[0..t.n_ann], 0..) |a, i| if (a.slot == p.slot and a.gen == p.gen) return .{ .ty = t.ann_ty[i], .size = t.ann_size[i] };
        return null;
    }

    fn hasAnnouncer(t: *const Tracked, p: PeerRef) bool {
        for (t.announcers[0..t.n_ann]) |a| if (a.slot == p.slot and a.gen == p.gen) return true;
        return false;
    }
    fn removeAnnouncer(t: *Tracked, p: PeerRef) void {
        var i: usize = 0;
        while (i < t.n_ann) {
            if (t.announcers[i].slot == p.slot and t.announcers[i].gen == p.gen) {
                t.announcers[i] = t.announcers[t.n_ann - 1];
                t.ann_ty[i] = t.ann_ty[t.n_ann - 1];
                t.ann_size[i] = t.ann_size[t.n_ann - 1];
                t.n_ann -= 1;
            } else i += 1;
        }
    }
};

const Inflight = struct { id: u64, hashes: []Hash, sent_ms: i64 };

const PeerState = struct {
    active: bool = false,
    gen: u32 = 0,
    key: Hash = undefined,
    known: HashSet = .{},
    q_ann: std.ArrayList(TxInfo) = .empty,
    q_full: std.ArrayList(Hash) = .empty,
    inflight: ?Inflight = null,
    tracked: usize = 0,
    synced: bool = false,
};

/// Outgoing messages for one peer (gpa-owned payloads; eth codes relative to the eth offset).
pub const Out = struct {
    announce: ?[]u8 = null,
    txs: ?[]u8 = null,
    request: ?[]u8 = null,
    /// Fetch timed out (the session scores it).
    timed_out: bool = false,

    pub fn free(o: *Out, gpa: Allocator) void {
        if (o.announce) |x| gpa.free(x);
        if (o.txs) |x| gpa.free(x);
        if (o.request) |x| gpa.free(x);
        o.* = .{};
    }
};

pub const Gossip = struct {
    gpa: Allocator,
    io: Io,
    pool: TxPool,
    opts: Options,
    mu: Io.Mutex = .init,
    peers: []PeerState,
    tracked: std.AutoArrayHashMapUnmanaged(Hash, Tracked) = .empty,
    recent: HashSet,
    next_id: u64 = 1,
    stats: Stats = .{},
    reasons: std.StringArrayHashMapUnmanaged(u64) = .empty,

    pub fn init(gpa: Allocator, io: Io, pool: TxPool, max_peers: usize, opts: Options) !*Gossip {
        const g = try gpa.create(Gossip);
        errdefer gpa.destroy(g);
        const ps = try gpa.alloc(PeerState, max_peers);
        errdefer gpa.free(ps);
        for (ps) |*p| p.* = .{};
        var seed: [8]u8 = undefined;
        io.random(&seed);
        g.* = .{ .gpa = gpa, .io = io, .pool = pool, .opts = opts, .peers = ps, .recent = try .init(gpa, opts.max_recent), .next_id = std.mem.readInt(u64, &seed, .little) >> 20 };
        return g;
    }

    pub fn deinit(g: *Gossip) void {
        for (g.peers) |*p| g.resetPeer(p);
        for (g.peers) |*p| p.known.deinit(g.gpa);
        g.gpa.free(g.peers);
        g.tracked.deinit(g.gpa);
        g.recent.deinit(g.gpa);
        for (g.reasons.keys()) |k| g.gpa.free(k);
        g.reasons.deinit(g.gpa);
        g.gpa.destroy(g);
    }

    fn lock(g: *Gossip) void {
        g.mu.lockUncancelable(g.io);
    }
    fn unlock(g: *Gossip) void {
        g.mu.unlock(g.io);
    }

    fn nowMs(g: *const Gossip) i64 {
        return @intCast(@divFloor(Io.Clock.awake.now(g.io).nanoseconds, std.time.ns_per_ms));
    }

    pub fn statsCopy(g: *Gossip) Stats {
        g.lock();
        defer g.unlock();
        return g.stats;
    }

    pub const ReasonCount = struct { reason: []const u8, n: u64 };

    /// Rejection reasons with counts (copied into `ar`).
    pub fn reasonCounts(g: *Gossip, ar: Allocator) ![]ReasonCount {
        g.lock();
        defer g.unlock();
        var list: std.ArrayList(ReasonCount) = .empty;
        for (g.reasons.keys(), g.reasons.values()) |k, v| try list.append(ar, .{ .reason = try ar.dupe(u8, k), .n = v });
        return list.items;
    }

    fn countReason(g: *Gossip, r: []const u8) void {
        if (g.reasons.getPtr(r)) |p| {
            p.* += 1;
            return;
        }
        const k = g.gpa.dupe(u8, r) catch return;
        g.reasons.put(g.gpa, k, 1) catch g.gpa.free(k);
    }

    fn peerOf(g: *Gossip, p: PeerRef) ?*PeerState {
        if (p.slot >= g.peers.len) return null;
        const ps = &g.peers[p.slot];
        return if (ps.active and ps.gen == p.gen) ps else null;
    }

    fn resetPeer(g: *Gossip, ps: *PeerState) void {
        if (ps.inflight) |f| g.gpa.free(f.hashes);
        ps.inflight = null;
        ps.q_ann.deinit(g.gpa);
        ps.q_full.deinit(g.gpa);
        ps.q_ann = .empty;
        ps.q_full = .empty;
        ps.known.clear();
        ps.tracked = 0;
        ps.active = false;
        ps.synced = false;
    }

    /// A session started in `slot` (generation `gen`).
    pub fn peerUp(g: *Gossip, slot: u32, gen: u32, key: Hash) !void {
        g.lock();
        defer g.unlock();
        const ps = &g.peers[slot];
        if (ps.known.ring.len == 0) ps.known = try .init(g.gpa, g.opts.max_known);
        g.resetPeer(ps);
        ps.active = true;
        ps.gen = gen;
        ps.key = key;
    }

    /// The session in `slot` ended: its fetches go back to waiting, it announces nothing.
    pub fn peerDown(g: *Gossip, slot: u32, gen: u32) void {
        g.lock();
        defer g.unlock();
        const ps = &g.peers[slot];
        if (!ps.active or ps.gen != gen) return;
        const me: PeerRef = .{ .slot = slot, .gen = gen };
        var i: usize = 0;
        while (i < g.tracked.count()) {
            const t = &g.tracked.values()[i];
            t.removeAnnouncer(me);
            if (t.fetching) |f| if (f.slot == slot and f.gen == gen) {
                t.fetching = null;
            };
            if (t.n_ann == 0 and t.fetching == null) {
                g.tracked.swapRemoveAt(i);
            } else i += 1;
        }
        g.resetPeer(ps);
    }

    // --- incoming ------------------------------------------------------------------------

    /// NewPooledTransactionHashes from (slot, gen).
    pub fn onAnnounce(g: *Gossip, slot: u32, gen: u32, payload: []const u8) Fault {
        var arena = std.heap.ArenaAllocator.init(g.gpa);
        defer arena.deinit();
        const a = decodeAnnounce(arena.allocator(), payload) catch {
            g.lock();
            g.stats.breaches += 1;
            g.unlock();
            return .breach;
        };
        // Pool lookups outside our lock (the pool takes the node lock).
        const in_pool = arena.allocator().alloc(bool, a.hashes.len) catch return .none;
        for (a.hashes, in_pool) |*h, *x| x.* = g.pool.has(h);
        g.lock();
        defer g.unlock();
        const me: PeerRef = .{ .slot = slot, .gen = gen };
        const ps = g.peerOf(me) orelse return .none;
        g.stats.ann_msgs_in += 1;
        g.stats.ann_hashes_in += a.hashes.len;
        const now = g.nowMs();
        for (a.hashes, a.types, a.sizes, in_pool) |*h, ty, size, pooled| {
            if (ps.known.contains(h)) g.stats.ann_dup_from_peer += 1;
            ps.known.add(h);
            if (pooled or g.recent.contains(h)) continue;
            if (g.tracked.getPtr(h.*)) |t| {
                if (!t.hasAnnouncer(me) and t.n_ann < max_announcers and ps.tracked < g.opts.max_peer_announces) {
                    t.announcers[t.n_ann] = me;
                    t.ann_ty[t.n_ann] = ty;
                    t.ann_size[t.n_ann] = size;
                    t.n_ann += 1;
                    ps.tracked += 1;
                }
                continue;
            }
            if (ps.tracked >= g.opts.max_peer_announces or g.tracked.count() >= g.opts.max_tracked) {
                g.stats.ann_dropped += 1;
                continue;
            }
            var t: Tracked = .{ .ty = ty, .size = size, .first_ms = now };
            t.announcers[0] = me;
            t.ann_ty[0] = ty;
            t.ann_size[0] = size;
            t.n_ann = 1;
            g.tracked.put(g.gpa, h.*, t) catch continue;
            ps.tracked += 1;
            g.stats.ann_new += 1;
        }
        return .none;
    }

    /// Transactions (a direct broadcast) from (slot, gen).
    pub fn onTransactions(g: *Gossip, slot: u32, gen: u32, payload: []const u8) Fault {
        var arena = std.heap.ArenaAllocator.init(g.gpa);
        defer arena.deinit();
        const txs = decodeTxs(arena.allocator(), payload) catch return g.breach();
        {
            g.lock();
            defer g.unlock();
            g.stats.txs_msgs_in += 1;
            g.stats.txs_in += txs.len;
        }
        var fault: Fault = .none;
        for (txs) |raw| {
            const id = txIdent(raw) catch return g.breach();
            if (id.ty == 3) {
                g.lock();
                g.stats.blob_broadcasts += 1;
                g.unlock();
                return g.breach(); // blob txs are never broadcast (eth/68)
            }
            g.markKnown(slot, gen, &id.hash);
            const f = g.addAndPropagate(slot, gen, raw);
            if (f != .none) fault = f;
        }
        return fault;
    }

    fn breach(g: *Gossip) Fault {
        g.lock();
        g.stats.breaches += 1;
        g.unlock();
        return .breach;
    }

    fn markKnown(g: *Gossip, slot: u32, gen: u32, h: *const Hash) void {
        if (g.opts.unsafe_forget_source) return;
        g.lock();
        defer g.unlock();
        if (g.peerOf(.{ .slot = slot, .gen = gen })) |ps| ps.known.add(h);
    }

    /// PooledTransactions from (slot, gen).
    pub fn onPooled(g: *Gossip, slot: u32, gen: u32, payload: []const u8) Fault {
        var arena = std.heap.ArenaAllocator.init(g.gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        const d = decodePooled(ar, payload) catch return g.breach();
        const me: PeerRef = .{ .slot = slot, .gen = gen };
        // Match the request, check every tx against it and the announcements.
        const Ok = struct { raw: []const u8, hash: Hash };
        var oks: std.ArrayList(Ok) = .empty;
        {
            g.lock();
            defer g.unlock();
            const ps = g.peerOf(me) orelse return .none;
            const f = ps.inflight orelse {
                g.stats.unrequested += d.txs.len;
                return .none; // late answer to a timed-out request: ignore
            };
            if (f.id != d.id) return .none; // stale id
            defer {
                g.gpa.free(f.hashes);
                ps.inflight = null;
            }
            const got = ar.alloc(bool, f.hashes.len) catch return .none;
            @memset(got, false);
            for (d.txs) |raw| {
                const id = txIdent(raw) catch {
                    g.stats.breaches += 1;
                    return .breach;
                };
                const idx = for (f.hashes, 0..) |*h, i| {
                    if (std.mem.eql(u8, h, &id.hash)) break i;
                } else {
                    g.stats.unrequested += 1;
                    g.stats.breaches += 1;
                    return .breach;
                };
                if (got[idx]) {
                    g.stats.breaches += 1;
                    return .breach; // delivered twice
                }
                got[idx] = true;
                if (g.tracked.getPtr(id.hash)) |t| if (t.claimOf(me)) |c| if (c.ty != id.ty or c.size != raw.len) {
                    g.stats.mismatched += 1;
                    g.stats.breaches += 1;
                    return .breach;
                };
                if (!g.opts.unsafe_forget_source) ps.known.add(&id.hash);
                oks.append(ar, .{ .raw = raw, .hash = id.hash }) catch return .none;
            }
            g.stats.delivered += oks.items.len;
            // Requested but not delivered: this peer no longer counts as having it.
            for (f.hashes, got) |*h, ok| {
                const t = g.tracked.getPtr(h.*) orelse continue;
                if (ok) continue; // settled after the pool has seen it (below)
                g.stats.not_delivered += 1;
                t.fetching = null;
                g.dropAnnouncer(t, me);
                if (t.n_ann == 0) g.untrack(h);
            }
        }
        var fault: Fault = .none;
        for (oks.items) |o| {
            const f = g.addAndPropagate(slot, gen, o.raw);
            if (f != .none and fault != .breach) fault = f;
            g.lock();
            defer g.unlock();
            if (g.tracked.getPtr(o.hash)) |t| {
                if (f == .breach) {
                    // A bad sidecar: forget this announcer, ask the next one.
                    t.fetching = null;
                    g.dropAnnouncer(t, me);
                    if (t.n_ann == 0) g.untrack(&o.hash);
                } else {
                    g.untrack(&o.hash);
                    g.recent.add(&o.hash);
                }
            }
        }
        return fault;
    }

    /// `p` no longer counts as having the tx of `t` (its per-peer count follows).
    fn dropAnnouncer(g: *Gossip, t: *Tracked, p: PeerRef) void {
        if (!t.hasAnnouncer(p)) return;
        t.removeAnnouncer(p);
        if (g.peerOf(p)) |ps| ps.tracked -|= 1;
    }

    fn untrack(g: *Gossip, h: *const Hash) void {
        const t = g.tracked.get(h.*) orelse return;
        for (t.announcers[0..t.n_ann]) |a| if (g.peerOf(a)) |ps| {
            ps.tracked -|= 1;
        };
        _ = g.tracked.swapRemove(h.*);
    }

    /// Pool the tx; on success propagate it to every peer that does not know it.
    fn addAndPropagate(g: *Gossip, slot: u32, gen: u32, raw: []const u8) Fault {
        const r = g.pool.add(raw);
        g.lock();
        defer g.unlock();
        if (!r.breach) g.recent.add(&r.hash);
        // Announced earlier and not being fetched: the full tx just arrived another way, so
        // drop the pending fetch (else it is downloaded again after `arrive_ms`: review #13).
        if (!r.breach) g.settleTracked(&r.hash);
        switch (r.result) {
            .added => {
                g.stats.added += 1;
                if (raw.len > 0 and raw[0] == 0x03) g.stats.added_blobs += 1;
            },
            .known => g.stats.known += 1,
            .rejected => {
                g.stats.rejected += 1;
                if (r.fault) g.stats.rejected_fault += 1;
                g.countReason(r.reason);
            },
        }
        if (r.result == .added or (g.opts.unsafe_skip_validation and r.result == .rejected)) {
            const id = txIdent(raw) catch return .none;
            g.propagateLocked(.{ .hash = id.hash, .ty = id.ty, .size = @intCast(@min(raw.len, std.math.maxInt(u32))) }, .{ .slot = slot, .gen = gen });
        }
        if (r.result == .rejected and r.breach) {
            g.stats.breaches += 1;
            return .breach;
        }
        return if (r.result == .rejected and r.fault) .bad_tx else .none;
    }

    /// A tx entered the pool from elsewhere (local RPC): propagate it to every peer.
    pub fn propagate(g: *Gossip, info: TxInfo) void {
        g.lock();
        defer g.unlock();
        g.propagateLocked(info, null);
    }

    fn settleTracked(g: *Gossip, h: *const Hash) void {
        if (g.tracked.getPtr(h.*)) |t| if (t.fetching == null) g.untrack(h);
    }

    fn propagateLocked(g: *Gossip, info: TxInfo, source: ?PeerRef) void {
        _ = source; // the source is excluded by its known set (marked on receipt)
        g.settleTracked(&info.hash);
        var cands: [256]u32 = undefined;
        var n: usize = 0;
        for (g.peers, 0..) |*ps, i| {
            if (!ps.active or ps.known.contains(&info.hash)) continue;
            if (n == cands.len) break;
            cands[n] = @intCast(i);
            n += 1;
        }
        if (n == 0) return;
        const full_ok = info.ty != 3 and info.size <= max_broadcast_size;
        const direct: usize = if (full_ok) std.math.sqrt(n) else 0;
        // Deterministic per tx: rank peers by keccak(hash ‖ key).
        if (direct > 0) {
            const Ctx = struct {
                g: *Gossip,
                h: *const Hash,
                fn rank(c: @This(), i: u32) Hash {
                    var buf: [64]u8 = undefined;
                    buf[0..32].* = c.h.*;
                    buf[32..64].* = c.g.peers[i].key;
                    return keccak(&buf);
                }
                fn lt(c: @This(), a: u32, b: u32) bool {
                    return std.mem.order(u8, &c.rank(a), &c.rank(b)) == .lt;
                }
            };
            std.mem.sort(u32, cands[0..n], Ctx{ .g = g, .h = &info.hash }, Ctx.lt);
        }
        for (cands[0..n], 0..) |pi, k| {
            const ps = &g.peers[pi];
            ps.known.add(&info.hash);
            if (k < direct and ps.q_full.items.len < g.opts.max_peer_announces) {
                ps.q_full.append(g.gpa, info.hash) catch {};
            } else if (ps.q_ann.items.len < g.opts.max_peer_announces) {
                ps.q_ann.append(g.gpa, info) catch {};
            }
        }
    }

    // --- serving ---------------------------------------------------------------------------

    /// GetPooledTransactions → the PooledTransactions payload (gpa-owned).
    pub fn serve(g: *Gossip, payload: []const u8) Error![]u8 {
        var arena = std.heap.ArenaAllocator.init(g.gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        const q = try decodeGetPooled(ar, payload);
        var txs: std.ArrayList([]const u8) = .empty;
        var bytes: usize = 0;
        for (q.hashes) |*h| {
            if (txs.items.len >= max_serve_txs or bytes >= max_serve_bytes) break;
            const raw = g.pool.get(ar, h) orelse continue;
            try txs.append(ar, raw);
            bytes += raw.len;
        }
        const out = try encodePooled(g.gpa, q.id, txs.items);
        g.lock();
        g.stats.serve_requests += 1;
        g.stats.serve_txs += txs.items.len;
        g.stats.serve_bytes += out.len;
        g.unlock();
        return out;
    }

    // --- outgoing --------------------------------------------------------------------------

    /// What the session in (slot, gen) should send now: queued announcements / full txs, a
    /// fetch request (if none is in flight), the pool's hashes once after connecting.
    pub fn outbound(g: *Gossip, slot: u32, gen: u32) Out {
        var out: Out = .{};
        const me: PeerRef = .{ .slot = slot, .gen = gen };
        var sync_needed = false;
        {
            g.lock();
            const ps = g.peerOf(me) orelse {
                g.unlock();
                return out;
            };
            sync_needed = g.opts.sync_on_connect and !ps.synced;
            ps.synced = true;
            g.unlock();
        }
        if (sync_needed) {
            // The pool's txs (outside our lock: the pool takes the node lock).
            var buf: [512]TxInfo = undefined;
            const n = g.pool.pending(&buf);
            g.lock();
            if (g.peerOf(me)) |ps| for (buf[0..n]) |info| {
                if (ps.known.contains(&info.hash)) continue;
                ps.known.add(&info.hash);
                ps.q_ann.append(g.gpa, info) catch break;
            };
            g.unlock();
        }
        var full_hashes: std.ArrayList(Hash) = .empty;
        defer full_hashes.deinit(g.gpa);
        {
            g.lock();
            defer g.unlock();
            const ps = g.peerOf(me) orelse return out;
            const now = g.nowMs();
            // Fetch timeout.
            if (ps.inflight) |f| if (now - f.sent_ms > g.opts.fetch_timeout_ms) {
                for (f.hashes) |*h| if (g.tracked.getPtr(h.*)) |t| {
                    t.fetching = null;
                    g.dropAnnouncer(t, me);
                    if (t.n_ann == 0) g.untrack(h);
                };
                g.gpa.free(f.hashes);
                ps.inflight = null;
                g.stats.fetch_timeouts += 1;
                out.timed_out = true;
            };
            // Announcements.
            if (ps.q_ann.items.len > 0) {
                const n = @min(ps.q_ann.items.len, max_announce_items);
                const types = g.gpa.alloc(u8, n) catch return out;
                defer g.gpa.free(types);
                const sizes = g.gpa.alloc(u32, n) catch return out;
                defer g.gpa.free(sizes);
                const hashes = g.gpa.alloc(Hash, n) catch return out;
                defer g.gpa.free(hashes);
                for (ps.q_ann.items[0..n], 0..) |x, i| {
                    types[i] = x.ty;
                    sizes[i] = x.size;
                    hashes[i] = x.hash;
                }
                out.announce = encodeAnnounce(g.gpa, types, sizes, hashes) catch null;
                if (out.announce != null) {
                    ps.q_ann.replaceRangeAssumeCapacity(0, n, &.{});
                    g.stats.ann_msgs_out += 1;
                    g.stats.ann_hashes_out += n;
                }
            }
            if (ps.q_full.items.len > 0) {
                full_hashes.appendSlice(g.gpa, ps.q_full.items) catch {};
                ps.q_full.clearRetainingCapacity();
            }
            // A fetch request.
            if (ps.inflight == null) {
                var want: std.ArrayList(Hash) = .empty;
                defer want.deinit(g.gpa);
                var size: u64 = 0;
                for (g.tracked.keys(), g.tracked.values()) |*h, *t| {
                    if (t.fetching != null or now - t.first_ms < g.opts.arrive_ms or !t.hasAnnouncer(me)) continue;
                    if (want.items.len >= max_retrievals or size >= max_retrieval_size) break;
                    want.append(g.gpa, h.*) catch break;
                    size += t.size;
                    t.fetching = me;
                }
                if (want.items.len > 0) {
                    const id = g.next_id;
                    g.next_id +%= 1;
                    const hs = g.gpa.dupe(Hash, want.items) catch return out;
                    out.request = encodeGetPooled(g.gpa, id, hs) catch {
                        g.gpa.free(hs);
                        return out;
                    };
                    ps.inflight = .{ .id = id, .hashes = hs, .sent_ms = now };
                    g.stats.fetch_requests += 1;
                    g.stats.fetch_hashes += hs.len;
                }
            }
        }
        if (full_hashes.items.len > 0) {
            var arena = std.heap.ArenaAllocator.init(g.gpa);
            defer arena.deinit();
            var txs: std.ArrayList([]const u8) = .empty;
            var bytes: usize = 0;
            var used: usize = 0;
            for (full_hashes.items) |*h| {
                const raw = g.pool.get(arena.allocator(), h) orelse {
                    used += 1;
                    continue;
                };
                if (bytes + raw.len > max_tx_packet and txs.items.len > 0) break;
                txs.append(arena.allocator(), raw) catch break;
                bytes += raw.len;
                used += 1;
            }
            if (used < full_hashes.items.len) {
                // Over one packet: the rest goes out in the next round (front of the queue).
                g.lock();
                if (g.peerOf(me)) |ps| ps.q_full.insertSlice(g.gpa, 0, full_hashes.items[used..]) catch {};
                g.unlock();
            }
            if (txs.items.len > 0) {
                out.txs = encodeTxs(g.gpa, txs.items) catch null;
                if (out.txs != null) {
                    g.lock();
                    g.stats.txs_msgs_out += 1;
                    g.stats.txs_out += txs.items.len;
                    g.unlock();
                }
            }
        }
        return out;
    }

    /// Hashes currently tracked (announced, not yet fetched).
    pub fn trackedCount(g: *Gossip) usize {
        g.lock();
        defer g.unlock();
        return g.tracked.count();
    }

    /// Does peer `slot` know `h` (tests)?
    pub fn peerKnows(g: *Gossip, slot: u32, h: *const Hash) bool {
        g.lock();
        defer g.unlock();
        const ps = &g.peers[slot];
        return ps.active and ps.known.contains(h);
    }
};

// ---------------------------------------------------------------------------------------------

const testing = std.testing;

test "txgossip: codecs round trip, malformed messages rejected" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const hs = [_]Hash{ @splat(1), @splat(2), @splat(3) };
    const a = try encodeAnnounce(gpa, &.{ 0, 2, 3 }, &.{ 100, 200, 131_500 }, &hs);
    defer gpa.free(a);
    const d = try decodeAnnounce(ar, a);
    try testing.expectEqualSlices(u8, &.{ 0, 2, 3 }, d.types);
    try testing.expectEqualSlices(u32, &.{ 100, 200, 131_500 }, d.sizes);
    try testing.expectEqualSlices(Hash, &hs, d.hashes);
    // Every truncation and a length mismatch are rejected.
    for (0..a.len) |n| try testing.expectError(error.BadMessage, decodeAnnounce(ar, a[0..n]));
    // One type byte for two sizes: count mismatch.
    {
        var out: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&out, ar);
        try rlp.appendBytes(&out, ar, &.{0});
        const s = try rlp.beginList(&out, ar);
        try rlp.appendUint(&out, ar, @as(u32, 1));
        try rlp.appendUint(&out, ar, @as(u32, 2));
        rlp.endList(&out, s);
        const h = try rlp.beginList(&out, ar);
        try rlp.appendBytes(&out, ar, &hs[0]);
        rlp.endList(&out, h);
        rlp.endList(&out, m);
        try testing.expectError(error.BadMessage, decodeAnnounce(ar, out.items));
    }

    const q = try encodeGetPooled(gpa, 77, &hs);
    defer gpa.free(q);
    const dq = try decodeGetPooled(ar, q);
    try testing.expectEqual(@as(u64, 77), dq.id);
    try testing.expectEqualSlices(Hash, &hs, dq.hashes);
    for (0..q.len) |n| try testing.expectError(error.BadMessage, decodeGetPooled(ar, q[0..n]));

    // A legacy tx (list) and a typed one (byte string) in both tx messages.
    const legacy = [_]u8{ 0xc3, 0x01, 0x02, 0x03 };
    const typed = [_]u8{ 0x02, 0xc2, 0x05, 0x06 };
    const txs = [_][]const u8{ &legacy, &typed };
    const t = try encodeTxs(gpa, &txs);
    defer gpa.free(t);
    const dt = try decodeTxs(ar, t);
    try testing.expectEqual(@as(usize, 2), dt.len);
    try testing.expectEqualSlices(u8, &legacy, dt[0]);
    try testing.expectEqualSlices(u8, &typed, dt[1]);
    const p = try encodePooled(gpa, 9, &txs);
    defer gpa.free(p);
    const dp = try decodePooled(ar, p);
    try testing.expectEqual(@as(u64, 9), dp.id);
    try testing.expectEqualSlices(u8, &typed, dp.txs[1]);
    for (0..p.len) |n| try testing.expectError(error.BadMessage, decodePooled(ar, p[0..n]));
    // A typed tx with a type byte ≥ 0x7f, or a 1-byte string, is malformed.
    const bad_typed = [_][]const u8{&[_]u8{ 0x80, 0xc0 }};
    const bt = try encodeTxs(gpa, &bad_typed);
    defer gpa.free(bt);
    try testing.expectError(error.BadMessage, decodeTxs(ar, bt));
    try testing.expectEqual(keccak(&typed), (try txIdent(&typed)).hash);
    try testing.expectEqual(keccak(&legacy), (try txIdent(&legacy)).hash);
}

test "txgossip: bounded hash set" {
    var s = try HashSet.init(testing.allocator, 3);
    defer s.deinit(testing.allocator);
    for (0..5) |i| s.add(&@as(Hash, @splat(@intCast(i))));
    try testing.expect(!s.contains(&@as(Hash, @splat(0))));
    try testing.expect(!s.contains(&@as(Hash, @splat(1))));
    try testing.expect(s.contains(&@as(Hash, @splat(2))));
    try testing.expect(s.contains(&@as(Hash, @splat(4))));
    s.add(&@as(Hash, @splat(4)));
    try testing.expectEqual(@as(usize, 3), s.len);
}

/// Accepts every tx (tests of the fetcher rules).
const YesPool = struct {
    fn iface() TxPool {
        return .{ .ptr = undefined, .vt = &.{ .has = has, .add = add, .get = get, .pending = pending } };
    }
    fn has(_: *anyopaque, _: *const Hash) bool {
        return false;
    }
    fn add(_: *anyopaque, raw: []const u8) AddOutcome {
        return .{ .result = .added, .hash = (txIdent(raw) catch return .{ .result = .rejected }).hash };
    }
    fn get(_: *anyopaque, _: Allocator, _: *const Hash) ?[]const u8 {
        return null;
    }
    fn pending(_: *anyopaque, _: []TxInfo) usize {
        return 0;
    }
};

/// Rejects the first delivery with a sidecar breach, accepts the next (blob tx refetch test).
const SidecarPool = struct {
    calls: u32 = 0,
    fn iface(self: *SidecarPool) TxPool {
        return .{ .ptr = self, .vt = &.{ .has = YesPool.has, .add = add, .get = YesPool.get, .pending = YesPool.pending } };
    }
    fn add(ptr: *anyopaque, raw: []const u8) AddOutcome {
        const self: *SidecarPool = @ptrCast(@alignCast(ptr));
        self.calls += 1;
        const h = (txIdent(raw) catch return .{ .result = .rejected }).hash;
        if (self.calls == 1) return .{ .result = .rejected, .hash = h, .fault = true, .breach = true, .reason = "BlobSidecarMissing" };
        return .{ .result = .added, .hash = h };
    }
};

test "txgossip: a blob tx delivered without a valid sidecar → breach, fetched again from another announcer" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    // The same tx (same hash) twice: canonical (no sidecar, as the bad peer announces and
    // sends it) and in network form (the good peer's claim: another size).
    const tx = [_]u8{ 0x03, 0xc3, 0x01, 0x02, 0x03 };
    const net = [_]u8{ 0x03, 0xc7, 0xc3, 0x01, 0x02, 0x03, 0xc0, 0xc0, 0xc0 };
    const h = (try txIdent(&tx)).hash;
    try testing.expectEqual(h, (try txIdent(&net)).hash);
    var sp: SidecarPool = .{};
    const g = try Gossip.init(gpa, io, sp.iface(), 2, .{ .arrive_ms = 0, .sync_on_connect = false });
    defer g.deinit();
    try g.peerUp(0, 1, @splat(1));
    try g.peerUp(1, 1, @splat(2));
    _ = g.onAnnounce(0, 1, try encodeAnnounce(ar, &.{3}, &.{tx.len}, &.{h}));
    _ = g.onAnnounce(1, 1, try encodeAnnounce(ar, &.{3}, &.{net.len}, &.{h}));
    var o0 = g.outbound(0, 1);
    defer o0.free(gpa);
    const q0 = try decodeGetPooled(ar, o0.request.?);
    try testing.expectEqual(Fault.breach, g.onPooled(0, 1, try encodePooled(ar, q0.id, &.{&tx})));
    try testing.expectEqual(@as(usize, 1), g.trackedCount()); // still wanted
    var o1 = g.outbound(1, 1);
    defer o1.free(gpa);
    const q1 = try decodeGetPooled(ar, o1.request.?);
    try testing.expectEqualSlices(Hash, &.{h}, q1.hashes);
    try testing.expectEqual(Fault.none, g.onPooled(1, 1, try encodePooled(ar, q1.id, &.{&net})));
    try testing.expectEqual(@as(u64, 1), g.stats.added);
    try testing.expectEqual(@as(u64, 0), g.stats.mismatched); // each delivery matched its own claim
    try testing.expectEqual(@as(usize, 0), g.trackedCount());
}

test "txgossip: mismatched type / size, unrequested and duplicate deliveries are breaches; not delivered → the next announcer" {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const tx = [_]u8{ 0x02, 0xc3, 0x01, 0x02, 0x03 };
    const h = (try txIdent(&tx)).hash;
    const other = [_]u8{ 0x02, 0xc2, 0x07, 0x08 };
    inline for (.{ "type", "size", "unrequested", "duplicate", "fine" }) |case| {
        const g = try Gossip.init(gpa, io, YesPool.iface(), 2, .{ .arrive_ms = 0, .sync_on_connect = false });
        defer g.deinit();
        try g.peerUp(0, 1, @splat(1));
        try g.peerUp(1, 1, @splat(2));
        const ty: u8 = if (comptime std.mem.eql(u8, case, "type")) 1 else 2;
        const size: u32 = if (comptime std.mem.eql(u8, case, "size")) tx.len + 1 else tx.len;
        const ann = try encodeAnnounce(ar, &.{ty}, &.{size}, &.{h});
        try testing.expectEqual(Fault.none, g.onAnnounce(0, 1, ann));
        try testing.expectEqual(Fault.none, g.onAnnounce(1, 1, ann));
        var o = g.outbound(0, 1);
        defer o.free(gpa);
        const q = try decodeGetPooled(ar, o.request.?);
        try testing.expectEqualSlices(Hash, &.{h}, q.hashes);
        const txs: []const []const u8 = if (comptime std.mem.eql(u8, case, "unrequested")) &.{ &tx, &other } else if (comptime std.mem.eql(u8, case, "duplicate")) &.{ &tx, &tx } else &.{&tx};
        const d = try encodePooled(ar, q.id, txs);
        const f = g.onPooled(0, 1, d);
        if (comptime std.mem.eql(u8, case, "fine")) {
            try testing.expectEqual(Fault.none, f);
            try testing.expectEqual(@as(u64, 1), g.stats.added);
            try testing.expectEqual(@as(usize, 0), g.trackedCount());
        } else {
            try testing.expectEqual(Fault.breach, f);
            try testing.expectEqual(@as(u64, 0), g.stats.added);
            if (comptime std.mem.eql(u8, case, "type") or std.mem.eql(u8, case, "size")) try testing.expectEqual(@as(u64, 1), g.stats.mismatched);
        }
    }
    // Not delivered by the first announcer → asked from the second.
    const g = try Gossip.init(gpa, io, YesPool.iface(), 2, .{ .arrive_ms = 0, .sync_on_connect = false });
    defer g.deinit();
    try g.peerUp(0, 1, @splat(1));
    try g.peerUp(1, 1, @splat(2));
    const ann = try encodeAnnounce(ar, &.{2}, &.{tx.len}, &.{h});
    _ = g.onAnnounce(0, 1, ann);
    _ = g.onAnnounce(1, 1, ann);
    var o0 = g.outbound(0, 1);
    defer o0.free(gpa);
    const q0 = try decodeGetPooled(ar, o0.request.?);
    var o1 = g.outbound(1, 1);
    defer o1.free(gpa);
    try testing.expect(o1.request == null); // already being fetched from peer 0
    try testing.expectEqual(Fault.none, g.onPooled(0, 1, try encodePooled(ar, q0.id, &.{})));
    try testing.expectEqual(@as(u64, 1), g.stats.not_delivered);
    var o2 = g.outbound(1, 1);
    defer o2.free(gpa);
    const q2 = try decodeGetPooled(ar, o2.request.?);
    try testing.expectEqualSlices(Hash, &.{h}, q2.hashes);
    try testing.expectEqual(Fault.none, g.onPooled(1, 1, try encodePooled(ar, q2.id, &.{&tx})));
    try testing.expectEqual(@as(u64, 1), g.stats.added);
    try testing.expectEqual(@as(usize, 0), g.trackedCount());
}
