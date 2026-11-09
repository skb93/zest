//! Loopback tests of the listener (inbound sessions + limits) and eth/68 tx gossip between
//! in-process zest peer managers (`peers.zig`, `txgossip.zig`). 127.0.0.1 only, port 0.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const peers = @import("peers.zig");
const secp = @import("secp.zig");
const proto = @import("proto.zig");
const eth = @import("eth.zig");
const v4 = @import("discv4.zig");
const session = @import("session.zig");
const testpeer = @import("testpeer.zig");
const txgossip = @import("txgossip.zig");
const txpool = @import("txpool.zig");
const pool_mod = @import("../chain/pool.zig");
const blobtx = @import("../chain/blobtx.zig");
const blk = @import("../chain/block.zig");
const State = @import("../evm/state.zig").State;
const P = @import("../primitives.zig");
const keccak = @import("../keccak.zig").hash;

const Hash = [32]u8;

fn baseConfig(net: session.Network, seed: u8) peers.Config {
    return .{
        .net = net,
        .sk = @splat(seed),
        .allow_private = true,
        .dial_interval_ms = 0,
        .dial_timeout_ms = 2000,
        .redial_min_ms = 300,
        .too_many_backoff_ms = 300,
        .fail_backoff_ms = 300,
        .request_timeout_ms = 2000,
        .frame_timeout_ms = 2000,
        .ping_interval_ms = 500,
        .ping_timeout_ms = 3000,
        .handshake_timeout_ms = 1000,
        .inbound_throttle_ms = 0,
        .gossip_ms = 20,
        .gossip = .{ .arrive_ms = 50, .fetch_timeout_ms = 1000 },
    };
}

fn listenAddr() Io.net.IpAddress {
    return .{ .ip4 = .loopback(0) };
}

fn nodeOf(m: *const peers.Manager) v4.Node {
    return .{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = 0, .tcp = m.listen_port, .id = m.pubkey };
}

/// Tick every manager until `done` or the deadline.
fn runUntil(io: Io, ms: []const *peers.Manager, deadline_ms: i64, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !bool {
    const t0 = ms[0].nowMs();
    while (ms[0].nowMs() - t0 < deadline_ms) {
        for (ms) |m| m.tick();
        if (done(ctx)) return true;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return done(ctx);
}

test "listen: inbound handshakes from two zest managers, inbound cap, ban list, per-IP + throttle + private-source limits, handshake timeout" {
    const gpa = testing.allocator;
    const io = testing.io;
    var chain = try testpeer.Chain.init(gpa, 10);
    defer chain.deinit();
    const net = chain.network();

    // A listens with room for 2 inbound sessions (max_peers 3); B, C, D dial it.
    var ca = baseConfig(net, 0x21);
    ca.listen = listenAddr();
    ca.max_peers = 3;
    ca.max_inbound = 2;
    ca.max_per_ip = 8;
    const a = try peers.Manager.init(gpa, io, ca);
    defer a.deinit();
    try testing.expect(a.listen_port != 0);
    try testing.expectEqual(@as(u32, 2), a.maxInbound());
    try testing.expectEqual(@as(u32, 1), a.maxOutbound());
    var dialers: [3]*peers.Manager = undefined;
    for (&dialers, 0..) |*d, i| {
        d.* = try peers.Manager.init(gpa, io, baseConfig(net, @intCast(0x22 + i)));
        try testing.expect(d.*.addCandidate(nodeOf(a), 1));
    }
    defer for (dialers) |d| d.deinit();
    // Dial one at a time so which one is turned away is deterministic.
    for (dialers[0..2], 0..) |d, i| {
        const Ctx = struct {
            a: *peers.Manager,
            d: *peers.Manager,
            n: u32,
            fn f(c: @This()) bool {
                return c.a.inboundCounts().established == c.n and c.d.counts().established == 1;
            }
        };
        try testing.expect(try runUntil(io, &.{ a, d }, 5000, Ctx{ .a = a, .d = d, .n = @intCast(i + 1) }, Ctx.f));
    }
    {
        const Ctx = struct {
            d: *peers.Manager,
            fn f(c: @This()) bool {
                return c.d.stats.dc_dial[@intFromEnum(proto.DisconnectReason.too_many_peers)] >= 1;
            }
        };
        try testing.expect(try runUntil(io, &.{ a, dialers[2] }, 5000, Ctx{ .d = dialers[2] }, Ctx.f));
    }
    try testing.expectEqual(@as(u32, 2), a.inboundCounts().established);
    try testing.expectEqual(@as(u32, 2), a.stats.inbound[@intFromEnum(peers.InboundOutcome.established)]);
    try testing.expect(a.stats.inbound[@intFromEnum(peers.InboundOutcome.full)] >= 1);
    try testing.expectEqual(peers.DialOutcome.disconnect_at_hello, dialers[2].candidate(keccak(&a.pubkey)).?.last.?);
    // The inbound slot knows the peer's client and that it is inbound; the candidate is not dialable
    // (the dialler announced no listening port).
    var inbound_slots: u32 = 0;
    for (0..3) |i| {
        const s = a.slotCopy(i);
        if (s.used and s.inbound) inbound_slots += 1;
    }
    try testing.expectEqual(@as(u32, 2), inbound_slots);
    try testing.expect(a.candidate(keccak(&dialers[0].pubkey)).?.no_dial);

    // Ban list: E is banned at A → refused before Hello.
    {
        var cb = baseConfig(net, 0x31);
        cb.listen = listenAddr();
        const b = try peers.Manager.init(gpa, io, cb);
        defer b.deinit();
        const e = try peers.Manager.init(gpa, io, baseConfig(net, 0x32));
        defer e.deinit();
        b.banKey(e.pubkey);
        _ = e.addCandidate(nodeOf(b), 1);
        const Ctx = struct {
            b: *peers.Manager,
            fn f(c: @This()) bool {
                return c.b.stats.inbound[@intFromEnum(peers.InboundOutcome.banned)] >= 1;
            }
        };
        try testing.expect(try runUntil(io, &.{ b, e }, 5000, Ctx{ .b = b }, Ctx.f));
        try testing.expectEqual(@as(u32, 0), b.inboundCounts().established);
        try testing.expectEqual(@as(u32, 0), e.counts().established);
    }

    // Per-IP cap 1 (both dialers come from 127.0.0.1), then a 60 s throttle, then private sources.
    inline for (.{ "per_ip", "throttle", "private" }) |mode| {
        var cb = baseConfig(net, 0x41);
        cb.listen = listenAddr();
        if (comptime std.mem.eql(u8, mode, "per_ip")) cb.max_per_ip = 1;
        if (comptime std.mem.eql(u8, mode, "throttle")) cb.inbound_throttle_ms = 60_000;
        if (comptime std.mem.eql(u8, mode, "private")) cb.allow_private = false;
        const b = try peers.Manager.init(gpa, io, cb);
        defer b.deinit();
        const d1 = try peers.Manager.init(gpa, io, baseConfig(net, 0x42));
        defer d1.deinit();
        const d2 = try peers.Manager.init(gpa, io, baseConfig(net, 0x43));
        defer d2.deinit();
        _ = d1.addCandidate(nodeOf(b), 1);
        _ = d2.addCandidate(nodeOf(b), 1);
        const want: peers.InboundOutcome = if (comptime std.mem.eql(u8, mode, "per_ip")) .over_per_ip else if (comptime std.mem.eql(u8, mode, "throttle")) .throttled else .private_source;
        const Ctx = struct {
            b: *peers.Manager,
            d1: *peers.Manager,
            want: peers.InboundOutcome,
            private: bool,
            fn f(c: @This()) bool {
                const up = c.private or c.b.inboundCounts().established == 1;
                return up and c.b.stats.inbound[@intFromEnum(c.want)] >= 1;
            }
        };
        // d1 first (connected), then d2 (refused at accept).
        if (!comptime std.mem.eql(u8, mode, "private")) {
            const C1 = struct {
                b: *peers.Manager,
                fn f(c: @This()) bool {
                    return c.b.inboundCounts().established == 1;
                }
            };
            try testing.expect(try runUntil(io, &.{ b, d1 }, 5000, C1{ .b = b }, C1.f));
        }
        try testing.expect(try runUntil(io, &.{ b, d1, d2 }, 5000, Ctx{ .b = b, .d1 = d1, .want = want, .private = comptime std.mem.eql(u8, mode, "private") }, Ctx.f));
        if (comptime std.mem.eql(u8, mode, "private")) try testing.expectEqual(@as(u32, 0), b.inboundCounts().established);
        try testing.expectEqual(@as(u32, 0), d2.counts().established);
    }

    // A silent TCP client: the handshake times out (1 s), the pending slot is released.
    {
        var cb = baseConfig(net, 0x51);
        cb.listen = listenAddr();
        cb.handshake_timeout_ms = 300;
        const b = try peers.Manager.init(gpa, io, cb);
        defer b.deinit();
        const addr: Io.net.IpAddress = .{ .ip4 = .loopback(b.listen_port) };
        const raw = try session.connectTimeout(addr, 1000);
        defer raw.close(io);
        const t0 = b.nowMs();
        while (b.stats.inbound[@intFromEnum(peers.InboundOutcome.rlpx_failed)] == 0 and b.nowMs() - t0 < 3000) try io.sleep(.fromMilliseconds(10), .awake);
        try testing.expectEqual(@as(u32, 1), b.stats.inbound[@intFromEnum(peers.InboundOutcome.rlpx_failed)]);
        try testing.expect(b.nowMs() - t0 >= 200);
        try testing.expectEqual(@as(u32, 0), b.inboundCounts().pending);
    }
}

// --- tx gossip ----------------------------------------------------------------------------------

const GNode = struct {
    st: State,
    lp: txpool.Locked,
    m: *peers.Manager,

    fn create(gpa: Allocator, io: Io, net: session.Network, seed: u8, funded: []const P.Address, listen: bool, opts: txgossip.Options) !*GNode {
        const g = try gpa.create(GNode);
        errdefer gpa.destroy(g);
        g.st = State.init(gpa);
        for (funded) |a| (try g.st.getOrCreate(a)).balance = 1 << 80;
        g.st.endTx();
        var head = std.mem.zeroes(blk.Header);
        head.gas_limit = 30_000_000;
        head.gas_used = 15_000_000;
        head.base_fee = 1000;
        g.lp = .{ .io = io, .pool = .init(gpa, .{}), .st = &g.st, .cfg = .{ .fork = .osaka, .chain_id = 1, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }, .head = head };
        var cfg = baseConfig(net, seed);
        if (listen) cfg.listen = listenAddr();
        cfg.txpool = g.lp.iface();
        cfg.gossip.unsafe_forget_source = opts.unsafe_forget_source;
        cfg.gossip.unsafe_skip_validation = opts.unsafe_skip_validation;
        g.m = try peers.Manager.init(gpa, io, cfg);
        return g;
    }

    fn destroy(g: *GNode, gpa: Allocator) void {
        g.m.deinit();
        g.lp.pool.deinit();
        g.st.deinit();
        gpa.destroy(g);
    }

    fn stats(g: *GNode) txgossip.Stats {
        return g.m.gossip.?.statsCopy();
    }
};

const GossipResult = struct {
    a: txgossip.Stats,
    b: txgossip.Stats,
    c: txgossip.Stats,
    /// Hashes each pool ended with, of: small tx, large tx, blob tx, unfunded tx, wrong-chain tx.
    in_pool: [3][5]bool,
    /// C ever heard of the two bad txs.
    c_heard_bad: bool,
    s_score: i32,
    b_bad_txs: u32,
    a_got_back: u64,
};

/// A — B — C in a line (B dials A, C dials B) + a scripted peer S that B dials and that sends
/// B a Transactions message with a wrong-chain-id tx and an unfunded one. A pools a small
/// tx (broadcast in full), a 6 KB tx and a blob tx (both announced → fetched), and propagates
/// them; everything must reach C through B's pool, nothing goes back to A, S's txs go nowhere.
fn runGossip(b_opts: txgossip.Options) !GossipResult {
    const gpa = testing.allocator;
    const io = testing.io;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var chain = try testpeer.Chain.init(gpa, 10);
    defer chain.deinit();
    const net = chain.network();
    const sk_small: [32]u8 = @splat(0x61);
    const sk_large: [32]u8 = @splat(0x62);
    const sk_blob: [32]u8 = @splat(0x63);
    const sk_poor: [32]u8 = @splat(0x64);
    const funded = [_]P.Address{ try pool_mod.testAddress(&sk_small), try pool_mod.testAddress(&sk_large), try pool_mod.testAddress(&sk_blob) };
    const to: P.Address = @splat(0x77);
    const small = try pool_mod.signDynamicFee(ar, &sk_small, 1, 0, 5, 5000, 21000, to, 1, "");
    const big_data = try ar.alloc(u8, 6000);
    @memset(big_data, 0);
    const large = try pool_mod.signDynamicFee(ar, &sk_large, 1, 0, 5, 5000, 100_000, to, 1, big_data);
    const blob = try blobtx.makeNetworkTx(ar, &sk_blob, 1, 0, 5, 5000, 1000, 1, 11, 1);
    const poor = try pool_mod.signDynamicFee(ar, &sk_poor, 1, 0, 5, 5000, 21000, to, 1, "");
    const wrong_chain = try pool_mod.signDynamicFee(ar, &sk_small, 2, 1, 5, 5000, 21000, to, 1, "");
    const want = [5]Hash{ (try txgossip.txIdent(small)).hash, (try txgossip.txIdent(large)).hash, (try txgossip.txIdent(blob.raw)).hash, (try txgossip.txIdent(poor)).hash, (try txgossip.txIdent(wrong_chain)).hash };

    const a = try GNode.create(gpa, io, net, 0x71, &funded, true, .{});
    defer a.destroy(gpa);
    const b = try GNode.create(gpa, io, net, 0x72, &funded, true, b_opts);
    defer b.destroy(gpa);
    const c = try GNode.create(gpa, io, net, 0x73, &funded, false, .{});
    defer c.destroy(gpa);
    const bad_msg = try txgossip.encodeTxs(ar, &.{ wrong_chain, poor });
    const s = try testpeer.Server.start(gpa, io, &chain, .{ .script = &.{.{ .code = eth.Code.transactions, .payload = bad_msg }} }, 0x74);
    defer s.stop();
    _ = b.m.addCandidate(nodeOf(a.m), 1);
    _ = c.m.addCandidate(nodeOf(b.m), 1);
    const ms = [_]*peers.Manager{ a.m, b.m, c.m };
    {
        const Ctx = struct {
            a: *GNode,
            b: *GNode,
            c: *GNode,
            fn f(x: @This()) bool {
                return x.a.m.counts().established == 1 and x.b.m.counts().established == 2 and x.c.m.counts().established == 1;
            }
        };
        try testing.expect(try runUntil(io, &ms, 5000, Ctx{ .a = a, .b = b, .c = c }, Ctx.f));
    }
    // Now S joins B (B's third peer).
    _ = b.m.addCandidate(s.node(), 1);
    {
        const Ctx = struct {
            b: *GNode,
            fn f(x: @This()) bool {
                return x.b.stats().rejected >= 2;
            }
        };
        try testing.expect(try runUntil(io, &ms, 5000, Ctx{ .b = b }, Ctx.f));
    }
    // A pools its three txs and propagates them.
    for ([_][]const u8{ small, large, blob.raw }) |raw| {
        const h = try a.lp.addLocal(raw);
        const id = try txgossip.txIdent(raw);
        a.m.gossip.?.propagate(.{ .hash = h, .ty = id.ty, .size = @intCast(raw.len) });
    }
    {
        const Ctx = struct {
            c: *GNode,
            want: *const [5]Hash,
            fn f(x: @This()) bool {
                for (x.want[0..3]) |*h| if (!x.c.lp.contains(h)) return false;
                return true;
            }
        };
        _ = try runUntil(io, &ms, 8000, Ctx{ .c = c, .want = &want }, Ctx.f);
    }
    // Let any echo arrive.
    _ = try runUntil(io, &ms, 400, @as(u8, 0), struct {
        fn f(_: u8) bool {
            return false;
        }
    }.f);
    var r: GossipResult = .{ .a = a.stats(), .b = b.stats(), .c = c.stats(), .in_pool = undefined, .c_heard_bad = false, .s_score = 0, .b_bad_txs = b.m.stats.bad_txs, .a_got_back = 0 };
    for ([_]*GNode{ a, b, c }, 0..) |n, i| for (&want, 0..) |*h, j| {
        r.in_pool[i][j] = n.lp.contains(h);
    };
    // C heard of a bad tx if a session marked it as known or it was fetched / broadcast to C.
    for (want[3..]) |*h| for (0..c.m.slots.len) |si| if (c.m.gossip.?.peerKnows(@intCast(si), h)) {
        r.c_heard_bad = true;
    };
    r.c_heard_bad = r.c_heard_bad or r.c.rejected > 0;
    r.a_got_back = r.a.ann_hashes_in + r.a.txs_in;
    for (0..b.m.slots.len) |si| {
        const sl = b.m.slotCopy(si);
        if (sl.used and std.mem.eql(u8, &sl.key, &keccak(&s.pubkey))) r.s_score = sl.score;
    }
    return r;
}

test "gossip: three zest nodes — broadcast, announce → fetch → pool → re-announce, blob tx via the blob pool; no echo to the source, no duplicates; bad txs penalised and never relayed" {
    const r = try runGossip(.{});
    // Every node pooled the three good txs; nobody pooled the bad ones.
    for (r.in_pool) |p| {
        try testing.expect(p[0] and p[1] and p[2]);
        try testing.expect(!p[3] and !p[4]);
    }
    // A (the source) never got any of them back, neither announced nor sent.
    try testing.expectEqual(@as(u64, 0), r.a_got_back);
    // B: the small tx in full from A; the large and the blob tx announced by A → fetched.
    try testing.expectEqual(@as(u64, 1), r.b.txs_in - 2); // + S's two bad txs
    try testing.expectEqual(@as(u64, 2), r.b.delivered);
    try testing.expectEqual(@as(u64, 3), r.b.added);
    try testing.expectEqual(@as(u64, 1), r.b.added_blobs);
    // C got each exactly once (the small one in full or announced: B has two peers that lack it,
    // ⌊√2⌋ = 1 gets it in full), nothing twice, no duplicate announcement.
    try testing.expectEqual(@as(u64, 3), r.c.txs_in + r.c.delivered);
    try testing.expect(r.c.delivered >= 2);
    try testing.expectEqual(@as(u64, 3), r.c.added);
    try testing.expectEqual(@as(u64, 0), r.c.known);
    try testing.expectEqual(@as(u64, 0), r.c.ann_dup_from_peer);
    try testing.expectEqual(@as(u64, 0), r.b.ann_dup_from_peer);
    // S's wrong-chain tx is its fault (score −10, counted), the unfunded one is not.
    try testing.expectEqual(@as(u32, 1), r.b_bad_txs);
    try testing.expectEqual(@as(i32, -10), r.s_score);
    try testing.expectEqual(@as(u64, 2), r.b.rejected);
    try testing.expectEqual(@as(u64, 1), r.b.rejected_fault);
    try testing.expect(!r.c_heard_bad);
}

test "gossip: the safety switches are load-bearing (echo to the source / relaying unvalidated txs are seen)" {
    // B forgets who sent it a tx → it announces / sends A's txs back to A.
    const r1 = try runGossip(.{ .unsafe_forget_source = true });
    try testing.expect(r1.a_got_back > 0);
    // B relays what its pool rejected → C hears of S's bad txs.
    const r2 = try runGossip(.{ .unsafe_skip_validation = true });
    try testing.expect(r2.c_heard_bad);
}
