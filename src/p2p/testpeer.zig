//! In-process scripted eth peers for tests of the peer manager and the downloader: an RLPx
//! listener on 127.0.0.1 (ephemeral port) serving a synthetic chain, one thread per
//! connection, with a behaviour per server (honest, `too_many_peers` right after the
//! handshake, silent, broken parent link, wrong body, empty answers, truncated answers, slow).
//! A forked chain (same blocks up to `fork_at`, different after) makes a consistent but
//! wrong peer.

const std = @import("std");
const secp = @import("secp.zig");
const proto = @import("proto.zig");
const eth = @import("eth.zig");
const forkid = @import("forkid.zig");
const session = @import("session.zig");
const v4 = @import("discv4.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const keccak = @import("../keccak.zig").hash;
const Conn = @import("conn.zig").Conn;
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const network_id = 7777;

/// A synthetic chain: Cancun-layout headers (eth.makeHeader), bodies `[txs, [], withdrawals]`
/// where every third block carries two typed transactions and every fifth a withdrawal; the
/// rest are empty (the downloader does not fetch those).
pub const Chain = struct {
    arena: std.heap.ArenaAllocator,
    headers: []eth.Header,
    bodies: [][]const u8,
    by_hash: std.AutoHashMapUnmanaged([32]u8, u32) = .empty,
    schedule: forkid.Schedule,
    /// GetReceipts answers per block: the eth/69 and eth/68 Receipts entries (set by the
    /// test; null: an empty list for every block).
    receipts69: ?[]const []const u8 = null,
    receipts68: ?[]const []const u8 = null,

    pub fn init(gpa: Allocator, n: usize) !Chain {
        return initFork(gpa, n, n, 0);
    }

    /// Same blocks as `init` below `fork_at`; from `fork_at` on, the transactions carry `salt`.
    pub fn initFork(gpa: Allocator, n: usize, fork_at: usize, salt: u8) !Chain {
        var c: Chain = .{ .arena = .init(gpa), .headers = undefined, .bodies = undefined, .schedule = undefined };
        errdefer c.arena.deinit();
        const ar = c.arena.allocator();
        c.headers = try ar.alloc(eth.Header, n);
        c.bodies = try ar.alloc([]const u8, n);
        var parent: [32]u8 = @splat(0);
        for (0..n) |i| {
            const s: u8 = if (i >= fork_at) salt else 0;
            const has_txs = i % 3 == 1 or (s != 0 and i == fork_at);
            var txs: [2][]const u8 = undefined;
            var nt: usize = 0;
            if (has_txs) {
                for (0..2) |j| {
                    var t: std.ArrayList(u8) = .empty;
                    try t.append(ar, 0x02);
                    const l = try rlp.beginList(&t, ar);
                    try rlp.appendUint(&t, ar, @as(u64, i));
                    try rlp.appendUint(&t, ar, @as(u64, j));
                    try rlp.appendUint(&t, ar, @as(u64, s));
                    rlp.endList(&t, l);
                    txs[nt] = t.items;
                    nt += 1;
                }
            }
            var ws: [1][]const u8 = undefined;
            var nw: usize = 0;
            if (i % 5 == 2) {
                var w: std.ArrayList(u8) = .empty;
                const l = try rlp.beginList(&w, ar);
                try rlp.appendUint(&w, ar, @as(u64, i));
                try rlp.appendUint(&w, ar, @as(u64, 7));
                try rlp.appendBytes(&w, ar, &@as([20]u8, @splat(0x42)));
                try rlp.appendUint(&w, ar, @as(u64, 1000 + i));
                rlp.endList(&w, l);
                ws[0] = w.items;
                nw = 1;
            }
            var body: std.ArrayList(u8) = .empty;
            const m = try rlp.beginList(&body, ar);
            const tl = try rlp.beginList(&body, ar);
            for (txs[0..nt]) |t| try rlp.appendBytes(&body, ar, t);
            rlp.endList(&body, tl);
            try rlp.appendListHeader(&body, ar, 0);
            const wl = try rlp.beginList(&body, ar);
            for (ws[0..nw]) |w| try body.appendSlice(ar, w);
            rlp.endList(&body, wl);
            rlp.endList(&body, m);
            c.bodies[i] = body.items;
            const tx_root = try trie.orderedRoot(ar, txs[0..nt]);
            const w_root = try trie.orderedRoot(ar, ws[0..nw]);
            const raw = try eth.makeHeader(ar, parent, i, tx_root, w_root);
            c.headers[i] = try eth.parseHeader(try rlp.decode(raw));
            parent = c.headers[i].hash;
            try c.by_hash.put(ar, parent, @intCast(i));
        }
        c.schedule = .{ .genesis = c.headers[0].hash, .blocks = &.{}, .times = &.{} };
        return c;
    }

    /// A chain of real block RLPs `[header, txs, ommers, withdrawals]` (block 0 first).
    pub fn fromBlocks(gpa: Allocator, blocks: []const []const u8) !Chain {
        var c: Chain = .{ .arena = .init(gpa), .headers = undefined, .bodies = undefined, .schedule = undefined };
        errdefer c.arena.deinit();
        const ar = c.arena.allocator();
        c.headers = try ar.alloc(eth.Header, blocks.len);
        c.bodies = try ar.alloc([]const u8, blocks.len);
        for (blocks, 0..) |b, i| {
            const raw = try ar.dupe(u8, b);
            var it = try (try rlp.validate(raw)).list();
            const h = (try it.next()).?;
            c.headers[i] = try eth.parseHeader(h);
            const rest = raw[@intFromPtr(h.raw.ptr) - @intFromPtr(raw.ptr) + h.raw.len ..];
            var body: std.ArrayList(u8) = .empty;
            try rlp.appendListHeader(&body, ar, rest.len);
            try body.appendSlice(ar, rest);
            c.bodies[i] = body.items;
            try c.by_hash.put(ar, c.headers[i].hash, @intCast(i));
        }
        c.schedule = .{ .genesis = c.headers[0].hash, .blocks = &.{}, .times = &.{} };
        return c;
    }

    pub fn deinit(self: *Chain) void {
        self.arena.deinit();
    }

    pub fn network(self: *const Chain) session.Network {
        return .{ .network_id = network_id, .schedule = &self.schedule, .genesis_td = 1 };
    }

    pub fn genesis(self: *const Chain) [32]u8 {
        return self.headers[0].hash;
    }

    /// The block RLP `[header, txs, ommers, withdrawals]`.
    pub fn blockRlp(self: *const Chain, gpa: Allocator, i: usize) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        const b = try rlp.decode(self.bodies[i]);
        const m = try rlp.beginList(&out, gpa);
        try out.appendSlice(gpa, self.headers[i].raw);
        try out.appendSlice(gpa, b.payload);
        rlp.endList(&out, m);
        return out.toOwnedSlice(gpa);
    }
};

pub const Behavior = enum {
    honest,
    /// Disconnect(too_many_peers) as the first frame after the RLPx handshake.
    too_many_peers,
    /// Hello + Status, then reads everything and answers nothing (not even Ping).
    silent,
    /// Headers `bad_at`, `bad_at + 50`, … are replaced by headers of the same height with
    /// another parent.
    bad_link,
    /// Bodies with transactions get an extra transaction (transactions root mismatch).
    bad_body,
    /// Empty answers to every request.
    empty,
};

pub const Options = struct {
    behavior: Behavior = .honest,
    /// Send one GetBlockHeaders to the client after Status (it must answer empty).
    ask_headers: bool = false,
    max_items: usize = 1024,
    delay_ms: u32 = 0,
    bad_at: u64 = 100,
    eth68: bool = false,
    /// eth messages (code relative to the eth offset, payload) sent to the client right after
    /// Status, one at a time: each answer is recorded (`Server.answers`) before the next.
    script: []const ScriptMsg = &.{},
    /// Serve snap/1 (advertised in Hello) through this handler.
    snap: ?SnapHandler = null,
};

/// Answers a snap request (`code` relative to the snap offset) with (response code, payload in
/// `ar`), or null to stay silent.
pub const SnapAnswer = struct { code: u64, payload: []const u8 };
pub const SnapHandler = struct {
    ctx: *anyopaque,
    f: *const fn (ctx: *anyopaque, ar: Allocator, code: u64, payload: []const u8) anyerror!?SnapAnswer,
};

pub const ScriptMsg = struct { code: u64, payload: []const u8 };

/// An answer the client gave to a scripted request (gpa-owned payload).
pub const Recorded = struct { code: u64, payload: []u8 };

pub const Stats = struct {
    conns: u32 = 0,
    got_disconnect: bool = false,
    empty_answers: u32 = 0,
    header_reqs: u32 = 0,
    body_reqs: u32 = 0,
    pings: u32 = 0,
    /// The client's Status (decoded) and the BlockRangeUpdates it sent (eth/69).
    client_status: ?proto.Status = null,
    range_updates: u32 = 0,
    last_range: [2]u64 = .{ 0, 0 },
};

pub const Server = struct {
    gpa: Allocator,
    io: Io,
    chain: *const Chain,
    opts: Options,
    sk: secp.SecretKey,
    pubkey: secp.PublicKey,
    listener: Io.net.Server,
    port: u16,
    accept_thread: std.Thread = undefined,
    stopping: std.atomic.Value(bool) = .init(false),
    mu: Io.Mutex = .init,
    st: Stats = .{},
    conns: [16]?Io.net.Stream = @splat(null),
    threads: [16]?std.Thread = @splat(null),
    answers: std.ArrayList(Recorded) = .empty,

    /// Heap-allocated (threads keep a pointer to it); `stop` frees it.
    pub fn start(gpa: Allocator, io: Io, chain: *const Chain, opts: Options, seed: u8) !*Server {
        const lo: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        const s = try gpa.create(Server);
        errdefer gpa.destroy(s);
        const sk: secp.SecretKey = @splat(seed);
        s.* = .{ .gpa = gpa, .io = io, .chain = chain, .opts = opts, .sk = sk, .pubkey = try secp.publicKey(&sk), .listener = try lo.listen(io, .{}), .port = 0 };
        s.port = s.listener.socket.address.getPort();
        s.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{s});
        return s;
    }

    pub fn node(self: *const Server) v4.Node {
        return .{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = 0, .tcp = self.port, .id = self.pubkey };
    }

    pub fn stats(self: *Server) Stats {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.st;
    }

    pub fn stop(self: *Server) void {
        self.stopping.store(true, .release);
        // Wake the accept() with a throwaway connection.
        if (session.connectTimeout(self.listener.socket.address, 1000)) |c| c.close(self.io) else |_| {}
        self.accept_thread.join();
        self.mu.lockUncancelable(self.io);
        for (self.conns) |c| if (c) |x| {
            _ = std.os.linux.shutdown(x.socket.handle, std.os.linux.SHUT.RDWR);
        };
        self.mu.unlock(self.io);
        for (self.threads) |t| if (t) |x| x.join();
        self.listener.deinit(self.io);
        for (self.answers.items) |a| self.gpa.free(a.payload);
        self.answers.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    fn acceptLoop(self: *Server) void {
        var i: usize = 0;
        while (!self.stopping.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch return;
            if (self.stopping.load(.acquire) or i == self.conns.len) {
                stream.close(self.io);
                if (i == self.conns.len) continue;
                return;
            }
            self.mu.lockUncancelable(self.io);
            self.conns[i] = stream;
            self.st.conns += 1;
            self.mu.unlock(self.io);
            self.threads[i] = std.Thread.spawn(.{}, connMain, .{ self, i }) catch null;
            i += 1;
        }
    }

    fn connMain(self: *Server, i: usize) void {
        const stream = self.conns[i].?;
        self.serve(stream) catch {};
        self.mu.lockUncancelable(self.io);
        self.conns[i] = null;
        self.mu.unlock(self.io);
        stream.close(self.io);
    }

    fn bump(self: *Server, comptime field: []const u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        @field(self.st, field) += 1;
    }

    fn serve(self: *Server, stream: Io.net.Stream) !void {
        const gpa = self.gpa;
        const io = self.io;
        var rb: [64 * 1024]u8 = undefined;
        var wb: [16 * 1024]u8 = undefined;
        var r = stream.reader(io, &rb);
        var w = stream.writer(io, &wb);
        var c = try Conn.accept(gpa, io, &r.interface, &w.interface, self.sk);
        defer c.deinit();
        if (self.opts.behavior == .too_many_peers) {
            try c.write(proto.MsgId.disconnect, proto.encodeDisconnect(.too_many_peers));
            return;
        }
        if ((try c.read()).code != proto.MsgId.hello) return error.ExpectedHello;
        const caps68 = [_]proto.Cap{.{ .name = "eth", .version = 68 }};
        const caps69 = [_]proto.Cap{ .{ .name = "eth", .version = 68 }, .{ .name = "eth", .version = 69 } };
        const caps68s = caps68 ++ [_]proto.Cap{.{ .name = "snap", .version = 1 }};
        const caps69s = caps69 ++ [_]proto.Cap{.{ .name = "snap", .version = 1 }};
        const with_snap = self.opts.snap != null;
        const caps: []const proto.Cap = if (self.opts.eth68) (if (with_snap) &caps68s else &caps68) else (if (with_snap) &caps69s else &caps69);
        const h = try proto.encodeHello(gpa, .{ .version = 5, .client_id = "Scripted/v1.0/linux", .caps = caps, .listen_port = 30303, .id = self.pubkey });
        defer gpa.free(h);
        try c.write(proto.MsgId.hello, h);
        c.compress = true;
        const sm = try c.read();
        if (sm.code != proto.MsgId.base) return error.ExpectedStatus;
        if (proto.decodeStatus(sm.payload, if (self.opts.eth68) 68 else 69)) |cs| {
            self.mu.lockUncancelable(io);
            self.st.client_status = cs;
            self.mu.unlock(io);
        } else |_| {}
        const ch = self.chain;
        const n = ch.headers.len;
        const fid = forkid.forkId(&ch.schedule, n, 0);
        const st = try proto.encodeStatus(gpa, if (self.opts.eth68)
            .{ .version = 68, .network_id = network_id, .genesis = ch.genesis(), .fork_id = fid, .td = n, .best_hash = ch.headers[n - 1].hash }
        else
            .{ .version = 69, .network_id = network_id, .genesis = ch.genesis(), .fork_id = fid, .earliest = 0, .latest = n - 1, .latest_hash = ch.headers[n - 1].hash });
        defer gpa.free(st);
        try c.write(proto.MsgId.base, st);
        if (self.opts.ask_headers) {
            const q = try eth.encodeGetBlockHeaders(gpa, 42, .{ .origin = .{ .number = 0 }, .limit = 1 });
            defer gpa.free(q);
            try c.write(proto.MsgId.base + eth.Code.get_block_headers, q);
        }
        var script_i: usize = 0;
        var waiting = false;
        while (true) {
            if (!waiting and script_i < self.opts.script.len) {
                const q = self.opts.script[script_i];
                try c.write(proto.MsgId.base + q.code, q.payload);
                waiting = true;
            }
            const m = c.read() catch return;
            if (waiting and m.code >= proto.MsgId.base and m.code - proto.MsgId.base == self.opts.script[script_i].code + 1) {
                const copy = try gpa.dupe(u8, m.payload);
                self.mu.lockUncancelable(io);
                self.answers.append(gpa, .{ .code = m.code - proto.MsgId.base, .payload = copy }) catch gpa.free(copy);
                self.mu.unlock(io);
                script_i += 1;
                waiting = false;
                continue;
            }
            if (m.code == proto.MsgId.base + eth.Code.block_range_update) {
                var it = (rlp.decode(m.payload) catch return error.BadRange).list() catch return error.BadRange;
                const a = ((it.next() catch return error.BadRange) orelse return error.BadRange).uint(u64) catch return error.BadRange;
                const b = ((it.next() catch return error.BadRange) orelse return error.BadRange).uint(u64) catch return error.BadRange;
                self.mu.lockUncancelable(io);
                self.st.range_updates += 1;
                self.st.last_range = .{ a, b };
                self.mu.unlock(io);
                continue;
            }
            if (m.code == proto.MsgId.disconnect) {
                self.mu.lockUncancelable(io);
                self.st.got_disconnect = true;
                self.mu.unlock(io);
                return;
            }
            if (self.opts.behavior == .silent) continue;
            if (m.code == proto.MsgId.ping) {
                self.bump("pings");
                try c.write(proto.MsgId.pong, &proto.empty_list);
                continue;
            }
            if (m.code < proto.MsgId.base) continue;
            const code = m.code - proto.MsgId.base;
            const snap_off: u64 = if (self.opts.eth68) 17 else 18;
            if (self.opts.snap) |sh| if (code >= snap_off) {
                var sa: std.heap.ArenaAllocator = .init(gpa);
                defer sa.deinit();
                if (self.opts.delay_ms > 0) try io.sleep(.fromMilliseconds(self.opts.delay_ms), .awake);
                if (try sh.f(sh.ctx, sa.allocator(), code - snap_off, m.payload)) |a| try c.write(proto.MsgId.base + snap_off + a.code, a.payload);
                continue;
            };
            if (self.opts.delay_ms > 0 and (code == eth.Code.get_block_headers or code == eth.Code.get_block_bodies))
                try io.sleep(.fromMilliseconds(self.opts.delay_ms), .awake);
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const ar = arena.allocator();
            switch (code) {
                eth.Code.block_headers => {
                    const d = try eth.decodeResponse(m.payload);
                    if (d.id == 42 and d.count == 0) self.bump("empty_answers");
                },
                eth.Code.get_block_headers => {
                    self.bump("header_reqs");
                    const q = try eth.decodeGetBlockHeaders(m.payload);
                    const items = try self.headersFor(ar, q.req);
                    try c.write(proto.MsgId.base + eth.Code.block_headers, try eth.encodeResponse(ar, q.id, items));
                },
                eth.Code.get_block_bodies => {
                    self.bump("body_reqs");
                    var d = try eth.decodeResponse(m.payload);
                    var items: std.ArrayList([]const u8) = .empty;
                    while (try d.items.next()) |x| {
                        if (self.opts.behavior == .empty or items.items.len >= self.opts.max_items) break;
                        const hb = try x.bytes();
                        if (hb.len != 32) return error.BadRequest;
                        const idx = ch.by_hash.get(hb[0..32].*) orelse continue;
                        try items.append(ar, if (self.opts.behavior == .bad_body) try badBody(ar, ch.bodies[idx]) else ch.bodies[idx]);
                    }
                    try c.write(proto.MsgId.base + eth.Code.block_bodies, try eth.encodeResponse(ar, d.id, items.items));
                },
                eth.Code.get_receipts => {
                    var d = try eth.decodeResponse(m.payload);
                    var items: std.ArrayList([]const u8) = .empty;
                    const rs = if (self.opts.eth68) ch.receipts68 else ch.receipts69;
                    while (try d.items.next()) |x| {
                        if (self.opts.behavior == .empty or items.items.len >= self.opts.max_items) break;
                        const hb = try x.bytes();
                        if (hb.len != 32) return error.BadRequest;
                        const idx = ch.by_hash.get(hb[0..32].*) orelse break;
                        try items.append(ar, if (rs) |list| list[idx] else &proto.empty_list);
                    }
                    try c.write(proto.MsgId.base + eth.Code.receipts, try eth.encodeResponse(ar, d.id, items.items));
                },
                else => {},
            }
        }
    }

    fn headersFor(self: *Server, ar: Allocator, q: eth.HeadersRequest) ![]const []const u8 {
        const ch = self.chain;
        var out: std.ArrayList([]const u8) = .empty;
        if (self.opts.behavior == .empty) return out.items;
        const first: u64 = switch (q.origin) {
            .number => |x| x,
            .hash => |h| ch.by_hash.get(h) orelse return out.items,
        };
        var i: u64 = 0;
        while (i < @min(q.limit, self.opts.max_items, eth.max_headers)) : (i += 1) {
            const off = i * (q.skip + 1);
            const num = if (q.reverse) (std.math.sub(u64, first, off) catch break) else first + off;
            if (num >= ch.headers.len) break;
            if (self.opts.behavior == .bad_link and num >= self.opts.bad_at and (num - self.opts.bad_at) % 50 == 0) {
                try out.append(ar, try eth.makeHeader(ar, @splat(0xee), num, ch.headers[num].transactions_root, ch.headers[num].withdrawals_root.?));
            } else try out.append(ar, ch.headers[num].raw);
        }
        return out.items;
    }

    /// The body with one more transaction when it has any (root no longer matches).
    fn badBody(ar: Allocator, body: []const u8) ![]const u8 {
        const b = try rlp.decode(body);
        var it = try b.list();
        const txs = (try it.next()).?;
        if (try (try txs.list()).count() == 0) return body;
        const rest = body[@intFromPtr(txs.raw.ptr) - @intFromPtr(body.ptr) + txs.raw.len ..];
        var out: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&out, ar);
        const tl = try rlp.beginList(&out, ar);
        try out.appendSlice(ar, txs.payload);
        try rlp.appendBytes(&out, ar, &[_]u8{ 0x02, 0xc1, 0x09 });
        rlp.endList(&out, tl);
        try out.appendSlice(ar, rest);
        rlp.endList(&out, m);
        return out.items;
    }
};
