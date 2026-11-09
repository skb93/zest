//! Fuzz target `txgossip` (agent 41): eth/68 tx gossip message decoders (accepted ⇒ canonical,
//! re-encodes byte for byte), the gossip state machine (`p2p/txgossip.zig` `Gossip`: random
//! announcements / broadcasts / deliveries / requests / session churn from 3 peers against a
//! fake pool — no panic, no leak, caps hold, every message it emits decodes), and snap/1
//! request decoding (accepted ⇒ canonical), which the snap server now acts on.

const std = @import("std");
const Allocator = std.mem.Allocator;
const zest = @import("zest");
const T = @import("targets.zig");
const net = @import("net.zig");
const Ctx = T.Ctx;
const Gen = T.Gen;
const fail = T.fail;
const stat = T.stat;
const rlp = zest.rlp;
const txg = zest.p2p.txgossip;
const snapw = zest.p2p.snap;

/// A fake pool for the state machine: `has` / `add` decided by the hash, `get` serves what
/// was added (bounded).
const FuzzPool = struct {
    gpa: Allocator,
    added: std.AutoArrayHashMapUnmanaged([32]u8, []u8) = .empty,

    fn iface(self: *FuzzPool) txg.TxPool {
        return .{ .ptr = self, .vt = &.{ .has = has, .add = add, .get = get, .pending = pending } };
    }
    fn has(ptr: *anyopaque, h: *const [32]u8) bool {
        const self: *FuzzPool = @ptrCast(@alignCast(ptr));
        return self.added.contains(h.*) or h[0] & 7 == 0;
    }
    fn add(ptr: *anyopaque, raw: []const u8) txg.AddOutcome {
        const self: *FuzzPool = @ptrCast(@alignCast(ptr));
        const id = txg.txIdent(raw) catch return .{ .result = .rejected, .fault = true, .reason = "decode" };
        if (id.hash[1] & 3 == 0) return .{ .result = .rejected, .fault = id.hash[1] & 4 == 0, .reason = "pool says no", .hash = id.hash };
        if (self.added.count() >= 64 or self.added.contains(id.hash)) return .{ .result = .known, .hash = id.hash };
        const copy = self.gpa.dupe(u8, raw) catch return .{ .result = .rejected, .reason = "oom" };
        self.added.put(self.gpa, id.hash, copy) catch {
            self.gpa.free(copy);
            return .{ .result = .rejected, .reason = "oom" };
        };
        return .{ .result = .added, .hash = id.hash };
    }
    fn get(ptr: *anyopaque, ar: Allocator, h: *const [32]u8) ?[]const u8 {
        const self: *FuzzPool = @ptrCast(@alignCast(ptr));
        const r = self.added.get(h.*) orelse return null;
        return ar.dupe(u8, r) catch null;
    }
    fn pending(ptr: *anyopaque, out: []txg.TxInfo) usize {
        const self: *FuzzPool = @ptrCast(@alignCast(ptr));
        var n: usize = 0;
        for (self.added.keys(), self.added.values()) |k, v| {
            if (n == out.len) break;
            out[n] = .{ .hash = k, .ty = if (v.len > 0 and v[0] < 0x7f) v[0] else 0, .size = @intCast(v.len) };
            n += 1;
        }
        return n;
    }
    fn deinit(self: *FuzzPool) void {
        for (self.added.values()) |v| self.gpa.free(v);
        self.added.deinit(self.gpa);
    }
};

fn genTx(g: *Gen, ar: Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    switch (g.below(3)) {
        0 => { // legacy-shaped list
            const m = try rlp.beginList(&out, ar);
            for (0..g.below(10)) |_| try rlp.appendUint(&out, ar, g.int(u64) >> @intCast(g.below(64)));
            rlp.endList(&out, m);
        },
        1 => { // typed: type ‖ list
            try out.append(ar, @intCast(1 + g.below(4)));
            const m = try rlp.beginList(&out, ar);
            const b = try ar.alloc(u8, g.below(200));
            g.fill(b);
            try rlp.appendBytes(&out, ar, b);
            rlp.endList(&out, m);
        },
        else => { // blob network form: 0x03 ‖ [[body…], [blobs]]
            try out.append(ar, 0x03);
            const m = try rlp.beginList(&out, ar);
            const b = try rlp.beginList(&out, ar);
            try rlp.appendUint(&out, ar, g.int(u32));
            rlp.endList(&out, b);
            const l = try rlp.beginList(&out, ar);
            rlp.endList(&out, l);
            rlp.endList(&out, m);
        },
    }
    return out.items;
}

fn genHashes(g: *Gen, ar: Allocator, n: usize) ![][32]u8 {
    const hs = try ar.alloc([32]u8, n);
    for (hs) |*h| {
        if (g.chance(1, 2)) h.* = @splat(g.byte()) else g.fill(h);
    }
    return hs;
}

pub fn txGossipTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    switch (g.below(5)) {
        0 => { // NewPooledTransactionHashes
            const n = g.below(20);
            const types = try ar.alloc(u8, n);
            g.fill(types);
            const sizes = try ar.alloc(u32, n);
            for (sizes) |*s| s.* = g.int(u32) >> @intCast(g.below(32));
            const enc = try txg.encodeAnnounce(ar, types, sizes, try genHashes(&g, ar, n));
            for (0..4) |k| {
                const m = if (k == 0) enc else try net.rlpMutant(&g, ar, enc);
                const d = txg.decodeAnnounce(ar, m) catch continue;
                stat(0, "announcements accepted");
                if (d.types.len != d.sizes.len or d.sizes.len != d.hashes.len) return fail(ctx, "announce: lengths differ", .{});
                const re = try txg.encodeAnnounce(ar, d.types, d.sizes, d.hashes);
                if (!std.mem.eql(u8, re, m)) return fail(ctx, "announce: accepted a non-canonical message {x}", .{m});
            }
        },
        1 => { // GetPooledTransactions
            const enc = try txg.encodeGetPooled(ar, g.int(u64) >> @intCast(g.below(64)), try genHashes(&g, ar, g.below(20)));
            for (0..4) |k| {
                const m = if (k == 0) enc else try net.rlpMutant(&g, ar, enc);
                const d = txg.decodeGetPooled(ar, m) catch continue;
                stat(1, "requests accepted");
                const re = try txg.encodeGetPooled(ar, d.id, d.hashes);
                if (!std.mem.eql(u8, re, m)) return fail(ctx, "get-pooled: accepted a non-canonical message {x}", .{m});
            }
        },
        2 => { // Transactions / PooledTransactions
            const txs = try ar.alloc([]const u8, g.below(6));
            for (txs) |*t| t.* = try genTx(&g, ar);
            const pooled = g.chance(1, 2);
            const id = g.int(u64) >> @intCast(g.below(64));
            const enc = if (pooled) try txg.encodePooled(ar, id, txs) else try txg.encodeTxs(ar, txs);
            for (0..4) |k| {
                const m = if (k == 0) enc else try net.rlpMutant(&g, ar, enc);
                if (pooled) {
                    const d = txg.decodePooled(ar, m) catch continue;
                    stat(2, "tx lists accepted");
                    for (d.txs) |t| _ = txg.txIdent(t) catch {};
                    if (!std.mem.eql(u8, try txg.encodePooled(ar, d.id, d.txs), m)) return fail(ctx, "pooled: accepted a non-canonical message {x}", .{m});
                } else {
                    const d = txg.decodeTxs(ar, m) catch continue;
                    stat(2, "tx lists accepted");
                    for (d) |t| _ = txg.txIdent(t) catch {};
                    if (!std.mem.eql(u8, try txg.encodeTxs(ar, d), m)) return fail(ctx, "txs: accepted a non-canonical message {x}", .{m});
                }
            }
        },
        3 => { // the gossip state machine
            var fp: FuzzPool = .{ .gpa = ctx.gpa };
            defer fp.deinit();
            const gio = T.global_io orelse return;
            const gs = try txg.Gossip.init(ctx.gpa, gio, fp.iface(), 3, .{ .arrive_ms = 0, .fetch_timeout_ms = 0, .max_known = 64, .max_peer_announces = 16, .max_tracked = 32, .max_recent = 32 });
            defer gs.deinit();
            var gens: [3]u32 = .{ 1, 1, 1 };
            for (0..3) |i| try gs.peerUp(@intCast(i), 1, @splat(@intCast(i)));
            var last_req: [3]?[]const u8 = .{ null, null, null };
            for (0..1 + g.below(24)) |_| {
                const pi = g.below(3);
                const si: u32 = @intCast(pi);
                switch (g.below(7)) {
                    0 => {
                        const n = g.below(8);
                        const types = try ar.alloc(u8, n);
                        for (types) |*t| t.* = @intCast(g.below(4));
                        const sizes = try ar.alloc(u32, n);
                        for (sizes) |*s| s.* = g.int(u16);
                        var m = try txg.encodeAnnounce(ar, types, sizes, try genHashes(&g, ar, n));
                        if (g.chance(1, 4)) m = try net.rlpMutant(&g, ar, m);
                        _ = gs.onAnnounce(si, gens[pi], m);
                    },
                    1 => {
                        const txs = try ar.alloc([]const u8, g.below(4));
                        for (txs) |*t| t.* = try genTx(&g, ar);
                        _ = gs.onTransactions(si, gens[pi], try txg.encodeTxs(ar, txs));
                    },
                    2 => { // a delivery for the last request (or a random id)
                        const txs = try ar.alloc([]const u8, g.below(4));
                        for (txs) |*t| t.* = try genTx(&g, ar);
                        const id: u64 = if (last_req[pi]) |q| (txg.decodeGetPooled(ar, q) catch return fail(ctx, "gossip: own request does not decode", .{})).id else g.int(u64);
                        _ = gs.onPooled(si, gens[pi], try txg.encodePooled(ar, id, txs));
                    },
                    3 => {
                        const q = try txg.encodeGetPooled(ar, g.int(u32), try genHashes(&g, ar, g.below(6)));
                        const m = if (g.chance(1, 4)) try net.rlpMutant(&g, ar, q) else q;
                        const a = gs.serve(m) catch continue;
                        defer ctx.gpa.free(a);
                        _ = txg.decodePooled(ar, a) catch return fail(ctx, "gossip: served answer does not decode", .{});
                    },
                    4 => {
                        var o = gs.outbound(si, gens[pi]);
                        defer o.free(ctx.gpa);
                        if (o.announce) |x| _ = txg.decodeAnnounce(ar, x) catch return fail(ctx, "gossip: own announcement does not decode", .{});
                        if (o.txs) |x| _ = txg.decodeTxs(ar, x) catch return fail(ctx, "gossip: own broadcast does not decode", .{});
                        if (o.request) |x| last_req[pi] = try ar.dupe(u8, x);
                    },
                    5 => { // the session ends, a new one takes the slot
                        gs.peerDown(si, gens[pi]);
                        gens[pi] += 1;
                        last_req[pi] = null;
                        try gs.peerUp(si, gens[pi], @splat(g.byte()));
                    },
                    else => gs.propagate(.{ .hash = (try genHashes(&g, ar, 1))[0], .ty = @intCast(g.below(4)), .size = g.int(u16) }),
                }
                if (gs.trackedCount() > 32) return fail(ctx, "gossip: tracked {d} > cap", .{gs.trackedCount()});
            }
            stat(3, "gossip runs");
        },
        else => { // snap/1 requests
            const code = g.below(4) * 2;
            const one = try genHashes(&g, ar, 4);
            const req: snapw.Request = switch (code) {
                0 => .{ .account_range = .{ .root = one[0], .origin = one[1], .limit = one[2], .bytes = g.int(u32) } },
                2 => .{ .storage_ranges = .{ .root = one[0], .accounts = try genHashes(&g, ar, g.below(5)), .origin = if (g.chance(1, 2)) &.{} else &one[3], .limit = &.{}, .bytes = g.int(u32) } },
                4 => .{ .byte_codes = .{ .hashes = try genHashes(&g, ar, g.below(5)), .bytes = g.int(u32) } },
                else => blk: {
                    const sets = try ar.alloc([]const []const u8, g.below(4));
                    for (sets) |*s| {
                        const ps = try ar.alloc([]const u8, 1 + g.below(3));
                        for (ps) |*p| {
                            const nib = try ar.alloc(u8, g.below(10));
                            for (nib) |*x| x.* = @intCast(g.below(16));
                            p.* = try snapw.compactPath(ar, nib);
                        }
                        s.* = ps;
                    }
                    break :blk .{ .trie_nodes = .{ .root = one[0], .paths = sets, .bytes = g.int(u32) } };
                },
            };
            const enc = try snapw.encodeRequest(ar, g.int(u32), req);
            for (0..4) |k| {
                const m = if (k == 0) enc else try net.rlpMutant(&g, ar, enc);
                const d = snapw.decodeRequest(ar, code, m) catch continue;
                stat(4, "snap requests accepted");
                const re = try snapw.encodeRequest(ar, d.id, d.req);
                // Trailing fields are allowed (forward compatibility, `snap.decodeRequest`): the
                // re-encoding must be a prefix-tree of the input.
                try net.checkPrefix(ctx, ar, "snap request", m, re);
            }
        },
    }
}
