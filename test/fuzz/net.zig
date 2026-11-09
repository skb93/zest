//! Fuzz targets for every decoder that takes untrusted input from the network (PRODUCTION.md
//! P8): devp2p (Snappy, RLPx handshake + frames, discv4, ENR, p2p/eth messages, ForkID) and
//! the Engine API (JSON-RPC framing, JWT, HTTP request handling, newPayload params → block),
//! plus block/header RLP. Same conventions as `targets.zig`: each target is a function of an
//! opaque byte string, oracles are independent where possible (`ref.zig`), and every target
//! sets an allocation budget (`alloc_ratio`) so buffers sized from attacker-controlled
//! lengths show up as `overalloc` failures.

const std = @import("std");
const Allocator = std.mem.Allocator;
const zest = @import("zest");
const ref = @import("ref.zig");
const T = @import("targets.zig");
const Ctx = T.Ctx;
const Gen = T.Gen;
const fail = T.fail;
const stat = T.stat;
const mutate = T.mutate;
const rlp = zest.rlp;
const P = zest.primitives;
const p2p = zest.p2p;
const snappy = p2p.snappy;
const rlpx = p2p.rlpx;
const ecies = p2p.ecies;
const psecp = p2p.secp;
const discv4 = p2p.discv4;
const enr = p2p.enr;
const proto = p2p.proto;
const eth = p2p.eth;
const forkid = p2p.forkid;
const blk = zest.chain.block;
const payload = zest.chain.payload;
const txmod = zest.chain.tx;
const trie = zest.trie;
const jsonrpc = zest.rpc.jsonrpc;
const jwt = zest.rpc.jwt;
const server = zest.rpc.server;
const json = std.json;

pub const targets = [_]T.Target{
    .{ .name = "snappy", .run = snappyTarget, .max_len = 4096, .alloc_ratio = 64, .alloc_base = 8 << 20, .help = "Snappy decode vs a spec decoder, encode round trips, no allocation from a lying length header" },
    .{ .name = "rlpx", .run = rlpxTarget, .max_len = 2048, .alloc_ratio = 64, .help = "RLPx auth/ack bodies (EIP-8 + legacy) through ECIES, packet lengths, Handshake.handleAuth/handleAck" },
    .{ .name = "frame", .run = frameTarget, .max_len = 8192, .alloc_ratio = 64, .help = "RLPx frame codec: seal/open, flipped ciphertext/MAC rejected, Conn.read with (compressed) garbage" },
    .{ .name = "discv4", .run = discv4Target, .max_len = 2048, .alloc_ratio = 64, .help = "discv4 packets: generated round trips, re-signed mutants decode to a prefix of their RLP, expiry" },
    .{ .name = "enr", .run = enrTarget, .max_len = 1024, .alloc_ratio = 64, .help = "ENR decode/verify vs an EIP-778 oracle (pure-Zig signature check) on re-signed mutated records" },
    .{ .name = "p2pmsg", .run = p2pMsgTarget, .max_len = 8192, .alloc_ratio = 64, .alloc_base = 8 << 20, .help = "Hello/Disconnect/Status/GetBlockHeaders/BlockHeaders/BlockBodies decoders + header/body checks vs oracles" },
    .{ .name = "forkid", .run = forkIdTarget, .max_len = 512, .alloc_ratio = 64, .help = "EIP-2124 fork id + validation vs a transcription of the EIP rules on random schedules" },
    .{ .name = "jsonrpc", .run = jsonRpcTarget, .max_len = 4096, .alloc_ratio = 0, .help = "JSON-RPC framing (batches, notifications, ids, deep nesting, huge numbers) vs a spec oracle" },
    .{ .name = "jwt", .run = jwtTarget, .max_len = 1024, .alloc_ratio = 64, .help = "Engine JWT verification: accepted tokens satisfy HS256 + iat window per an independent check" },
    .{ .name = "http", .run = httpTarget, .max_len = 4096, .alloc_ratio = 0, .help = "Engine HTTP request handling (serveOne): framing, Content-Length/chunked, auth before handler" },
    .{ .name = "payload", .run = payloadTarget, .max_len = 2048, .alloc_ratio = 0, .help = "newPayloadV4 fromJson/checkParams/toBlock on mutated EEST payloads: blockHash oracle, round trip" },
    .{ .name = "ws", .run = wsTarget, .max_len = 4096, .alloc_ratio = 64, .alloc_base = 8 << 20, .help = "WebSocket frame decoder (server side): generated streams (fragments, control frames, caps) decode exactly; mutated / lying-length streams never panic or over-allocate; handshake classifier" },
    .{ .name = "block", .run = blockTarget, .max_len = 2048, .alloc_ratio = 64, .alloc_base = 8 << 20, .help = "decodeBlock/decodeHeader/eth.parseHeader on mutated fixture blocks (20/21-field): re-encode identical" },
    .{ .name = "txgossip", .run = @import("gossip.zig").txGossipTarget, .max_len = 4096, .alloc_ratio = 0, .help = "eth/68 NewPooledTransactionHashes/GetPooledTransactions/(Pooled)Transactions + snap/1 requests: accepted ⇒ canonical; the gossip state machine (3 peers, churn) vs a fake pool: caps, own messages decode" },
};

const seed_blocks = @embedFile("seeds/blocks.hex");
const seed_payloads = @embedFile("seeds/payloads.json");

fn hexAlloc(ar: Allocator, s: []const u8) ![]u8 {
    const out = try ar.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

fn seedBlock(ar: Allocator, g: *Gen) ![]u8 {
    var lines: [16][]const u8 = undefined;
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, seed_blocks, '\n');
    while (it.next()) |l| {
        if (n == lines.len) break;
        lines[n] = l;
        n += 1;
    }
    return hexAlloc(ar, lines[g.below(n)]);
}

fn refNode(ar: Allocator, enc: []const u8) ?ref.Node {
    return ref.decode(ar, enc) catch null;
}

fn encNode(ar: Allocator, n: ref.Node) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try ref.encode(&out, ar, n);
    return out.items;
}

/// Random ref tree of bounded size (values of interesting lengths).
fn genTree(g: *Gen, ar: Allocator, depth: usize) !ref.Node {
    if (depth >= 3 or g.chance(2, 3)) {
        const lens = [_]usize{ 0, 1, 2, 4, 8, 16, 20, 32, 33, 55, 56, 64, 65 };
        const l = lens[g.below(lens.len)];
        const b = try ar.alloc(u8, l);
        g.fill(b);
        if (l == 1 and g.chance(1, 2)) b[0] &= 0x7f;
        return .{ .bytes = b };
    }
    const kids = try ar.alloc(ref.Node, g.below(5));
    for (kids) |*k| k.* = try genTree(g, ar, depth + 1);
    return .{ .list = kids };
}

/// Tree-level mutation: replace / drop / duplicate / insert a node somewhere in `n`.
fn treeMutate(g: *Gen, ar: Allocator, n: ref.Node, depth: usize) !ref.Node {
    switch (n) {
        .bytes => |b| return switch (g.below(8)) {
            0 => .{ .bytes = "" },
            1 => .{ .list = &.{} },
            2 => blk2: { // leading zero (non-canonical integer)
                const nb = try ar.alloc(u8, b.len + 1);
                nb[0] = 0;
                @memcpy(nb[1..], b);
                break :blk2 .{ .bytes = nb };
            },
            3 => .{ .bytes = b[0 .. b.len - @min(b.len, 1)] },
            4 => .{ .bytes = try std.mem.concat(ar, u8, &.{ b, &.{g.byte()} }) },
            5 => try genTree(g, ar, depth),
            6 => blk2: {
                const nb = try ar.dupe(u8, b);
                if (nb.len > 0) nb[g.below(nb.len)] ^= @as(u8, 1) << @intCast(g.below(8));
                break :blk2 .{ .bytes = nb };
            },
            else => blk2: { // a large integer
                const nb = try ar.alloc(u8, 1 + g.below(40));
                g.fill(nb);
                nb[0] |= 1;
                break :blk2 .{ .bytes = nb };
            },
        },
        .list => |kids| {
            var l: std.ArrayList(ref.Node) = .empty;
            try l.appendSlice(ar, kids);
            if (l.items.len == 0 or g.chance(1, 5)) {
                try l.insert(ar, g.below(l.items.len + 1), try genTree(g, ar, depth + 1));
                return .{ .list = l.items };
            }
            const i = g.below(l.items.len);
            switch (g.below(6)) {
                0 => _ = l.orderedRemove(i),
                1 => {
                    const dup = l.items[i]; // copy: insert may move the items (parameter aliasing)
                    try l.insert(ar, i, dup);
                },
                2 => try l.append(ar, try genTree(g, ar, depth + 1)),
                3 => if (l.items.len > 1) {
                    const j = g.below(l.items.len);
                    std.mem.swap(ref.Node, &l.items[i], &l.items[j]);
                },
                4 => return .{ .bytes = try encNode(ar, n) }, // list wrapped as a string
                else => {
                    const old = l.items[i];
                    l.items[i] = try treeMutate(g, ar, old, depth + 1);
                },
            }
            return .{ .list = l.items };
        },
    }
}

/// A mutant of an RLP encoding: byte-level or tree-level (re-encoded canonically).
pub fn rlpMutant(g: *Gen, ar: Allocator, enc: []const u8) ![]u8 {
    if (g.chance(1, 2)) {
        if (refNode(ar, enc)) |n| {
            var m = n;
            for (0..1 + g.below(3)) |_| m = try treeMutate(g, ar, m, 0);
            return encNode(ar, m);
        }
    }
    return mutate(g, ar, enc);
}

// ---------------------------------------------------------------------------
// Snappy
// ---------------------------------------------------------------------------

fn genPlain(g: *Gen, ar: Allocator) ![]u8 {
    const lens = [_]usize{ 0, 1, 3, 4, 5, 59, 60, 61, 64, 65, 255, 256, 257, 2047, 2048, 2049, 5000, 65535, 65536, 70000 };
    const n = if (g.chance(1, 2)) lens[g.below(lens.len)] else g.below(3000);
    const out = try ar.alloc(u8, n);
    const alpha = 1 + g.below(256);
    var i: usize = 0;
    while (i < n) {
        if (i > 4 and g.chance(1, 3)) { // repeat an earlier run (copies of all offsets)
            const off = 1 + g.below(@min(i, @as(usize, if (g.chance(1, 4)) 70000 else 2100)));
            const l = @min(n - i, 1 + g.below(200));
            for (0..l) |k| out[i + k] = out[i + k - off];
            i += l;
        } else {
            out[i] = @intCast(g.below(alpha));
            i += 1;
        }
    }
    return out;
}

/// Hand-built element stream (any header, any elements).
fn genSnappyStream(g: *Gen, ar: Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var v: u64 = switch (g.below(5)) {
        0 => g.below(100),
        1 => g.int(u32),
        2 => @as(u64, 16 << 20) + g.below(3) -% 1,
        3 => g.below(70000),
        else => g.int(u64) >> @intCast(g.below(64)),
    };
    if (v > std.math.maxInt(u32) and g.chance(1, 2)) v &= 0xffff_ffff;
    while (v >= 0x80) : (v >>= 7) try out.append(ar, @as(u8, @truncate(v)) | 0x80);
    try out.append(ar, @intCast(v));
    if (g.chance(1, 8)) try out.append(ar, 0x00); // over-long varint attempt
    for (0..g.below(12)) |_| {
        const kind = g.below(4);
        switch (kind) {
            0 => {
                const l = g.below(80);
                if (l < 60) try out.append(ar, @intCast(l << 2)) else {
                    const nb = 1 + g.below(4);
                    try out.append(ar, @intCast((59 + nb) << 2));
                    const lv = if (g.chance(1, 2)) g.below(300) else g.int(u32);
                    for (0..nb) |k| try out.append(ar, @truncate(lv >> @intCast(8 * k)));
                }
                for (0..g.below(80)) |_| try out.append(ar, g.byte());
            },
            1 => {
                try out.append(ar, @as(u8, @intCast(g.below(64))) << 2 | 1);
                try out.append(ar, g.byte());
            },
            2 => {
                try out.append(ar, @as(u8, @intCast(g.below(64))) << 2 | 2);
                const off: u16 = if (g.chance(1, 2)) @intCast(g.below(64)) else g.int(u16);
                try out.appendSlice(ar, &std.mem.toBytes(std.mem.nativeToLittle(u16, off)));
            },
            else => {
                try out.append(ar, @as(u8, @intCast(g.below(64))) << 2 | 3);
                const off: u32 = if (g.chance(1, 2)) @intCast(g.below(64)) else g.int(u32);
                try out.appendSlice(ar, &std.mem.toBytes(std.mem.nativeToLittle(u32, off)));
            },
        }
    }
    if (g.chance(1, 4) and out.items.len > 0) out.shrinkRetainingCapacity(g.below(out.items.len));
    return out.items;
}

const snappy_limit = 1 << 20;

/// Pass-through allocator remembering the largest single request.
const MaxAlloc = struct {
    child: Allocator,
    max: usize = 0,
    live: usize = 0,
    peak: usize = 0,
    fn note(m: *MaxAlloc, old: usize, new: usize) void {
        m.max = @max(m.max, new);
        m.live = m.live - old + new;
        m.peak = @max(m.peak, m.live);
    }
    fn allocator(m: *MaxAlloc) Allocator {
        return .{ .ptr = m, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(p: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const m: *MaxAlloc = @ptrCast(@alignCast(p));
        const r = m.child.rawAlloc(len, a, ra);
        if (r != null) m.note(0, len);
        return r;
    }
    fn resize(p: *anyopaque, b: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const m: *MaxAlloc = @ptrCast(@alignCast(p));
        const ok = m.child.rawResize(b, a, n, ra);
        if (ok) m.note(b.len, n);
        return ok;
    }
    fn remap(p: *anyopaque, b: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const m: *MaxAlloc = @ptrCast(@alignCast(p));
        const r = m.child.rawRemap(b, a, n, ra);
        if (r != null) m.note(b.len, n);
        return r;
    }
    fn free(p: *anyopaque, b: []u8, a: std.mem.Alignment, ra: usize) void {
        const m: *MaxAlloc = @ptrCast(@alignCast(p));
        m.live -|= b.len;
        m.child.rawFree(b, a, ra);
    }
};

/// zest vs the reference on one compressed block.
fn snappyCheck(ctx: *Ctx, ar: Allocator, comp: []const u8) !void {
    const want = try ref.snappyDecode(ar, comp);
    // The output buffer is sized from the header: it must be backed by the block's own bytes
    // (no element emits more than 64 bytes per 3 input bytes).
    var probe: MaxAlloc = .{ .child = ctx.gpa };
    const res = snappy.decodeAlloc(probe.allocator(), comp, snappy_limit);
    if (probe.max > 22 * comp.len + 64) {
        if (res) |r| ctx.gpa.free(r) else |_| {}
        return fail(ctx, "snappy: a {d}-byte block made the decoder allocate {d} bytes", .{ comp.len, probe.max });
    }
    const got = res catch |e| {
        if (want) |w| if (!(e == error.TooLarge and w.len > snappy_limit))
            return fail(ctx, "snappy: zest rejects ({t}) a block the reference decodes to {d} bytes: {x}", .{ e, w.len, comp[0..@min(comp.len, 64)] });
        stat(1, "compressed rejected");
        return;
    };
    defer ctx.gpa.free(got);
    stat(0, "compressed accepted");
    const w = want orelse return fail(ctx, "snappy: zest accepts a block the reference rejects: {x}", .{comp[0..@min(comp.len, 64)]});
    if (!std.mem.eql(u8, got, w)) return fail(ctx, "snappy: output differs from the reference", .{});
    if ((try snappy.decodedLen(comp)) != got.len) return fail(ctx, "snappy: decodedLen differs from the output length", .{});
    // decodeInto refuses a destination of any other length.
    if (got.len > 0) {
        const short = try ar.alloc(u8, got.len - 1);
        if (snappy.decodeInto(short, comp)) |_| return fail(ctx, "snappy: decodeInto accepted a short destination", .{}) else |_| {}
    }
}

fn snappyTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    switch (g.below(4)) {
        0 => try snappyCheck(ctx, ar, input[@min(input.len, 1)..]),
        1 => try snappyCheck(ctx, ar, try genSnappyStream(&g, ar)),
        else => {
            const plain = try genPlain(&g, ar);
            const enc = try snappy.encodeAlloc(ctx.gpa, plain);
            defer ctx.gpa.free(enc);
            if (enc.len > snappy.maxCompressedLen(plain.len)) return fail(ctx, "snappy: output above maxCompressedLen", .{});
            const want = (try ref.snappyDecode(ar, enc)) orelse return fail(ctx, "snappy: the reference rejects zest's encoding of {d} bytes", .{plain.len});
            if (!std.mem.eql(u8, want, plain)) return fail(ctx, "snappy: zest's encoding decodes (reference) to something else", .{});
            const back = snappy.decodeAlloc(ctx.gpa, enc, plain.len) catch |e| return fail(ctx, "snappy: zest cannot decode its own encoding ({t})", .{e});
            defer ctx.gpa.free(back);
            if (!std.mem.eql(u8, back, plain)) return fail(ctx, "snappy: round trip differs", .{});
            stat(2, "round trips");
            for (0..4) |_| try snappyCheck(ctx, ar, try mutate(&g, ar, enc));
        },
    }
}

// ---------------------------------------------------------------------------
// RLPx handshake
// ---------------------------------------------------------------------------

const key_a = [_]u8{0x49} ++ @as([31]u8, @splat(0xa7));
const key_b = [_]u8{0xb7} ++ @as([31]u8, @splat(0x1c));
const eph_a = [_]u8{0x86} ++ @as([31]u8, @splat(0x9d));
const eph_b = [_]u8{0xe2} ++ @as([31]u8, @splat(0x38));

/// EIP-8 auth/ack body: [fields..., version, extras...] ‖ padding, from a ref tree.
fn genHandshakeBody(g: *Gen, ar: Allocator, auth: bool) !struct { plain: []u8, tree: ref.Node } {
    var items: std.ArrayList(ref.Node) = .empty;
    const sizes: []const usize = if (auth) &.{ 65, 64, 32 } else &.{ 64, 32 };
    for (sizes) |sz| {
        const b = try ar.alloc(u8, sz);
        g.fill(b);
        try items.append(ar, .{ .bytes = b });
    }
    // Version: canonical or not (zest reads it leniently), sometimes long.
    const vb = try ar.alloc(u8, g.below(12));
    g.fill(vb);
    try items.append(ar, .{ .bytes = vb });
    for (0..g.below(3)) |_| try items.append(ar, try genTree(g, ar, 1));
    var tree: ref.Node = .{ .list = items.items };
    if (g.chance(1, 3)) tree = try treeMutate(g, ar, tree, 0);
    var out: std.ArrayList(u8) = .empty;
    try ref.encode(&out, ar, tree);
    const pad = g.below(200);
    for (0..pad) |_| try out.append(ar, g.byte());
    var plain = out.items;
    if (g.chance(1, 4)) plain = try mutate(g, ar, plain);
    return .{ .plain = plain, .tree = tree };
}

fn looseUint(b: []const u8) u64 {
    var v: u64 = 0;
    for (b[0..@min(b.len, 8)]) |c| v = (v << 8) | c;
    return v;
}

/// Oracle for parseAuthBody / parseAckBody: the plaintext starts with a canonical RLP list
/// whose first elements are strings of the fixed sizes, then a string version.
fn checkBody(ctx: *Ctx, ar: Allocator, plain: []const u8, auth: bool) !void {
    const sizes: []const usize = if (auth) &.{ 65, 64, 32 } else &.{ 64, 32 };
    const want: ?[]const ref.Node = blk2: {
        const pre = ref.decodePrefixLoose(ar, plain) catch break :blk2 null;
        if (pre.node != .list or pre.node.list.len < sizes.len + 1) break :blk2 null;
        for (sizes, pre.node.list[0..sizes.len]) |sz, it| if (it != .bytes or it.bytes.len != sz) break :blk2 null;
        if (pre.node.list[sizes.len] != .bytes) break :blk2 null;
        break :blk2 pre.node.list;
    };
    if (auth) {
        if (rlpx.parseAuthBody(plain)) |m| {
            const w = want orelse return fail(ctx, "rlpx: parseAuthBody accepted a body the oracle rejects: {x}", .{plain[0..@min(plain.len, 80)]});
            if (!std.mem.eql(u8, &m.signature, w[0].bytes) or !std.mem.eql(u8, &m.initiator_pub, w[1].bytes) or !std.mem.eql(u8, &m.nonce, w[2].bytes))
                return fail(ctx, "rlpx: auth fields differ", .{});
            if (m.version != looseUint(w[3].bytes)) return fail(ctx, "rlpx: auth version differs", .{});
            try checkRest(ctx, ar, plain, m.rest, w[0..4]);
            stat(0, "bodies accepted");
        } else |_| if (want != null) return fail(ctx, "rlpx: parseAuthBody rejects a valid body: {x}", .{plain[0..@min(plain.len, 80)]});
    } else {
        if (rlpx.parseAckBody(plain)) |m| {
            const w = want orelse return fail(ctx, "rlpx: parseAckBody accepted a body the oracle rejects", .{});
            if (!std.mem.eql(u8, &m.ephemeral_pub, w[0].bytes) or !std.mem.eql(u8, &m.nonce, w[1].bytes)) return fail(ctx, "rlpx: ack fields differ", .{});
            if (m.version != looseUint(w[2].bytes)) return fail(ctx, "rlpx: ack version differs", .{});
            try checkRest(ctx, ar, plain, m.rest, w[0..3]);
            stat(0, "bodies accepted");
        } else |_| if (want != null) return fail(ctx, "rlpx: parseAckBody rejects a valid body", .{});
    }
}

/// `rest` = the list payload after the parsed fields (raw, unvalidated: forward compatibility).
fn checkRest(ctx: *Ctx, ar: Allocator, plain: []const u8, rest: []const u8, parsed: []const ref.Node) !void {
    var out: std.ArrayList(u8) = .empty;
    for (parsed) |n| try ref.encode(&out, ar, n);
    const hl: usize = if (plain[0] <= 0xf7) 1 else 1 + plain[0] - 0xf7;
    var plen: usize = 0;
    if (plain[0] <= 0xf7) {
        plen = plain[0] - 0xc0;
    } else for (plain[1..hl]) |c| {
        plen = plen * 256 + c;
    }
    if (!std.mem.eql(u8, rest, plain[hl + out.items.len .. hl + plen])) return fail(ctx, "rlpx: `rest` is not the remaining list payload", .{});
}

/// EIP-8 packet: size ‖ ecies(remote, plain, auth_data = size).
fn sealEip8(ar: Allocator, remote: *const psecp.PublicKey, plain: []const u8, iv: *const [16]u8) ![]u8 {
    const size = plain.len + ecies.overhead;
    const out = try ar.alloc(u8, 2 + size);
    std.mem.writeInt(u16, out[0..2], @intCast(size), .big);
    _ = try ecies.encryptWith(&eph_a, iv, remote, plain, out[0..2], out[2..]);
    return out;
}

fn rlpxTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    const pub_a = try psecp.publicKey(&key_a);
    const pub_b = try psecp.publicKey(&key_b);
    var buf: [rlpx.max_handshake_len]u8 = undefined;
    var iv: [16]u8 = undefined;
    g.fill(&iv);
    switch (g.below(6)) {
        0 => { // plaintext bodies
            const auth = g.chance(1, 2);
            const b = try genHandshakeBody(&g, ar, auth);
            try checkBody(ctx, ar, b.plain, auth);
        },
        1 => { // through ECIES: readAuth/readAck agree with the plaintext parser; tampering fails
            const auth = g.chance(1, 2);
            const b = try genHandshakeBody(&g, ar, auth);
            if (2 + b.plain.len + ecies.overhead > rlpx.max_handshake_len) return;
            const pkt = try sealEip8(ar, if (auth) &pub_b else &pub_a, b.plain, &iv);
            const sk = if (auth) &key_b else &key_a;
            if (auth) {
                const direct = rlpx.parseAuthBody(b.plain);
                if (rlpx.readAuth(sk, pkt, &buf)) |m| {
                    const d = direct catch return fail(ctx, "rlpx: readAuth accepts what parseAuthBody rejects", .{});
                    if (!std.meta.eql(m.signature, d.signature) or m.version != d.version or !std.mem.eql(u8, m.rest, d.rest)) return fail(ctx, "rlpx: readAuth differs from parseAuthBody", .{});
                    stat(1, "sealed accepted");
                } else |e| {
                    // A sealed packet whose first byte is 0x04 is read as legacy: size ≥ 0x0400.
                    if (direct) |_| {
                        if (!rlpx.isLegacy(pkt[0])) return fail(ctx, "rlpx: readAuth rejects ({t}) a sealed valid body", .{e});
                    } else |_| {}
                }
            } else {
                const direct = rlpx.parseAckBody(b.plain);
                if (rlpx.readAck(sk, pkt, &buf)) |m| {
                    const d = direct catch return fail(ctx, "rlpx: readAck accepts what parseAckBody rejects", .{});
                    if (!std.meta.eql(m.ephemeral_pub, d.ephemeral_pub) or m.version != d.version) return fail(ctx, "rlpx: readAck differs", .{});
                    stat(1, "sealed accepted");
                } else |e| if (direct) |_| {
                    if (!rlpx.isLegacy(pkt[0])) return fail(ctx, "rlpx: readAck rejects ({t}) a sealed valid body", .{e});
                } else |_| {}
            }
            // Any change to the packet must be rejected (ECIES MAC over iv ‖ c ‖ size).
            for (0..3) |_| {
                const m = try mutate(&g, ar, pkt);
                if (std.mem.eql(u8, m, pkt)) continue;
                const ok = if (auth) (if (rlpx.readAuth(sk, m, &buf)) |_| true else |_| false) else (if (rlpx.readAck(sk, m, &buf)) |_| true else |_| false);
                if (ok) return fail(ctx, "rlpx: a tampered handshake packet was accepted", .{});
                stat(2, "tampered rejected");
            }
        },
        2 => { // legacy (pre-EIP-8) fixed layouts
            const auth = g.chance(1, 2);
            const plain = try ar.alloc(u8, if (auth) 194 else 97);
            g.fill(plain);
            const pkt = try ar.alloc(u8, plain.len + ecies.overhead);
            _ = try ecies.encryptWith(&eph_a, &iv, if (auth) &pub_b else &pub_a, plain, &.{}, pkt);
            if (auth) {
                const m = rlpx.readAuth(&key_b, pkt, &buf) catch |e| return fail(ctx, "rlpx: legacy auth rejected ({t})", .{e});
                if (!std.mem.eql(u8, &m.signature, plain[0..65]) or !std.mem.eql(u8, &m.initiator_pub, plain[97..161]) or !std.mem.eql(u8, &m.nonce, plain[161..193])) return fail(ctx, "rlpx: legacy auth fields", .{});
            } else {
                const m = rlpx.readAck(&key_a, pkt, &buf) catch |e| return fail(ctx, "rlpx: legacy ack rejected ({t})", .{e});
                if (!std.mem.eql(u8, &m.ephemeral_pub, plain[0..64]) or !std.mem.eql(u8, &m.nonce, plain[64..96])) return fail(ctx, "rlpx: legacy ack fields", .{});
            }
            stat(3, "legacy accepted");
            const m = try mutate(&g, ar, pkt);
            if (!std.mem.eql(u8, m, pkt)) {
                const ok = if (auth) (if (rlpx.readAuth(&key_b, m, &buf)) |_| true else |_| false) else (if (rlpx.readAck(&key_a, m, &buf)) |_| true else |_| false);
                if (ok) return fail(ctx, "rlpx: a tampered legacy packet was accepted", .{});
            }
        },
        3 => { // raw bytes: packetLen bounds, readers never crash
            const pkt = input[@min(input.len, 1)..];
            if (pkt.len >= 2) {
                if (rlpx.packetLen(pkt[0..2].*, rlpx.legacy_auth_len)) |n| {
                    if (n > rlpx.max_handshake_len or n < 2) return fail(ctx, "rlpx: packetLen {d} out of bounds", .{n});
                    if (!rlpx.isLegacy(pkt[0]) and n < 2 + ecies.overhead) return fail(ctx, "rlpx: packetLen below the ECIES overhead", .{});
                } else |_| {}
            }
            if (pkt.len <= rlpx.max_handshake_len) {
                if (rlpx.readAuth(&key_b, pkt, &buf)) |_| return fail(ctx, "rlpx: random bytes accepted as auth", .{}) else |_| {}
                if (rlpx.readAck(&key_a, pkt, &buf)) |_| return fail(ctx, "rlpx: random bytes accepted as ack", .{}) else |_| {}
            }
            var hb: rlpx.Handshake = .{ .initiator = false, .static_sk = key_b, .eph_sk = eph_b, .nonce = @splat(1) };
            if (hb.handleAuth(pkt)) |_| return fail(ctx, "rlpx: handleAuth accepted random bytes", .{}) else |_| {}
        },
        else => { // a real auth from A (fixed keys), body fields mutated, sealed for B; then the ack
            var ha: rlpx.Handshake = .{ .initiator = true, .static_sk = key_a, .eph_sk = eph_a, .nonce = undefined, .remote_pub = pub_b };
            g.fill(&ha.nonce);
            const body = try ha.authBody(ar);
            var plain = body;
            if (g.chance(1, 2)) plain = try rlpMutant(&g, ar, body);
            plain = try std.mem.concat(ar, u8, &.{ plain, try ar.alloc(u8, g.below(150)) });
            if (2 + plain.len + ecies.overhead > rlpx.max_handshake_len) return;
            const pkt = try sealEip8(ar, &pub_b, plain, &iv);
            var hb: rlpx.Handshake = .{ .initiator = false, .static_sk = key_b, .eph_sk = eph_b, .nonce = undefined };
            g.fill(&hb.nonce);
            if (hb.handleAuth(pkt)) |_| {
                stat(4, "handleAuth accepted");
                if (std.mem.eql(u8, plain[0..body.len], body)) {
                    if (!std.mem.eql(u8, &hb.remote_pub, &pub_a)) return fail(ctx, "rlpx: wrong remote id", .{});
                    if (!std.mem.eql(u8, &hb.remote_eph_pub, &try psecp.publicKey(&eph_a))) return fail(ctx, "rlpx: wrong ephemeral key recovered", .{});
                }
                // Ack back to A; both sides must derive the same secrets.
                const ack_body = try hb.ackBody(ar);
                const ack_pkt = try sealEip8(ar, &hb.remote_pub, try std.mem.concat(ar, u8, &.{ ack_body, try ar.alloc(u8, 100) }), &iv);
                @memcpy(hb.ack[0..ack_pkt.len], ack_pkt);
                hb.ack_len = ack_pkt.len;
                if (std.mem.eql(u8, &hb.remote_pub, &pub_a) and std.mem.eql(u8, plain[0..body.len], body)) {
                    @memcpy(ha.auth[0..pkt.len], pkt);
                    ha.auth_len = pkt.len;
                    ha.handleAck(ack_pkt) catch |e| return fail(ctx, "rlpx: handleAck rejected a genuine ack ({t})", .{e});
                    const sa = try ha.secrets();
                    const sb = try hb.secrets();
                    if (!std.mem.eql(u8, &sa.aes, &sb.aes) or !std.mem.eql(u8, &sa.mac, &sb.mac)) return fail(ctx, "rlpx: secrets differ", .{});
                }
            } else |_| {}
            // A mutated ack must not crash A.
            var ha2 = ha;
            const am = try mutate(&g, ar, try sealEip8(ar, &pub_a, try ha.authBody(ar), &iv));
            if (am.len <= rlpx.max_handshake_len) _ = ha2.handleAck(am) catch {};
        },
    }
}

// ---------------------------------------------------------------------------
// RLPx frames + Conn.read
// ---------------------------------------------------------------------------

fn macState(seed: []const u8) rlpx.KeccakMac {
    var h = std.crypto.hash.sha3.Keccak256.init(.{});
    h.update(seed);
    return .{ .h = h };
}

fn frameTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    var aes: [32]u8 = undefined;
    var mac: [32]u8 = undefined;
    g.fill(&aes);
    g.fill(&mac);
    var s1: [8]u8 = undefined;
    var s2: [8]u8 = undefined;
    g.fill(&s1);
    g.fill(&s2);
    var a = rlpx.KeccakSession.init(aes, mac, macState(&s1), macState(&s2));
    var b = rlpx.KeccakSession.init(aes, mac, macState(&s2), macState(&s1));

    if (g.chance(1, 2)) {
        // Frames A → B: each opens to its data; a tampered one fails its MAC.
        for (0..1 + g.below(6)) |_| {
            const sizes = [_]usize{ 0, 1, 15, 16, 17, 31, 32, 33, 255, 1024 };
            const n = if (g.chance(1, 2)) sizes[g.below(sizes.len)] else g.below(3000);
            const data = try ar.alloc(u8, n);
            g.fill(data);
            const frame = try ar.alloc(u8, rlpx.frameLen(n));
            try a.seal(data, frame);
            const tamper = g.chance(1, 3);
            if (tamper) frame[g.below(frame.len)] ^= @as(u8, 1) << @intCast(g.below(8));
            var bb = b; // a failed open advances the MAC state; keep B usable
            const hdr: *[32]u8 = frame[0..32];
            const size = bb.openHeader(hdr) catch |e| {
                if (!tamper) return fail(ctx, "frame: genuine header rejected ({t})", .{e});
                stat(1, "tampered rejected");
                return; // the streams are out of sync from here
            };
            if (size != n) {
                if (!tamper) return fail(ctx, "frame: size {d} != {d}", .{ size, n });
                return;
            }
            const body = frame[32..];
            if (body.len != rlpx.KeccakSession.bodyLen(size)) return fail(ctx, "frame: bodyLen", .{});
            const got = bb.openBody(body, size) catch |e| {
                if (!tamper) return fail(ctx, "frame: genuine body rejected ({t})", .{e});
                stat(1, "tampered rejected");
                return;
            };
            if (tamper) return fail(ctx, "frame: a tampered frame was accepted", .{});
            if (!std.mem.eql(u8, got, data)) return fail(ctx, "frame: data differs", .{});
            stat(0, "frames opened");
            b = bb;
        }
        // Random header / body bytes are rejected.
        var hdr: [32]u8 = undefined;
        g.fill(&hdr);
        var bb = b;
        if (bb.openHeader(&hdr)) |_| return fail(ctx, "frame: random header accepted", .{}) else |_| {}
        const junk = try ar.alloc(u8, 16 * (1 + g.below(8)) + 16);
        g.fill(junk);
        var bc = b;
        if (bc.openBody(junk, junk.len - 16)) |_| return fail(ctx, "frame: random body accepted", .{}) else |_| {}
        if (bc.openBody(junk, junk.len)) |_| return fail(ctx, "frame: body of the wrong length accepted", .{}) else |_| {}
        return;
    }

    // Conn.read over a stream of genuinely sealed frames carrying arbitrary message data.
    const compress = g.chance(3, 4);
    var stream: std.ArrayList(u8) = .empty;
    var sent: std.ArrayList([]const u8) = .empty;
    for (0..1 + g.below(4)) |_| {
        var data: std.ArrayList(u8) = .empty;
        switch (g.below(4)) {
            0 => { // code ‖ snappy(payload) (a genuine message)
                try rlp.appendUint(&data, ar, @as(u64, g.below(0x30)));
                const pl = try genPlain(&g, ar);
                const c = try snappy.encodeAlloc(ar, pl[0..@min(pl.len, 4000)]);
                try data.appendSlice(ar, if (g.chance(1, 3)) try mutate(&g, ar, c) else c);
            },
            1 => { // code ‖ hand-built snappy stream (lying lengths)
                try rlp.appendUint(&data, ar, @as(u64, g.below(0x30)));
                try data.appendSlice(ar, try genSnappyStream(&g, ar));
            },
            2 => { // garbage code prefix
                const r = try ar.alloc(u8, g.below(40));
                g.fill(r);
                try data.appendSlice(ar, r);
            },
            else => { // code ‖ raw payload
                try rlp.appendUint(&data, ar, g.int(u64) >> @intCast(g.below(64)));
                const r = try ar.alloc(u8, g.below(200));
                g.fill(r);
                try data.appendSlice(ar, r);
            },
        }
        const frame = try ar.alloc(u8, rlpx.frameLen(data.items.len));
        try a.seal(data.items, frame);
        try stream.appendSlice(ar, frame);
        try sent.append(ar, data.items);
    }
    if (g.chance(1, 8)) try stream.appendSlice(ar, try mutate(&g, ar, stream.items[0..@min(stream.items.len, 64)]));
    var r: std.Io.Reader = .fixed(stream.items);
    var wbuf: [64]u8 = undefined;
    var w: std.Io.Writer.Discarding = .init(&wbuf);
    var c: p2p.Conn = .{ .gpa = ctx.gpa, .r = &r, .w = &w.writer, .session = b, .remote_pub = undefined, .compress = compress };
    defer c.deinit();
    for (sent.items) |data| {
        const m = c.read() catch {
            stat(3, "messages rejected");
            break;
        };
        stat(2, "messages read");
        // Oracle: code = RLP uint prefix; payload = (reference-decoded) rest.
        const pre = ref.decodePrefix(ar, data) catch return fail(ctx, "frame: Conn.read accepted a bad code prefix", .{});
        const code = ref.uint(pre.node, 8) orelse return fail(ctx, "frame: Conn.read accepted a non-integer code", .{});
        if (code != m.code) return fail(ctx, "frame: code differs", .{});
        if (compress) {
            const want = (try ref.snappyDecode(ar, pre.rest)) orelse return fail(ctx, "frame: Conn.read accepted invalid snappy", .{});
            if (!std.mem.eql(u8, want, m.payload)) return fail(ctx, "frame: payload differs from the reference", .{});
            if (m.payload.len > p2p.conn.max_payload) return fail(ctx, "frame: payload above max_payload", .{});
        } else if (!std.mem.eql(u8, pre.rest, m.payload)) return fail(ctx, "frame: raw payload differs", .{});
    }
}

// ---------------------------------------------------------------------------
// discv4
// ---------------------------------------------------------------------------

const disc_sk = [_]u8{0x3c} ++ @as([31]u8, @splat(0x51));

fn genIp(g: *Gen) discv4.Ip {
    var ip: discv4.Ip = .{ .len = switch (g.below(4)) {
        0 => 0,
        1 => 16,
        else => 4,
    } };
    g.fill(ip.b[0..ip.len]);
    return ip;
}

fn genEndpoint(g: *Gen) discv4.Endpoint {
    return .{ .ip = genIp(g), .udp = g.int(u16), .tcp = if (g.chance(1, 4)) 0 else g.int(u16) };
}

fn genExp(g: *Gen) u64 {
    return switch (g.below(4)) {
        0 => g.int(u64),
        1 => 1_000_000 + g.below(100) -% 50,
        else => 1_700_000_000 + g.below(1000),
    };
}

fn genPacket(g: *Gen, ar: Allocator) !discv4.Packet {
    return switch (g.below(6)) {
        0 => .{ .ping = .{ .version = if (g.chance(3, 4)) 4 else g.int(u64), .from = genEndpoint(g), .to = genEndpoint(g), .expiration = genExp(g), .enr_seq = if (g.chance(1, 2)) g.int(u64) >> @intCast(g.below(64)) else null } },
        1 => blk2: {
            var h: [32]u8 = undefined;
            g.fill(&h);
            break :blk2 .{ .pong = .{ .to = genEndpoint(g), .ping_hash = h, .expiration = genExp(g), .enr_seq = if (g.chance(1, 2)) g.int(u64) else null } };
        },
        2 => blk2: {
            var t: [64]u8 = undefined;
            g.fill(&t);
            break :blk2 .{ .find_node = .{ .target = t, .expiration = genExp(g) } };
        },
        3 => blk2: {
            const nodes = try ar.alloc(discv4.Node, g.below(17));
            for (nodes) |*n| {
                n.* = .{ .ip = genIp(g), .udp = g.int(u16), .tcp = g.int(u16), .id = undefined };
                g.fill(&n.id);
            }
            break :blk2 .{ .neighbors = .{ .nodes = nodes, .expiration = genExp(g) } };
        },
        4 => .{ .enr_request = .{ .expiration = genExp(g) } },
        else => blk2: {
            var h: [32]u8 = undefined;
            g.fill(&h);
            var t = try genTree(g, ar, 1);
            if (t != .list) {
                const one = try ar.alloc(ref.Node, 1);
                one[0] = t;
                t = .{ .list = one };
            }
            break :blk2 .{ .enr_response = .{ .request_hash = h, .record = try encNode(ar, t) } };
        },
    };
}

fn samePacket(a: discv4.Packet, b: discv4.Packet) bool {
    if (@as(discv4.Type, a) != @as(discv4.Type, b)) return false;
    return switch (a) {
        .neighbors => |x| blk2: {
            const y = b.neighbors;
            if (x.expiration != y.expiration or x.nodes.len != y.nodes.len) break :blk2 false;
            for (x.nodes, y.nodes) |m, n| if (!m.ip.eql(n.ip) or m.udp != n.udp or m.tcp != n.tcp or !std.mem.eql(u8, &m.id, &n.id)) break :blk2 false;
            break :blk2 true;
        },
        .enr_response => |x| std.mem.eql(u8, &x.request_hash, &b.enr_response.request_hash) and std.mem.eql(u8, x.record, b.enr_response.record),
        .ping => |x| x.version == b.ping.version and std.meta.eql(x.from, b.ping.from) and std.meta.eql(x.to, b.ping.to) and x.expiration == b.ping.expiration and std.meta.eql(x.enr_seq, b.ping.enr_seq),
        .pong => |x| std.meta.eql(x, b.pong),
        .find_node => |x| std.meta.eql(x, b.find_node),
        .enr_request => |x| std.meta.eql(x, b.enr_request),
    };
}

/// Sign `type ‖ data` with `disc_sk` into a full datagram.
fn signDatagram(ar: Allocator, ptype: u8, data: []const u8) ![]u8 {
    const out = try ar.alloc(u8, 98 + data.len);
    out[97] = ptype;
    @memcpy(out[98..], data);
    const sig = try psecp.sign(&disc_sk, &P.keccak(out[97..]));
    @memcpy(out[32..97], &sig);
    out[0..32].* = P.keccak(out[32..]);
    return out;
}

fn discv4Target(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    var nodes: [discv4.max_neighbors]discv4.Node = undefined;
    const me = try psecp.publicKey(&disc_sk);
    const now: ?u64 = if (g.chance(1, 2)) null else 1_700_000_000 + g.below(1000);

    if (g.chance(1, 8)) { // raw datagrams
        if (discv4.decode(input, now, &nodes)) |_| return fail(ctx, "discv4: random datagram accepted", .{}) else |_| {}
        return;
    }
    const p = try genPacket(&g, ar);
    var obuf: [discv4.max_packet]u8 = undefined;
    const enc = discv4.encode(&obuf, &disc_sk, p) catch |e| {
        if (e == error.TooLarge) return;
        return e;
    };
    const pkt = try ar.dupe(u8, enc.bytes);
    // 1. The generated packet decodes to itself.
    if (discv4.decode(pkt, now, &nodes)) |d| {
        if (!samePacket(d.packet, p)) return fail(ctx, "discv4: decoded packet differs from the encoded one ({t})", .{p});
        if (!std.mem.eql(u8, &d.sender, &me) or !std.mem.eql(u8, &d.hash, &enc.hash)) return fail(ctx, "discv4: sender/hash", .{});
        if (now) |t| if (p.expiration()) |e| if (e < t) return fail(ctx, "discv4: expired packet accepted", .{});
        stat(0, "generated decoded");
    } else |e| {
        const expired = if (now) |t| (if (p.expiration()) |x| x < t else false) else false;
        if (!(e == error.Expired and expired)) return fail(ctx, "discv4: generated packet rejected ({t})", .{e});
    }
    // 2. Byte mutants of the datagram: the hash covers everything after itself.
    for (0..2) |_| {
        const m = try mutate(&g, ar, pkt);
        if (std.mem.eql(u8, m, pkt)) continue;
        if (discv4.decode(m, null, &nodes)) |_| return fail(ctx, "discv4: tampered datagram accepted", .{}) else |_| {}
    }
    // 3. Re-signed mutants of packet-data (plus trailing bytes / another type): an accepted one
    //    re-encodes to a prefix of what was sent (EIP-8: extra elements and trailing data ignored).
    for (0..3) |_| {
        var data = try rlpMutant(&g, ar, pkt[98..]);
        if (g.chance(1, 6)) data = try std.mem.concat(ar, u8, &.{ data, try ar.alloc(u8, g.below(8)) });
        const ptype: u8 = if (g.chance(1, 8)) g.byte() else pkt[97];
        if (98 + data.len > discv4.max_packet) continue;
        const dg = try signDatagram(ar, ptype, data);
        const d = discv4.decode(dg, null, &nodes) catch {
            stat(2, "mutants rejected");
            continue;
        };
        stat(1, "mutants accepted");
        if (@intFromEnum(@as(discv4.Type, d.packet)) != ptype) return fail(ctx, "discv4: packet type", .{});
        if (!std.mem.eql(u8, &d.sender, &me)) return fail(ctx, "discv4: sender of a re-signed mutant", .{});
        var rbuf: [discv4.max_packet]u8 = undefined;
        const re = discv4.encode(&rbuf, &disc_sk, d.packet) catch |e| return fail(ctx, "discv4: an accepted packet does not re-encode ({t})", .{e});
        // Loose on both sides: an ENR record is passed through raw (validated by enr.decode).
        const got = (ref.decodePrefixLoose(ar, re.bytes[98..]) catch return fail(ctx, "discv4: re-encoding is not RLP", .{})).node;
        const orig = ref.decodePrefixLoose(ar, data) catch return fail(ctx, "discv4: accepted packet-data that is not RLP: {x}", .{data});
        if (!ref.prefixOf(got, orig.node)) return fail(ctx, "discv4: accepted packet does not match its RLP:\n in  {x}\n out {x}", .{ data, re.bytes[98..] });
    }
}

// ---------------------------------------------------------------------------
// ENR
// ---------------------------------------------------------------------------

const enr_sk = [_]u8{0x5a} ++ @as([31]u8, @splat(0x17));

const RefRecord = struct {
    seq: u64,
    pubkey: [64]u8,
    ip4: ?[4]u8 = null,
    tcp: ?u16 = null,
    udp: ?u16 = null,
    ip6: ?[16]u8 = null,
    tcp6: ?u16 = null,
    udp6: ?u16 = null,
    eth: ?forkid.ForkId = null,
    snap: bool = false,
};

fn lessBytes(a: []const u8, b: []const u8) bool {
    const n = @min(a.len, b.len);
    for (a[0..n], b[0..n]) |x, y| if (x != y) return x < y;
    return a.len < b.len;
}

fn refPort(n: ref.Node) ?u16 {
    const v = ref.uint(n, 2) orelse return null;
    return @intCast(v);
}

fn refFixed(comptime n: usize, x: ref.Node) ?[n]u8 {
    if (x != .bytes or x.bytes.len != n) return null;
    return x.bytes[0..n].*;
}

/// EIP-778 record check with the "v4" scheme, from the EIP: ≤ 300 bytes, canonical RLP list
/// [signature, seq, k, v, ...], keys strictly ascending, id = "v4", a compressed secp256k1
/// key, signature = r ‖ s (low s) over keccak(rlp([seq, k, v, ...])), verified here by
/// pure-Zig public-key recovery. Known entries must be well formed.
fn refEnr(ar: Allocator, raw: []const u8) ?RefRecord {
    if (raw.len > enr.max_size) return null;
    const top = ref.decode(ar, raw) catch return null;
    if (top != .list or top.list.len < 2) return null;
    const items = top.list;
    if (items[0] != .bytes or items[0].bytes.len != 64) return null;
    var r: RefRecord = .{ .seq = @intCast(ref.uint(items[1], 8) orelse return null), .pubkey = undefined };
    if ((items.len - 2) % 2 != 0) return null;
    var have_id = false;
    var have_key = false;
    var i: usize = 2;
    while (i < items.len) : (i += 2) {
        const k = items[i];
        const v = items[i + 1];
        if (k != .bytes) return null;
        if (i > 2 and !lessBytes(items[i - 2].bytes, k.bytes)) return null;
        const key = k.bytes;
        if (std.mem.eql(u8, key, "id")) {
            if (v != .bytes or !std.mem.eql(u8, v.bytes, "v4")) return null;
            have_id = true;
        } else if (std.mem.eql(u8, key, "secp256k1")) {
            const c = refFixed(33, v) orelse return null;
            r.pubkey = psecp.decompress(&c) catch return null;
            have_key = true;
        } else if (std.mem.eql(u8, key, "ip")) {
            r.ip4 = refFixed(4, v) orelse return null;
        } else if (std.mem.eql(u8, key, "ip6")) {
            r.ip6 = refFixed(16, v) orelse return null;
        } else if (std.mem.eql(u8, key, "tcp")) {
            r.tcp = refPort(v) orelse return null;
        } else if (std.mem.eql(u8, key, "udp")) {
            r.udp = refPort(v) orelse return null;
        } else if (std.mem.eql(u8, key, "tcp6")) {
            r.tcp6 = refPort(v) orelse return null;
        } else if (std.mem.eql(u8, key, "udp6")) {
            r.udp6 = refPort(v) orelse return null;
        } else if (std.mem.eql(u8, key, "eth")) {
            // [[fork-hash, fork-next], ...]: the first entry, extra fields ignored.
            if (v != .list or v.list.len == 0 or v.list[0] != .list or v.list[0].list.len < 2) return null;
            const e = v.list[0].list;
            r.eth = .{ .hash = refFixed(4, e[0]) orelse return null, .next = @intCast(ref.uint(e[1], 8) orelse return null) };
        } else if (std.mem.eql(u8, key, "snap")) {
            r.snap = true;
        }
    }
    if (!have_id or !have_key) return null;
    // Signature over the content list [seq, k, v, ...].
    var content: std.ArrayList(u8) = .empty;
    ref.encode(&content, ar, .{ .list = items[1..] }) catch return null;
    const h = P.keccak(content.items);
    const rr = std.mem.readInt(u256, items[0].bytes[0..32], .big);
    const ss = std.mem.readInt(u256, items[0].bytes[32..64], .big);
    if (rr == 0 or ss == 0 or rr >= zest.secp256k1.n or ss > zest.secp256k1.half_n) return null;
    const want = P.keccak(&r.pubkey)[12..32].*;
    for ([_]u1{ 0, 1 }) |recid| {
        if (zest.secp256k1.recoverAddressZig(h, recid, rr, ss)) |a| if (std.mem.eql(u8, &a, &want)) return r;
    }
    return null;
}

fn genEnrValue(g: *Gen, ar: Allocator, key: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const bad = g.chance(1, 6);
    if (std.mem.eql(u8, key, "ip") or std.mem.eql(u8, key, "ip6")) {
        const n: usize = if (key.len == 2) 4 else 16;
        const b = try ar.alloc(u8, if (bad) g.below(20) else n);
        g.fill(b);
        try ref.encBytes(&out, ar, b);
    } else if (std.mem.endsWith(u8, key, "tcp") or std.mem.endsWith(u8, key, "udp") or std.mem.endsWith(u8, key, "tcp6") or std.mem.endsWith(u8, key, "udp6")) {
        if (bad) try ref.encode(&out, ar, try genTree(g, ar, 1)) else try ref.encUint(&out, ar, g.int(u16));
    } else if (std.mem.eql(u8, key, "eth")) {
        var buf: [16]u8 = undefined;
        var h: [4]u8 = undefined;
        g.fill(&h);
        if (bad) try ref.encode(&out, ar, try genTree(g, ar, 0)) else try out.appendSlice(ar, enr.ethEntry(&buf, .{ .hash = h, .next = g.int(u64) >> @intCast(g.below(64)) }));
    } else try ref.encode(&out, ar, try genTree(g, ar, 1));
    return out.items;
}

fn sameRecord(z: enr.Record, r: RefRecord) bool {
    return z.seq == r.seq and std.mem.eql(u8, &z.pubkey, &r.pubkey) and std.meta.eql(z.ip4, r.ip4) and std.meta.eql(z.tcp, r.tcp) and
        std.meta.eql(z.udp, r.udp) and std.meta.eql(z.ip6, r.ip6) and std.meta.eql(z.tcp6, r.tcp6) and std.meta.eql(z.udp6, r.udp6) and
        std.meta.eql(z.eth, r.eth) and z.snap == r.snap;
}

fn enrCheck(ctx: *Ctx, ar: Allocator, raw: []const u8) !void {
    const want = refEnr(ar, raw);
    if (enr.decode(raw)) |z| {
        stat(0, "records accepted");
        const w = want orelse return fail(ctx, "enr: zest accepts a record the EIP-778 oracle rejects: {x}", .{raw});
        if (!sameRecord(z, w)) return fail(ctx, "enr: decoded fields differ: {x}", .{raw});
    } else |e| {
        stat(1, "records rejected");
        if (want != null) return fail(ctx, "enr: zest rejects ({t}) a valid record: {x}", .{ e, raw });
    }
}

fn enrTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    const keys = [_][]const u8{ "eth", "ip", "ip6", "snap", "tcp", "tcp6", "udp", "udp6", "les", "", "a", "zzz", "ida", "i", "secp256k2" };
    var pairs: std.ArrayList(enr.Pair) = .empty;
    for (keys) |k| if (g.chance(1, 3)) try pairs.append(ar, .{ .key = k, .value = try genEnrValue(&g, ar, k) });
    const seq = g.int(u64) >> @intCast(g.below(64));
    const raw = enr.encode(ar, &enr_sk, seq, pairs.items) catch |e| switch (e) {
        error.TooLarge => return,
        else => return e,
    };
    try enrCheck(ctx, ar, raw);
    // Text form.
    {
        const b64 = std.base64.url_safe_no_pad.Encoder;
        const text = try ar.alloc(u8, 4 + b64.calcSize(raw.len));
        @memcpy(text[0..4], "enr:");
        _ = b64.encode(text[4..], raw);
        var tbuf: [enr.max_size]u8 = undefined;
        const t = enr.decodeText(&tbuf, text) catch |e| {
            if (refEnr(ar, raw) != null) return fail(ctx, "enr: decodeText rejects ({t}) a valid record", .{e});
            return;
        };
        if (!std.mem.eql(u8, t.raw, raw)) return fail(ctx, "enr: decodeText raw differs", .{});
        _ = enr.decodeText(&tbuf, try mutate(&g, ar, text)) catch {};
    }
    // Byte mutants: the signature covers the content, so only the original is valid.
    for (0..2) |_| {
        const m = try mutate(&g, ar, raw);
        if (std.mem.eql(u8, m, raw)) continue;
        if (enr.decode(m)) |_| return fail(ctx, "enr: tampered record accepted: {x}", .{m}) else |_| {}
    }
    // Re-signed mutants of the content: zest and the oracle must agree exactly.
    const top = refNode(ar, raw) orelse return;
    for (0..2) |_| {
        var content: ref.Node = .{ .list = top.list[1..] };
        for (0..1 + g.below(2)) |_| content = try treeMutate(&g, ar, content, 0);
        if (content != .list) continue;
        const cenc = try encNode(ar, content);
        const sig = try psecp.sign(&enr_sk, &P.keccak(cenc));
        const items = try ar.alloc(ref.Node, content.list.len + 1);
        items[0] = .{ .bytes = sig[0..64] };
        @memcpy(items[1..], content.list);
        try enrCheck(ctx, ar, try encNode(ar, .{ .list = items }));
    }
}

// ---------------------------------------------------------------------------
// p2p + eth messages
// ---------------------------------------------------------------------------

/// Oracle for an accepted message: the zest re-encoding is a prefix-tree of the input.
pub fn checkPrefix(ctx: *Ctx, ar: Allocator, what: []const u8, input: []const u8, re: []const u8) !void {
    const got = ref.decode(ar, re) catch return fail(ctx, "{s}: re-encoding is not canonical RLP", .{what});
    const loose = ref.decodePrefixLoose(ar, input) catch return fail(ctx, "{s}: accepted input that is not RLP: {x}", .{ what, input });
    if (loose.rest.len != 0) return fail(ctx, "{s}: accepted trailing bytes", .{what});
    const orig = loose.node;
    if (!ref.prefixOf(got, orig)) return fail(ctx, "{s}: accepted message does not match its RLP:\n in  {x}\n out {x}", .{ what, input, re });
}

fn genHello(g: *Gen, ar: Allocator) ![]u8 {
    const caps = try ar.alloc(proto.Cap, g.below(6));
    const names = [_][]const u8{ "eth", "snap", "les", "", "x" };
    for (caps) |*c| c.* = .{ .name = names[g.below(names.len)], .version = g.below(80) };
    var id: [64]u8 = undefined;
    g.fill(&id);
    const cid = try ar.alloc(u8, g.below(40));
    g.fill(cid);
    return proto.encodeHello(ar, .{ .version = g.below(7), .client_id = cid, .caps = caps, .listen_port = g.int(u16), .id = id });
}

fn genStatus(g: *Gen, ar: Allocator, version: u64) ![]u8 {
    var s: proto.Status = .{ .version = version, .network_id = g.int(u64) >> @intCast(g.below(64)), .genesis = undefined, .fork_id = .{ .hash = undefined, .next = g.int(u64) >> @intCast(g.below(64)) } };
    g.fill(&s.genesis);
    g.fill(&s.fork_id.hash);
    s.td = g.u256v();
    g.fill(&s.best_hash);
    s.earliest = g.int(u64);
    s.latest = g.int(u64);
    g.fill(&s.latest_hash);
    return proto.encodeStatus(ar, s);
}

/// Oracle for eth.parseHeader on a header item (15..21 fields).
fn refHeaderOk(ar: Allocator, raw: []const u8) bool {
    const n = ref.decode(ar, raw) catch return false;
    if (n != .list or n.list.len < 15 or n.list.len > 21) return false;
    const f = n.list;
    for ([_]usize{ 32, 32, 20, 32, 32, 32, 256 }, 0..) |sz, i| if (f[i] != .bytes or f[i].bytes.len != sz) return false;
    if (ref.uint(f[7], 32) == null or ref.uint(f[10], 32) == null) return false;
    if (ref.uint(f[8], 8) == null or ref.uint(f[9], 8) == null or ref.uint(f[11], 8) == null) return false;
    if (f[12] != .bytes) return false;
    if (f[13] != .bytes or f[13].bytes.len != 32 or f[14] != .bytes or f[14].bytes.len != 8) return false;
    if (f.len >= 16 and ref.uint(f[15], 32) == null) return false;
    if (f.len >= 17 and (f[16] != .bytes or f[16].bytes.len != 32)) return false;
    for (17..19) |i| if (f.len > i and ref.uint(f[i], 8) == null) return false;
    for (19..21) |i| if (f.len > i and (f[i] != .bytes or f[i].bytes.len != 32)) return false;
    return true;
}

fn checkParseHeader(ctx: *Ctx, ar: Allocator, raw: []const u8) !?eth.Header {
    const item = rlp.decode(raw) catch {
        if (refHeaderOk(ar, raw)) return fail(ctx, "eth: rlp.decode rejects a valid header", .{});
        return null;
    };
    if (eth.parseHeader(item)) |h| {
        if (!refHeaderOk(ar, raw)) return fail(ctx, "eth: parseHeader accepts a bad header: {x}", .{raw});
        const n = (ref.decode(ar, raw) catch unreachable).list;
        if (!std.mem.eql(u8, &h.hash, &P.keccak(raw)) or h.fields != n.len) return fail(ctx, "eth: header hash/fields", .{});
        if (!std.mem.eql(u8, &h.parent_hash, n[0].bytes) or !std.mem.eql(u8, &h.transactions_root, n[4].bytes) or h.number != ref.uint(n[8], 8).? or h.timestamp != ref.uint(n[11], 8).?)
            return fail(ctx, "eth: header fields differ", .{});
        if ((h.withdrawals_root != null) != (n.len >= 17)) return fail(ctx, "eth: withdrawals root presence", .{});
        stat(4, "headers parsed");
        return h;
    } else |_| {
        if (refHeaderOk(ar, raw)) return fail(ctx, "eth: parseHeader rejects a valid header: {x}", .{raw});
        return null;
    }
}

/// Reference for verifyHeaders (caps/eth.md): ≤ limit headers, numbers origin ± i·(skip+1),
/// a hash origin is the first header's hash, consecutive headers linked when skip = 0.
fn refVerifyHeaders(req: eth.HeadersRequest, hs: []const eth.Header) bool {
    if (hs.len > req.limit) return false;
    if (hs.len == 0) return true;
    const start: u128 = switch (req.origin) {
        .number => |n| n,
        .hash => |h| blk2: {
            if (!std.mem.eql(u8, &h, &hs[0].hash)) return false;
            break :blk2 hs[0].number;
        },
    };
    const step: u128 = @as(u128, req.skip) + 1;
    if (step > std.math.maxInt(u64)) return false;
    for (hs, 0..) |h, i| {
        const off: u128 = @as(u128, i) * step;
        const want: i256 = if (req.reverse) @as(i256, start) - off else @as(i256, start) + off;
        if (want < 0 or want > std.math.maxInt(u64) or h.number != @as(u64, @intCast(want))) return false;
        if (req.skip == 0 and i > 0) {
            const child = if (req.reverse) hs[i - 1] else h;
            const parent = if (req.reverse) h else hs[i - 1];
            if (!std.mem.eql(u8, &child.parent_hash, &parent.hash)) return false;
        }
    }
    return true;
}

fn p2pMsgTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    switch (g.below(9)) {
        0 => { // Hello
            const enc = try genHello(&g, ar);
            for (0..4) |k| {
                const m = if (k == 0) enc else try rlpMutant(&g, ar, enc);
                var caps: [proto.max_caps]proto.Cap = undefined;
                const h = proto.decodeHello(m, &caps) catch continue;
                stat(0, "messages accepted");
                try checkPrefix(ctx, ar, "hello", m, try proto.encodeHello(ar, h));
            }
        },
        1 => { // Disconnect
            const cands = [_][]const u8{ proto.encodeDisconnect(@enumFromInt(g.byte())), input[@min(input.len, 1)..@min(input.len, 6)] };
            for (cands) |c0| for (0..3) |k| {
                const m = if (k == 0) c0 else try rlpMutant(&g, ar, c0);
                const want: ?u8 = blk2: { // [reason, ...], [], or a bare reason
                    const lp = ref.decodePrefixLoose(ar, m) catch break :blk2 null;
                    if (lp.rest.len != 0) break :blk2 null;
                    const n = lp.node;
                    const it = switch (n) {
                        .bytes => n,
                        // An empty loose list with a non-empty payload: its first element is malformed.
                        .list => |l| if (l.len == 0) (if (m.len == 1) break :blk2 0 else break :blk2 null) else l[0],
                    };
                    const v = ref.uint(it, 1) orelse break :blk2 null;
                    break :blk2 @intCast(v);
                };
                const got = proto.decodeDisconnect(m) catch {
                    if (want != null) return fail(ctx, "disconnect: rejects a valid message {x}", .{m});
                    continue;
                };
                stat(0, "messages accepted");
                if (want == null) return fail(ctx, "disconnect: accepted {x}", .{m});
                const r = got orelse continue;
                if (@intFromEnum(r) != want.?) return fail(ctx, "disconnect: reason differs", .{});
                // The reason must re-encode to something that decodes back to it.
                const re = proto.encodeDisconnect(r);
                const back = proto.decodeDisconnect(re) catch return fail(ctx, "disconnect: encodeDisconnect({d}) = {x} does not decode", .{ @intFromEnum(r), re });
                if (back == null or back.? != r) return fail(ctx, "disconnect: encodeDisconnect round trip", .{});
            };
        },
        2 => { // Status eth/68 + eth/69
            const v: u64 = if (g.chance(1, 2)) 68 else 69;
            const enc = try genStatus(&g, ar, v);
            for (0..4) |k| {
                const m = if (k == 0) enc else try rlpMutant(&g, ar, enc);
                const dv: u64 = if (g.chance(7, 8)) v else 137 - v;
                const s = proto.decodeStatus(m, dv) catch continue;
                stat(0, "messages accepted");
                var s2 = s;
                s2.version = s.version; // encodeStatus picks the layout from s.version
                if ((s.version >= 69) != (dv >= 69)) continue; // layout chosen by the negotiated version
                try checkPrefix(ctx, ar, "status", m, try proto.encodeStatus(ar, s2));
            }
        },
        3 => { // GetBlockHeaders
            var origin: eth.Origin = .{ .number = g.int(u64) >> @intCast(g.below(64)) };
            if (g.chance(1, 2)) {
                var h: [32]u8 = undefined;
                g.fill(&h);
                origin = .{ .hash = h };
            }
            const enc = try eth.encodeGetBlockHeaders(ar, g.int(u64) >> @intCast(g.below(64)), .{ .origin = origin, .limit = g.int(u64) >> @intCast(g.below(64)), .skip = g.int(u64) >> @intCast(g.below(64)), .reverse = g.chance(1, 2) });
            for (0..4) |k| {
                const m = if (k == 0) enc else try rlpMutant(&g, ar, enc);
                if (eth.requestId(m)) |id| {
                    const lp = ref.decodePrefixLoose(ar, m) catch return fail(ctx, "requestId: accepted non-RLP", .{});
                    const n = lp.node;
                    if (n != .list or n.list.len == 0 or ref.uint(n.list[0], 8) == null or ref.uint(n.list[0], 8).? != id) return fail(ctx, "requestId differs", .{});
                } else |_| {}
                const d = eth.decodeGetBlockHeaders(m) catch continue;
                stat(0, "messages accepted");
                try checkPrefix(ctx, ar, "getBlockHeaders", m, try eth.encodeGetBlockHeaders(ar, d.id, d.req));
            }
        },
        4, 5 => { // BlockHeaders: decodeResponse → parseHeader → verifyHeaders, as Peer.getHeaders does
            const n = 1 + g.below(6);
            var raws: std.ArrayList([]const u8) = .empty;
            var parent: [32]u8 = @splat(0);
            const start = g.below(100);
            for (0..n) |i| {
                const h = try eth.makeHeader(ar, parent, start + i, @splat(0x56), @splat(0x56));
                parent = P.keccak(h);
                try raws.append(ar, h);
            }
            if (g.chance(1, 3)) { // a real 20/21-field fixture header
                const b = try seedBlock(ar, &g);
                const top = (refNode(ar, b) orelse return).list;
                try raws.append(ar, try encNode(ar, top[0]));
            }
            // Mutate some headers / reorder.
            for (raws.items) |*r| if (g.chance(1, 4)) {
                r.* = try rlpMutant(&g, ar, r.*);
            };
            if (g.chance(1, 4)) std.mem.reverse([]const u8, raws.items);
            var msg = try eth.encodeResponse(ar, g.int(u64), raws.items);
            if (g.chance(1, 4)) msg = try mutate(&g, ar, msg);
            const req: eth.HeadersRequest = .{
                .origin = if (g.chance(1, 4)) .{ .hash = P.keccak(raws.items[0]) } else .{ .number = if (g.chance(3, 4)) start else g.int(u64) },
                .limit = if (g.chance(3, 4)) n + g.below(3) else g.below(4),
                .skip = if (g.chance(3, 4)) 0 else g.int(u64) >> @intCast(g.below(64)),
                .reverse = g.chance(1, 4),
            };
            var r = eth.decodeResponse(msg) catch return;
            if (r.count > req.limit) return; // Peer.getHeaders refuses these before allocating
            const hs = try ar.alloc(eth.Header, r.count);
            var k: usize = 0;
            while (r.items.next() catch return fail(ctx, "eth: decodeResponse items not validated", .{})) |it| : (k += 1) {
                hs[k] = (try checkParseHeader(ctx, ar, it.raw)) orelse return;
            }
            const ok = if (eth.verifyHeaders(req, hs)) |_| true else |_| false;
            if (ok != refVerifyHeaders(req, hs)) return fail(ctx, "eth: verifyHeaders verdict {} differs from the reference", .{ok});
            stat(5, if (ok) "header chains accepted" else "header chains rejected");
        },
        6 => { // BlockBodies of many tiny bogus entries: memory bounded by what was sent
            const b = try seedBlock(ar, &g);
            const top = (refNode(ar, b) orelse return).list;
            const h = (try checkParseHeader(ctx, ar, try encNode(ar, top[0]))) orelse return;
            var items: std.ArrayList(u8) = .empty;
            const n = g.below(40_000);
            const fill: []const u8 = ([_][]const u8{ &.{0xc0}, &.{ 0x82, 0x02, 0xc0 }, &.{ 0xc1, 0x80 } })[g.below(3)];
            for (0..n) |_| try items.appendSlice(ar, fill);
            var body: std.ArrayList(u8) = .empty;
            const in_txs = g.chance(1, 2);
            if (in_txs) try ref.encList(&body, ar, items.items) else try body.append(ar, 0xc0);
            try body.append(ar, 0xc0);
            if (in_txs) try body.append(ar, 0xc0) else try ref.encList(&body, ar, items.items);
            var raw: std.ArrayList(u8) = .empty;
            try ref.encList(&raw, ar, body.items);
            var probe: MaxAlloc = .{ .child = ctx.gpa };
            _ = eth.verifyBody(probe.allocator(), &h, try rlp.decode(raw.items)) catch {};
            // Budget: proportional to the bytes, plus ~200 bytes of trie per transaction the
            // header's gas limit allows (gas_limit / 21000); not proportional to the item count.
            const budget = 64 * raw.items.len + 200 * @min(h.gas_limit / 21_000, 1 << 20) + (64 << 10);
            if (probe.peak > budget) return fail(ctx, "eth: a {d}-byte body ({d} entries) made verifyBody hold {d} bytes", .{ raw.items.len, n, probe.peak });
            stat(3, "bulk bodies");
        },
        else => { // BlockBodies: verifyBody on mutated fixture bodies
            const b = try seedBlock(ar, &g);
            const top = (refNode(ar, b) orelse return).list;
            const hraw = try encNode(ar, top[0]);
            const h = (try checkParseHeader(ctx, ar, hraw)) orelse return fail(ctx, "eth: fixture header rejected", .{});
            const body: ref.Node = .{ .list = top[1..] };
            const benc = try encNode(ar, body);
            const orig_vals = try txValues(ar, body) orelse return fail(ctx, "eth: fixture body", .{});
            for (0..4) |k| {
                const m = if (k == 0) benc else try rlpMutant(&g, ar, benc);
                const item = rlp.validate(m) catch continue;
                const info = eth.verifyBody(ctx.gpa, &h, item) catch {
                    if (k == 0) return; // the synthetic mainnet seed's body does not match its header
                    stat(6, "bodies rejected");
                    continue;
                };
                stat(7, "bodies accepted");
                // Accepted ⇒ the same trie values, ommers and withdrawals as the original.
                const mn = refNode(ar, m) orelse return fail(ctx, "eth: verifyBody accepted non-canonical RLP", .{});
                const vals = try txValues(ar, mn) orelse return fail(ctx, "eth: verifyBody accepted a body of the wrong shape: {x}", .{m});
                if (vals.len != orig_vals.len or info.txs != vals.len) return fail(ctx, "eth: accepted body has {d}/{d} transactions, original {d}:\n in  {x}\n out {x}", .{ vals.len, info.txs, orig_vals.len, benc, m });
                for (vals, orig_vals) |x, y| if (!std.mem.eql(u8, x, y)) return fail(ctx, "eth: accepted body has other transactions:\n in  {x}\n out {x}", .{ benc, m });
                const mo = try encNode(ar, mn.list[1]);
                if (!std.mem.eql(u8, mo, &.{0xc0})) return fail(ctx, "eth: accepted ommers", .{});
                const mw = try encNode(ar, mn.list[2]);
                if (!std.mem.eql(u8, mw, try encNode(ar, top[3]))) return fail(ctx, "eth: accepted other withdrawals", .{});
            }
        },
    }
}

/// The transactions-trie values of a body tree [txs, ommers, withdrawals], or null if malformed.
fn txValues(ar: Allocator, body: ref.Node) !?[]const []const u8 {
    if (body != .list or body.list.len != 3 or body.list[0] != .list) return null;
    var out: std.ArrayList([]const u8) = .empty;
    for (body.list[0].list) |t| try out.append(ar, switch (t) {
        .bytes => |b| b,
        .list => try encNode(ar, t),
    });
    return out.items;
}

// ---------------------------------------------------------------------------
// ForkID
// ---------------------------------------------------------------------------

fn forkIdTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    var genesis: [32]u8 = undefined;
    g.fill(&genesis);
    const genesis_time: u64 = switch (g.below(3)) {
        0 => 0,
        1 => g.below(2_000_000_000),
        else => 1_438_269_973 + g.below(3) -% 1,
    };
    const blocks = try ar.alloc(u64, g.below(14));
    var x: u64 = 0;
    for (blocks) |*b| {
        b.* = switch (g.below(6)) {
            0 => 0,
            1 => x, // duplicate
            2 => g.int(u64),
            3 => std.math.maxInt(u64) - g.below(2),
            else => x +| (1 + g.below(1_000_000)),
        };
        x = b.*;
    }
    const times = try ar.alloc(u64, g.below(10));
    x = genesis_time;
    for (times) |*t| {
        t.* = switch (g.below(6)) {
            0 => genesis_time -| g.below(2),
            1 => x,
            2 => g.int(u64),
            3 => 1_438_269_973 + g.below(3) -% 1,
            else => x +| (1 + g.below(10_000_000)),
        };
        x = t.*;
    }
    const s: forkid.Schedule = .{ .genesis = genesis, .genesis_time = genesis_time, .blocks = blocks, .times = times };
    const fl = try ref.forkList(ar, blocks, times, genesis_time);
    const zf = forkid.forks(&s);
    if (!std.mem.eql(u64, zf.slice(), fl.all) or zf.n_blocks != fl.n_blocks) return fail(ctx, "forkid: fork list differs", .{});

    const pick = struct {
        fn head(gg: *Gen, forks: []const u64) u64 {
            if (forks.len > 0 and gg.chance(1, 2)) return forks[gg.below(forks.len)] -% gg.below(2);
            return switch (gg.below(4)) {
                0 => 0,
                1 => std.math.maxInt(u64) - gg.below(2),
                else => gg.int(u64) >> @intCast(gg.below(64)),
            };
        }
    };
    for (0..4) |_| {
        const block = pick.head(&g, fl.all[0..fl.n_blocks]);
        const time = pick.head(&g, fl.all[fl.n_blocks..]);
        const want_id = ref.forkId(genesis, fl.all, fl.n_blocks, block, time);
        const id = forkid.forkId(&s, block, time);
        if (id.hashInt() != want_id.hash or id.next != want_id.next) return fail(ctx, "forkid: forkId differs at ({d}, {d})", .{ block, time });
        // Remote: another head on the same schedule, or a random hash / next.
        for (0..4) |_| {
            var rh: u32 = undefined;
            var rn: u64 = undefined;
            if (g.chance(2, 3)) {
                const o = ref.forkId(genesis, fl.all, fl.n_blocks, pick.head(&g, fl.all[0..fl.n_blocks]), pick.head(&g, fl.all[fl.n_blocks..]));
                rh = o.hash;
                rn = if (g.chance(3, 4)) o.next else pick.head(&g, fl.all);
            } else {
                rh = if (g.chance(1, 2)) want_id.hash else g.int(u32);
                rn = pick.head(&g, fl.all);
            }
            var hb: [4]u8 = undefined;
            std.mem.writeInt(u32, &hb, rh, .big);
            const want = ref.forkValidate(genesis, fl.all, fl.n_blocks, block, time, rh, rn);
            const got = forkid.validate(&s, block, time, .{ .hash = hb, .next = rn });
            if (@intFromEnum(got) != @intFromEnum(want)) return fail(ctx, "forkid: validate at ({d}, {d}) remote ({x}, {d}) = {t}, reference {t}", .{ block, time, rh, rn, got, want });
            stat(@intFromEnum(want), @tagName(want));
        }
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC framing
// ---------------------------------------------------------------------------

const Echo = struct {
    calls: usize = 0,
    fn call(ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) jsonrpc.Outcome {
        const self: *Echo = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (std.mem.eql(u8, method, "t_count")) return .{ .result = std.fmt.allocPrint(ar, "{d}", .{params.len}) catch return .fail(jsonrpc.internal_error) };
        if (std.mem.eql(u8, method, "t_fail")) return .{ .err = .{ .code = jsonrpc.server_error, .detail = "boom \"\\\u{1}x" } };
        if (std.mem.eql(u8, method, "t_null")) return .{ .result = "null" };
        return .fail(jsonrpc.method_not_found);
    }
    fn handler(self: *Echo) jsonrpc.Handler {
        return .{ .ctx = self, .call = call };
    }
};

fn genJsonScalar(g: *Gen, w: *std.Io.Writer) !void {
    switch (g.below(12)) {
        0 => try w.writeAll("null"),
        1 => try w.writeAll(if (g.chance(1, 2)) "true" else "false"),
        2 => try w.print("{d}", .{@as(i64, @bitCast(g.int(u64))) >> @intCast(g.below(64))}),
        3 => { // a huge integer
            try w.writeByte('1');
            for (0..20 + g.below(300)) |_| try w.writeByte('0' + @as(u8, @intCast(g.below(10))));
        },
        4 => try w.writeAll(([_][]const u8{ "1e400", "-1e-400", "0.1", "-0", "1.5E+10", "123456789012345678901234567890", "9223372036854775808", "-9223372036854775809", "0e0", "1.7976931348623157e309" })[g.below(10)]),
        5 => try w.writeAll(([_][]const u8{ "\"\\ud800\"", "\"\\udc00\\ud800\"", "\"\\u0000\"", "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", "\"\xff\xfe\"", "\"\xc3\xa9\"", "\"\\uD834\\uDD1E\"" })[g.below(7)]),
        6 => try w.print("\"0x{x}\"", .{g.int(u64)}),
        else => {
            try w.writeByte('"');
            for (0..g.below(12)) |_| try w.writeByte("abc0x_-:Z9 "[g.below(11)]);
            try w.writeByte('"');
        },
    }
}

fn genJsonValue(g: *Gen, w: *std.Io.Writer, depth: usize) !void {
    if (depth > 4 or g.chance(2, 3)) return genJsonScalar(g, w);
    if (g.chance(1, 2)) {
        try w.writeByte('[');
        for (0..g.below(4)) |i| {
            if (i > 0) try w.writeByte(',');
            try genJsonValue(g, w, depth + 1);
        }
        try w.writeByte(']');
    } else {
        try w.writeByte('{');
        for (0..g.below(4)) |i| {
            if (i > 0) try w.writeByte(',');
            try w.print("\"{s}\":", .{([_][]const u8{ "a", "id", "jsonrpc", "method", "params", "" })[g.below(6)]});
            try genJsonValue(g, w, depth + 1);
        }
        try w.writeByte('}');
    }
}

fn genRequest(g: *Gen, w: *std.Io.Writer) !void {
    if (g.chance(1, 10)) return genJsonValue(g, w, 0);
    try w.writeByte('{');
    var first = true;
    const fields = [_][]const u8{ "jsonrpc", "id", "method", "params" };
    var order = [_]usize{ 0, 1, 2, 3 };
    if (g.chance(1, 4)) for (0..4) |i| std.mem.swap(usize, &order[i], &order[g.below(4)]);
    for (order) |fi| {
        if (g.chance(1, 8)) continue; // omit
        if (!first) try w.writeByte(',');
        first = false;
        try w.print("\"{s}\":", .{fields[fi]});
        switch (fi) {
            0 => if (g.chance(7, 8)) try w.writeAll("\"2.0\"") else try genJsonScalar(g, w),
            1 => switch (g.below(5)) {
                0 => try w.writeAll("\"abc\""),
                1 => try genJsonValue(g, w, 3),
                else => try w.print("{d}", .{g.below(1000)}),
            },
            2 => if (g.chance(6, 8)) try w.print("\"{s}\"", .{([_][]const u8{ "t_count", "t_fail", "t_null", "nope", "" })[g.below(5)]}) else try genJsonScalar(g, w),
            else => {
                if (g.chance(1, 16)) { // deep nesting
                    const d = 1 + g.below(3000);
                    for (0..d) |_| try w.writeByte('[');
                    for (0..d) |_| try w.writeByte(']');
                } else if (g.chance(3, 4)) {
                    try w.writeByte('[');
                    for (0..g.below(4)) |i| {
                        if (i > 0) try w.writeByte(',');
                        try genJsonValue(g, w, 1);
                    }
                    try w.writeByte(']');
                } else try genJsonValue(g, w, 0);
            },
        }
    }
    if (g.chance(1, 8)) try w.writeAll(if (first) "\"id\":1" else ",\"id\":2"); // duplicate key (last wins)
    try w.writeByte('}');
}

const Expect = struct { id: json.Value, code: ?i64, result: ?[]const u8 };

/// What the JSON-RPC 2.0 spec (+ the Engine API's positional-params rule) says one request
/// element must produce; null = no response (a notification).
fn expectOne(req: json.Value, calls: *usize) ?Expect {
    const inv: Expect = .{ .id = .null, .code = jsonrpc.invalid_request, .result = null };
    if (req != .object) return inv;
    const o = req.object;
    const id: ?json.Value = if (o.get("id")) |x| switch (x) {
        .string, .integer, .null, .number_string, .float => x,
        else => return inv,
    } else null;
    const idv = id orelse .null;
    const ver = o.get("jsonrpc") orelse return .{ .id = idv, .code = jsonrpc.invalid_request, .result = null };
    if (ver != .string or !std.mem.eql(u8, ver.string, "2.0")) return .{ .id = idv, .code = jsonrpc.invalid_request, .result = null };
    const m = o.get("method") orelse return .{ .id = idv, .code = jsonrpc.invalid_request, .result = null };
    if (m != .string) return .{ .id = idv, .code = jsonrpc.invalid_request, .result = null };
    var nparams: usize = 0;
    if (o.get("params")) |p| switch (p) {
        .array => |a| nparams = a.items.len,
        .object => return if (id == null) null else .{ .id = idv, .code = jsonrpc.invalid_params, .result = null },
        else => return .{ .id = idv, .code = jsonrpc.invalid_request, .result = null },
    };
    calls.* += 1;
    if (id == null) return null;
    if (std.mem.eql(u8, m.string, "t_count")) return .{ .id = idv, .code = null, .result = "count" };
    if (std.mem.eql(u8, m.string, "t_null")) return .{ .id = idv, .code = null, .result = "null" };
    if (std.mem.eql(u8, m.string, "t_fail")) return .{ .id = idv, .code = jsonrpc.server_error, .result = null };
    return .{ .id = idv, .code = jsonrpc.method_not_found, .result = null };
}

fn sameId(a: json.Value, b: json.Value) bool {
    return switch (a) {
        .null => b == .null,
        .integer => |x| b == .integer and b.integer == x,
        .string => |x| b == .string and std.mem.eql(u8, x, b.string),
        .number_string => |x| b == .number_string and std.mem.eql(u8, x, b.number_string),
        // A float id is re-serialized from its value (`1.0` / `0e0` come back as `1` / `0`):
        // the same JSON number, a different spelling.
        .float => |x| switch (b) {
            .float => |y| y == x,
            .integer => |y| @as(f64, @floatFromInt(y)) == x,
            .number_string => |y| (std.fmt.parseFloat(f64, y) catch return false) == x,
            else => false,
        },
        else => false,
    };
}

fn checkResponse(ctx: *Ctx, req: json.Value, e: Expect, resp: json.Value, nparams_req: json.Value) !void {
    _ = req;
    if (resp != .object) return fail(ctx, "jsonrpc: response is not an object", .{});
    const o = resp.object;
    const ver = o.get("jsonrpc") orelse return fail(ctx, "jsonrpc: no jsonrpc member", .{});
    if (ver != .string or !std.mem.eql(u8, ver.string, "2.0")) return fail(ctx, "jsonrpc: version", .{});
    const id = o.get("id") orelse return fail(ctx, "jsonrpc: no id", .{});
    if (!sameId(e.id, id)) return fail(ctx, "jsonrpc: id not echoed: want {t} {f}, got {t} {f}", .{ e.id, json.fmt(e.id, .{}), id, json.fmt(id, .{}) });
    if (e.code) |c| {
        const er = o.get("error") orelse return fail(ctx, "jsonrpc: expected error {d}", .{c});
        if (er != .object or er.object.get("code") == null or er.object.get("code").? != .integer or er.object.get("code").?.integer != c) return fail(ctx, "jsonrpc: wrong error code (want {d})", .{c});
        const msg = er.object.get("message") orelse return fail(ctx, "jsonrpc: error without message", .{});
        if (msg != .string) return fail(ctx, "jsonrpc: message not a string", .{});
        if (o.get("result") != null) return fail(ctx, "jsonrpc: both result and error", .{});
    } else {
        const r = o.get("result") orelse return fail(ctx, "jsonrpc: expected a result", .{});
        if (o.get("error") != null) return fail(ctx, "jsonrpc: both result and error", .{});
        if (std.mem.eql(u8, e.result.?, "null") and r != .null) return fail(ctx, "jsonrpc: result", .{});
        if (std.mem.eql(u8, e.result.?, "count")) {
            const np: i64 = @intCast(if (nparams_req.object.get("params")) |p| p.array.items.len else 0);
            if (r != .integer or r.integer != np) return fail(ctx, "jsonrpc: t_count result", .{});
        }
    }
}

fn jsonRpcTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    var body_w: std.Io.Writer.Allocating = .init(ar);
    const w = &body_w.writer;
    if (g.chance(1, 3)) {
        try w.writeByte('[');
        for (0..g.below(12)) |i| {
            if (i > 0) try w.writeByte(',');
            try genRequest(&g, w);
        }
        try w.writeByte(']');
    } else try genRequest(&g, w);
    var body: []const u8 = body_w.written();
    if (g.chance(1, 4)) body = try mutate(&g, ar, body);
    if (g.chance(1, 16)) body = input;

    var echo: Echo = .{};
    const resp = jsonrpc.handle(ar, body, echo.handler()) catch |e| return fail(ctx, "jsonrpc: handle failed with {t}", .{e});
    var calls: usize = 0;
    const parsed = json.parseFromSliceLeaky(json.Value, ar, body, .{ .duplicate_field_behavior = .use_last }) catch {
        // Parse error: one response, id null, -32700.
        stat(0, "parse errors");
        const r = resp orelse return fail(ctx, "jsonrpc: no response to unparseable input", .{});
        const rv = json.parseFromSliceLeaky(json.Value, ar, r, .{}) catch return fail(ctx, "jsonrpc: response is not JSON: {s}", .{r});
        try checkResponse(ctx, .null, .{ .id = .null, .code = jsonrpc.parse_error, .result = null }, rv, .null);
        if (echo.calls != 0) return fail(ctx, "jsonrpc: handler called on a parse error", .{});
        return;
    };
    switch (parsed) {
        .array => |a| {
            if (a.items.len == 0) {
                const r = resp orelse return fail(ctx, "jsonrpc: no response to an empty batch", .{});
                const rv = json.parseFromSliceLeaky(json.Value, ar, r, .{}) catch return fail(ctx, "jsonrpc: response is not JSON", .{});
                return checkResponse(ctx, .null, .{ .id = .null, .code = jsonrpc.invalid_request, .result = null }, rv, .null);
            }
            var exp: std.ArrayList(struct { e: Expect, req: json.Value }) = .empty;
            for (a.items) |req| if (expectOne(req, &calls)) |e| try exp.append(ar, .{ .e = e, .req = req });
            stat(1, "batches");
            if (exp.items.len == 0) {
                if (resp != null) return fail(ctx, "jsonrpc: a batch of notifications was answered", .{});
            } else {
                const r = resp orelse return fail(ctx, "jsonrpc: batch not answered", .{});
                const rv = json.parseFromSliceLeaky(json.Value, ar, r, .{}) catch return fail(ctx, "jsonrpc: batch response is not JSON: {s}", .{r});
                if (rv != .array or rv.array.items.len != exp.items.len) return fail(ctx, "jsonrpc: batch response has {d} entries, want {d}", .{ if (rv == .array) rv.array.items.len else 0, exp.items.len });
                for (exp.items, rv.array.items) |x, y| try checkResponse(ctx, x.req, x.e, y, x.req);
            }
        },
        else => {
            stat(2, "single requests");
            if (expectOne(parsed, &calls)) |e| {
                const r = resp orelse return fail(ctx, "jsonrpc: request not answered", .{});
                const rv = json.parseFromSliceLeaky(json.Value, ar, r, .{}) catch return fail(ctx, "jsonrpc: response is not JSON: {s}", .{r});
                try checkResponse(ctx, parsed, e, rv, parsed);
            } else if (resp != null) return fail(ctx, "jsonrpc: a notification was answered", .{});
        },
    }
    if (calls != echo.calls) return fail(ctx, "jsonrpc: handler called {d} times, expected {d}", .{ echo.calls, calls });
}

// ---------------------------------------------------------------------------
// JWT
// ---------------------------------------------------------------------------

const jwt_now: i64 = 1_700_000_000;

fn b64urlDecode(ar: Allocator, s: []const u8) ?[]u8 {
    // RFC 4648 §5 alphabet, no padding; trailing bits are ignored (as Go's RawURLEncoding).
    var out: std.ArrayList(u8) = .empty;
    var acc: u32 = 0;
    var bits: u5 = 0;
    for (s) |c| {
        const v: u32 = switch (c) {
            'A'...'Z' => c - 'A',
            'a'...'z' => c - 'a' + 26,
            '0'...'9' => c - '0' + 52,
            '-' => 62,
            '_' => 63,
            else => return null,
        };
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.append(ar, @truncate(acc >> bits)) catch return null;
            acc &= (@as(u32, 1) << bits) - 1;
        }
    }
    if (s.len % 4 == 1) return null;
    return out.items;
}

/// Independent check of an accepted token (authentication.md): three base64url parts, the
/// header is a JSON object with alg "HS256", HMAC-SHA256(secret, header.payload) matches,
/// the claims are an object with an integer iat within ±60 s.
fn refJwtOk(ar: Allocator, secret: *const [32]u8, token: []const u8) bool {
    var parts: [3][]const u8 = undefined;
    var it = std.mem.splitScalar(u8, token, '.');
    var n: usize = 0;
    while (it.next()) |p| {
        if (n == 3) return false;
        parts[n] = p;
        n += 1;
    }
    if (n != 3) return false;
    const hj = b64urlDecode(ar, parts[0]) orelse return false;
    const pj = b64urlDecode(ar, parts[1]) orelse return false;
    const sig = b64urlDecode(ar, parts[2]) orelse return false;
    const hv = json.parseFromSliceLeaky(json.Value, ar, hj, .{}) catch return false;
    if (hv != .object) return false;
    const alg = hv.object.get("alg") orelse return false;
    if (alg != .string or !std.mem.eql(u8, alg.string, "HS256")) return false;
    var want: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&want, token[0 .. parts[0].len + 1 + parts[1].len], secret);
    if (!std.mem.eql(u8, sig, &want)) return false;
    const pv = json.parseFromSliceLeaky(json.Value, ar, pj, .{}) catch return false;
    if (pv != .object) return false;
    const iat = pv.object.get("iat") orelse return false;
    if (iat != .integer) return false;
    return @abs(@as(i128, jwt_now) - iat.integer) <= 60;
}

fn jwtTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    var secret: [32]u8 = undefined;
    g.fill(&secret);
    const headers = [_][]const u8{ "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "{\"alg\":\"HS256\"}", "{\"typ\":\"JWT\",\"alg\":\"HS256\",\"kid\":[1,{}]}", "{\"alg\":\"none\"}", "{\"alg\":\"HS512\"}", "{\"alg\":\"hs256\"}", "{\"alg\":1}", "{}", "[]", "{\"alg\":\"HS256\",\"alg\":\"none\"}", "{\"alg\":\"none\",\"alg\":\"HS256\"}", "{\"alg\":\"HS256\"", "nul", "{\"alg\":\"HS\\u0032\\u00356\"}" };
    const hdr = headers[g.below(headers.len)];
    var claims_w: std.Io.Writer.Allocating = .init(ar);
    const cw = &claims_w.writer;
    switch (g.below(8)) {
        0 => try cw.print("{{\"iat\":\"{d}\"}}", .{jwt_now}),
        1 => try cw.print("{{\"iat\":{d}.0}}", .{jwt_now}),
        2 => try cw.writeAll("{\"id\":\"x\"}"),
        3 => try cw.print("{{\"iat\":{d},\"exp\":1,\"id\":\"cl\"}}", .{jwt_now + @as(i64, @intCast(g.below(141))) - 70}),
        4 => try cw.print("{{\"iat\":{d}}}", .{@as(i64, @bitCast(g.int(u64)))}),
        5 => try cw.writeAll("{\"iat\":99999999999999999999999}"),
        else => try cw.print("{{\"iat\":{d}}}", .{jwt_now + @as(i64, @intCast(g.below(141))) - 70}),
    }
    var buf: [4096]u8 = undefined;
    const key: [32]u8 = if (g.chance(7, 8)) secret else blk2: {
        var k = secret;
        k[g.below(32)] ^= 1;
        break :blk2 k;
    };
    var token: []const u8 = try ar.dupe(u8, try jwt.signRaw(&buf, &key, hdr, claims_w.written()));
    if (g.chance(1, 3)) token = try mutate(&g, ar, token);
    if (g.chance(1, 16)) token = input;
    const prefixes = [_][]const u8{ "Bearer ", "bearer ", "BEARER  ", "Bearer", "Basic ", "", "Bearer \t" };
    const header = try std.mem.concat(ar, u8, &.{ prefixes[if (g.chance(3, 4)) 0 else g.below(prefixes.len)], token, if (g.chance(1, 8)) " " else "" });
    const accepted = if (jwt.verifyHeader(&secret, header, jwt_now)) |_| true else |_| false;
    // The token as verify sees it (after the prefix, trimmed).
    if (accepted) {
        stat(0, "tokens accepted");
        if (!std.ascii.startsWithIgnoreCase(header, "bearer ")) return fail(ctx, "jwt: accepted without a Bearer prefix", .{});
        const t = std.mem.trim(u8, header[7..], " \t");
        if (!refJwtOk(ar, &secret, t)) return fail(ctx, "jwt: accepted a token the reference rejects: {s}", .{t});
    } else {
        stat(1, "tokens rejected");
        // A genuine, unmodified HS256 token with a fresh iat must pass.
        if (std.mem.startsWith(u8, header, "Bearer ")) {
            const t = std.mem.trim(u8, header[7..], " \t");
            if (refJwtOk(ar, &secret, t) and t.len < 2000) {
                // Allowed differences: zest's documented part-size caps and strict base64 decoding.
                const d1 = std.mem.indexOfScalar(u8, t, '.').?;
                const b64 = std.base64.url_safe_no_pad.Decoder;
                const strict = blk2: {
                    var it = std.mem.splitScalar(u8, t, '.');
                    while (it.next()) |p| {
                        const sz = b64.calcSizeForSlice(p) catch break :blk2 false;
                        const tmp = try ar.alloc(u8, sz);
                        b64.decode(tmp, p) catch break :blk2 false;
                    }
                    break :blk2 true;
                };
                if (strict and d1 <= 512) return fail(ctx, "jwt: rejected a valid token: {s}", .{t});
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP (server.serveOne over in-memory streams)
// ---------------------------------------------------------------------------

fn fixedNow() i64 {
    return jwt_now;
}

fn httpTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    // 'R' ‖ raw bytes: replay a literal HTTP stream (regression inputs).
    const literal = input.len > 0 and input[0] == 'R';
    var g: Gen = .{ .data = if (literal) "" else input };
    var secret: [32]u8 = undefined;
    g.fill(&secret);
    var tok_buf: [256]u8 = undefined;
    const good = try ar.dupe(u8, try jwt.sign(&tok_buf, &secret, jwt_now));
    const max_body: usize = if (g.chance(1, 2)) 64 << 20 else 16 + g.below(400);

    var req_w: std.Io.Writer.Allocating = .init(ar);
    const w = &req_w.writer;
    var authed: usize = 0; // copies of the valid token in the stream
    const nreq = 1 + g.below(4);
    for (0..nreq) |_| {
        const body = switch (g.below(4)) {
            0 => "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t_count\",\"params\":[1,2]}",
            1 => "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"t_null\"},{\"jsonrpc\":\"2.0\",\"method\":\"t_null\"}]",
            2 => "{\"jsonrpc\":\"2.0\",\"method\":\"t_null\"}",
            else => "{bad json",
        };
        const method = ([_][]const u8{ "POST", "POST", "POST", "GET", "PUT", "HEAD", "OPTIONS", "post" })[g.below(8)];
        try w.print("{s} {s} HTTP/1.{d}\r\n", .{ method, ([_][]const u8{ "/", "/x", "*", "" })[g.below(4)], g.below(2) });
        try w.writeAll("host: 127.0.0.1\r\n");
        const auth_kind = g.below(6);
        switch (auth_kind) {
            0, 1, 2 => {
                try w.print("authorization: Bearer {s}\r\n", .{good});
            },
            3 => try w.print("Authorization: Bearer {s}\r\n", .{good[0 .. good.len - 1]}),
            4 => {},
            else => try w.writeAll("authorization: Basic Zm9vOmJhcg==\r\n"),
        }
        if (g.chance(1, 8)) try w.writeAll("expect: 100-continue\r\n");
        if (g.chance(1, 8)) try w.writeAll("connection: close\r\n");
        switch (g.below(6)) {
            0, 1, 2 => {
                try w.print("content-length: {d}\r\n\r\n", .{body.len});
                try w.writeAll(body);
            },
            3 => { // chunked
                try w.writeAll("transfer-encoding: chunked\r\n\r\n");
                var rest: []const u8 = body;
                while (rest.len > 0) {
                    const n = @min(rest.len, 1 + g.below(20));
                    try w.print("{x}\r\n{s}\r\n", .{ n, rest[0..n] });
                    rest = rest[n..];
                }
                try w.writeAll("0\r\n\r\n");
            },
            4 => { // lying / odd Content-Length
                const cls = [_][]const u8{ "99999999999999999999", "-1", "0", "1", " 5", "5,5", "0x10", "18446744073709551616", "100000000" };
                try w.print("content-length: {s}\r\n\r\n", .{cls[g.below(cls.len)]});
                try w.writeAll(body);
            },
            else => { // two Content-Length headers, or both CL and chunked
                if (g.chance(1, 2)) try w.print("content-length: {d}\r\ncontent-length: {d}\r\n\r\n", .{ body.len, body.len + 1 }) else try w.print("content-length: {d}\r\ntransfer-encoding: chunked\r\n\r\n", .{body.len});
                try w.writeAll(body);
            },
        }
    }
    var raw: []const u8 = req_w.written();
    if (g.chance(1, 3)) raw = try mutate(&g, ar, raw);
    if (g.chance(1, 16)) raw = input;
    if (literal) raw = input[1..];
    // Mutations can merge requests (a lost CRLF folds the next head into this one), so the
    // invariant is stated on the bytes: every handler run needs a copy of the valid token.
    authed = std.mem.count(u8, raw, good);

    var echo: Echo = .{};
    var srv: server.Server = .{
        .gpa = ar,
        .io = undefined,
        .opts = .{ .secret = secret, .max_body = max_body, .now = &fixedNow },
        .handler = echo.handler(),
        .listener = undefined,
        .port = 0,
    };
    if (std.c.getenv("ZEST_FUZZ_DUMP") != null) std.debug.print("raw: {f}\n", .{std.zig.fmtString(raw)});
    var in: std.Io.Reader = .fixed(raw);
    var out: std.Io.Writer.Allocating = .init(ar);
    var hs = std.http.Server.init(&in, &out.writer);
    var served: usize = 0;
    while (served < 16) : (served += 1) {
        var req = hs.receiveHead() catch break;
        const keep = srv.serveOne(&req) catch break;
        if (!keep) break;
    }
    stat(0, "requests served");
    // The handler only runs for requests that carried the valid token (one call per
    // request object, at most two per body here).
    if (echo.calls > 2 * authed) return fail(ctx, "http: handler ran {d} times for {d} authenticated requests", .{ echo.calls, authed });
    if (echo.calls > 0) stat(1, "handler reached");
    const o = out.written();
    if (o.len > 0 and !std.mem.startsWith(u8, o, "HTTP/1.")) return fail(ctx, "http: response does not start with a status line", .{});
}

// ---------------------------------------------------------------------------
// Engine payloads
// ---------------------------------------------------------------------------

/// Mutate one random node of a JSON value tree (in place on an arena copy).
fn jsonMutate(g: *Gen, ar: Allocator, v: *json.Value, depth: usize) !void {
    switch (v.*) {
        .array => |*a| {
            if (a.items.len == 0 or g.chance(1, 8)) {
                try a.append(.{ .string = "0x" });
                return;
            }
            const i = g.below(a.items.len);
            if (g.chance(1, 8)) {
                switch (g.below(3)) {
                    0 => _ = a.orderedRemove(i),
                    1 => { // deep copy: a shallow copy would share (and corrupt) map storage
                        const dup = try json.parseFromSliceLeaky(json.Value, ar, try std.fmt.allocPrint(ar, "{f}", .{json.fmt(a.items[i], .{})}), .{});
                        try a.insert(i, dup);
                    },
                    else => if (a.items.len > 1) std.mem.swap(json.Value, &a.items[i], &a.items[g.below(a.items.len)]),
                }
                return;
            }
            return jsonMutate(g, ar, &a.items[i], depth + 1);
        },
        .object => |*o| {
            const keys = o.keys();
            if (keys.len == 0) return;
            const k = keys[g.below(keys.len)];
            if (g.chance(1, 10)) {
                _ = o.orderedRemove(k);
                return;
            }
            if (g.chance(1, 20)) {
                try o.put(ar, "unknownField", .{ .string = "0x01" });
                return;
            }
            return jsonMutate(g, ar, o.getPtr(k).?, depth + 1);
        },
        .string => |s| {
            v.* = .{ .string = try hexMutate(g, ar, s) };
        },
        else => v.* = .{ .string = "0x0" },
    }
}

fn hexMutate(g: *Gen, ar: Allocator, s: []const u8) ![]const u8 {
    const hexd = "0123456789abcdefABCDEF";
    switch (g.below(10)) {
        0 => return "0x",
        1 => return try std.mem.concat(ar, u8, &.{ "0x0", s[@min(s.len, 2)..] }), // leading zero
        2 => return s[0 .. s.len - @min(s.len, 1 + g.below(2))],
        3 => return try std.mem.concat(ar, u8, &.{ s, ([_][]const u8{ "0", "00", "f", "ff" })[g.below(4)] }),
        4 => return s[@min(s.len, 2)..], // no 0x
        5 => { // a different tx / bytes: binary-mutate the decoded data
            if (s.len < 4 or s.len % 2 != 0) return s;
            const b = hexAlloc(ar, s[2..]) catch return s;
            const m = try mutate(g, ar, b);
            return try std.fmt.allocPrint(ar, "0x{x}", .{m});
        },
        6 => { // upper-case digits (same value)
            if (s.len < 2) return s;
            const c = try ar.dupe(u8, s);
            for (c[2..]) |*x| x.* = std.ascii.toUpper(x.*);
            return c;
        },
        else => { // one digit changed
            if (s.len <= 2) return "0x1";
            const c = try ar.dupe(u8, s);
            c[2 + g.below(c.len - 2)] = hexd[g.below(hexd.len)];
            return c;
        },
    }
}

/// Independent header RLP of a parsed payload (Prague, 21 fields) → its block hash.
fn refPayloadHash(ar: Allocator, np: *const payload.NewPayload) !?[32]u8 {
    const p = &np.payload;
    const ws = p.withdrawals orelse return null;
    var wraw: std.ArrayList([]const u8) = .empty;
    for (ws) |w| {
        var o: std.ArrayList(u8) = .empty;
        var f: std.ArrayList(u8) = .empty;
        try ref.encUint(&f, ar, w.index);
        try ref.encUint(&f, ar, w.validator_index);
        try ref.encBytes(&f, ar, &w.address);
        try ref.encUint(&f, ar, w.amount_gwei);
        try ref.encList(&o, ar, f.items);
        try wraw.append(ar, o.items);
    }
    var rh = std.crypto.hash.sha2.Sha256.init(.{});
    for (np.execution_requests orelse return null) |r| {
        var one: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(r, &one, .{});
        rh.update(&one);
    }
    var f: std.ArrayList(u8) = .empty;
    try ref.encBytes(&f, ar, &p.parent_hash);
    try ref.encBytes(&f, ar, &blk.empty_ommers_hash);
    try ref.encBytes(&f, ar, &p.fee_recipient);
    try ref.encBytes(&f, ar, &p.state_root);
    try ref.encBytes(&f, ar, &try trie.orderedRoot(ar, p.transactions));
    try ref.encBytes(&f, ar, &p.receipts_root);
    try ref.encBytes(&f, ar, &p.logs_bloom);
    try ref.encUint(&f, ar, 0);
    try ref.encUint(&f, ar, p.block_number);
    try ref.encUint(&f, ar, p.gas_limit);
    try ref.encUint(&f, ar, p.gas_used);
    try ref.encUint(&f, ar, p.timestamp);
    try ref.encBytes(&f, ar, p.extra_data);
    try ref.encBytes(&f, ar, &p.prev_randao);
    try ref.encBytes(&f, ar, &@as([8]u8, @splat(0)));
    try ref.encUint(&f, ar, p.base_fee);
    try ref.encBytes(&f, ar, &try trie.orderedRoot(ar, wraw.items));
    try ref.encUint(&f, ar, p.blob_gas_used orelse return null);
    try ref.encUint(&f, ar, p.excess_blob_gas orelse return null);
    try ref.encBytes(&f, ar, &(np.parent_beacon_block_root orelse return null));
    try ref.encBytes(&f, ar, &rh.finalResult());
    var h: std.ArrayList(u8) = .empty;
    try ref.encList(&h, ar, f.items);
    return P.keccak(h.items);
}

/// Serialize an accepted block back into newPayloadV4 params (the getPayload encoding).
fn payloadJson(ar: Allocator, b: *const blk.Block, np: *const payload.NewPayload) ![]u8 {
    var o: std.Io.Writer.Allocating = .init(ar);
    const w = &o.writer;
    const h = &b.header;
    try w.print("[{{\"parentHash\":\"0x{x}\",\"feeRecipient\":\"0x{x}\",\"stateRoot\":\"0x{x}\",\"receiptsRoot\":\"0x{x}\",", .{ &h.parent_hash, &h.coinbase, &h.state_root, &h.receipts_root });
    try w.print("\"logsBloom\":\"0x{x}\",\"prevRandao\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"gasLimit\":\"0x{x}\",\"gasUsed\":\"0x{x}\",", .{ &h.logs_bloom, &h.prev_randao, h.number, h.gas_limit, h.gas_used });
    try w.print("\"timestamp\":\"0x{x}\",\"extraData\":\"0x{x}\",\"baseFeePerGas\":\"0x{x}\",\"blockHash\":\"0x{x}\",\"transactions\":[", .{ h.timestamp, h.extra_data, h.base_fee, &h.hash });
    for (b.txs, 0..) |*t, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", t.encoding });
    try w.writeAll("],\"withdrawals\":[");
    for (b.withdrawals, 0..) |wd, i| try w.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
    try w.print("],\"blobGasUsed\":\"0x{x}\",\"excessBlobGas\":\"0x{x}\"}},[", .{ h.blob_gas_used, h.excess_blob_gas });
    for (np.versioned_hashes.?, 0..) |vh, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &vh });
    try w.print("],\"0x{x}\",[", .{&h.parent_beacon_block_root});
    for (np.execution_requests.?, 0..) |r, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", r });
    try w.writeAll("]]");
    return o.written();
}

fn payloadTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    const seeds = try json.parseFromSliceLeaky(json.Value, ar, seed_payloads, .{});
    const seed = seeds.array.items[g.below(seeds.array.items.len)];
    // Deep copy via re-parse so mutations stay local.
    var text: []const u8 = try std.fmt.allocPrint(ar, "{f}", .{json.fmt(seed, .{})});
    var params = try json.parseFromSliceLeaky(json.Value, ar, text, .{});
    const nm = g.below(4);
    for (0..nm) |_| try jsonMutate(&g, ar, &params, 0);
    if (g.chance(1, 8)) { // text-level mutation
        text = try mutate(&g, ar, try std.fmt.allocPrint(ar, "{f}", .{json.fmt(params, .{})}));
        params = json.parseFromSliceLeaky(json.Value, ar, text, .{ .duplicate_field_behavior = .use_last }) catch return;
    }
    if (params != .array) return;
    const np = payload.fromJson(ar, 4, params.array.items) catch {
        stat(0, "params rejected");
        return;
    };
    payload.checkParams(&np) catch {
        stat(0, "params rejected");
        return;
    };
    const ref_hash = try refPayloadHash(ar, &np);
    const built = payload.toBlock(ar, &np, 1) catch |e| {
        if (e == error.InvalidBlockHash) {
            stat(1, "blockHash mismatches (INVALID)");
            if (ref_hash) |h| if (std.mem.eql(u8, &h, &np.payload.block_hash)) return fail(ctx, "payload: InvalidBlockHash although the reference header hashes to blockHash", .{});
        } else {
            stat(2, "other INVALID");
            if (ref_hash) |h| if (!std.mem.eql(u8, &h, &np.payload.block_hash)) return fail(ctx, "payload: blockHash mismatch reported as {t}", .{e});
        }
        return;
    };
    stat(3, "payloads accepted");
    const h = ref_hash orelse return fail(ctx, "payload: accepted without the V3/V4 fields", .{});
    if (!std.mem.eql(u8, &h, &np.payload.block_hash) or !std.mem.eql(u8, &built.block.header.hash, &h)) return fail(ctx, "payload: accepted, but the reference header does not hash to blockHash", .{});
    // Blob versioned hashes: exactly the blob txs' hashes, in order.
    var k: usize = 0;
    for (built.block.txs) |*t| if (t.tx.blob_hashes) |bh| for (bh) |x| {
        if (k >= np.versioned_hashes.?.len or !std.mem.eql(u8, &x, &np.versioned_hashes.?[k])) return fail(ctx, "payload: versioned hashes", .{});
        k += 1;
    };
    if (k != np.versioned_hashes.?.len) return fail(ctx, "payload: versioned hash count", .{});
    // Transactions: each accepted encoding is exactly the payload's bytes.
    for (built.block.txs, np.payload.transactions) |*t, raw| if (!std.mem.eql(u8, t.encoding, raw)) return fail(ctx, "payload: tx encoding differs from the payload bytes", .{});
    // Round trip through the getPayload encoding.
    const back_text = try payloadJson(ar, &built.block, &np);
    const back = try json.parseFromSliceLeaky(json.Value, ar, back_text, .{});
    const np2 = payload.fromJson(ar, 4, back.array.items) catch |e| return fail(ctx, "payload: re-encoded params rejected ({t})", .{e});
    payload.checkParams(&np2) catch |e| return fail(ctx, "payload: re-encoded params fail checkParams ({t})", .{e});
    const b2 = payload.toBlock(ar, &np2, 1) catch |e| return fail(ctx, "payload: re-encoded payload rejected ({t})", .{e});
    if (!std.mem.eql(u8, &b2.block.header.hash, &built.block.header.hash) or b2.rlp_len != built.rlp_len) return fail(ctx, "payload: round trip changed the block", .{});
}

// ---------------------------------------------------------------------------
// Blocks and headers
// ---------------------------------------------------------------------------

fn encodeBlock(ar: Allocator, b: *const blk.Block) ![]u8 {
    var p: std.ArrayList(u8) = .empty;
    try p.appendSlice(ar, try blk.encodeHeader(ar, &b.header));
    var txs: std.ArrayList(u8) = .empty;
    for (b.txs) |*t| {
        if (t.tx_type == 0) try txs.appendSlice(ar, t.encoding) else try ref.encBytes(&txs, ar, t.encoding);
    }
    try ref.encList(&p, ar, txs.items);
    try p.append(ar, 0xc0);
    var ws: std.ArrayList(u8) = .empty;
    for (b.withdrawals) |w| {
        var f: std.ArrayList(u8) = .empty;
        try ref.encUint(&f, ar, w.index);
        try ref.encUint(&f, ar, w.validator_index);
        try ref.encBytes(&f, ar, &w.address);
        try ref.encUint(&f, ar, w.amount_gwei);
        try ref.encList(&ws, ar, f.items);
    }
    try ref.encList(&p, ar, ws.items);
    var out: std.ArrayList(u8) = .empty;
    try ref.encList(&out, ar, p.items);
    return out.items;
}

fn blockTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    const seed = try seedBlock(ar, &g);
    if (g.chance(1, 8)) { // many tiny bogus txs / withdrawals: no allocation sized by the count
        const top = (refNode(ar, seed) orelse return).list;
        var items: std.ArrayList(u8) = .empty;
        const n = g.below(20_000);
        const fill: []const u8 = ([_][]const u8{ &.{0xc0}, &.{0x80}, &.{0x01}, &.{ 0xc1, 0x80 } })[g.below(4)];
        for (0..n) |_| try items.appendSlice(ar, fill);
        var body: std.ArrayList(u8) = .empty;
        try body.appendSlice(ar, try encNode(ar, top[0]));
        const in_txs = g.chance(1, 2);
        if (in_txs) try ref.encList(&body, ar, items.items) else try body.append(ar, 0xc0);
        try body.append(ar, 0xc0);
        if (in_txs) try body.append(ar, 0xc0) else try ref.encList(&body, ar, items.items);
        var raw: std.ArrayList(u8) = .empty;
        try ref.encList(&raw, ar, body.items);
        var probe: MaxAlloc = .{ .child = ar };
        if (blk.decodeBlock(probe.allocator(), raw.items, 1)) |_| {} else |_| {}
        if (probe.max > 64 * raw.items.len + 4096) return fail(ctx, "block: a {d}-byte block made decodeBlock allocate {d} bytes at once", .{ raw.items.len, probe.max });
        stat(4, "bulk blocks");
        return;
    }
    for (0..3) |k| {
        var raw: []const u8 = if (k == 0) seed else try rlpMutant(&g, ar, seed);
        if (g.chance(1, 16)) raw = input;
        // Whole block.
        if (blk.decodeBlock(ar, raw, 1)) |b| {
            stat(0, "blocks accepted");
            const re = try encodeBlock(ar, &b);
            if (!std.mem.eql(u8, re, raw)) return fail(ctx, "block: accepted block does not re-encode identically:\n in  {x}\n out {x}", .{ raw[0..@min(raw.len, 200)], re[0..@min(re.len, 200)] });
            for (b.withdrawals_raw, 0..) |wr, i| {
                _ = i;
                if (refNode(ar, wr) == null) return fail(ctx, "block: withdrawal raw not canonical", .{});
            }
        } else |_| stat(1, "blocks rejected");
        // Header alone (21 fields for decodeHeader; 15..21 for eth.parseHeader).
        const top = refNode(ar, raw) orelse continue;
        if (top != .list or top.list.len == 0) continue;
        const hraw = try encNode(ar, top.list[0]);
        _ = try checkParseHeader(ctx, ar, hraw);
        const item = rlp.decode(hraw) catch continue;
        if (blk.decodeHeader(item)) |h| {
            stat(2, "headers accepted");
            const re = try blk.encodeHeader(ar, &h);
            if (!std.mem.eql(u8, re, hraw)) return fail(ctx, "block: accepted header does not re-encode identically:\n in  {x}\n out {x}", .{ hraw, re });
            if (!std.mem.eql(u8, &h.hash, &P.keccak(hraw))) return fail(ctx, "block: header hash", .{});
        } else |_| stat(3, "headers rejected");
    }
}

// ---------------------------------------------------------------------------
// WebSocket frames (user RPC `--ws`): the server-side decoder + handshake classifier

const wsock = zest.rpc.ws;

/// One frame, encoded independently of `wsock.writeMaskedFrame` (RFC 6455 §5.2).
fn wsFrame(w: *std.Io.Writer, fin: bool, op: u4, body: []const u8, mask: ?[4]u8, long_form: bool) !void {
    try w.writeByte(@as(u8, if (fin) 0x80 else 0) | op);
    const mbit: u8 = if (mask != null) 0x80 else 0;
    if (body.len < 126 and !long_form) {
        try w.writeByte(mbit | @as(u8, @intCast(body.len)));
    } else if (body.len <= 0xffff) {
        try w.writeByte(mbit | 126);
        try w.writeInt(u16, @intCast(body.len), .big);
    } else {
        try w.writeByte(mbit | 127);
        try w.writeInt(u64, body.len, .big);
    }
    if (mask) |m| {
        try w.writeAll(&m);
        for (body, 0..) |b, i| try w.writeByte(b ^ m[i & 3]);
    } else try w.writeAll(body);
}

const WsWant = union(enum) { msg: struct { text: bool, data: []const u8 }, ping: []const u8, pong, close: u16 };

fn wsTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    // 'R' ‖ raw bytes: decode a literal stream (regression inputs).
    const literal = input.len > 0 and input[0] == 'R';
    var g: Gen = .{ .data = if (literal) "" else input };
    const max_message: usize = if (g.chance(1, 4)) 1 + g.below(64) else 1 + g.below(64 << 10);

    var stream: std.Io.Writer.Allocating = .init(ar);
    const w = &stream.writer;
    var want: std.ArrayList(WsWant) = .empty;
    var want_err: ?u16 = null; // the stream ends in a protocol error with this code
    if (!literal) {
        const nmsg = 1 + g.below(6);
        var m: usize = 0;
        while (m < nmsg and want_err == null) : (m += 1) {
            const mask: [4]u8 = .{ g.byte(), g.byte(), g.byte(), g.byte() };
            switch (g.below(8)) {
                0 => { // ping (control payload ≤ 125)
                    const p = try ar.alloc(u8, g.below(126));
                    g.fill(p);
                    try wsFrame(w, true, 9, p, mask, false);
                    try want.append(ar, .{ .ping = p });
                },
                1 => {
                    try wsFrame(w, true, 10, "", mask, false);
                    try want.append(ar, .pong);
                },
                else => { // a text / binary message in 1..4 fragments, pings in between
                    const text = g.chance(1, 2);
                    const len = if (g.chance(1, 8)) g.below(70_000) else g.below(300);
                    const data = try ar.alloc(u8, len);
                    if (text) {
                        for (data) |*b| b.* = 0x20 + @as(u8, @intCast(g.below(0x5f)));
                    } else g.fill(data);
                    const nfrag = 1 + g.below(4);
                    var off: usize = 0;
                    var fi: usize = 0;
                    var too_big = false;
                    while (fi < nfrag) : (fi += 1) {
                        const last = fi + 1 == nfrag;
                        const n = if (last) len - off else g.below(len - off + 1);
                        const fm: [4]u8 = .{ g.byte(), g.byte(), g.byte(), g.byte() };
                        try wsFrame(w, last, if (fi == 0) (if (text) 1 else 2) else 0, data[off..][0..n], fm, g.chance(1, 16) and n > 0xffff);
                        off += n;
                        if (off > max_message) {
                            too_big = true;
                            break;
                        }
                        if (!last and g.chance(1, 4)) {
                            try wsFrame(w, true, 9, "x", fm, false);
                            try want.append(ar, .{ .ping = "x" });
                        }
                    }
                    if (too_big) want_err = wsock.close_too_big else try want.append(ar, .{ .msg = .{ .text = text, .data = data } });
                },
            }
        }
        if (want_err == null and g.chance(1, 3)) {
            var cp: [125]u8 = undefined;
            const code: u16 = ([_]u16{ 1000, 1001, 1003, 1011, 3000, 4999 })[g.below(6)];
            try wsFrame(w, true, 8, wsock.closePayload(&cp, code, "bye"), .{ 1, 2, 3, 4 }, false);
            try want.append(ar, .{ .close = code });
        }
    }
    const pristine = !literal and g.chance(1, 2);
    var bytes: []const u8 = if (literal) input[1..] else stream.written();
    if (!literal and !pristine) {
        bytes = try mutate(&g, ar, bytes);
        if (g.chance(1, 8)) { // a lying 64-bit length
            var b = try ar.dupe(u8, bytes);
            if (b.len >= 10) {
                b[0] = 0x81;
                b[1] = 0xff;
                std.mem.writeInt(u64, b[2..10], g.int(u64), .big);
            }
            bytes = b;
        }
    }

    var r: std.Io.Reader = .fixed(bytes);
    var dec: wsock.Decoder = .init(ctx.gpa, max_message);
    defer dec.deinit();
    var got: usize = 0;
    while (true) {
        const ev = dec.next(&r) catch |e| switch (e) {
            error.EndOfStream => {
                if (pristine and (got != want.items.len or want_err != null)) return fail(ctx, "ws: stream ended after {d} of {d} events (want error {?d})", .{ got, want.items.len, want_err });
                break;
            },
            error.Protocol => {
                switch (dec.close_code) {
                    wsock.close_protocol, wsock.close_invalid_payload, wsock.close_too_big => {},
                    else => return fail(ctx, "ws: close code {d}", .{dec.close_code}),
                }
                if (pristine and (want_err == null or want_err.? != dec.close_code or got != want.items.len)) return fail(ctx, "ws: protocol error {d} after {d} of {d} events on a valid stream", .{ dec.close_code, got, want.items.len });
                break;
            },
            else => return e,
        };
        if (ev == .message and ev.message.data.len > max_message) return fail(ctx, "ws: message of {d} > cap {d}", .{ ev.message.data.len, max_message });
        if (ev == .message and ev.message.text and !std.unicode.utf8ValidateSlice(ev.message.data)) return fail(ctx, "ws: invalid UTF-8 text message accepted", .{});
        if (ev == .ping and ev.ping.len > 125) return fail(ctx, "ws: ping payload > 125", .{});
        if (pristine) {
            if (got >= want.items.len) return fail(ctx, "ws: extra event", .{});
            const wv = want.items[got];
            const ok = switch (wv) {
                .msg => |x| ev == .message and ev.message.text == x.text and std.mem.eql(u8, ev.message.data, x.data),
                .ping => |x| ev == .ping and std.mem.eql(u8, ev.ping, x),
                .pong => ev == .pong,
                .close => |c| ev == .close and ev.close.code == c and std.mem.eql(u8, ev.close.reason, "bye"),
            };
            if (!ok) return fail(ctx, "ws: event {d} differs ({t} vs {t})", .{ got, ev, wv });
        }
        got += 1;
        if (ev == .close) break;
    }

    // Handshake classifier on generated / mutated heads: never panics; an accepted key is 24 bytes.
    var hw: std.Io.Writer.Allocating = .init(ar);
    const hh = &hw.writer;
    try hh.writeAll("GET / HTTP/1.1\r\nhost: x\r\n");
    const lines = [_][]const u8{ "Upgrade: websocket", "upgrade: WebSocket, h2c", "Connection: Upgrade", "connection: keep-alive, upgrade", "Sec-WebSocket-Version: 13", "sec-websocket-version: 8", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "sec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==", "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAAA=", ": x", "x", "upgrade:" };
    for (0..g.below(8)) |_| try hh.print("{s}\r\n", .{lines[g.below(lines.len)]});
    try hh.writeAll("\r\n");
    var head: []const u8 = hw.written();
    if (g.chance(1, 2)) head = try mutate(&g, ar, head);
    switch (wsock.checkUpgrade(head, g.chance(3, 4))) {
        .ok => |k| if (k.len != 24) return fail(ctx, "ws: accepted key of {d} bytes", .{k.len}),
        else => {},
    }
}
