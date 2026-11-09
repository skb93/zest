//! Differential fuzz targets. Each target is a function of an opaque byte
//! string: a `Gen` turns the bytes into structured choices (continuing with a
//! PRNG seeded by the input past its end), so every input is a complete, replayable test case. A target
//! returns `error.Mismatch` (after printing what disagreed) when zest and the
//! oracle differ; a crash is a panic. Driven by `tools/fuzz.zig`
//! (`zig build fuzz`); the saved regression inputs run in `zig build test`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const zest = @import("zest");
const ref = @import("ref.zig");
const rlp = zest.rlp;
const trie = zest.trie;
const mpt = zest.mpt;
const P = zest.primitives;
const bigint = zest.evm.bigint;
const precompiles = zest.evm.precompiles;
const bn254 = zest.crypto.bn254;
const secp = zest.secp256k1;
const txmod = zest.chain.tx;

pub const Mismatch = error{Mismatch};

/// Coverage counters (printed by the driver): how often each interesting outcome occurred.
pub var stats: [8]u64 = @splat(0);
pub var stat_names: [8][]const u8 = @splat("");
pub fn stat(i: usize, name: []const u8) void {
    stats[i] += 1;
    stat_names[i] = name;
}

/// The driver's `std.Io` (set by `tools/fuzz.zig` main; targets that need clocks / mutexes,
/// e.g. `txgossip`'s state machine, skip that part when it is null).
pub var global_io: ?std.Io = null;

pub const Ctx = struct {
    /// Leak-checked allocator (the driver verifies it is empty after each input).
    gpa: Allocator,
    /// Print details of a mismatch.
    verbose: bool = true,
};

pub const Target = struct {
    name: []const u8,
    run: *const fn (*Ctx, []const u8) anyerror!void,
    /// Inputs the driver generates are at most this long.
    max_len: usize,
    help: []const u8,
    /// Allocation budget per input: `alloc_base + alloc_ratio * input.len` bytes live at
    /// once (0 = unlimited). Exceeding it is a failure (`overalloc`): it flags buffers sized
    /// from attacker-controlled lengths. Network decoder targets set it.
    alloc_ratio: usize = 0,
    alloc_base: usize = 1 << 20,
};

const net = @import("net.zig");

pub const all = [_]Target{
    .{ .name = "rlp", .run = rlpTarget, .max_len = 2048, .help = "RLP decode/validate/uint vs a spec decoder; encode round trips; canonical rejection" },
    .{ .name = "mpt", .run = mptTarget, .max_len = 4096, .help = "mutable MPT vs trie.root; partial tries with removed nodes; malformed nodes" },
    .{ .name = "u256", .run = u256Target, .max_len = 2048, .help = "bigint DIV/SDIV/MOD/SMOD/ADDMOD/MULMOD + interpreter arithmetic opcodes vs wide-int reference" },
    .{ .name = "bn254", .run = bn254Target, .max_len = 1024, .help = "BN254 add/mul/pairing: fast vs reference instance, incl. invalid points" },
    .{ .name = "hashes", .run = hashTarget, .max_len = 4096, .help = "Keccak vs std, RIPEMD-160 vs reference, BLAKE2F vs std BLAKE2b, SHA-256/identity, ecrecover precompile" },
    .{ .name = "secp", .run = secpTarget, .max_len = 256, .help = "libsecp256k1 recovery vs the pure-Zig oracle" },
    .{ .name = "modexp", .run = modexpTarget, .max_len = 1024, .help = "MODEXP result and gas (Prague + Osaka) vs a big-int reference" },
    .{ .name = "tx", .run = txTarget, .max_len = 4096, .help = "typed/legacy tx decoding: generated txs vs an oracle; mutations never crash, accepted txs re-encode identically" },
} ++ net.targets;

pub fn find(name: []const u8) ?*const Target {
    for (&all) |*t| if (std.mem.eql(u8, t.name, name)) return t;
    return null;
}

// ---------------------------------------------------------------------------
// Byte-stream generator
// ---------------------------------------------------------------------------

/// Past the end of the input the stream continues with SplitMix64 seeded by a
/// hash of the input (deterministic, so the input still replays exactly; an
/// empty input reads all zeros).
pub const Gen = struct {
    data: []const u8,
    pos: usize = 0,
    state: u64 = 0,
    word: u64 = 0,
    left: u4 = 0,

    pub fn byte(g: *Gen) u8 {
        if (g.pos < g.data.len) {
            defer g.pos += 1;
            return g.data[g.pos];
        }
        if (g.data.len == 0) return 0;
        if (g.left == 0) {
            if (g.state == 0) g.state = std.hash.Wyhash.hash(0x7a657374, g.data) | 1;
            g.state +%= 0x9e3779b97f4a7c15;
            var z = g.state;
            z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
            z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
            g.word = z ^ (z >> 31);
            g.left = 8;
        }
        g.left -= 1;
        const b: u8 = @truncate(g.word);
        g.word >>= 8;
        return b;
    }

    pub fn fill(g: *Gen, out: []u8) void {
        for (out) |*b| b.* = g.byte();
    }

    pub fn int(g: *Gen, comptime T: type) T {
        var buf: [@sizeOf(T)]u8 = undefined;
        g.fill(&buf);
        return std.mem.readInt(T, &buf, .little);
    }

    /// Uniform-ish in [0, n); 0 when n <= 1.
    pub fn below(g: *Gen, n: usize) usize {
        if (n <= 1) return 0;
        if (n <= 256) return g.byte() % n;
        return @intCast(g.int(u32) % n);
    }

    pub fn chance(g: *Gen, num: u8, den: u8) bool {
        return g.byte() % den < num;
    }

    /// A u256 with structure: small, near max, powers of two, sign boundary, limb shapes.
    pub fn u256v(g: *Gen) u256 {
        const max = std.math.maxInt(u256);
        return switch (g.below(12)) {
            0 => g.byte(),
            1 => max - @as(u256, g.byte()),
            2 => @as(u256, 1) << @intCast(g.byte()),
            3 => (@as(u256, 1) << @intCast(g.byte())) -% 1,
            4 => (@as(u256, 1) << 255) +% g.byte() -% 8,
            5, 6 => blk: {
                var l: [4]u64 = .{ 0, 0, 0, 0 };
                const nl = g.below(5);
                for (0..nl) |i| l[i] = switch (g.below(6)) {
                    0 => 0,
                    1 => std.math.maxInt(u64),
                    2 => @as(u64, 1) << @intCast(g.below(64)),
                    3 => @as(u64, std.math.maxInt(u64)) - g.below(4),
                    4 => g.int(u64) >> @intCast(g.below(64)),
                    else => g.int(u64),
                };
                break :blk @bitCast(l);
            },
            7 => g.int(u256) >> @intCast(g.byte()),
            else => g.int(u256),
        };
    }
};

pub fn fail(ctx: *Ctx, comptime fmt: []const u8, args: anytype) Mismatch {
    if (ctx.verbose) std.debug.print("MISMATCH: " ++ fmt ++ "\n", args);
    return error.Mismatch;
}

const interesting_bytes = [_]u8{ 0x00, 0x01, 0x7f, 0x80, 0x81, 0xb7, 0xb8, 0xb9, 0xbf, 0xc0, 0xc1, 0xf7, 0xf8, 0xf9, 0xff, 0x20, 0x30, 0x3f, 0x10, 0xa0 };

/// 1–4 byte-level mutations of `src` (copy in `ar`).
pub fn mutate(g: *Gen, ar: Allocator, src: []const u8) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    try b.appendSlice(ar, src);
    const n = 1 + g.below(4);
    for (0..n) |_| {
        const len = b.items.len;
        switch (g.below(8)) {
            0 => if (len > 0) {
                b.items[g.below(len)] ^= @as(u8, 1) << @intCast(g.below(8));
            },
            1 => if (len > 0) {
                b.items[g.below(len)] = interesting_bytes[g.below(interesting_bytes.len)];
            },
            2 => try b.insert(ar, g.below(len + 1), g.byte()),
            3 => if (len > 0) {
                _ = b.orderedRemove(g.below(len));
            },
            4 => if (len > 0) b.shrinkRetainingCapacity(g.below(len)),
            5 => if (len > 0) { // +-1 on a byte (length fields)
                const i = g.below(len);
                b.items[i] = if (g.chance(1, 2)) b.items[i] +% 1 else b.items[i] -% 1;
            },
            6 => if (len > 1) { // duplicate a chunk
                const s = g.below(len);
                const l = 1 + g.below(@min(len - s, 40));
                const at = g.below(len + 1);
                const chunk = try ar.dupe(u8, b.items[s..][0..l]);
                try b.insertSlice(ar, at, chunk);
            },
            else => if (len > 0) {
                b.items[g.below(len)] = g.byte();
            },
        }
    }
    return b.items;
}

// ---------------------------------------------------------------------------
// RLP
// ---------------------------------------------------------------------------

/// zest's view of `item` equals the reference tree.
fn sameTree(item: rlp.Item, n: ref.Node) bool {
    switch (n) {
        .bytes => |b| return item.kind == .bytes and std.mem.eql(u8, item.payload, b),
        .list => |kids| {
            if (item.kind != .list) return false;
            var it = item.list() catch return false;
            for (kids) |k| {
                const c = (it.next() catch return false) orelse return false;
                if (!sameTree(c, k)) return false;
            }
            return (it.next() catch return false) == null;
        },
    }
}

fn genTree(g: *Gen, ar: Allocator, depth: usize) !ref.Node {
    if (depth < 4 and g.chance(1, 3)) {
        const n = g.below(if (depth == 0) 6 else 4);
        const kids = try ar.alloc(ref.Node, n);
        for (kids) |*k| k.* = try genTree(g, ar, depth + 1);
        return .{ .list = kids };
    }
    const lens = [_]usize{ 0, 1, 1, 1, 2, 31, 32, 54, 55, 56, 57, 63, 255, 256, 300 };
    const len = if (g.chance(1, 4)) g.below(80) else lens[g.below(lens.len)];
    const b = try ar.alloc(u8, len);
    g.fill(b);
    if (len == 1 and g.chance(1, 2)) b[0] &= 0x7f;
    return .{ .bytes = b };
}

/// Encode with zest's encoder (beginList/endList for lists, appendBytes for strings).
fn zestEncode(out: *std.ArrayList(u8), ar: Allocator, n: ref.Node) !void {
    switch (n) {
        .bytes => |b| try rlp.appendBytes(out, ar, b),
        .list => |kids| {
            const m = try rlp.beginList(out, ar);
            for (kids) |k| try zestEncode(out, ar, k);
            rlp.endList(out, m);
        },
    }
}

/// Compare zest decode / validate on arbitrary bytes against the reference.
fn rlpCompare(ctx: *Ctx, ar: Allocator, buf: []const u8) !void {
    const want = ref.decode(ar, buf) catch null;
    const got_v = rlp.validate(buf);
    if (want) |w| {
        const item = got_v catch |e| return fail(ctx, "validate rejected canonical input ({t}): {x}", .{ e, buf });
        if (!sameTree(item, w)) return fail(ctx, "validate: tree differs from reference: {x}", .{buf});
        if (!std.mem.eql(u8, item.raw, buf)) return fail(ctx, "raw != input", .{});
        // decode (header-only) must accept too.
        const d = rlp.decode(buf) catch |e| return fail(ctx, "decode rejected canonical input ({t}): {x}", .{ e, buf });
        if (d.kind != item.kind or !std.mem.eql(u8, d.payload, item.payload)) return fail(ctx, "decode != validate", .{});
        // Re-encoding the reference tree gives back the input (canonical => unique).
        var re: std.ArrayList(u8) = .empty;
        try zestEncode(&re, ar, w);
        if (!std.mem.eql(u8, re.items, buf)) return fail(ctx, "zest re-encoding differs: in {x} out {x}", .{ buf, re.items });
        // Integer view of strings.
        if (w == .bytes) try uintCompare(ctx, item, w);
        if (item.kind == .list) {
            var it = try item.list();
            const cnt = try it.count();
            if (cnt != w.list.len) return fail(ctx, "count {d} != {d}", .{ cnt, w.list.len });
            for (w.list) |k| {
                const c = (try it.next()).?;
                if (k == .bytes) try uintCompare(ctx, c, k);
            }
        }
    } else {
        if (got_v) |_| return fail(ctx, "validate accepted non-canonical input: {x}", .{buf}) else |_| {}
    }
}

fn uintCompare(ctx: *Ctx, item: rlp.Item, n: ref.Node) !void {
    inline for (.{ u8, u16, u64, u256 }) |T| {
        const want = ref.uint(n, @sizeOf(T));
        const got = item.uint(T) catch null;
        if ((want == null) != (got == null) or (want != null and want.? != got.?))
            return fail(ctx, "uint({s}) of {x}: zest {?d} ref {?d}", .{ @typeName(T), n.bytes, got, want });
    }
}

fn rlpTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    switch (g.below(4)) {
        0 => try rlpCompare(ctx, ar, input[@min(1, input.len)..]), // raw bytes
        else => {
            const tree = try genTree(&g, ar, 0);
            var want: std.ArrayList(u8) = .empty;
            try ref.encode(&want, ar, tree);
            var got: std.ArrayList(u8) = .empty;
            try zestEncode(&got, ar, tree);
            if (!std.mem.eql(u8, want.items, got.items)) return fail(ctx, "encoders differ: ref {x} zest {x}", .{ want.items, got.items });
            // Length helpers agree with the encoding.
            if (tree == .bytes and rlp.bytesLen(tree.bytes) != want.items.len) return fail(ctx, "bytesLen", .{});
            const v = g.u256v();
            var ue: std.ArrayList(u8) = .empty;
            try rlp.appendUint(&ue, ar, v);
            var ur: std.ArrayList(u8) = .empty;
            try ref.encUint(&ur, ar, v);
            if (!std.mem.eql(u8, ue.items, ur.items)) return fail(ctx, "appendUint({d}) {x} vs {x}", .{ v, ue.items, ur.items });
            if (rlp.uintLen(v) != ur.items.len) return fail(ctx, "uintLen({d})", .{v});
            const v64: u64 = @truncate(v);
            ue.clearRetainingCapacity();
            try rlp.appendUint(&ue, ar, v64);
            ur.clearRetainingCapacity();
            try ref.encUint(&ur, ar, v64);
            if (!std.mem.eql(u8, ue.items, ur.items)) return fail(ctx, "appendUint(u64 {d})", .{v64});
            if ((try (try rlp.decode(ue.items)).uint(u64)) != v64) return fail(ctx, "uint round trip", .{});
            try rlpCompare(ctx, ar, want.items);
            // Mutations: acceptance must match the reference exactly.
            for (0..4) |_| try rlpCompare(ctx, ar, try mutate(&g, ar, want.items));
            // Structured non-canonical forms of a string header.
            try rlpCompare(ctx, ar, try nonCanonical(&g, ar, want.items));
        },
    }
}

/// Rewrite the first header in `enc` into a long form, padded length, or wrapped single byte.
fn nonCanonical(g: *Gen, ar: Allocator, enc: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const item = (rlp.decodePrefix(enc) catch return try ar.dupe(u8, enc)).item;
    const is_list = item.kind == .list;
    const base: u8 = if (is_list) 0xc0 else 0x80;
    const len = item.payload.len;
    switch (g.below(3)) {
        0 => { // long form with 1..3 length bytes, possibly zero-padded
            const extra = g.below(3);
            var lb: [8]u8 = undefined;
            var n: usize = 0;
            var l = len;
            while (l > 0) : (l >>= 8) {
                lb[7 - n] = @truncate(l);
                n += 1;
            }
            const total = n + extra;
            if (total == 0 or total > 8) return try ar.dupe(u8, enc);
            try out.append(ar, base + 55 + @as(u8, @intCast(total)));
            try out.appendNTimes(ar, 0, extra);
            try out.appendSlice(ar, lb[8 - n ..]);
            try out.appendSlice(ar, item.payload);
        },
        1 => { // single byte < 0x80 wrapped as a 1-byte string
            try out.appendSlice(ar, &.{ 0x81, g.byte() & 0x7f });
        },
        else => { // short header announcing len (fine) but the payload re-wrapped in a long header
            try out.append(ar, base + @as(u8, @intCast(@min(len, 55))));
            try out.appendSlice(ar, item.payload);
        },
    }
    return out.items;
}

// ---------------------------------------------------------------------------
// MPT
// ---------------------------------------------------------------------------

const Hash = [32]u8;

const Model = struct {
    map: std.AutoArrayHashMapUnmanaged(Hash, []const u8) = .empty,

    fn root(m: *Model, gpa: Allocator) !Hash {
        const entries = try gpa.alloc(trie.Entry, m.map.count());
        defer gpa.free(entries);
        for (m.map.keys(), m.map.values(), entries) |*k, v, *e| e.* = .{ .key = k, .value = v };
        return trie.root(gpa, entries);
    }
};

fn genKeys(g: *Gen, ar: Allocator) ![]Hash {
    const n = 1 + g.below(48);
    const keys = try ar.alloc(Hash, n);
    const mode = g.below(5);
    var base: Hash = undefined;
    g.fill(&base);
    const shared = g.below(33); // bytes of common prefix
    for (keys) |*k| {
        switch (mode) {
            0 => g.fill(k), // independent
            1 => { // long shared prefix, random tail
                k.* = base;
                g.fill(k[shared..]);
            },
            2 => { // differ only in a few chosen nibbles (deep branches, extensions)
                k.* = base;
                for (0..1 + g.below(3)) |_| {
                    const nib = 40 + g.below(24);
                    const v = g.byte() & 0x0f;
                    if (nib % 2 == 0) k[nib / 2] = (k[nib / 2] & 0x0f) | (v << 4) else k[nib / 2] = (k[nib / 2] & 0xf0) | v;
                }
            },
            3 => { // tiny alphabet: nibbles 0/1 only in the last 3 bytes
                k.* = base;
                for (29..32) |i| k[i] = (g.byte() & 0x11);
            },
            else => { // mix: copy an earlier key and change one nibble
                if (k == &keys[0]) g.fill(k) else {
                    k.* = keys[g.below((@intFromPtr(k) - @intFromPtr(&keys[0])) / 32)];
                    const nib = g.below(64);
                    k[nib / 2] ^= if (nib % 2 == 0) @as(u8, 1 + (g.byte() & 0x0e)) << 4 else 1 + (g.byte() & 0x0e);
                }
            },
        }
    }
    return keys;
}

fn genValue(g: *Gen, ar: Allocator) ![]u8 {
    const lens = [_]usize{ 1, 1, 2, 3, 5, 10, 20, 31, 32, 33, 40, 70, 111, 112, 113, 150, 300 };
    const len = lens[g.below(lens.len)];
    const v = try ar.alloc(u8, len);
    g.fill(v);
    if (len == 1 and g.chance(1, 2)) v[0] = 0; // a zero byte is still a non-empty value
    return v;
}

fn mptTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    switch (g.below(3)) {
        0 => try mptFull(ctx, ar, &g),
        1 => try mptPartial(ctx, ar, &g),
        else => try mptMalformed(ctx, ar, &g),
    }
}

fn mptFull(ctx: *Ctx, ar: Allocator, g: *Gen) !void {
    const gpa = ctx.gpa;
    const keys = try genKeys(g, ar);
    var t = mpt.Trie.init(gpa);
    defer t.deinit();
    var m: Model = .{};
    const ops = 1 + g.below(300);
    for (0..ops) |step| {
        const k = &keys[g.below(keys.len)];
        switch (g.below(8)) {
            0, 1, 2, 3 => {
                const v = try genValue(g, ar);
                try t.put(k, v);
                try m.map.put(ar, k.*, v);
            },
            4, 5 => {
                try t.delete(k);
                _ = m.map.swapRemove(k.*);
            },
            6 => {
                const got = try t.get(k);
                const want = m.map.get(k.*);
                if ((got == null) != (want == null) or (got != null and !std.mem.eql(u8, got.?, want.?)))
                    return fail(ctx, "full get mismatch at step {d}", .{step});
            },
            else => {
                const want = try m.root(gpa);
                const got = try t.rootHash();
                if (!std.mem.eql(u8, &want, &got)) return fail(ctx, "full root mismatch at step {d}", .{step});
                if (t.count != m.map.count()) return fail(ctx, "count {d} != {d}", .{ t.count, m.map.count() });
            },
        }
    }
    const want = try m.root(gpa);
    if (!std.mem.eql(u8, &want, &(try t.rootHash()))) return fail(ctx, "final full root mismatch", .{});
    // exportNodes + lookup prove every key.
    var nodes: mpt.NodeMap = .empty;
    try t.exportNodes(&nodes, ar);
    for (keys) |*k| {
        const got = try mpt.lookup(&nodes, want, k);
        const w = m.map.get(k.*);
        if ((got == null) != (w == null) or (got != null and !std.mem.eql(u8, got.?, w.?))) return fail(ctx, "lookup after export mismatch", .{});
    }
}

fn mptPartial(ctx: *Ctx, ar: Allocator, g: *Gen) !void {
    const gpa = ctx.gpa;
    const keys = try genKeys(g, ar);
    var full = mpt.Trie.init(gpa);
    defer full.deinit();
    var m: Model = .{};
    for (0..1 + g.below(80)) |_| {
        const k = &keys[g.below(keys.len)];
        const v = try genValue(g, ar);
        try full.put(k, v);
        try m.map.put(ar, k.*, v);
    }
    const root0 = try full.rootHash();
    var nodes: mpt.NodeMap = .empty;
    try full.exportNodes(&nodes, ar);
    // Remove a random subset of the nodes.
    const drop_levels = [_]u8{ 0, 0, 16, 64, 128, 255 };
    const drop = drop_levels[g.below(drop_levels.len)];
    var victims: std.ArrayList(Hash) = .empty;
    var it = nodes.iterator();
    while (it.next()) |kv| if (g.byte() < drop) try victims.append(ar, kv.key_ptr.*);
    for (victims.items) |h| _ = nodes.remove(h);

    // Read-only proofs: right answer or MissingTrieNode, never a wrong answer.
    for (keys) |*k| {
        const w = m.map.get(k.*);
        if (mpt.lookup(&nodes, root0, k)) |got| {
            if ((got == null) != (w == null) or (got != null and !std.mem.eql(u8, got.?, w.?))) return fail(ctx, "partial lookup gave a wrong answer", .{});
        } else |e| if (e != error.MissingTrieNode) return fail(ctx, "lookup on a pruned witness: {t}", .{e});
    }

    var part = try mpt.Trie.fromRoot(gpa, root0, &nodes);
    defer part.deinit();
    if (!std.mem.eql(u8, &root0, &(try part.rootHash()))) return fail(ctx, "fromRoot root", .{});
    const ops = 1 + g.below(200);
    for (0..ops) |step| {
        const k = &keys[g.below(keys.len)];
        switch (g.below(6)) {
            0, 1 => {
                const v = try genValue(g, ar);
                if (part.put(k, v)) {
                    stat(0, "partial put ok");
                    try full.put(k, v);
                    try m.map.put(ar, k.*, v);
                } else |e| {
                    if (e != error.MissingTrieNode) return fail(ctx, "partial put: {t}", .{e});
                    stat(1, "partial put missing");
                }
            },
            2, 3 => {
                if (part.delete(k)) {
                    try full.delete(k);
                    _ = m.map.swapRemove(k.*);
                } else |e| if (e != error.MissingTrieNode) return fail(ctx, "partial delete: {t}", .{e});
            },
            4 => {
                const w = m.map.get(k.*);
                if (part.get(k)) |got| {
                    if ((got == null) != (w == null) or (got != null and !std.mem.eql(u8, got.?, w.?))) return fail(ctx, "partial get wrong at step {d}", .{step});
                } else |e| if (e != error.MissingTrieNode) return fail(ctx, "partial get: {t}", .{e});
            },
            else => {},
        }
        // A failed op leaves the partial trie unchanged, so the roots agree after every step.
        const a = try full.rootHash();
        const b = try part.rootHash();
        if (!std.mem.eql(u8, &a, &b)) return fail(ctx, "partial root diverged at step {d}", .{step});
    }
    const want = try m.root(gpa);
    if (!std.mem.eql(u8, &want, &(try part.rootHash()))) return fail(ctx, "partial root vs from-scratch", .{});
    // Exporting the partial trie adds what it learned: proofs against the new root.
    try part.exportNodes(&nodes, ar);
    for (keys) |*k| {
        const w = m.map.get(k.*);
        if (mpt.lookup(&nodes, want, k)) |got| {
            if ((got == null) != (w == null) or (got != null and !std.mem.eql(u8, got.?, w.?))) return fail(ctx, "lookup after partial export: wrong answer", .{});
        } else |e| if (e != error.MissingTrieNode) return fail(ctx, "lookup after partial export: {t}", .{e});
    }
}

/// Replace references to `old` by `new` up the parent chain (adding the
/// rewritten parents to `nodes`); returns the new root.
fn rehashUp(ar: Allocator, nodes: *mpt.NodeMap, root: Hash, old: Hash, new: Hash, depth: usize) !Hash {
    if (std.mem.eql(u8, &old, &root) or depth > 80) return new; // (grafts can make the parent search cycle)
    var pat: [33]u8 = undefined;
    pat[0] = 0xa0;
    pat[1..].* = old;
    var it = nodes.iterator();
    while (it.next()) |kv| {
        const pos = std.mem.indexOf(u8, kv.value_ptr.*, &pat) orelse continue;
        const parent = kv.key_ptr.*;
        const nv = try ar.dupe(u8, kv.value_ptr.*);
        nv[pos + 1 ..][0..32].* = new;
        const nh = trie.keccak(nv);
        try nodes.put(ar, nh, nv);
        return rehashUp(ar, nodes, root, parent, nh, depth + 1);
    }
    return root; // orphan: leave the root alone
}

/// Structure-aware node corruption: decode the node's list and rewrite one item.
fn structMutate(g: *Gen, ar: Allocator, raw: []const u8, nodes: *const mpt.NodeMap) ![]u8 {
    const n = ref.decode(ar, raw) catch return mutate(g, ar, raw);
    if (n != .list) return mutate(g, ar, raw);
    var items: std.ArrayList(ref.Node) = .empty;
    try items.appendSlice(ar, n.list);
    if (items.items.len == 0) return mutate(g, ar, raw);
    const i = g.below(items.items.len);
    switch (g.below(9)) {
        0 => items.items[i] = .{ .bytes = "" },
        1 => { // a random hash
            const h = try ar.alloc(u8, 32);
            g.fill(h);
            items.items[i] = .{ .bytes = h };
        },
        2 => { // graft: the hash of some other node (wrong depth / wrong kind)
            var it = nodes.keyIterator();
            var skip = g.below(nodes.count());
            while (it.next()) |k| {
                if (skip == 0) {
                    items.items[i] = .{ .bytes = try ar.dupe(u8, k) };
                    break;
                }
                skip -= 1;
            }
        },
        3 => _ = items.orderedRemove(i),
        4 => try items.insert(ar, i, items.items[i]),
        5 => { // hex-prefix: flip flag bits or change the path length
            const hp = switch (items.items[0]) {
                .bytes => |b| b,
                .list => return mutate(g, ar, raw),
            };
            var nb: std.ArrayList(u8) = .empty;
            try nb.appendSlice(ar, hp);
            switch (g.below(4)) {
                0 => if (nb.items.len > 0) {
                    nb.items[0] ^= @as(u8, 0x10) << @intCast(g.below(2));
                },
                1 => try nb.append(ar, g.byte()),
                2 => if (nb.items.len > 0) {
                    _ = nb.pop();
                },
                else => if (nb.items.len > 0) {
                    nb.items[0] = (nb.items[0] & 0xf0) | (g.byte() & 0x0f);
                },
            }
            items.items[0] = .{ .bytes = nb.items };
        },
        6 => { // embed a small list
            const kids = try ar.alloc(ref.Node, 2);
            kids[0] = .{ .bytes = &.{0x3a} };
            kids[1] = .{ .bytes = &.{0x01} };
            items.items[i] = .{ .list = kids };
        },
        7 => { // non-empty branch value / leaf value tweak
            const v = try ar.alloc(u8, 1 + g.below(3));
            g.fill(v);
            items.items[items.items.len - 1] = .{ .bytes = v };
        },
        else => return mutate(g, ar, raw),
    }
    var out: std.ArrayList(u8) = .empty;
    try ref.encode(&out, ar, .{ .list = items.items });
    return out.items;
}

fn mptMalformed(ctx: *Ctx, ar: Allocator, g: *Gen) !void {
    const gpa = ctx.gpa;
    const keys = try genKeys(g, ar);
    var full = mpt.Trie.init(gpa);
    defer full.deinit();
    for (0..1 + g.below(40)) |_| try full.put(&keys[g.below(keys.len)], try genValue(g, ar));
    var root = try full.rootHash();
    var nodes: mpt.NodeMap = .empty;
    try full.exportNodes(&nodes, ar);
    if (nodes.count() == 0) return;
    // Corrupt 1-2 nodes and re-link them up to a new root.
    for (0..1 + g.below(2)) |_| {
        var it = nodes.iterator();
        var skip = g.below(nodes.count());
        var victim: ?Hash = null;
        var raw: []const u8 = "";
        while (it.next()) |kv| {
            if (skip == 0) {
                victim = kv.key_ptr.*;
                raw = kv.value_ptr.*;
                break;
            }
            skip -= 1;
        }
        const bad = if (g.chance(1, 2)) try structMutate(g, ar, raw, &nodes) else try mutate(g, ar, raw);
        const nh = trie.keccak(bad);
        try nodes.put(ar, nh, bad);
        root = try rehashUp(ar, &nodes, root, victim.?, nh, 0);
    }
    var part = try mpt.Trie.fromRoot(gpa, root, &nodes);
    defer part.deinit();
    var changed = false;
    for (0..1 + g.below(60)) |_| {
        var k = keys[g.below(keys.len)];
        if (g.chance(1, 4)) g.fill(k[g.below(32)..]);
        switch (g.below(4)) {
            0 => {
                const a = mpt.lookup(&nodes, root, &k) catch null;
                const b = part.get(&k) catch null;
                // Both succeeded on the unmodified trie: they must agree (lookup is
                // laxer, so one-sided errors are fine).
                if (!changed and a != null and b != null and !std.mem.eql(u8, a.?, b.?)) return fail(ctx, "lookup/get disagree on a malformed trie: key {x} lookup {x} get {x}", .{ &k, a.?, b.? });
            },
            1 => {
                part.put(&k, try genValue(g, ar)) catch {
                    stat(2, "malformed: put failed");
                    continue;
                };
                stat(3, "malformed: put ok");
                changed = true;
            },
            2 => {
                part.delete(&k) catch continue;
                changed = true;
            },
            else => _ = part.rootHash() catch {},
        }
    }
    _ = try part.rootHash();
    var out: mpt.NodeMap = .empty;
    try part.exportNodes(&out, ar);
}

// ---------------------------------------------------------------------------
// u256 arithmetic
// ---------------------------------------------------------------------------

fn refDiv(a: u256, b: u256) u256 {
    return if (b == 0) 0 else @intCast(@as(u512, a) / b);
}
fn refMod(a: u256, b: u256) u256 {
    return if (b == 0) 0 else @intCast(@as(u512, a) % b);
}
fn refSdiv(a: u256, b: u256) u256 {
    const x: i257 = @as(i256, @bitCast(a));
    const y: i257 = @as(i256, @bitCast(b));
    if (y == 0) return 0;
    const q: i257 = @divTrunc(x, y); // MIN / -1 = 2^255 fits in i257
    return @bitCast(@as(i256, @truncate(q)));
}
fn refSmod(a: u256, b: u256) u256 {
    const x: i257 = @as(i256, @bitCast(a));
    const y: i257 = @as(i256, @bitCast(b));
    if (y == 0) return 0;
    return @bitCast(@as(i256, @intCast(@rem(x, y))));
}
fn refAddmod(a: u256, b: u256, n: u256) u256 {
    return if (n == 0) 0 else @intCast((@as(u512, a) + b) % n);
}
fn refMulmod(a: u256, b: u256, n: u256) u256 {
    return if (n == 0) 0 else @intCast((@as(u512, a) * b) % n);
}
fn refExp(a: u256, e: u256) u256 {
    // Right-to-left over bits in u512, truncating: independent of the interpreter's loop order.
    var result: u512 = 1;
    var base: u512 = a;
    var i: usize = 0;
    while (i < 256) : (i += 1) {
        if ((e >> @intCast(i)) & 1 == 1) result = @as(u256, @truncate(result * base));
        base = @as(u256, @truncate(base * base));
    }
    return @truncate(result);
}
fn refSignextend(b: u256, x: u256) u256 {
    if (b >= 31) return x;
    const bits: u9 = @intCast((b + 1) * 8);
    const sh: u9 = 256 - bits;
    const v: i256 = @bitCast(x << @intCast(sh));
    return @bitCast(v >> @intCast(sh));
}
fn refByte(i: u256, x: u256) u256 {
    if (i >= 32) return 0;
    var be: [32]u8 = undefined;
    std.mem.writeInt(u256, &be, x, .big);
    return be[@intCast(i)];
}
fn refShl(s: u256, x: u256) u256 {
    return if (s >= 256) 0 else @truncate(@as(u512, x) << @intCast(s));
}
fn refShr(s: u256, x: u256) u256 {
    return if (s >= 256) 0 else x >> @intCast(s);
}
fn refSar(s: u256, x: u256) u256 {
    const v: i512 = @as(i256, @bitCast(x));
    const sh: u9 = if (s >= 256) 511 else @intCast(s);
    return @bitCast(@as(i256, @truncate(v >> sh)));
}
fn refClz(x: u256) u256 {
    var n: u256 = 0;
    var i: usize = 256;
    while (i > 0) {
        i -= 1;
        if ((x >> @intCast(i)) & 1 == 1) break;
        n += 1;
    }
    return n;
}

const Op = struct { code: u8, args: u8 };
const evm_ops = [_]Op{
    .{ .code = 0x01, .args = 2 }, .{ .code = 0x02, .args = 2 }, .{ .code = 0x03, .args = 2 }, .{ .code = 0x04, .args = 2 },
    .{ .code = 0x05, .args = 2 }, .{ .code = 0x06, .args = 2 }, .{ .code = 0x07, .args = 2 }, .{ .code = 0x08, .args = 3 },
    .{ .code = 0x09, .args = 3 }, .{ .code = 0x0a, .args = 2 }, .{ .code = 0x0b, .args = 2 }, .{ .code = 0x10, .args = 2 },
    .{ .code = 0x11, .args = 2 }, .{ .code = 0x12, .args = 2 }, .{ .code = 0x13, .args = 2 }, .{ .code = 0x14, .args = 2 },
    .{ .code = 0x15, .args = 1 }, .{ .code = 0x16, .args = 2 }, .{ .code = 0x17, .args = 2 }, .{ .code = 0x18, .args = 2 },
    .{ .code = 0x19, .args = 1 }, .{ .code = 0x1a, .args = 2 }, .{ .code = 0x1b, .args = 2 }, .{ .code = 0x1c, .args = 2 },
    .{ .code = 0x1d, .args = 2 }, .{ .code = 0x1e, .args = 1 },
};

/// Reference result; args[0] is the top of the stack (first operand).
fn refOp(code: u8, a: []const u256) u256 {
    const s = struct {
        fn i(x: u256) i256 {
            return @bitCast(x);
        }
    };
    return switch (code) {
        0x01 => a[0] +% a[1],
        0x02 => @truncate(@as(u512, a[0]) * a[1]),
        0x03 => a[0] -% a[1],
        0x04 => refDiv(a[0], a[1]),
        0x05 => refSdiv(a[0], a[1]),
        0x06 => refMod(a[0], a[1]),
        0x07 => refSmod(a[0], a[1]),
        0x08 => refAddmod(a[0], a[1], a[2]),
        0x09 => refMulmod(a[0], a[1], a[2]),
        0x0a => refExp(a[0], a[1]),
        0x0b => refSignextend(a[0], a[1]),
        0x10 => @intFromBool(a[0] < a[1]),
        0x11 => @intFromBool(a[0] > a[1]),
        0x12 => @intFromBool(s.i(a[0]) < s.i(a[1])),
        0x13 => @intFromBool(s.i(a[0]) > s.i(a[1])),
        0x14 => @intFromBool(a[0] == a[1]),
        0x15 => @intFromBool(a[0] == 0),
        0x16 => a[0] & a[1],
        0x17 => a[0] | a[1],
        0x18 => a[0] ^ a[1],
        0x19 => ~a[0],
        0x1a => refByte(a[0], a[1]),
        0x1b => refShl(a[0], a[1]),
        0x1c => refShr(a[0], a[1]),
        0x1d => refSar(a[0], a[1]),
        0x1e => refClz(a[0]),
        else => unreachable,
    };
}

fn u256Target(ctx: *Ctx, input: []const u8) !void {
    var g: Gen = .{ .data = input };
    // Direct bigint helpers, many triples per input.
    for (0..32) |_| {
        const a = g.u256v();
        const b = if (g.chance(1, 8)) a +% g.byte() -% 4 else g.u256v();
        const n = g.u256v();
        const bm = bigint;
        if (bm.div(a, b) != refDiv(a, b)) return fail(ctx, "div({d}, {d})", .{ a, b });
        if (bm.mod(a, b) != refMod(a, b)) return fail(ctx, "mod({d}, {d})", .{ a, b });
        if (bm.sdiv(a, b) != refSdiv(a, b)) return fail(ctx, "sdiv({d}, {d})", .{ a, b });
        if (bm.smod(a, b) != refSmod(a, b)) return fail(ctx, "smod({d}, {d})", .{ a, b });
        if (bm.addmod(a, b, n) != refAddmod(a, b, n)) return fail(ctx, "addmod({d}, {d}, {d})", .{ a, b, n });
        if (bm.mulmod(a, b, n) != refMulmod(a, b, n)) return fail(ctx, "mulmod({d}, {d}, {d})", .{ a, b, n });
    }
    try evmOps(ctx, &g);
}

/// Run a straight-line program of arithmetic opcodes in the interpreter and
/// compare every result (each is MSTOREd) against the reference.
fn evmOps(ctx: *Ctx, g: *Gen) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var code: std.ArrayList(u8) = .empty;
    var want: std.ArrayList(u8) = .empty;
    const nops = 1 + g.below(24);
    var args: [3]u256 = undefined;
    for (0..nops) |i| {
        const op = evm_ops[g.below(evm_ops.len)];
        for (args[0..op.args]) |*x| x.* = g.u256v();
        if (op.code == 0x0b or op.code == 0x1a or op.code == 0x1b or op.code == 0x1c or op.code == 0x1d) {
            if (g.chance(3, 4)) args[0] = g.below(300); // small shift / index most of the time
        }
        // Push in reverse so args[0] ends on top.
        var k: usize = op.args;
        while (k > 0) {
            k -= 1;
            try code.append(ar, 0x7f);
            var be: [32]u8 = undefined;
            std.mem.writeInt(u256, &be, args[k], .big);
            try code.appendSlice(ar, &be);
        }
        try code.append(ar, op.code);
        // PUSH2 offset, MSTORE
        const off: u16 = @intCast(i * 32);
        try code.appendSlice(ar, &.{ 0x61, @intCast(off >> 8), @truncate(off), 0x52 });
        var be: [32]u8 = undefined;
        std.mem.writeInt(u256, &be, refOp(op.code, args[0..op.args]), .big);
        try want.appendSlice(ar, &be);
    }
    // RETURN(0, nops*32)
    const len: u16 = @intCast(nops * 32);
    try code.appendSlice(ar, &.{ 0x61, @intCast(len >> 8), @truncate(len), 0x5f, 0xf3 });

    var st = zest.evm.State.init(ctx.gpa);
    defer st.deinit();
    const I = zest.evm.interpreter;
    var evm = I.Evm.init(ctx.gpa, &st, .{
        .fork = .osaka,
        .coinbase = @splat(0),
        .number = 1,
        .timestamp = 1,
        .gas_limit = 30_000_000,
        .prevrandao = @splat(0),
        .base_fee = 0,
        .blob_base_fee = 1,
        .chain_id = 1,
    }, .{ .origin = @splat(1), .gas_price = 0 });
    defer evm.deinit();
    const target: P.Address = @splat(0x42);
    const r = try evm.call(.{
        .kind = .delegatecall,
        .caller = @splat(1),
        .target = target,
        .code = code.items,
        .value = 0,
        .input = "",
        .gas = 10_000_000,
        .depth = 0,
        .is_static = false,
    });
    if (r.status != .success) return fail(ctx, "evm program failed: {t}", .{r.status});
    if (!std.mem.eql(u8, r.output, want.items)) {
        var i: usize = 0;
        while (i < want.items.len) : (i += 32) {
            if (!std.mem.eql(u8, r.output[i..][0..32], want.items[i..][0..32])) {
                return fail(ctx, "evm op #{d}: got {x} want {x}", .{ i / 32, r.output[i..][0..32], want.items[i..][0..32] });
            }
        }
        return fail(ctx, "evm output length", .{});
    }
}

// ---------------------------------------------------------------------------
// BN254: fast vs reference
// ---------------------------------------------------------------------------

const F = bn254.fast;

fn putU256(out: []u8, v: u256) void {
    std.mem.writeInt(u256, out[0..32], v, .big);
}

fn genScalar(g: *Gen) u256 {
    return switch (g.below(8)) {
        0 => g.below(4),
        1 => bn254.r -% g.below(3),
        2 => bn254.r + g.below(3),
        3 => @as(u256, std.math.maxInt(u256)) - g.below(3),
        4 => @as(u256, 1) << @intCast(g.byte()),
        else => g.u256v(),
    };
}

/// A 64-byte G1 encoding: valid multiples, infinity, off-curve, non-reduced coordinates.
fn genG1(g: *Gen, out: *[64]u8) void {
    switch (g.below(10)) {
        0 => @memset(out, 0),
        1, 2, 3, 4 => {
            const k = genScalar(g);
            const pt = F.g1Mul(k);
            if (k % bn254.r == 0) @memset(out, 0) else {
                putU256(out[0..32], pt.x.toInt());
                putU256(out[32..64], if (g.chance(1, 4)) bn254.p - pt.y.toInt() else pt.y.toInt());
            }
        },
        5 => { // valid point with a coordinate + p (non-reduced)
            const pt = F.g1Mul(1 + g.below(100));
            putU256(out[0..32], pt.x.toInt() + (if (g.chance(1, 2)) bn254.p else 0));
            putU256(out[32..64], pt.y.toInt() + (if (g.chance(1, 2)) bn254.p else 0));
        },
        6 => { // (0, y) / (x, 0)
            @memset(out, 0);
            if (g.chance(1, 2)) putU256(out[32..64], g.u256v() % bn254.p) else putU256(out[0..32], g.u256v() % bn254.p);
        },
        7 => { // coordinates near p
            putU256(out[0..32], bn254.p -% g.below(3) +% g.below(2));
            putU256(out[32..64], g.u256v());
        },
        else => g.fill(out),
    }
}

fn genFp2(g: *Gen) F.Fp2 {
    return F.Fp2.fromInts(g.u256v() % bn254.p, g.u256v() % bn254.p);
}

fn putFp2(out: *[64]u8, v: F.Fp2) void {
    putU256(out[0..32], v.c1.toInt()); // EIP-197: imaginary part first
    putU256(out[32..64], v.c0.toInt());
}

fn genG2(g: *Gen, out: *[128]u8) void {
    const gen = F.generators().g2;
    switch (g.below(9)) {
        0 => @memset(out, 0),
        1, 2, 3 => { // subgroup point
            const pt = F.g2MulAdd(gen, 1 + (genScalar(g) % (bn254.r - 1)), null) orelse gen;
            putFp2(out[0..64], pt.x);
            putFp2(out[64..128], pt.y);
        },
        4, 5 => { // on the twist, (almost surely) not in G2
            var tries: usize = 0;
            while (tries < 8) : (tries += 1) {
                if (F.twistPointAt(genFp2(g))) |pt| {
                    const mixed = if (g.chance(1, 2)) (F.g2MulAdd(gen, 1 + @as(u256, g.byte()), pt) orelse pt) else pt;
                    putFp2(out[0..64], mixed.x);
                    putFp2(out[64..128], mixed.y);
                    return;
                }
            }
            g.fill(out);
        },
        6 => { // valid point, one coordinate limb + p
            putFp2(out[0..64], gen.x);
            putFp2(out[64..128], gen.y);
            const which = g.below(4);
            const v = std.mem.readInt(u256, out[which * 32 ..][0..32], .big);
            putU256(out[which * 32 ..][0..32], v +% bn254.p);
        },
        7 => { // valid x, wrong y
            putFp2(out[0..64], gen.x);
            putFp2(out[64..128], genFp2(g));
        },
        else => g.fill(out),
    }
}

fn bn254Target(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    var in: std.ArrayList(u8) = .empty;
    const op = g.below(32);
    const which: u8 = if (op < 12) 6 else if (op < 31) 7 else 8;
    switch (which) {
        6 => {
            var a: [64]u8 = undefined;
            var b: [64]u8 = undefined;
            genG1(&g, &a);
            if (g.chance(1, 4)) b = a else genG1(&g, &b);
            try in.appendSlice(ar, &a);
            try in.appendSlice(ar, &b);
        },
        7 => {
            var a: [64]u8 = undefined;
            genG1(&g, &a);
            try in.appendSlice(ar, &a);
            var k: [32]u8 = undefined;
            putU256(&k, genScalar(&g));
            try in.appendSlice(ar, &k);
        },
        else => {
            const pairs = g.below(3);
            for (0..pairs) |_| {
                var a: [64]u8 = undefined;
                var q: [128]u8 = undefined;
                genG1(&g, &a);
                genG2(&g, &q);
                try in.appendSlice(ar, &a);
                try in.appendSlice(ar, &q);
            }
            // Pairing-check identity: e(P, Q)·e(-P, Q) = 1 when both pairs are valid.
            if (pairs == 1 and g.chance(1, 2)) {
                const p0 = in.items[0..192];
                const y = std.mem.readInt(u256, p0[32..64], .big);
                try in.appendSlice(ar, p0[0..32]);
                var ny: [32]u8 = undefined;
                putU256(&ny, if (y == 0) 0 else bn254.p -% y);
                try in.appendSlice(ar, &ny);
                try in.appendSlice(ar, p0[64..192]);
            }
        },
    }
    // Length games: truncation (zero-padded for add/mul) or extra bytes.
    switch (g.below(8)) {
        0 => in.shrinkRetainingCapacity(g.below(in.items.len + 1)),
        1 => try in.appendNTimes(ar, g.byte(), 1 + g.below(40)),
        else => {},
    }
    const gas: u64 = if (g.chance(1, 16)) g.int(u16) else 10_000_000;
    var out_f: std.ArrayList(u8) = .empty;
    var out_r: std.ArrayList(u8) = .empty;
    const fast = switch (which) {
        6 => try F.ecAdd(ar, in.items, gas, &out_f),
        7 => try F.ecMul(ar, in.items, gas, &out_f),
        else => try F.ecPairing(ar, in.items, gas, &out_f),
    };
    const R = bn254.reference;
    const slow = switch (which) {
        6 => try R.ecAdd(ar, in.items, gas, &out_r),
        7 => try R.ecMul(ar, in.items, gas, &out_r),
        else => try R.ecPairing(ar, in.items, gas, &out_r),
    };
    stat(if (fast == null) 0 else 1, if (fast == null) "failed" else "succeeded");
    if (fast != slow or !std.mem.eql(u8, out_f.items, out_r.items))
        return fail(ctx, "bn254 0x{x:0>2}: fast {?d} {x} vs reference {?d} {x}; input {x}", .{ which, fast, out_f.items, slow, out_r.items, in.items });
}

// ---------------------------------------------------------------------------
// Hashes and the cheap precompiles
// ---------------------------------------------------------------------------

fn runPre(ar: Allocator, fork: zest.evm.interpreter.Fork, id: u16, in: []const u8, gas: u64) !struct { r: ?u64, out: []const u8 } {
    var out: std.ArrayList(u8) = .empty;
    const r = try precompiles.run(ar, fork, id, in, gas, &out);
    return .{ .r = r, .out = out.items };
}

fn words(len: usize) u64 {
    return (len + 31) / 32;
}

fn hashTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    // Message lengths cluster around the Keccak rate (136), SHA/RIPEMD blocks (64) and BLAKE2b (128).
    const lens = [_]usize{ 0, 1, 31, 32, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 135, 136, 137, 271, 272, 273, 1000 };
    const len = if (g.chance(1, 3)) g.below(600) else lens[g.below(lens.len)];
    const msg = try ar.alloc(u8, len);
    g.fill(msg);
    if (g.chance(1, 4)) @memset(msg, g.byte());

    // Keccak-256.
    var want: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(msg, &want, .{});
    if (!std.mem.eql(u8, &want, &zest.keccak.hash(msg))) return fail(ctx, "keccak({d} bytes)", .{len});

    // RIPEMD-160 (module and precompile 0x03).
    const rip = ref.ripemd160(msg);
    if (!std.mem.eql(u8, &rip, &zest.ripemd160.hash(msg))) return fail(ctx, "ripemd160({d} bytes) {x}", .{ len, msg });
    const fork: zest.evm.interpreter.Fork = if (g.chance(1, 2)) .osaka else .prague;
    const gas: u64 = if (g.chance(1, 8)) g.below(4000) else 1_000_000;
    {
        const r = try runPre(ar, fork, 0x03, msg, gas);
        const cost = 600 + 120 * words(len);
        if (gas < cost) {
            if (r.r != null) return fail(ctx, "ripemd precompile ran without gas", .{});
        } else if (r.r != cost or r.out.len != 32 or !std.mem.allEqual(u8, r.out[0..12], 0) or !std.mem.eql(u8, r.out[12..], &rip))
            return fail(ctx, "ripemd precompile", .{});
    }
    // SHA-256 (0x02) and identity (0x04).
    {
        var h: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(msg, &h, .{});
        const r = try runPre(ar, fork, 0x02, msg, gas);
        const cost = 60 + 12 * words(len);
        if (gas < cost) {
            if (r.r != null) return fail(ctx, "sha256 ran without gas", .{});
        } else if (r.r != cost or !std.mem.eql(u8, r.out, &h)) return fail(ctx, "sha256 precompile", .{});
        const id = try runPre(ar, fork, 0x04, msg, gas);
        const icost = 15 + 3 * words(len);
        if (gas < icost) {
            if (id.r != null) return fail(ctx, "identity ran without gas", .{});
        } else if (id.r != icost or !std.mem.eql(u8, id.out, msg)) return fail(ctx, "identity precompile", .{});
    }
    try blake2fCheck(ctx, ar, &g, msg);
    try ecrecoverPre(ctx, ar, &g, fork);
}

/// BLAKE2b-512 of `msg` computed by chaining the 0x09 precompile must equal std's BLAKE2b.
fn blake2fCheck(ctx: *Ctx, ar: Allocator, g: *Gen, msg: []const u8) !void {
    const iv = [8]u64{ 0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179 };
    var h = iv;
    h[0] ^= 0x01010040; // digest length 64, no key, fanout/depth 1
    var off: usize = 0;
    var in: [213]u8 = undefined;
    while (true) {
        const last = msg.len - off <= 128;
        var block: [128]u8 = @splat(0);
        const n = @min(128, msg.len - off);
        @memcpy(block[0..n], msg[off..][0..n]);
        off += n;
        std.mem.writeInt(u32, in[0..4], 12, .big);
        for (h, 0..) |w, i| std.mem.writeInt(u64, in[4 + i * 8 ..][0..8], w, .little);
        @memcpy(in[68..196], &block);
        std.mem.writeInt(u64, in[196..204], off, .little);
        std.mem.writeInt(u64, in[204..212], 0, .little);
        in[212] = @intFromBool(last);
        const r = try runPre(ar, .prague, 0x09, &in, 1_000_000);
        if (r.r != 12 or r.out.len != 64) return fail(ctx, "blake2f failed on a valid input", .{});
        for (&h, 0..) |*w, i| w.* = std.mem.readInt(u64, r.out[i * 8 ..][0..8], .little);
        if (last) break;
    }
    var got: [64]u8 = undefined;
    for (h, 0..) |w, i| std.mem.writeInt(u64, got[i * 8 ..][0..8], w, .little);
    var want: [64]u8 = undefined;
    std.crypto.hash.blake2.Blake2b512.hash(msg, &want, .{});
    if (!std.mem.eql(u8, &got, &want)) return fail(ctx, "blake2f-chained BLAKE2b-512 of {d} bytes differs from std", .{msg.len});

    // Malformed inputs: wrong length / final flag > 1 / too little gas fail; any rounds count is charged 1:1.
    var bad: std.ArrayList(u8) = .empty;
    try bad.appendSlice(ar, &in);
    const rounds: u32 = @intCast(g.below(64));
    std.mem.writeInt(u32, bad.items[0..4], rounds, .big);
    var expect_ok = true;
    switch (g.below(4)) {
        0 => {
            bad.items[212] = 2 + g.byte() % 254;
            expect_ok = false;
        },
        1 => {
            if (g.chance(1, 2)) _ = bad.pop() else try bad.append(ar, 0);
            expect_ok = false;
        },
        else => {},
    }
    const gas: u64 = if (g.chance(1, 4)) g.below(64) else 1000;
    if (gas < rounds) expect_ok = false;
    const r = try runPre(ar, .prague, 0x09, bad.items, gas);
    if ((r.r != null) != expect_ok or (expect_ok and r.r.? != rounds)) return fail(ctx, "blake2f malformed-input verdict: got {?d}, expected ok={}", .{ r.r, expect_ok });
}

fn ecrecoverPre(ctx: *Ctx, ar: Allocator, g: *Gen, fork: zest.evm.interpreter.Fork) !void {
    var in: [160]u8 = undefined;
    g.fill(in[0..32]);
    @memset(in[32..64], 0);
    switch (g.below(6)) {
        0 => in[63] = 27,
        1 => in[63] = 28,
        2 => { // 27/28 with a high byte set: must be rejected
            in[63] = 27 + g.byte() % 2;
            in[32 + g.below(31)] = 1;
        },
        3 => in[63] = g.byte(),
        else => in[63] = 27 + g.byte() % 2,
    }
    putU256(in[64..96], if (g.chance(1, 8)) secp.n -% g.below(2) else g.u256v());
    putU256(in[96..128], if (g.chance(1, 8)) secp.n -% g.below(2) else g.u256v());
    g.fill(in[128..160]);
    const len = if (g.chance(1, 4)) g.below(161) else 128;
    const gas: u64 = if (g.chance(1, 8)) g.below(6000) else 100_000;
    const r = try runPre(ar, fork, 0x01, in[0..len], gas);
    if (gas < 3000) {
        if (r.r != null) return fail(ctx, "ecrecover ran without gas", .{});
        return;
    }
    if (r.r != 3000) return fail(ctx, "ecrecover gas", .{});
    var buf: [128]u8 = @splat(0);
    @memcpy(buf[0..@min(len, 128)], in[0..@min(len, 128)]);
    const v = std.mem.readInt(u256, buf[32..64], .big);
    var want: ?P.Address = null;
    if (v == 27 or v == 28) want = secp.recoverAddressZig(buf[0..32].*, @intCast(v - 27), std.mem.readInt(u256, buf[64..96], .big), std.mem.readInt(u256, buf[96..128], .big));
    if (want) |w| {
        if (r.out.len != 32 or !std.mem.allEqual(u8, r.out[0..12], 0) or !std.mem.eql(u8, r.out[12..], &w)) return fail(ctx, "ecrecover precompile output", .{});
    } else if (r.out.len != 0) return fail(ctx, "ecrecover returned an address for an invalid signature", .{});
}

// ---------------------------------------------------------------------------
// secp256k1: libsecp256k1 vs pure Zig
// ---------------------------------------------------------------------------

fn secpTarget(ctx: *Ctx, input: []const u8) !void {
    var g: Gen = .{ .data = input };
    for (0..4) |_| {
        var msg: [32]u8 = undefined;
        g.fill(&msg);
        if (g.chance(1, 16)) @memset(&msg, if (g.chance(1, 2)) 0 else 0xff);
        const pick = struct {
            fn v(gg: *Gen) u256 {
                return switch (gg.below(10)) {
                    0 => gg.below(4),
                    1 => secp.n -% gg.below(3),
                    2 => secp.half_n +% gg.below(3) -% 1,
                    3 => secp.n +% gg.below(3),
                    4 => @as(u256, std.math.maxInt(u256)) - gg.below(3),
                    else => gg.u256v(),
                };
            }
        };
        const r = pick.v(&g);
        const s = pick.v(&g);
        const recid: u1 = @truncate(g.byte());
        const a = secp.recoverAddress(msg, recid, r, s);
        const b = secp.recoverAddressZig(msg, recid, r, s);
        if ((a == null) != (b == null) or (a != null and !std.mem.eql(u8, &a.?, &b.?)))
            return fail(ctx, "secp recover msg={x} recid={d} r={x} s={x}: lib {?x} zig {?x}", .{ &msg, recid, r, s, a, b });
    }
}

// ---------------------------------------------------------------------------
// MODEXP
// ---------------------------------------------------------------------------

fn modexpTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    const small = [_]usize{ 0, 1, 2, 8, 31, 32, 33, 63, 64, 65, 100, 128 };
    const blen: usize = if (g.chance(1, 2)) small[g.below(small.len)] else g.below(130);
    const mlen: usize = if (g.chance(1, 2)) small[g.below(small.len)] else g.below(130);
    // Work for the reference ~ ebits · (mbits)² : keep it bounded.
    const big_mod = @max(blen, mlen) > 40;
    const elen: usize = if (big_mod) g.below(5) else (if (g.chance(1, 3)) small[g.below(6)] else g.below(40));
    const base = try ar.alloc(u8, blen);
    const exp = try ar.alloc(u8, elen);
    const mod = try ar.alloc(u8, mlen);
    for ([_][]u8{ base, exp, mod }) |buf| {
        switch (g.below(5)) {
            0 => @memset(buf, 0),
            1 => @memset(buf, 0xff),
            2 => {
                @memset(buf, 0);
                if (buf.len > 0) buf[buf.len - 1] = g.byte();
            },
            else => g.fill(buf),
        }
    }
    if (mlen > 0 and g.chance(1, 4)) mod[mlen - 1] |= 1; // odd modulus
    var in: std.ArrayList(u8) = .empty;
    // Header lengths: usually the real ones, sometimes huge (gas-only / cap checks).
    var hdr: [3]u256 = .{ blen, elen, mlen };
    if (g.chance(1, 6)) {
        const which = g.below(3);
        hdr[which] = switch (g.below(5)) {
            0 => 1024,
            1 => 1025,
            2 => std.math.maxInt(u32),
            3 => @as(u256, std.math.maxInt(u32)) + 1,
            else => g.u256v(),
        };
    }
    for (hdr) |h| {
        var b: [32]u8 = undefined;
        putU256(&b, h);
        try in.appendSlice(ar, &b);
    }
    try in.appendSlice(ar, base);
    try in.appendSlice(ar, exp);
    try in.appendSlice(ar, mod);
    if (g.chance(1, 6)) in.shrinkRetainingCapacity(g.below(in.items.len + 1)); // truncated: zero-padded
    if (g.chance(1, 8)) try in.appendNTimes(ar, g.byte(), g.below(20));

    // Exponent head as the spec reads it: first min(elen, 32) bytes of the zero-padded exponent.
    const padded_in = try ar.alloc(u8, 96 + 3 * 1100);
    @memset(padded_in, 0);
    @memcpy(padded_in[0..@min(in.items.len, padded_in.len)], in.items[0..@min(in.items.len, padded_in.len)]);
    // The lengths as the precompile sees them (a truncated header reads as zero-padded).
    for (&hdr, 0..) |*h, k| h.* = std.mem.readInt(u256, padded_in[k * 32 ..][0..32], .big);
    const eh_len: usize = @intCast(@min(hdr[1], 32));
    var exp_head: u256 = 0;
    if (hdr[0] <= 2048) {
        const off: usize = 96 + @as(usize, @intCast(hdr[0]));
        for (padded_in[off..][0..eh_len]) |c| exp_head = (exp_head << 8) | c;
    } else exp_head = 0; // base beyond any real input: exponent bytes are padding (the call fails on gas anyway)

    for ([_]zest.evm.interpreter.Fork{ .prague, .osaka }) |fork| {
        const osaka = fork == .osaka;
        const gas: u64 = switch (g.below(4)) {
            0 => g.below(2000),
            1 => 1 << 30,
            else => 50_000_000,
        };
        const want_gas = ref.modexpGas(osaka, hdr[0], hdr[1], hdr[2], exp_head);
        const r = try runPre(ar, fork, 0x05, in.items, gas);
        const ok = want_gas != null and want_gas.? <= gas;
        if (!ok) {
            if (r.r != null) return fail(ctx, "modexp {t} hdr {any}: ran with gas {d}, want gas {?d}", .{ fork, hdr, gas, want_gas });
            continue;
        }
        if (r.r == null or r.r.? != want_gas.?) return fail(ctx, "modexp {t} hdr {any} head {x}: gas {?d} want {d}", .{ fork, hdr, exp_head, r.r, want_gas.? });
        if (hdr[2] == 0) {
            if (r.out.len != 0) return fail(ctx, "modexp: output for mlen 0", .{});
            continue;
        }
        if (hdr[0] > 1100 or hdr[1] > 1100 or hdr[2] > 1100) continue; // gas-only case
        // Result: computed from the zero-padded input as the spec slices it.
        const bl: usize = @intCast(hdr[0]);
        const el: usize = @intCast(hdr[1]);
        const ml: usize = @intCast(hdr[2]);

        if (ml == 0) {
            if (r.out.len != 0) return fail(ctx, "modexp: output for mlen 0", .{});
            continue;
        }
        if (el > 64 and ml > 40) continue; // too slow for the reference
        stat(0, "results compared");
        const want = try ref.modexp(ar, padded_in[96..][0..bl], padded_in[96 + bl ..][0..el], padded_in[96 + bl + el ..][0..ml]);
        if (!std.mem.eql(u8, r.out, want)) return fail(ctx, "modexp {t} result: got {x} want {x}; input {x}", .{ fork, r.out, want, in.items });
    }
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

const AccessEntry = struct { addr: [20]u8, keys: []const [32]u8 };
const Auth = struct { chain_id: u256, addr: [20]u8, nonce: u64, y: u8, r: u256, s: u256 };

const GenTx = struct {
    /// 0 = legacy (v = 27/28 or EIP-155), 1..4 typed.
    t: u8,
    chain_id: u256 = 1,
    nonce: u64,
    gas_price: u256 = 0,
    tip: u256 = 0,
    fee_cap: u256 = 0,
    gas: u64,
    to: ?[20]u8,
    value: u256,
    data: []const u8,
    access: []const AccessEntry = &.{},
    blob_fee: u256 = 0,
    blobs: []const [32]u8 = &.{},
    auths: []const Auth = &.{},
    /// y parity for typed, v for legacy.
    v: u256,
    r: u256,
    s: u256,
};

const Lb = struct {
    p: std.ArrayList(u8) = .empty,
    ar: Allocator,
    fn uint(l: *Lb, v: u256) !void {
        try ref.encUint(&l.p, l.ar, v);
    }
    fn bytes(l: *Lb, b: []const u8) !void {
        try ref.encBytes(&l.p, l.ar, b);
    }
    fn raw(l: *Lb, b: []const u8) !void {
        try l.p.appendSlice(l.ar, b);
    }
    fn done(l: *Lb) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        try ref.encList(&out, l.ar, l.p.items);
        return out.items;
    }
};

fn encAccess(ar: Allocator, acc: []const AccessEntry) ![]u8 {
    var l: Lb = .{ .ar = ar };
    for (acc) |e| {
        var el: Lb = .{ .ar = ar };
        try el.bytes(&e.addr);
        var kl: Lb = .{ .ar = ar };
        for (e.keys) |k| try kl.bytes(&k);
        try el.raw(try kl.done());
        try l.raw(try el.done());
    }
    return l.done();
}

/// Fields before the signature (the signing payload, unwrapped) for typed txs.
fn typedFields(ar: Allocator, tx: *const GenTx) !Lb {
    var l: Lb = .{ .ar = ar };
    try l.uint(tx.chain_id);
    try l.uint(tx.nonce);
    if (tx.t == 1) try l.uint(tx.gas_price) else {
        try l.uint(tx.tip);
        try l.uint(tx.fee_cap);
    }
    try l.uint(tx.gas);
    try l.bytes(if (tx.to) |*t| t else "");
    try l.uint(tx.value);
    try l.bytes(tx.data);
    try l.raw(try encAccess(ar, tx.access));
    if (tx.t == 3) {
        try l.uint(tx.blob_fee);
        var bl: Lb = .{ .ar = ar };
        for (tx.blobs) |*b| try bl.bytes(b);
        try l.raw(try bl.done());
    }
    if (tx.t == 4) {
        var al: Lb = .{ .ar = ar };
        for (tx.auths) |a| {
            var e: Lb = .{ .ar = ar };
            try e.uint(a.chain_id);
            try e.bytes(&a.addr);
            try e.uint(a.nonce);
            try e.uint(a.y);
            try e.uint(a.r);
            try e.uint(a.s);
            try al.raw(try e.done());
        }
        try l.raw(try al.done());
    }
    return l;
}

fn legacyFields(ar: Allocator, tx: *const GenTx) !Lb {
    var l: Lb = .{ .ar = ar };
    try l.uint(tx.nonce);
    try l.uint(tx.gas_price);
    try l.uint(tx.gas);
    try l.bytes(if (tx.to) |*t| t else "");
    try l.uint(tx.value);
    try l.bytes(tx.data);
    return l;
}

const Encoded = struct { bytes: []const u8, sighash: [32]u8 };

/// Canonical encoding (envelope for typed txs, the RLP list for legacy) and signing hash.
fn encodeTx(ar: Allocator, tx: *const GenTx) !Encoded {
    if (tx.t == 0) {
        var f = try legacyFields(ar, tx);
        var sig = f;
        sig.p = try f.p.clone(ar);
        if (tx.v >= 35) {
            try sig.uint((tx.v - 35) / 2);
            try sig.raw(&.{ 0x80, 0x80 });
        }
        const sh = P.keccak(try sig.done());
        try f.uint(tx.v);
        try f.uint(tx.r);
        try f.uint(tx.s);
        return .{ .bytes = try f.done(), .sighash = sh };
    }
    var f = try typedFields(ar, tx);
    var pre: std.ArrayList(u8) = .empty;
    try pre.append(ar, tx.t);
    try pre.appendSlice(ar, try f.done());
    const sh = P.keccak(pre.items);
    try f.uint(tx.v);
    try f.uint(tx.r);
    try f.uint(tx.s);
    var env: std.ArrayList(u8) = .empty;
    try env.append(ar, tx.t);
    try env.appendSlice(ar, try f.done());
    return .{ .bytes = env.items, .sighash = sh };
}

fn genTx(g: *Gen, ar: Allocator) !GenTx {
    const t: u8 = @intCast(g.below(5));
    var tx: GenTx = .{
        .t = t,
        .nonce = if (g.chance(1, 4)) @as(u64, std.math.maxInt(u64)) - g.below(2) else g.int(u64) >> @intCast(g.below(64)),
        .gas = g.int(u64) >> @intCast(g.below(64)),
        .to = null,
        .value = g.u256v(),
        .data = "",
        .v = 0,
        .r = 0,
        .s = 0,
    };
    if (t == 0 or t == 1) tx.gas_price = g.u256v() else {
        tx.tip = g.u256v();
        tx.fee_cap = g.u256v();
    }
    if (g.chance(7, 8) or t >= 3) {
        var a: [20]u8 = undefined;
        g.fill(&a);
        tx.to = a;
    }
    if (t >= 3 and g.chance(1, 16)) tx.to = null;
    const data = try ar.alloc(u8, if (g.chance(1, 2)) g.below(8) else g.below(300));
    g.fill(data);
    tx.data = data;
    if (t >= 1) {
        const acc = try ar.alloc(AccessEntry, g.below(4));
        for (acc) |*e| {
            g.fill(&e.addr);
            const ks = try ar.alloc([32]u8, g.below(4));
            for (ks) |*k| g.fill(k);
            e.keys = ks;
        }
        tx.access = acc;
        tx.chain_id = if (g.chance(1, 16)) g.u256v() else 1;
    }
    if (t == 3) {
        tx.blob_fee = g.u256v();
        const bs = try ar.alloc([32]u8, g.below(4));
        for (bs) |*b| {
            g.fill(b);
            b[0] = 1;
        }
        tx.blobs = bs;
    }
    if (t == 4) {
        const as = try ar.alloc(Auth, g.below(3));
        for (as) |*a| {
            a.* = .{ .chain_id = if (g.chance(1, 2)) 1 else g.u256v(), .addr = undefined, .nonce = g.int(u64), .y = if (g.chance(3, 4)) g.byte() & 1 else g.byte(), .r = g.u256v(), .s = g.u256v() };
            g.fill(&a.addr);
        }
        tx.auths = as;
    }
    // Signature: random r (a valid x half the time), s mostly low.
    tx.r = if (g.chance(1, 16)) secp.n -% g.below(2) else g.u256v();
    tx.s = switch (g.below(8)) {
        0 => secp.half_n + g.below(2),
        1 => g.below(2),
        else => g.u256v() % secp.half_n,
    };
    if (t == 0) {
        tx.v = switch (g.below(6)) {
            0 => 27,
            1 => 28,
            2 => 35 + 2 + g.below(2), // chain id 1
            3 => 35 + 2 * (g.u256v() >> 2) + g.below(2),
            4 => g.below(40),
            else => 37 + g.below(2),
        };
    } else tx.v = if (g.chance(7, 8)) g.below(2) else g.u256v();
    return tx;
}

/// Oracle verdict for a generated tx (decoded with chain id 1): the sender, or null if invalid.
fn expectSender(tx: *const GenTx, sighash: [32]u8) ?P.Address {
    if (tx.t == 0) {
        var y: u256 = undefined;
        if (tx.v == 27 or tx.v == 28) y = tx.v - 27 else {
            if (tx.v < 35) return null;
            if ((tx.v - 35) / 2 != 1) return null;
            y = (tx.v - 35) % 2;
        }
        if (tx.s > secp.half_n) return null;
        return secp.recoverAddressZig(sighash, @intCast(y), tx.r, tx.s);
    }
    if (tx.chain_id != 1) return null;
    if (tx.t >= 3 and tx.to == null) return null;
    if (tx.v > 1 or tx.s > secp.half_n) return null;
    return secp.recoverAddressZig(sighash, @intCast(tx.v), tx.r, tx.s);
}

/// Block-body item for an encoding: the list itself (legacy) or a byte string wrapping the envelope.
fn bodyItem(ar: Allocator, enc: []const u8, legacy: bool) ![]const u8 {
    if (legacy) return enc;
    var out: std.ArrayList(u8) = .empty;
    try ref.encBytes(&out, ar, enc);
    return out.items;
}

fn sameDecoded(d: *const txmod.Decoded, tx: *const GenTx) bool {
    const z = &d.tx;
    if (d.tx_type != tx.t) return false;
    if (z.nonce != tx.nonce or z.gas_limit != tx.gas or z.value != tx.value) return false;
    if (!std.mem.eql(u8, z.data, tx.data)) return false;
    if ((z.to == null) != (tx.to == null)) return false;
    if (z.to != null and !std.mem.eql(u8, &z.to.?, &tx.to.?)) return false;
    if (tx.t <= 1) {
        if (z.gas_price == null or z.gas_price.? != tx.gas_price) return false;
    } else if (z.max_fee != tx.fee_cap or z.max_priority_fee != tx.tip) return false;
    if (z.access_list.len != tx.access.len) return false;
    for (z.access_list, tx.access) |a, b| {
        if (!std.mem.eql(u8, &a.address, &b.addr) or a.keys.len != b.keys.len) return false;
        for (a.keys, b.keys) |x, y| if (x != std.mem.readInt(u256, &y, .big)) return false;
    }
    if (tx.t == 3) {
        if (z.blob_hashes == null or z.blob_hashes.?.len != tx.blobs.len or z.max_fee_per_blob_gas != tx.blob_fee) return false;
        for (z.blob_hashes.?, tx.blobs) |x, y| if (!std.mem.eql(u8, &x, &y)) return false;
    } else if (z.blob_hashes != null) return false;
    if (tx.t == 4) {
        const as = z.authorizations orelse return false;
        if (as.len != tx.auths.len) return false;
        for (as, tx.auths) |x, y| {
            if (x.chain_id != y.chain_id or !std.mem.eql(u8, &x.address, &y.addr) or x.nonce != y.nonce or x.y_parity != y.y or x.r != y.r or x.s != y.s) return false;
        }
    } else if (z.authorizations != null) return false;
    return true;
}

/// Rebuild a GenTx from zest's decoded view plus the signature fields read
/// from `enc` by the reference decoder.
fn fromDecoded(ar: Allocator, d: *const txmod.Decoded, enc: []const u8) !?GenTx {
    const z = &d.tx;
    const body = if (d.tx_type == 0) enc else enc[1..];
    const n = ref.decode(ar, body) catch return null;
    if (n != .list or n.list.len < 3) return null;
    const L = n.list.len;
    var tx: GenTx = .{
        .t = d.tx_type,
        .nonce = z.nonce,
        .gas = z.gas_limit,
        .to = z.to,
        .value = z.value,
        .data = z.data,
        .v = ref.uint(n.list[L - 3], 32) orelse return null,
        .r = ref.uint(n.list[L - 2], 32) orelse return null,
        .s = ref.uint(n.list[L - 1], 32) orelse return null,
    };
    if (d.tx_type <= 1) tx.gas_price = z.gas_price orelse return null else {
        tx.tip = z.max_priority_fee;
        tx.fee_cap = z.max_fee;
    }
    const acc = try ar.alloc(AccessEntry, z.access_list.len);
    for (acc, z.access_list) |*a, e| {
        const ks = try ar.alloc([32]u8, e.keys.len);
        for (ks, e.keys) |*k, v| std.mem.writeInt(u256, k, v, .big);
        a.* = .{ .addr = e.address, .keys = ks };
    }
    tx.access = acc;
    if (z.blob_hashes) |b| tx.blobs = b;
    tx.blob_fee = z.max_fee_per_blob_gas;
    if (z.authorizations) |as| {
        const out = try ar.alloc(Auth, as.len);
        for (out, as) |*o, a| o.* = .{ .chain_id = a.chain_id, .addr = a.address, .nonce = @intCast(a.nonce), .y = @intCast(a.y_parity), .r = a.r, .s = a.s };
        tx.auths = out;
    }
    return tx;
}

/// zest's verdict on `enc`; if it accepts, the tx must re-encode to exactly `enc`
/// and its sender must be what the oracle recovers.
fn checkAccepted(ctx: *Ctx, ar: Allocator, enc: []const u8, legacy: bool) !void {
    const item_bytes = try bodyItem(ar, enc, legacy);
    const item = rlp.decode(item_bytes) catch return;
    const d = txmod.decode(ar, item, 1) catch {
        stat(2, "mutant rejected");
        return;
    };
    stat(3, "mutant accepted");
    if (!std.mem.eql(u8, d.encoding, enc)) return fail(ctx, "Decoded.encoding is not the input", .{});
    if (!std.mem.eql(u8, &d.hash, &P.keccak(enc))) return fail(ctx, "tx hash", .{});
    const tx = (try fromDecoded(ar, &d, enc)) orelse return fail(ctx, "zest accepted a tx the reference RLP decoder rejects: {x}", .{enc});
    const re = try encodeTx(ar, &tx);
    if (!std.mem.eql(u8, re.bytes, enc)) return fail(ctx, "accepted tx does not re-encode identically:\n in  {x}\n out {x}", .{ enc, re.bytes });
    const want = expectSender(&tx, re.sighash) orelse return fail(ctx, "zest accepted a tx the oracle rejects: {x}", .{enc});
    if (!std.mem.eql(u8, &want, &d.tx.sender)) return fail(ctx, "sender differs from the oracle", .{});
}

fn txTarget(ctx: *Ctx, input: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(ctx.gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var g: Gen = .{ .data = input };
    const tx = try genTx(&g, ar);
    const enc = try encodeTx(ar, &tx);
    const legacy = tx.t == 0;
    // 1. The generated tx: zest's verdict and fields match the oracle.
    {
        const item = try rlp.decode(try bodyItem(ar, enc.bytes, legacy));
        const want = expectSender(&tx, enc.sighash);
        if (txmod.decode(ar, item, 1)) |d| {
            stat(0, "generated accepted");
            const w = want orelse return fail(ctx, "accepted an invalid generated tx (type {d}): {x}", .{ tx.t, enc.bytes });
            if (!std.mem.eql(u8, &w, &d.tx.sender)) return fail(ctx, "sender mismatch on a generated tx", .{});
            if (!sameDecoded(&d, &tx)) return fail(ctx, "decoded fields differ from the generated tx (type {d})", .{tx.t});
        } else |e| {
            stat(1, "generated rejected");
            if (want != null) return fail(ctx, "rejected a valid generated tx (type {d}) with {t}: {x}", .{ tx.t, e, enc.bytes });
        }
    }
    try checkAccepted(ctx, ar, enc.bytes, legacy);
    // 2. Mutations: never crash; anything accepted is canonical and re-encodes identically.
    for (0..6) |_| {
        const m = if (g.chance(1, 2)) try mutate(&g, ar, enc.bytes) else try fieldMutate(&g, ar, enc.bytes, legacy);
        try checkAccepted(ctx, ar, m, legacy);
        // Also present the mutation as the other kind of body item.
        if (g.chance(1, 4)) {
            const item = rlp.decode(m) catch continue;
            _ = txmod.decode(ar, item, 1) catch {};
        }
    }
}

/// Rewrite one field of the tx's RLP list: non-canonical ints, wrong lengths, nesting changes.
fn fieldMutate(g: *Gen, ar: Allocator, enc: []const u8, legacy: bool) ![]u8 {
    const body = if (legacy) enc else enc[1..];
    const n = ref.decode(ar, body) catch return mutate(g, ar, enc);
    if (n != .list or n.list.len == 0) return mutate(g, ar, enc);
    var items: std.ArrayList(ref.Node) = .empty;
    try items.appendSlice(ar, n.list);
    var target_list = &items;
    // Sometimes descend into a nested list (access list, auth list, blob hashes).
    var nested: std.ArrayList(ref.Node) = .empty;
    var nested_idx: ?usize = null;
    if (g.chance(1, 3)) {
        for (items.items, 0..) |it, i| if (it == .list and it.list.len > 0 and g.chance(1, 2)) {
            try nested.appendSlice(ar, it.list);
            nested_idx = i;
            target_list = &nested;
            break;
        };
    }
    const L = target_list.items.len;
    if (L == 0) return mutate(g, ar, enc);
    const i = g.below(L);
    switch (g.below(7)) {
        0 => { // leading zero on a string
            const old = switch (target_list.items[i]) {
                .bytes => |b| b,
                .list => return mutate(g, ar, enc),
            };
            const nb = try ar.alloc(u8, old.len + 1);
            nb[0] = 0;
            @memcpy(nb[1..], old);
            target_list.items[i] = .{ .bytes = nb };
        },
        1 => _ = target_list.orderedRemove(i),
        2 => try target_list.insert(ar, i, target_list.items[i]),
        3 => target_list.items[i] = .{ .list = &.{} },
        4 => target_list.items[i] = .{ .bytes = "" },
        5 => { // grow / shrink a string by a byte (addresses, hashes)
            const old = switch (target_list.items[i]) {
                .bytes => |b| b,
                .list => |l| {
                    target_list.items[i] = .{ .list = l[0 .. l.len - @min(l.len, 1)] };
                    return reassemble(ar, enc, legacy, items.items, nested.items, nested_idx);
                },
            };
            target_list.items[i] = .{ .bytes = if (g.chance(1, 2) or old.len == 0) try std.mem.concat(ar, u8, &.{ old, &.{g.byte()} }) else old[0 .. old.len - 1] };
        },
        else => { // a 33-byte integer / huge value
            const nb = try ar.alloc(u8, 33);
            g.fill(nb);
            nb[0] |= 1;
            target_list.items[i] = .{ .bytes = nb };
        },
    }
    return reassemble(ar, enc, legacy, items.items, nested.items, nested_idx);
}

fn reassemble(ar: Allocator, enc: []const u8, legacy: bool, items: []ref.Node, nested: []const ref.Node, nested_idx: ?usize) ![]u8 {
    if (nested_idx) |ni| items[ni] = .{ .list = nested };
    var out: std.ArrayList(u8) = .empty;
    if (!legacy) try out.append(ar, enc[0]);
    try ref.encode(&out, ar, .{ .list = items });
    return out.items;
}
