//! Independent reference implementations used as fuzzing oracles. Written from
//! the specs (Yellow Paper appendix B, RIPEMD-160 paper, EIP-198/2565/7883),
//! deliberately sharing no code with `src/`.

const std = @import("std");
const Allocator = std.mem.Allocator;

// ---------------------------------------------------------------------------
// RLP (Yellow Paper appendix B), strict canonical form
// ---------------------------------------------------------------------------

pub const Node = union(enum) {
    bytes: []const u8,
    list: []const Node,
};

pub const DecodeError = error{ Invalid, OutOfMemory };

const One = struct { node: Node, rest: []const u8 };

/// Big-endian length field of `n` bytes: no leading zero, fits in u64, and
/// at least 56 (else the short form had to be used).
fn longLen(b: []const u8) DecodeError!u64 {
    if (b.len == 0 or b.len > 8) return error.Invalid;
    if (b[0] == 0) return error.Invalid;
    var v: u64 = 0;
    for (b) |c| v = v * 256 + c;
    if (v < 56) return error.Invalid;
    return v;
}

fn decodeOne(ar: Allocator, buf: []const u8, depth: usize) DecodeError!One {
    if (buf.len == 0) return error.Invalid;
    if (depth > 4096) return error.Invalid;
    const b = buf[0];
    var payload_start: usize = 1;
    var len: u64 = 0;
    var is_list = false;
    if (b <= 0x7f) {
        return .{ .node = .{ .bytes = buf[0..1] }, .rest = buf[1..] };
    } else if (b <= 0xb7) {
        len = b - 0x80;
    } else if (b <= 0xbf) {
        const ll: usize = b - 0xb7;
        if (buf.len < 1 + ll) return error.Invalid;
        len = try longLen(buf[1 .. 1 + ll]);
        payload_start = 1 + ll;
    } else if (b <= 0xf7) {
        len = b - 0xc0;
        is_list = true;
    } else {
        const ll: usize = b - 0xf7;
        if (buf.len < 1 + ll) return error.Invalid;
        len = try longLen(buf[1 .. 1 + ll]);
        payload_start = 1 + ll;
        is_list = true;
    }
    if (len > buf.len - payload_start) return error.Invalid;
    const end = payload_start + @as(usize, @intCast(len));
    const payload = buf[payload_start..end];
    if (!is_list) {
        // A single byte below 0x80 has exactly one encoding: itself.
        if (payload.len == 1 and payload[0] < 0x80) return error.Invalid;
        return .{ .node = .{ .bytes = payload }, .rest = buf[end..] };
    }
    var kids: std.ArrayList(Node) = .empty;
    var rest = payload;
    while (rest.len > 0) {
        const c = try decodeOne(ar, rest, depth + 1);
        try kids.append(ar, c.node);
        rest = c.rest;
    }
    return .{ .node = .{ .list = try kids.toOwnedSlice(ar) }, .rest = buf[end..] };
}

/// Decode exactly one item spanning `buf`, validating every nested item.
pub fn decode(ar: Allocator, buf: []const u8) DecodeError!Node {
    const r = try decodeOne(ar, buf, 0);
    if (r.rest.len != 0) return error.Invalid;
    return r.node;
}

/// Decode the first item of `buf` (fully validated); the remainder is returned untouched.
pub fn decodePrefix(ar: Allocator, buf: []const u8) DecodeError!struct { node: Node, rest: []const u8 } {
    const r = try decodeOne(ar, buf, 0);
    return .{ .node = r.node, .rest = r.rest };
}

/// Like `decodePrefix`, but a list stops at its first malformed element (kept out of the tree):
/// the parts a lazy decoder that ignores extra elements never looks at need not be well formed
/// (go-ethereum keeps such tails as raw values, checking only their framing).
pub fn decodePrefixLoose(ar: Allocator, buf: []const u8) DecodeError!struct { node: Node, rest: []const u8 } {
    const r = try decodeLooseOne(ar, buf, 0);
    return .{ .node = r.node, .rest = r.rest };
}

fn decodeLooseOne(ar: Allocator, buf: []const u8, depth: usize) DecodeError!One {
    if (buf.len == 0 or buf[0] < 0xc0) return decodeOne(ar, buf, depth);
    if (depth > 4096) return error.Invalid;
    // List framing exactly as in decodeOne.
    var payload_start: usize = 1;
    var len: u64 = 0;
    if (buf[0] <= 0xf7) len = buf[0] - 0xc0 else {
        const ll: usize = buf[0] - 0xf7;
        if (buf.len < 1 + ll) return error.Invalid;
        len = try longLen(buf[1 .. 1 + ll]);
        payload_start = 1 + ll;
    }
    if (len > buf.len - payload_start) return error.Invalid;
    const end = payload_start + @as(usize, @intCast(len));
    var kids: std.ArrayList(Node) = .empty;
    var rest = buf[payload_start..end];
    while (rest.len > 0) {
        const c = decodeLooseOne(ar, rest, depth + 1) catch break;
        try kids.append(ar, c.node);
        rest = c.rest;
    }
    return .{ .node = .{ .list = try kids.toOwnedSlice(ar) }, .rest = buf[end..] };
}

/// `small` is `big` with some list elements dropped from the end of lists (at any depth):
/// what a decoder that ignores extra list elements (EIP-8) and re-encodes may produce.
pub fn prefixOf(small: Node, big: Node) bool {
    switch (small) {
        .bytes => |b| return big == .bytes and std.mem.eql(u8, b, big.bytes),
        .list => |s| {
            if (big != .list or big.list.len < s.len) return false;
            for (s, big.list[0..s.len]) |x, y| if (!prefixOf(x, y)) return false;
            return true;
        },
    }
}

/// Canonical unsigned integer from an RLP string: at most `max_bytes`, no leading zero.
pub fn uint(n: Node, max_bytes: usize) ?u256 {
    const b = switch (n) {
        .bytes => |x| x,
        .list => return null,
    };
    if (b.len > max_bytes or b.len > 32) return null;
    if (b.len > 0 and b[0] == 0) return null;
    var v: u256 = 0;
    for (b) |c| v = (v << 8) | c;
    return v;
}

fn header(out: *std.ArrayList(u8), ar: Allocator, base: u8, len: usize) !void {
    if (len < 56) return out.append(ar, base + @as(u8, @intCast(len)));
    var tmp: [8]u8 = undefined;
    var n: usize = 0;
    var l = len;
    while (l > 0) : (l >>= 8) {
        tmp[7 - n] = @truncate(l);
        n += 1;
    }
    try out.append(ar, base + 55 + @as(u8, @intCast(n)));
    try out.appendSlice(ar, tmp[8 - n ..]);
}

pub fn encBytes(out: *std.ArrayList(u8), ar: Allocator, b: []const u8) !void {
    if (b.len == 1 and b[0] < 0x80) return out.append(ar, b[0]);
    try header(out, ar, 0x80, b.len);
    try out.appendSlice(ar, b);
}

pub fn encUint(out: *std.ArrayList(u8), ar: Allocator, v: u256) !void {
    var be: [32]u8 = undefined;
    std.mem.writeInt(u256, &be, v, .big);
    var i: usize = 0;
    while (i < 32 and be[i] == 0) i += 1;
    try encBytes(out, ar, be[i..]);
}

/// Wrap an already encoded list payload.
pub fn encList(out: *std.ArrayList(u8), ar: Allocator, payload: []const u8) !void {
    try header(out, ar, 0xc0, payload.len);
    try out.appendSlice(ar, payload);
}

pub fn encode(out: *std.ArrayList(u8), ar: Allocator, n: Node) !void {
    switch (n) {
        .bytes => |b| try encBytes(out, ar, b),
        .list => |kids| {
            var p: std.ArrayList(u8) = .empty;
            for (kids) |k| try encode(&p, ar, k);
            try encList(out, ar, p.items);
        },
    }
}

// ---------------------------------------------------------------------------
// RIPEMD-160 (Dobbertin, Bosselaers, Preneel 1996), straight from the paper
// ---------------------------------------------------------------------------

const rl = [80]u8{
    0, 1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
    7, 4,  13, 1,  10, 6,  15, 3,  12, 0,  9,  5,  2,  14, 11, 8,
    3, 10, 14, 4,  9,  15, 8,  1,  2,  7,  0,  6,  13, 11, 5,  12,
    1, 9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15, 14, 5,  6,  2,
    4, 0,  5,  9,  7,  12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13,
};
const rr = [80]u8{
    5,  14, 7,  0, 9, 2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12,
    6,  11, 3,  7, 0, 13, 5,  10, 14, 15, 8,  12, 4,  9,  1,  2,
    15, 5,  1,  3, 7, 14, 6,  9,  11, 8,  12, 2,  10, 0,  4,  13,
    8,  6,  4,  1, 3, 11, 15, 0,  5,  12, 2,  13, 9,  7,  10, 14,
    12, 15, 10, 4, 1, 5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11,
};
const sl = [80]u5{
    11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,
    7,  6,  8,  13, 11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12,
    11, 13, 6,  7,  14, 9,  13, 15, 14, 8,  13, 6,  5,  12, 7,  5,
    11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,  8,  6,  5,  12,
    9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6,
};
const sr = [80]u5{
    8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,
    9,  13, 15, 7,  12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11,
    9,  7,  15, 11, 8,  6,  6,  14, 12, 13, 5,  14, 13, 13, 7,  5,
    15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,  12, 5,  15, 8,
    8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11,
};
const kl = [5]u32{ 0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E };
const kr = [5]u32{ 0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000 };

fn f(j: usize, x: u32, y: u32, z: u32) u32 {
    return switch (j / 16) {
        0 => x ^ y ^ z,
        1 => (x & y) | (~x & z),
        2 => (x | ~y) ^ z,
        3 => (x & z) | (y & ~z),
        else => x ^ (y | ~z),
    };
}

fn compress(h: *[5]u32, blk: *const [64]u8) void {
    var x: [16]u32 = undefined;
    for (&x, 0..) |*w, i| w.* = std.mem.readInt(u32, blk[i * 4 ..][0..4], .little);
    var al = h[0];
    var bl = h[1];
    var cl = h[2];
    var dl = h[3];
    var el = h[4];
    var ar_ = h[0];
    var br = h[1];
    var cr = h[2];
    var dr = h[3];
    var er = h[4];
    for (0..80) |j| {
        var t = std.math.rotl(u32, al +% f(j, bl, cl, dl) +% x[rl[j]] +% kl[j / 16], sl[j]) +% el;
        al = el;
        el = dl;
        dl = std.math.rotl(u32, cl, 10);
        cl = bl;
        bl = t;
        t = std.math.rotl(u32, ar_ +% f(79 - j, br, cr, dr) +% x[rr[j]] +% kr[j / 16], sr[j]) +% er;
        ar_ = er;
        er = dr;
        dr = std.math.rotl(u32, cr, 10);
        cr = br;
        br = t;
    }
    const t = h[1] +% cl +% dr;
    h[1] = h[2] +% dl +% er;
    h[2] = h[3] +% el +% ar_;
    h[3] = h[4] +% al +% br;
    h[4] = h[0] +% bl +% cr;
    h[0] = t;
}

pub fn ripemd160(msg: []const u8) [20]u8 {
    var h = [5]u32{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    var i: usize = 0;
    while (i + 64 <= msg.len) : (i += 64) compress(&h, msg[i..][0..64]);
    var last: [128]u8 = @splat(0);
    const rem = msg.len - i;
    @memcpy(last[0..rem], msg[i..]);
    last[rem] = 0x80;
    const total: usize = if (rem < 56) 64 else 128;
    std.mem.writeInt(u64, last[total - 8 ..][0..8], @as(u64, msg.len) *% 8, .little);
    compress(&h, last[0..64]);
    if (total == 128) compress(&h, last[64..128]);
    var out: [20]u8 = undefined;
    for (h, 0..) |w, k| std.mem.writeInt(u32, out[k * 4 ..][0..4], w, .little);
    return out;
}

// ---------------------------------------------------------------------------
// Arbitrary-precision modexp on u32 limbs (schoolbook multiply, bit-serial
// reduction): slow, but each step is obviously correct.
// ---------------------------------------------------------------------------

const Big = struct {
    /// Little-endian limbs; length fixed per computation.
    l: []u32,

    fn fromBytes(ar: Allocator, b: []const u8, nlimbs: usize) !Big {
        const l = try ar.alloc(u32, nlimbs);
        @memset(l, 0);
        for (b, 0..) |byte, i| {
            const pos = b.len - 1 - i;
            l[pos / 4] |= @as(u32, byte) << @intCast((pos % 4) * 8);
        }
        return .{ .l = l };
    }

    fn isZero(a: Big) bool {
        for (a.l) |x| if (x != 0) return false;
        return true;
    }

    fn bit(a: Big, i: usize) u1 {
        return @truncate(a.l[i / 32] >> @intCast(i % 32));
    }

    /// a >= b (same limb count).
    fn ge(a: Big, b: Big) bool {
        var i = a.l.len;
        while (i > 0) {
            i -= 1;
            if (a.l[i] != b.l[i]) return a.l[i] > b.l[i];
        }
        return true;
    }

    fn subInPlace(a: Big, b: Big) void {
        var borrow: u64 = 0;
        for (a.l, b.l) |*x, y| {
            const d = @as(u64, x.*) -% y -% borrow;
            x.* = @truncate(d);
            borrow = (d >> 32) & 1;
        }
    }

    /// a = 2a + bit (shift left one, dropping nothing: caller sizes `a` one limb wider than m).
    fn shl1Add(a: Big, b: u1) void {
        var carry: u32 = b;
        for (a.l) |*x| {
            const nc = x.* >> 31;
            x.* = (x.* << 1) | carry;
            carry = nc;
        }
    }
};

/// (x mod m) where x has `xbits` significant bits; result in `r` (m.l.len + 1 limbs, top limb 0).
fn reduce(x: Big, xbits: usize, m: Big, r: Big) void {
    @memset(r.l, 0);
    var i = xbits;
    while (i > 0) {
        i -= 1;
        r.shl1Add(x.bit(i));
        if (r.ge(m)) r.subInPlace(m);
    }
}

/// base^exp mod m as `mod_b.len` big-endian bytes (all zero when m == 0).
pub fn modexp(ar: Allocator, base_b: []const u8, exp_b: []const u8, mod_b: []const u8) ![]u8 {
    const out = try ar.alloc(u8, mod_b.len);
    @memset(out, 0);
    const nl = mod_b.len / 4 + 2; // room for r < m plus one shift bit
    const m = try Big.fromBytes(ar, mod_b, nl);
    if (m.isZero()) return out;
    const bnl = @max(base_b.len / 4 + 1, nl);
    const base_full = try Big.fromBytes(ar, base_b, bnl);
    const mw = try Big.fromBytes(ar, mod_b, bnl + 1);
    const b_red = Big{ .l = try ar.alloc(u32, bnl + 1) };
    reduce(base_full, bnl * 32, mw, b_red);
    // b = base mod m in nl limbs
    const b = Big{ .l = try ar.alloc(u32, nl) };
    @memcpy(b.l, b_red.l[0..nl]);
    // acc = 1 mod m
    var acc = Big{ .l = try ar.alloc(u32, nl) };
    @memset(acc.l, 0);
    acc.l[0] = 1;
    const one_red = Big{ .l = try ar.alloc(u32, nl) };
    reduce(acc, 32, m, one_red);
    @memcpy(acc.l, one_red.l);

    const prod = Big{ .l = try ar.alloc(u32, 2 * nl) };
    const tmp = Big{ .l = try ar.alloc(u32, nl) };
    for (exp_b) |byte| {
        var k: u4 = 8;
        while (k > 0) {
            k -= 1;
            mulInto(prod, acc, acc);
            reduce(prod, prod.l.len * 32, m, tmp);
            @memcpy(acc.l, tmp.l);
            if ((byte >> @intCast(k)) & 1 == 1) {
                mulInto(prod, acc, b);
                reduce(prod, prod.l.len * 32, m, tmp);
                @memcpy(acc.l, tmp.l);
            }
        }
    }
    // Write big-endian, mod_b.len bytes.
    for (0..mod_b.len) |i| {
        const pos = mod_b.len - 1 - i; // byte position from the little end
        out[i] = if (pos / 4 < acc.l.len) @truncate(acc.l[pos / 4] >> @intCast((pos % 4) * 8)) else 0;
    }
    return out;
}

fn mulInto(p: Big, a: Big, b: Big) void {
    @memset(p.l, 0);
    for (a.l, 0..) |x, i| {
        var carry: u64 = 0;
        for (b.l, 0..) |y, j| {
            const t = @as(u64, x) * y + p.l[i + j] + carry;
            p.l[i + j] = @truncate(t);
            carry = t >> 32;
        }
        var k = i + b.l.len;
        while (carry != 0 and k < p.l.len) : (k += 1) {
            const t = @as(u64, p.l[k]) + carry;
            p.l[k] = @truncate(t);
            carry = t >> 32;
        }
    }
}

/// MODEXP gas per EIP-2565 (Berlin..Prague) or EIP-7883 (Osaka), in u1024 so
/// nothing overflows; also applies the EIP-7823 1024-byte cap (null = fail).
pub fn modexpGas(osaka: bool, blen: u256, elen: u256, mlen: u256, exp_head: u256) ?u1024 {
    if (osaka and (blen > 1024 or elen > 1024 or mlen > 1024)) return null;
    const max_len: u1024 = @max(blen, mlen);
    const words = (max_len + 7) / 8;
    const mult: u1024 = if (osaka) (if (max_len <= 32) 16 else 2 * words * words) else words * words;
    const head_bits: u1024 = 256 - @as(u1024, @clz(exp_head));
    var iters: u1024 = 0;
    if (elen <= 32) {
        iters = if (exp_head == 0) 0 else head_bits - 1;
    } else {
        const per: u1024 = if (osaka) 16 else 8;
        iters = per * (@as(u1024, elen) - 32) + (if (head_bits > 0) head_bits - 1 else 0);
    }
    iters = @max(iters, 1);
    const g = if (osaka) mult * iters else mult * iters / 3;
    return @max(g, if (osaka) @as(u1024, 500) else 200);
}

test "ref rlp and ripemd self-check" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    try std.testing.expectError(error.Invalid, decode(ar, &.{ 0x81, 0x05 }));
    try std.testing.expectError(error.Invalid, decode(ar, &.{ 0xb8, 0x02, 'h', 'i' }));
    const n = try decode(ar, &.{ 0xc8, 0x83, 'c', 'a', 't', 0x83, 'd', 'o', 'g' });
    try std.testing.expectEqual(@as(usize, 2), n.list.len);
    var hex: [40]u8 = undefined;
    _ = try std.fmt.bufPrint(&hex, "{x}", .{&ripemd160("abc")});
    try std.testing.expectEqualStrings("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", &hex);
    _ = try std.fmt.bufPrint(&hex, "{x}", .{&ripemd160("")});
    try std.testing.expectEqualStrings("9c1185a5c5e9fc54612808977ee8f548b2258d31", &hex);
    _ = try std.fmt.bufPrint(&hex, "{x}", .{&ripemd160("12345678901234567890123456789012345678901234567890123456789012345678901234567890")});
    try std.testing.expectEqualStrings("9b752e45573d4b39f4dbd3323cab82bf63326bfb", &hex);
    const r = try modexp(ar, &.{3}, &.{ 0x01, 0x00 }, &.{ 0x01, 0x00, 0x01 }); // 3^256 mod 65537
    var want: u256 = 1;
    for (0..256) |_| want = want * 3 % 65537;
    try std.testing.expectEqual(want, std.mem.readInt(u24, r[0..3], .big));
}

// ---------------------------------------------------------------------------
// Snappy block format (google/snappy format_description.txt), decoder only
// ---------------------------------------------------------------------------

/// Decompress a raw Snappy block; null if it is not a valid block. The output is grown
/// element by element (never sized from the header), so a lying header cannot make it allocate.
pub fn snappyDecode(ar: Allocator, src: []const u8) !?[]u8 {
    // Preamble: the uncompressed length as a little-endian base-128 varint, at most 32 bits.
    var want: u64 = 0;
    var i: usize = 0;
    var shift: u6 = 0;
    while (true) {
        if (i >= src.len or i == 5) return null;
        const b = src[i];
        i += 1;
        want |= @as(u64, b & 0x7f) << shift;
        if (b & 0x80 == 0) break;
        shift += 7;
    }
    if (want > std.math.maxInt(u32)) return null;
    var out: std.ArrayList(u8) = .empty;
    while (i < src.len) {
        const tag = src[i];
        i += 1;
        var len: u64 = 0;
        var off: u64 = 0;
        switch (tag & 3) {
            0 => {
                const l6 = tag >> 2;
                if (l6 < 60) len = l6 + 1 else {
                    const extra: usize = l6 - 59; // 1..4 little-endian bytes of len-1
                    if (src.len - i < extra) return null;
                    var v: u64 = 0;
                    for (0..extra) |k| v |= @as(u64, src[i + k]) << @intCast(8 * k);
                    i += extra;
                    len = v + 1;
                }
                if (src.len - i < len or out.items.len + len > want) return null;
                try out.appendSlice(ar, src[i..][0..@intCast(len)]);
                i += @intCast(len);
                continue;
            },
            1 => {
                if (src.len - i < 1) return null;
                len = 4 + ((tag >> 2) & 7);
                off = (@as(u64, tag >> 5) << 8) | src[i];
                i += 1;
            },
            2 => {
                if (src.len - i < 2) return null;
                len = 1 + (tag >> 2);
                off = @as(u64, src[i]) | @as(u64, src[i + 1]) << 8;
                i += 2;
            },
            else => {
                if (src.len - i < 4) return null;
                len = 1 + (tag >> 2);
                off = 0;
                for (0..4) |k| off |= @as(u64, src[i + k]) << @intCast(8 * k);
                i += 4;
            },
        }
        // A copy: offset 1..produced, may overlap its own output.
        if (off == 0 or off > out.items.len or out.items.len + len > want) return null;
        for (0..@intCast(len)) |_| try out.append(ar, out.items[out.items.len - @as(usize, @intCast(off))]);
    }
    if (out.items.len != want) return null;
    return out.items;
}

// ---------------------------------------------------------------------------
// EIP-2124 fork identifier, from the EIP text
// ---------------------------------------------------------------------------

pub const ForkVerdict = enum { ok, remote_stale, local_incompatible_or_stale };

fn crcAppend(crc: u32, fork: u64) u32 {
    var be: [8]u8 = undefined;
    std.mem.writeInt(u64, &be, fork, .big);
    // CRC-32 (IEEE 802.3, reflected 0xEDB88320) continued over 8 more bytes, bit by bit.
    var c = ~crc;
    for (be) |b| {
        c ^= b;
        for (0..8) |_| c = if (c & 1 != 0) (c >> 1) ^ 0xEDB88320 else c >> 1;
    }
    return ~c;
}

pub fn crc32(data: []const u8) u32 {
    var c: u32 = 0xffffffff;
    for (data) |b| {
        c ^= b;
        for (0..8) |_| c = if (c & 1 != 0) (c >> 1) ^ 0xEDB88320 else c >> 1;
    }
    return ~c;
}

/// Forks in activation order: block-numbered ones (> 0) ascending, then time-based ones
/// (> genesis time) ascending, duplicates removed within each group.
pub fn forkList(ar: Allocator, blocks: []const u64, times: []const u64, genesis_time: u64) !struct { all: []u64, n_blocks: usize } {
    var out: std.ArrayList(u64) = .empty;
    for (blocks) |b| if (b > 0 and std.mem.indexOfScalar(u64, out.items, b) == null) try out.append(ar, b);
    std.mem.sort(u64, out.items, {}, std.sort.asc(u64));
    const nb = out.items.len;
    var ts: std.ArrayList(u64) = .empty;
    for (times) |t| if (t > genesis_time and std.mem.indexOfScalar(u64, ts.items, t) == null) try ts.append(ar, t);
    std.mem.sort(u64, ts.items, {}, std.sort.asc(u64));
    try out.appendSlice(ar, ts.items);
    return .{ .all = out.items, .n_blocks = nb };
}

/// FORK_HASH / FORK_NEXT of a node at (block, time).
pub fn forkId(genesis: [32]u8, forks: []const u64, n_blocks: usize, block: u64, time: u64) struct { hash: u32, next: u64 } {
    var h = crc32(&genesis);
    for (forks, 0..) |fk, i| {
        const head = if (i < n_blocks) block else time;
        if (head < fk) return .{ .hash = h, .next = fk };
        h = crcAppend(h, fk);
    }
    return .{ .hash = h, .next = 0 };
}

/// The EIP's validation rules, transcribed: find the first fork the local head has not
/// passed, then rule 1 (same state; 1a remote's announced next already passed locally),
/// rule 2 (remote is a subset: its next must be our following fork), rule 3 (superset),
/// rule 4 (reject). Head past every fork (only possible at u64 max): accept, as go-ethereum.
pub fn forkValidate(genesis: [32]u8, forks: []const u64, n_blocks: usize, block: u64, time: u64, remote_hash: u32, remote_next: u64) ForkVerdict {
    const timestamp_threshold: u64 = 1_438_269_973;
    var sums: [130]u32 = undefined;
    sums[0] = crc32(&genesis);
    for (forks, 0..) |fk, i| sums[i + 1] = crcAppend(sums[i], fk);
    var i: usize = 0;
    while (i <= forks.len) : (i += 1) {
        const fk: u64 = if (i < forks.len) forks[i] else std.math.maxInt(u64);
        // go-ethereum: with no time forks the sentinel compares against the block number.
        const head = if (i < n_blocks or (i == forks.len and n_blocks == forks.len)) block else time;
        if (head >= fk) continue;
        if (sums[i] == remote_hash) {
            if (remote_next > 0 and (head >= remote_next or (remote_next > timestamp_threshold and time >= remote_next))) return .local_incompatible_or_stale;
            return .ok;
        }
        for (0..i) |j| if (sums[j] == remote_hash) return if (forks[j] != remote_next) .remote_stale else .ok;
        for (i + 1..forks.len + 1) |j| if (sums[j] == remote_hash) return .ok;
        return .local_incompatible_or_stale;
    }
    return .ok;
}
