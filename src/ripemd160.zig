//! RIPEMD-160 (only needed for precompile 0x03; not in Zig std).

const std = @import("std");

const rl = [80]u8{
    0, 1, 2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
    7, 4, 13, 1,  10, 6,  15, 3,  12, 0,  9,  5,  2,  14, 11, 8,
    3, 10, 14, 4, 9,  15, 8,  1,  2,  7,  0,  6,  13, 11, 5,  12,
    1, 9, 11, 10, 0,  8,  12, 4,  13, 3,  7,  15, 14, 5,  6,  2,
    4, 0, 5,  9,  7,  12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13,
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

inline fn f(j: usize, x: u32, y: u32, z: u32) u32 {
    return switch (j / 16) {
        0 => x ^ y ^ z,
        1 => (x & y) | (~x & z),
        2 => (x | ~y) ^ z,
        3 => (x & z) | (y & ~z),
        else => x ^ (y | ~z),
    };
}

fn compress(h: *[5]u32, block: *const [64]u8) void {
    var x: [16]u32 = undefined;
    for (&x, 0..) |*w, i| w.* = std.mem.readInt(u32, block[i * 4 ..][0..4], .little);
    var al = h[0];
    var bl = h[1];
    var cl = h[2];
    var dl = h[3];
    var el = h[4];
    var ar = al;
    var br = bl;
    var cr = cl;
    var dr = dl;
    var er = el;
    for (0..80) |j| {
        var t = std.math.rotl(u32, al +% f(j, bl, cl, dl) +% x[rl[j]] +% kl[j / 16], sl[j]) +% el;
        al = el;
        el = dl;
        dl = std.math.rotl(u32, cl, 10);
        cl = bl;
        bl = t;
        t = std.math.rotl(u32, ar +% f(79 - j, br, cr, dr) +% x[rr[j]] +% kr[j / 16], sr[j]) +% er;
        ar = er;
        er = dr;
        dr = std.math.rotl(u32, cr, 10);
        cr = br;
        br = t;
    }
    const t = h[1] +% cl +% dr;
    h[1] = h[2] +% dl +% er;
    h[2] = h[3] +% el +% ar;
    h[3] = h[4] +% al +% br;
    h[4] = h[0] +% bl +% cr;
    h[0] = t;
}

pub fn hash(msg: []const u8) [20]u8 {
    var h = [5]u32{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    var i: usize = 0;
    while (i + 64 <= msg.len) : (i += 64) compress(&h, msg[i..][0..64]);

    var tail: [128]u8 = @splat(0);
    const rem = msg.len - i;
    @memcpy(tail[0..rem], msg[i..]);
    tail[rem] = 0x80;
    const total: usize = if (rem < 56) 64 else 128;
    std.mem.writeInt(u64, tail[total - 8 ..][0..8], @as(u64, msg.len) * 8, .little);
    compress(&h, tail[0..64]);
    if (total == 128) compress(&h, tail[64..128]);

    var out: [20]u8 = undefined;
    for (h, 0..) |w, k| std.mem.writeInt(u32, out[k * 4 ..][0..4], w, .little);
    return out;
}

test "ripemd160 vectors" {
    const P = @import("primitives.zig");
    try std.testing.expectEqual(P.hexBytes(20, "9c1185a5c5e9fc54612808977ee8f548b2258d31"), hash(""));
    try std.testing.expectEqual(P.hexBytes(20, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"), hash("abc"));
    try std.testing.expectEqual(P.hexBytes(20, "12a053384a9c0c88e405a06c27dcf49ada62eb2b"), hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
}
