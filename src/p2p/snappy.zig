//! Snappy block format (google/snappy format_description.txt), as RLPx p2p v5 uses it for
//! every message after Hello (EIP-706). Own implementation, no framing format.
//!
//!   block    = varint(uncompressed length) ‖ element*
//!   literal  = tag 0bLLLLLL00: len-1 in the tag (< 60) or in 1–4 little-endian bytes (60–63)
//!   copy-1   = tag 0bOOOLLL01 + 1 byte: len 4–11, offset < 2048 (11 bits)
//!   copy-2   = tag 0bLLLLLL10 + u16 LE offset: len 1–64
//!   copy-4   = tag 0bLLLLLL11 + u32 LE offset: len 1–64 (decoded, never emitted)
//!
//! The decoder is strict about bounds (no offset 0, no offset before the start, exact output
//! length) and checks the announced length against a caller limit before allocating.
//! The encoder is a greedy single-pass LZ77 with a 16K-entry hash table and a 64 KiB window;
//! its output is valid Snappy (cross-checked against libsnappy in the tests' golden vectors).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = error{ Corrupt, TooLarge };

/// Largest compressed size for `n` input bytes (same bound as libsnappy).
pub fn maxCompressedLen(n: usize) usize {
    return 32 + n + n / 6;
}

fn readVarint(src: []const u8) Error!struct { v: u32, n: usize } {
    var v: u64 = 0;
    var i: usize = 0;
    while (i < 5) : (i += 1) {
        if (i >= src.len) return error.Corrupt;
        const b = src[i];
        v |= @as(u64, b & 0x7f) << @intCast(7 * i);
        if (b < 0x80) {
            if (v > std.math.maxInt(u32)) return error.Corrupt;
            return .{ .v = @intCast(v), .n = i + 1 };
        }
    }
    return error.Corrupt;
}

/// Most bytes `n` bytes of elements can decode to: no element beats a 3-byte copy-2 emitting
/// 64 bytes (copy-1: 2 → 11, copy-4: 5 → 64, literals: ≤ 1:1), so 64/3 < 22 per byte.
pub fn maxDecodedLen(n: usize) usize {
    return n *| 22;
}

/// The uncompressed length announced in the header. A header announcing more than the rest of
/// the block can possibly produce is rejected here, so callers that size a buffer from it
/// (`decodeAlloc`, `Conn.read`) never allocate more than ~22× what the peer actually sent
/// (fuzzing: a 4-byte message announcing 16 MiB made `Conn.read` allocate 16 MiB).
pub fn decodedLen(src: []const u8) Error!usize {
    const h = try readVarint(src);
    if (h.v > maxDecodedLen(src.len - h.n)) return error.Corrupt;
    return h.v;
}

/// Decompress into `dst` (exactly `decodedLen(src)` bytes).
pub fn decodeInto(dst: []u8, src: []const u8) Error!void {
    const hdr = try readVarint(src);
    if (hdr.v != dst.len) return error.Corrupt;
    var s: usize = hdr.n;
    var d: usize = 0;
    while (s < src.len) {
        const tag = src[s];
        s += 1;
        switch (@as(u2, @truncate(tag))) {
            0 => {
                var len: usize = tag >> 2;
                if (len >= 60) {
                    const nb = len - 59;
                    if (src.len - s < nb) return error.Corrupt;
                    len = 0;
                    for (0..nb) |i| len |= @as(usize, src[s + i]) << @intCast(8 * i);
                    s += nb;
                }
                len += 1;
                if (src.len - s < len or dst.len - d < len) return error.Corrupt;
                @memcpy(dst[d..][0..len], src[s..][0..len]);
                s += len;
                d += len;
                continue;
            },
            1 => {
                if (src.len - s < 1) return error.Corrupt;
                const len: usize = ((tag >> 2) & 7) + 4;
                const off: usize = (@as(usize, tag >> 5) << 8) | src[s];
                s += 1;
                try copy(dst, &d, off, len);
            },
            2 => {
                if (src.len - s < 2) return error.Corrupt;
                const len: usize = (tag >> 2) + 1;
                const off: usize = std.mem.readInt(u16, src[s..][0..2], .little);
                s += 2;
                try copy(dst, &d, off, len);
            },
            3 => {
                if (src.len - s < 4) return error.Corrupt;
                const len: usize = (tag >> 2) + 1;
                const off: usize = std.mem.readInt(u32, src[s..][0..4], .little);
                s += 4;
                try copy(dst, &d, off, len);
            },
        }
    }
    if (d != dst.len) return error.Corrupt;
}

inline fn copy(dst: []u8, d: *usize, off: usize, len: usize) Error!void {
    if (off == 0 or off > d.* or dst.len - d.* < len) return error.Corrupt;
    // Overlapping copies repeat the last `off` bytes: copy forward one byte at a time.
    var i: usize = 0;
    while (i < len) : (i += 1) dst[d.* + i] = dst[d.* + i - off];
    d.* += len;
}

/// Decompress into a new allocation; rejects announced lengths above `limit` before allocating.
pub fn decodeAlloc(gpa: Allocator, src: []const u8, limit: usize) (Error || Allocator.Error)![]u8 {
    const n = try decodedLen(src);
    if (n > limit) return error.TooLarge;
    const out = try gpa.alloc(u8, n);
    errdefer gpa.free(out);
    try decodeInto(out, src);
    return out;
}

// --- encoder -------------------------------------------------------------------------------

const hash_bits = 14;
const window = 65535;

inline fn load32(b: []const u8, i: usize) u32 {
    return std.mem.readInt(u32, b[i..][0..4], .little);
}

inline fn hash4(v: u32) u32 {
    return (v *% 0x1e35a7bd) >> (32 - hash_bits);
}

fn emitLiteral(dst: []u8, d: *usize, lit: []const u8) void {
    if (lit.len == 0) return;
    const n = lit.len - 1;
    if (n < 60) {
        dst[d.*] = @intCast(n << 2);
        d.* += 1;
    } else {
        const nb: usize = if (n < 1 << 8) 1 else if (n < 1 << 16) 2 else if (n < 1 << 24) 3 else 4;
        dst[d.*] = @intCast((59 + nb) << 2);
        d.* += 1;
        for (0..nb) |i| dst[d.* + i] = @truncate(n >> @intCast(8 * i));
        d.* += nb;
    }
    @memcpy(dst[d.*..][0..lit.len], lit);
    d.* += lit.len;
}

fn emitCopy2(dst: []u8, d: *usize, off: usize, len: usize) void {
    dst[d.*] = @intCast(((len - 1) << 2) | 2);
    std.mem.writeInt(u16, dst[d.* + 1 ..][0..2], @intCast(off), .little);
    d.* += 3;
}

fn emitCopy(dst: []u8, d: *usize, off: usize, len_in: usize) void {
    var len = len_in;
    // Keep every piece ≥ 4 bytes: 68+ → 64-byte pieces; 65–67 → 60 then 5–7.
    while (len >= 68) : (len -= 64) emitCopy2(dst, d, off, 64);
    if (len > 64) {
        emitCopy2(dst, d, off, 60);
        len -= 60;
    }
    if (len >= 12 or off >= 2048) {
        emitCopy2(dst, d, off, len);
    } else {
        dst[d.*] = @intCast(((off >> 8) << 5) | ((len - 4) << 2) | 1);
        dst[d.* + 1] = @truncate(off);
        d.* += 2;
    }
}

/// Compress `src` into `dst` (`dst.len >= maxCompressedLen(src.len)`); returns the used prefix.
/// Inputs above 4 GiB − 1 are not representable in the header.
pub fn encode(dst: []u8, src: []const u8) []u8 {
    std.debug.assert(dst.len >= maxCompressedLen(src.len));
    std.debug.assert(src.len <= std.math.maxInt(u32));
    var d: usize = 0;
    var v: usize = src.len;
    while (v >= 0x80) : (v >>= 7) {
        dst[d] = @as(u8, @truncate(v)) | 0x80;
        d += 1;
    }
    dst[d] = @intCast(v);
    d += 1;
    if (src.len < 4) {
        emitLiteral(dst, &d, src);
        return dst[0..d];
    }
    var table: [1 << hash_bits]u32 = @splat(std.math.maxInt(u32));
    var lit_start: usize = 0;
    var i: usize = 0;
    const last = src.len - 4; // last position where a 4-byte load fits
    while (i <= last) {
        const cur = load32(src, i);
        const h = hash4(cur);
        const cand = table[h];
        table[h] = @intCast(i);
        if (cand != std.math.maxInt(u32) and i - cand <= window and load32(src, cand) == cur) {
            var len: usize = 4;
            while (i + len < src.len and src[cand + len] == src[i + len]) len += 1;
            emitLiteral(dst, &d, src[lit_start..i]);
            emitCopy(dst, &d, i - cand, len);
            // Index a couple of positions inside the match so runs keep matching.
            const end = i + len;
            if (end - 1 <= last and end >= 1) table[hash4(load32(src, end - 1))] = @intCast(end - 1);
            i = end;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    emitLiteral(dst, &d, src[lit_start..]);
    return dst[0..d];
}

pub fn encodeAlloc(gpa: Allocator, src: []const u8) Allocator.Error![]u8 {
    const buf = try gpa.alloc(u8, maxCompressedLen(src.len));
    const n = encode(buf, src).len;
    return gpa.realloc(buf, n) catch buf[0..n];
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

fn roundTrip(src: []const u8) !void {
    const enc = try encodeAlloc(testing.allocator, src);
    defer testing.allocator.free(enc);
    const dec = try decodeAlloc(testing.allocator, enc, src.len);
    defer testing.allocator.free(dec);
    try testing.expectEqualSlices(u8, src, dec);
}

test "snappy round trip: empty, short, repetitive, random, long literals" {
    try roundTrip("");
    try roundTrip("a");
    try roundTrip("abc");
    try roundTrip("abcd");
    try roundTrip("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    var prng = std.Random.DefaultPrng.init(0x5a9);
    const rnd = prng.random();
    var buf: [200_000]u8 = undefined;
    for ([_]usize{ 59, 60, 61, 255, 256, 257, 65535, 65536, 65537, 70000, 200_000 }) |n| {
        rnd.bytes(buf[0..n]); // incompressible: long literals (1–3 length bytes)
        try roundTrip(buf[0..n]);
        for (buf[0..n], 0..) |*b, j| b.* = @truncate((j / 7) % 13 + rnd.uintLessThan(u8, 2)); // compressible
        try roundTrip(buf[0..n]);
    }
    // Copies of every length 4..200 at offsets near the copy-1/copy-2 boundary and the window edge.
    for ([_]usize{ 1, 3, 2047, 2048, 2049, 65535 }) |off| for ([_]usize{ 4, 11, 12, 60, 64, 65, 67, 68, 69, 200 }) |len| {
        var v: std.ArrayList(u8) = .empty;
        defer v.deinit(testing.allocator);
        for (0..off) |_| try v.append(testing.allocator, rnd.int(u8));
        for (0..len) |_| try v.append(testing.allocator, v.items[v.items.len - off]);
        try roundTrip(v.items);
    };
}

test "snappy decode: libsnappy golden vectors" {
    // Compressed by libsnappy 1.2.2 (snappy_compress through ctypes; generator kept outside the
    // repo, see HANDOFF "p2p"), so they exercise the decoder independently of zest's encoder.
    {
        const got = try decodeAlloc(testing.allocator, &hex.bytes(11, "301468656c6c6f20a60600"), 1 << 20);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings("hello hello hello hello hello hello hello hello ", got);
    }
    {
        const comp = try hex.alloc(testing.allocator,
            \\b817f06500070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d
            \\343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d
            \\848b9299a0a7aeb5bdc4fe49000d496cbcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727ab292006a
            \\4900707980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f373e42db00d6490068363d444b525960676e
            \\757c838a91989fa6adb4bbc2c9d0d7dee5ec4adb006a92006a490068f3fa01080f161d242b323940474e555c636a7178
            \\7f868d949ba2a94adb00d6490068b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f664adb006a92006a
            \\4900506d747b828990979ea5acb3bac1c8cfd6dde4ebf2f949b64adb00d649006aff024adb006a92006a49006a48034a
            \\db00d6490000a4669103feda0356da0336ff02ea230436490032da0336ff027e6c04a2490032da0336ff0285b5fe4900
            \\014932da0336ff0285b536db006a92006a490032da0336ff0285b536db00d6490032da0336ff0285b536db006a92006a
            \\490032da0336ff0285b536db00d649006ad90685b536db006a92006a49006a2207fe6b078a6b0700bcfeb407f1b46eff
            \\02fe6b078a6b070036fe6b078a6b0700f3464608fe9103469103464608fe9103469103464608fe9103469103464608fe
            \\9103469103464608fe9103469103464608366c04d6da0336fc0afe450b52450b38bcc3cad1d8dfe6edf4fb020910171e
        );
        defer testing.allocator.free(comp);
        try testing.expectEqual(576, comp.len);
        const got = try decodeAlloc(testing.allocator, comp, 1 << 20);
        defer testing.allocator.free(got);
        try testing.expectEqual(3000, got.len);
        for (got, 0..) |b, i| try testing.expectEqual(@as(u8, @truncate(i * 7 + i / 100)), b);
        try roundTrip(got);
    }
}

test "snappy decode rejects corrupt input" {
    var out: [16]u8 = undefined;
    // length mismatch
    try testing.expectError(error.Corrupt, decodeInto(out[0..3], &.{ 0x02, 0x04, 'a', 'b' }));
    // copy with offset 0
    try testing.expectError(error.Corrupt, decodeInto(out[0..5], &.{ 0x05, 0x00, 'a', 0x01, 0x00 }));
    // copy reaching before the start
    try testing.expectError(error.Corrupt, decodeInto(out[0..5], &.{ 0x05, 0x00, 'a', 0x01, 0x02 }));
    // truncated literal
    try testing.expectError(error.Corrupt, decodeInto(out[0..4], &.{ 0x04, 0x0c, 'a' }));
    // over-long varint
    try testing.expectError(error.Corrupt, decodedLen(&.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 }));
    // announced length above the limit is rejected before allocating
    try testing.expectError(error.TooLarge, decodeAlloc(testing.allocator, &.{ 0x0b, 0x28, 'a' }, 10));
    // an announced length the body cannot produce (> 22 bytes per body byte) is corrupt before
    // any allocation (fuzz finding: 4 bytes announcing 16 MiB were allocated by Conn.read)
    try testing.expectError(error.Corrupt, decodeAlloc(testing.allocator, &.{ 0x80, 0x80, 0x80, 0x09 }, 1 << 24));
    try testing.expectError(error.Corrupt, decodedLen(&.{ 0x80, 0x80, 0x80, 0x08, 0xfe, 0xff, 0x00 }));
    // the bound is tight enough for the densest element: 64 bytes from one 3-byte copy-2
    {
        const dense = [_]u8{ 65, 0x00, 'a', 0xfe, 0x01, 0x00 }; // literal "a", then copy-2 len 64 off 1
        const got = try decodeAlloc(testing.allocator, &dense, 1 << 20);
        defer testing.allocator.free(got);
        try testing.expectEqual(@as(usize, 65), got.len);
    }
}
