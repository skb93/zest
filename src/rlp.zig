//! Recursive Length Prefix (RLP) encoding, per the Ethereum Yellow Paper appendix B.
//!
//! Design goals:
//!   * Decoding is zero-copy: items are slices into the caller's buffer.
//!   * Decoding is strict: every non-canonical encoding is rejected, so a
//!     decoded value has exactly one valid byte representation (required for
//!     consensus — two encodings of the same block must never both validate).
//!   * Encoding appends to a caller-owned `std.ArrayList(u8)` so hot paths can
//!     reuse one scratch buffer instead of allocating per item.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// Input ended before the announced length.
    Truncated,
    /// A shorter encoding exists (single byte < 0x80 wrapped, long form for <56 bytes, ...).
    NonCanonical,
    /// Length-of-length field starts with a zero byte.
    LeadingZeroLength,
    /// Announced length does not fit in usize.
    LengthOverflow,
    /// Bytes remain after the top-level item.
    TrailingBytes,
    /// Caller expected a byte string but got a list.
    ExpectedBytes,
    /// Caller expected a list but got a byte string.
    ExpectedList,
    /// Integer has a leading zero byte or exceeds the target width.
    InvalidInteger,
};

pub const Kind = enum { bytes, list };

pub const Item = struct {
    kind: Kind,
    /// For `.bytes`: the string contents. For `.list`: the concatenated encoded children.
    payload: []const u8,
    /// The full encoding of this item (header + payload), useful for hashing.
    raw: []const u8,

    pub fn bytes(self: Item) Error![]const u8 {
        if (self.kind != .bytes) return error.ExpectedBytes;
        return self.payload;
    }

    pub fn list(self: Item) Error!Iterator {
        if (self.kind != .list) return error.ExpectedList;
        return .{ .rest = self.payload };
    }

    /// Decode a canonical big-endian unsigned integer of type `T`.
    pub fn uint(self: Item, comptime T: type) Error!T {
        const b = try self.bytes();
        if (b.len > @sizeOf(T)) return error.InvalidInteger;
        if (b.len > 0 and b[0] == 0) return error.InvalidInteger;
        var v: T = 0;
        // For 8-bit targets there is at most one byte, so no shift is needed.
        for (b) |c| v = if (@bitSizeOf(T) > 8) (v << 8) | c else c;
        return v;
    }
};

/// Iterates the children of a list item without allocating.
pub const Iterator = struct {
    rest: []const u8,

    pub fn next(self: *Iterator) Error!?Item {
        if (self.rest.len == 0) return null;
        const r = try decodePrefix(self.rest);
        self.rest = r.rest;
        return r.item;
    }

    /// Skip the next child (same header validation as `next`); false at the end.
    pub inline fn skip(self: *Iterator) Error!bool {
        if (self.rest.len == 0) return false;
        const h = try header(self.rest);
        self.rest = self.rest[h.hdr + h.len ..];
        return true;
    }

    /// Count remaining children (validates headers only, not nested payloads).
    pub fn count(self: Iterator) Error!usize {
        var it = self;
        var n: usize = 0;
        while (try it.skip()) n += 1;
        return n;
    }
};

pub const Prefix = struct { item: Item, rest: []const u8 };

/// Decode the first item in `buf`, returning it and the unconsumed remainder.
/// Validates the header of this item only; nested list contents are not visited.
pub fn decodePrefix(buf: []const u8) Error!Prefix {
    const h = try header(buf);
    const end = h.hdr + h.len;
    return .{
        .item = .{
            .kind = if (buf[0] >= 0xc0) .list else .bytes,
            // A single byte below 0x80 is its own payload (hdr = 0).
            .payload = buf[h.hdr..end],
            .raw = buf[0..end],
        },
        .rest = buf[end..],
    };
}

/// Header size and payload length of the item starting `buf`; `hdr` is 0 for a
/// single byte below 0x80 (the byte is its own payload). Rejects truncation and
/// every non-canonical header.
const Header = struct { hdr: usize, len: usize };

inline fn header(buf: []const u8) Error!Header {
    if (buf.len == 0) return error.Truncated;
    const b0 = buf[0];
    if (b0 < 0x80) return .{ .hdr = 0, .len = 1 };
    if (b0 < 0xb8) { // short string
        const len: usize = b0 - 0x80;
        if (buf.len - 1 < len) return error.Truncated;
        // A single byte below 0x80 must be encoded as itself.
        if (len == 1 and buf[1] < 0x80) return error.NonCanonical;
        return .{ .hdr = 1, .len = len };
    }
    if (b0 >= 0xc0 and b0 < 0xf8) { // short list
        const len: usize = b0 - 0xc0;
        if (buf.len - 1 < len) return error.Truncated;
        return .{ .hdr = 1, .len = len };
    }
    const lenlen: usize = if (b0 < 0xc0) b0 - 0xb7 else b0 - 0xf7;
    const len = try readLength(buf, lenlen);
    if (buf.len - 1 - lenlen < len) return error.Truncated;
    return .{ .hdr = 1 + lenlen, .len = len };
}

fn readLength(buf: []const u8, lenlen: usize) Error!usize {
    if (buf.len < 1 + lenlen) return error.Truncated;
    const lb = buf[1..][0..lenlen];
    if (lb[0] == 0) return error.LeadingZeroLength;
    if (lenlen > @sizeOf(usize)) return error.LengthOverflow;
    var len: usize = 0;
    for (lb) |c| len = (len << 8) | c;
    // Long form is only allowed when the short form cannot express the length.
    if (len < 56) return error.NonCanonical;
    return len;
}

/// Decode exactly one item spanning all of `buf`. Header-level validation only.
pub fn decode(buf: []const u8) Error!Item {
    const r = try decodePrefix(buf);
    if (r.rest.len != 0) return error.TrailingBytes;
    return r.item;
}

/// Decode and recursively validate every nested item. Use on untrusted input
/// when the caller will not walk the whole structure itself.
pub fn validate(buf: []const u8) Error!Item {
    const item = try decode(buf);
    try validateItem(item);
    return item;
}

fn validateItem(item: Item) Error!void {
    if (item.kind == .bytes) return;
    var it = Iterator{ .rest = item.payload };
    while (try it.next()) |child| try validateItem(child);
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Encoded size of a header announcing `len` payload bytes.
pub inline fn headerLen(len: usize) usize {
    return if (len < 56) 1 else 1 + byteLen(len);
}

/// Encoded size of the byte string `b`.
pub inline fn bytesLen(b: []const u8) usize {
    if (b.len == 1 and b[0] < 0x80) return 1;
    return headerLen(b.len) + b.len;
}

inline fn byteLen(v: anytype) usize {
    const T = @TypeOf(v);
    if (v == 0) return 0;
    return (@bitSizeOf(T) - @clz(v) + 7) / 8;
}

/// Write a header into `out` (which must have room for 9 bytes); returns bytes written.
pub fn writeHeader(out: []u8, comptime base: u8, len: usize) usize {
    if (len < 56) {
        out[0] = base + @as(u8, @intCast(len));
        return 1;
    }
    const n = byteLen(len);
    out[0] = base + 55 + @as(u8, @intCast(n));
    var i: usize = 0;
    while (i < n) : (i += 1) out[n - i] = @truncate(len >> @intCast(i * 8));
    return n + 1;
}

pub fn appendBytes(out: *std.ArrayList(u8), gpa: Allocator, b: []const u8) Allocator.Error!void {
    if (b.len == 1 and b[0] < 0x80) return out.append(gpa, b[0]);
    var hdr: [9]u8 = undefined;
    const h = writeHeader(&hdr, 0x80, b.len);
    try out.ensureUnusedCapacity(gpa, h + b.len);
    out.appendSliceAssumeCapacity(hdr[0..h]);
    out.appendSliceAssumeCapacity(b);
}

pub fn appendListHeader(out: *std.ArrayList(u8), gpa: Allocator, payload_len: usize) Allocator.Error!void {
    var hdr: [9]u8 = undefined;
    const h = writeHeader(&hdr, 0xc0, payload_len);
    try out.appendSlice(gpa, hdr[0..h]);
}

/// Encode an unsigned integer as a minimal big-endian byte string.
pub fn appendUint(out: *std.ArrayList(u8), gpa: Allocator, v: anytype) Allocator.Error!void {
    const T = @TypeOf(v);
    comptime std.debug.assert(@typeInfo(T).int.signedness == .unsigned);
    var be: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &be, v, .big);
    const n = byteLen(v);
    return appendBytes(out, gpa, be[be.len - n ..]);
}

pub inline fn uintLen(v: anytype) usize {
    if (v < 0x80) return 1;
    return 1 + byteLen(v);
}

/// Start a list whose payload length is not known yet. Call `endList` with the
/// returned marker once all children are appended. Reserves the maximum
/// header size up front and shifts the payload left if a shorter header fits,
/// so nesting costs one memmove per list instead of an allocation.
pub fn beginList(out: *std.ArrayList(u8), gpa: Allocator) Allocator.Error!usize {
    const mark = out.items.len;
    try out.appendNTimes(gpa, 0, 9);
    return mark;
}

pub fn endList(out: *std.ArrayList(u8), mark: usize) void {
    const payload_start = mark + 9;
    const payload_len = out.items.len - payload_start;
    var hdr: [9]u8 = undefined;
    const h = writeHeader(&hdr, 0xc0, payload_len);
    @memcpy(out.items[mark..][0..h], hdr[0..h]);
    if (h != 9) {
        std.mem.copyForwards(u8, out.items[mark + h ..], out.items[payload_start..]);
        out.shrinkRetainingCapacity(mark + h + payload_len);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

test "encode small values" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    try appendBytes(&out, gpa, "dog");
    try testing.expectEqualSlices(u8, &.{ 0x83, 'd', 'o', 'g' }, out.items);
    out.clearRetainingCapacity();

    try appendUint(&out, gpa, @as(u64, 0));
    try testing.expectEqualSlices(u8, &.{0x80}, out.items);
    out.clearRetainingCapacity();

    try appendUint(&out, gpa, @as(u64, 1024));
    try testing.expectEqualSlices(u8, &.{ 0x82, 0x04, 0x00 }, out.items);
    out.clearRetainingCapacity();

    const m = try beginList(&out, gpa);
    try appendBytes(&out, gpa, "cat");
    try appendBytes(&out, gpa, "dog");
    endList(&out, m);
    try testing.expectEqualSlices(u8, &.{ 0xc8, 0x83, 'c', 'a', 't', 0x83, 'd', 'o', 'g' }, out.items);
}

test "decode rejects non-canonical" {
    try testing.expectError(error.NonCanonical, decode(&.{ 0x81, 0x05 }));
    try testing.expectError(error.NonCanonical, decode(&.{ 0xb8, 0x02, 'h', 'i' }));
    try testing.expectError(error.LeadingZeroLength, decode(&.{ 0xb9, 0x00, 0x40 }));
    try testing.expectError(error.TrailingBytes, decode(&.{ 0x80, 0x80 }));
    try testing.expectError(error.Truncated, decode(&.{ 0x83, 'd', 'o' }));
}
