//! Core value types shared by every layer.

const std = @import("std");
const keccak256 = @import("keccak.zig");

pub const Address = [20]u8;
pub const Hash = [32]u8;
pub const zero_address: Address = @splat(0);
pub const zero_hash: Hash = @splat(0);

/// keccak256("") — code hash of every account without code.
pub const empty_code_hash: Hash = hexBytes(32, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

pub inline fn keccak(data: []const u8) Hash {
    return keccak256.hash(data);
}

pub fn hexBytes(comptime n: usize, comptime s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

pub inline fn u256FromBytes(b: *const [32]u8) u256 {
    return std.mem.readInt(u256, b, .big);
}

pub inline fn u256ToBytes(v: u256) [32]u8 {
    var b: [32]u8 = undefined;
    std.mem.writeInt(u256, &b, v, .big);
    return b;
}

pub inline fn addressToU256(a: Address) u256 {
    return std.mem.readInt(u160, &a, .big);
}

pub inline fn u256ToAddress(v: u256) Address {
    var a: Address = undefined;
    std.mem.writeInt(u160, &a, @truncate(v), .big);
    return a;
}

/// Big-endian bytes, left-padded with zeros if shorter than 32.
pub fn u256FromSlice(b: []const u8) u256 {
    std.debug.assert(b.len <= 32);
    var v: u256 = 0;
    for (b) |c| v = (v << 8) | c;
    return v;
}

/// Unwrap an optional that an invariant says is set. Unlike `x.?` (undefined behaviour in
/// ReleaseFast when null: mainnet block 26,375,986) this always stops with a message.
pub inline fn must(x: anytype, comptime what: []const u8) @typeInfo(@TypeOf(x)).optional.child {
    return x orelse @panic("zest invariant violated: " ++ what);
}

/// `must` for an optional held by value: a pointer to its payload.
pub inline fn mustPtr(x: anytype, comptime what: []const u8) *@typeInfo(@typeInfo(@TypeOf(x)).pointer.child).optional.child {
    if (x.*) |*v| return v;
    @panic("zest invariant violated: " ++ what);
}
