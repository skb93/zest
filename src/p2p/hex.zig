//! Hex helpers for p2p tests and tools: whitespace-tolerant (test vectors are wrapped).

const std = @import("std");

/// Comptime hex → [n]u8 (exact length).
pub fn bytes(comptime n: usize, comptime s: []const u8) [n]u8 {
    return comptime blk: {
        var out: [n]u8 = undefined;
        if (s.len != 2 * n) @compileError("hex length mismatch");
        _ = std.fmt.hexToBytes(&out, s) catch @compileError("bad hex");
        break :blk out;
    };
}

/// Decode hex, skipping whitespace and an optional 0x prefix. Caller owns the result.
pub fn alloc(gpa: std.mem.Allocator, s: []const u8) ![]u8 {
    var t = std.mem.trim(u8, s, " \t\r\n");
    if (std.mem.startsWith(u8, t, "0x")) t = t[2..];
    var digits: std.ArrayList(u8) = .empty;
    defer digits.deinit(gpa);
    for (t) |c| switch (c) {
        ' ', '\t', '\r', '\n' => {},
        else => try digits.append(gpa, c),
    };
    if (digits.items.len % 2 != 0) return error.InvalidLength;
    const out = try gpa.alloc(u8, digits.items.len / 2);
    errdefer gpa.free(out);
    _ = try std.fmt.hexToBytes(out, digits.items);
    return out;
}

/// Decode into a fixed array (exact length, optional 0x prefix).
pub fn parseFixed(comptime n: usize, s: []const u8) ![n]u8 {
    const t = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (t.len != 2 * n) return error.InvalidLength;
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, t);
    return out;
}
