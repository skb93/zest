//! Conformance tests against the official ethereum/tests JSON vectors.

const std = @import("std");
const zest = @import("zest");
const opts = @import("build_options");
const rlp = zest.rlp;
const trie = zest.trie;
const json = std.json;
const testing = std.testing;
const Allocator = std.mem.Allocator;

fn loadJson(arena: Allocator, rel: []const u8) !json.Value {
    const path = try std.fs.path.join(arena, &.{ opts.vectors, rel });
    const src = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, arena, .limited(64 << 20));
    return json.parseFromSliceLeaky(json.Value, arena, src, .{ .parse_numbers = false });
}

fn hexOrRaw(arena: Allocator, s: []const u8) ![]const u8 {
    if (!std.mem.startsWith(u8, s, "0x")) return s;
    return hexDecode(arena, s);
}

fn hexDecode(arena: Allocator, s0: []const u8) ![]u8 {
    const s = if (std.mem.startsWith(u8, s0, "0x")) s0[2..] else s0;
    const out = try arena.alloc(u8, s.len / 2);
    return std.fmt.hexToBytes(out, s);
}

// ---------------------------------------------------------------------------
// RLP
// ---------------------------------------------------------------------------

fn encodeJson(out: *std.ArrayList(u8), gpa: Allocator, v: json.Value) !void {
    switch (v) {
        .string => |s| {
            if (s.len > 0 and s[0] == '#') {
                try rlp.appendUint(out, gpa, try std.fmt.parseInt(u1024, s[1..], 10));
            } else try rlp.appendBytes(out, gpa, s);
        },
        .integer => |i| try rlp.appendUint(out, gpa, @as(u64, @intCast(i))),
        .number_string => |s| try rlp.appendUint(out, gpa, try std.fmt.parseInt(u1024, s, 10)),
        .array => |a| {
            const m = try rlp.beginList(out, gpa);
            for (a.items) |child| try encodeJson(out, gpa, child);
            rlp.endList(out, m);
        },
        else => return error.UnsupportedVector,
    }
}

fn runRlpFile(rel: []const u8) !usize {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const root = try loadJson(arena, rel);

    var n: usize = 0;
    var it = root.object.iterator();
    while (it.next()) |kv| : (n += 1) {
        const name = kv.key_ptr.*;
        const case = kv.value_ptr.*.object;
        const out_hex = case.get("out").?.string;
        const expected = hexDecode(arena, out_hex) catch {
            // A few invalid vectors are not even valid hex; nothing to decode.
            continue;
        };
        const in = case.get("in").?;

        if (in == .string and std.mem.eql(u8, in.string, "INVALID")) {
            if (rlp.validate(expected)) |_| {
                std.debug.print("{s}: {s} accepted invalid RLP\n", .{ rel, name });
                return error.AcceptedInvalid;
            } else |_| {}
            continue;
        }
        _ = rlp.validate(expected) catch |e| {
            std.debug.print("{s}: {s} rejected valid RLP: {t}\n", .{ rel, name, e });
            return e;
        };
        if (in == .string and std.mem.eql(u8, in.string, "VALID")) continue;

        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        try encodeJson(&got, testing.allocator, in);
        testing.expectEqualSlices(u8, expected, got.items) catch |e| {
            std.debug.print("{s}: {s} encoding mismatch\n", .{ rel, name });
            return e;
        };
    }
    return n;
}

test "RLPTests" {
    const a = try runRlpFile("RLPTests/rlptest.json");
    const b = try runRlpFile("RLPTests/invalidRLPTest.json");
    const c = try runRlpFile("RLPTests/RandomRLPTests/example.json");
    std.debug.print("RLPTests: {d} cases passed\n", .{a + b + c});
}

// ---------------------------------------------------------------------------
// Trie
// ---------------------------------------------------------------------------

fn runTrieFile(rel: []const u8, secure: bool) !usize {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const root = try loadJson(arena, rel);

    var n: usize = 0;
    var it = root.object.iterator();
    while (it.next()) |kv| : (n += 1) {
        const name = kv.key_ptr.*;
        const case = kv.value_ptr.*.object;
        var expected: trie.Hash = undefined;
        _ = try std.fmt.hexToBytes(&expected, case.get("root").?.string[2..]);

        // Apply operations in order; null value = delete.
        var state: std.array_hash_map.String([]const u8) = .empty;
        const in = case.get("in").?;
        switch (in) {
            .object => |o| {
                var oi = o.iterator();
                while (oi.next()) |e| try state.put(arena, try hexOrRaw(arena, e.key_ptr.*), try hexOrRaw(arena, e.value_ptr.*.string));
            },
            .array => |ops| for (ops.items) |op| {
                const k = try hexOrRaw(arena, op.array.items[0].string);
                switch (op.array.items[1]) {
                    .null => _ = state.orderedRemove(k),
                    .string => |v| try state.put(arena, k, try hexOrRaw(arena, v)),
                    else => return error.UnsupportedVector,
                }
            },
            else => return error.UnsupportedVector,
        }

        const entries = try arena.alloc(trie.Entry, state.count());
        for (state.keys(), state.values(), entries) |k, v, *e| {
            e.* = .{ .key = if (secure) blk: {
                const h = try arena.create(trie.Hash);
                h.* = trie.keccak(k);
                break :blk h;
            } else k, .value = v };
        }
        const got = try trie.root(testing.allocator, entries);
        testing.expectEqualSlices(u8, &expected, &got) catch |e| {
            std.debug.print("{s}: {s} root mismatch\n", .{ rel, name });
            return e;
        };
    }
    return n;
}

test "TrieTests" {
    var n: usize = 0;
    n += try runTrieFile("TrieTests/trieanyorder.json", false);
    n += try runTrieFile("TrieTests/trietest.json", false);
    n += try runTrieFile("TrieTests/trieanyorder_secureTrie.json", true);
    n += try runTrieFile("TrieTests/trietest_secureTrie.json", true);
    n += try runTrieFile("TrieTests/hex_encoded_securetrie_test.json", true);
    std.debug.print("TrieTests: {d} cases passed\n", .{n});
}
