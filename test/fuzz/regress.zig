//! `zig build test` side of the fuzz harness: oracle self-checks, every saved
//! regression input (minimised finds from `zest-fuzz`), and a short
//! deterministic smoke run of each target (the driver's input generator is
//! not needed: random bytes from a fixed seed).

const std = @import("std");
const targets = @import("targets.zig");
const ref = @import("ref.zig");

test {
    _ = ref;
}

const Case = struct { target: []const u8, hex: []const u8, note: []const u8 };

/// Minimised inputs that once failed (see the note for the bug each one found).
const cases = [_]Case{
    // 'R' ‖ literal HTTP stream. std.http's HeadParser ends this 21-byte head 2 bytes early and
    // `Request.iterateHeaders()` then unwrapped null: pre-auth panic (fixed: server.authorizationHeader).
    .{ .target = "http", .hex = "52504f53542020485454502f312e300d0a780d0a0d0a", .note = "truncated head -> HeaderIterator panic" },
    // A non-POST with a Content-Length body cut short: keep-alive 405 -> std discardBody assertion.
    .{ .target = "http", .hex = "52474554202f20485454502f312e310d0a636f6e74656e742d6c656e6774683a203130300d0a0d0a616263", .note = "405 keep-alive discard -> assertion" },
};

fn run(t: *const targets.Target, input: []const u8) !void {
    var ctx: targets.Ctx = .{ .gpa = std.testing.allocator };
    try t.run(&ctx, input);
}

test "fuzz regression inputs" {
    for (cases) |c| {
        const t = targets.find(c.target).?;
        const buf = try std.testing.allocator.alloc(u8, c.hex.len / 2);
        defer std.testing.allocator.free(buf);
        _ = try std.fmt.hexToBytes(buf, c.hex);
        run(t, buf) catch |e| {
            std.debug.print("regression case failed ({s}): {s}\n", .{ c.target, c.note });
            return e;
        };
    }
}

test "fuzz targets smoke run" {
    var prng = std.Random.DefaultPrng.init(0x7a657374);
    const rnd = prng.random();
    var buf: [4096]u8 = undefined;
    for (&targets.all) |*t| {
        // Debug builds: the reference BN254 instance and the pure-Zig secp256k1 oracle are slow.
        const slow = [_][]const u8{ "bn254", "modexp", "tx", "secp", "rlpx", "enr", "discv4", "payload", "snappy" };
        const caps = [_]usize{ 3, 30, 40, 40, 30, 20, 30, 20, 60 };
        var n: usize = 150;
        for (slow, caps) |name, c| if (std.mem.eql(u8, t.name, name)) {
            n = c;
        };
        for (0..n) |_| {
            const len = rnd.uintAtMost(usize, @min(t.max_len, buf.len));
            rnd.bytes(buf[0..len]);
            run(t, buf[0..len]) catch |e| {
                std.debug.print("smoke input for {s} failed: {x}\n", .{ t.name, buf[0..len] });
                return e;
            };
        }
    }
}
