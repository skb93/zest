//! zest-bench: micro-benchmarks for hot primitives (precompiles first).
//! Reports median µs/op over several timed batches.

const std = @import("std");
const zest = @import("zest");
const pre = zest.evm.precompiles;
const Fork = zest.evm.interpreter.Fork;

const g1 = "0000000000000000000000000000000000000000000000000000000000000001" ++
    "0000000000000000000000000000000000000000000000000000000000000002";
const g1_neg = "0000000000000000000000000000000000000000000000000000000000000001" ++
    "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd45";
// G2 generator, EIP-197 encoding (x_im, x_re, y_im, y_re).
const g2 = "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2" ++
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed" ++
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b" ++
    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";
const scalar = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000";

const Case = struct { name: []const u8, id: u16, hex: []const u8, expect_last: ?u8 = null };

const cases = [_]Case{
    .{ .name = "bn254 ecAdd", .id = 0x06, .hex = g1 ++ g1 },
    .{ .name = "bn254 ecMul (254-bit k)", .id = 0x07, .hex = g1 ++ scalar },
    .{ .name = "bn254 pairing, 2 pairs", .id = 0x08, .hex = g1 ++ g2 ++ g1_neg ++ g2, .expect_last = 1 },
    .{ .name = "ecrecover", .id = 0x01, .hex = "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3" ++
        "000000000000000000000000000000000000000000000000000000000000001c" ++
        "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608" ++
        "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada" },
    .{ .name = "sha256 (64 B)", .id = 0x02, .hex = g1 },
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), io, &buf);
    const out = &w.interface;

    var res: std.ArrayList(u8) = .empty;
    defer res.deinit(gpa);

    for (cases) |c| {
        const input = try gpa.alloc(u8, c.hex.len / 2);
        defer gpa.free(input);
        _ = try std.fmt.hexToBytes(input, c.hex);

        // Sanity: succeeds (and returns the expected flag where given).
        res.clearRetainingCapacity();
        _ = (try pre.run(gpa, .osaka, c.id, input, 10_000_000, &res)) orelse return error.PrecompileFailed;
        if (c.expect_last) |e| if (res.items[res.items.len - 1] != e) return error.WrongResult;

        // Calibrate to ~50 ms per batch, then take the median of 7 batches.
        var iters: usize = 1;
        while (true) {
            const ns = try timeBatch(gpa, io, c, input, iters, &res);
            if (ns > 50 * std.time.ns_per_ms) break;
            iters *= 2;
        }
        var samples: [7]f64 = undefined;
        for (&samples) |*s| s.* = @as(f64, @floatFromInt(try timeBatch(gpa, io, c, input, iters, &res))) / @as(f64, @floatFromInt(iters));
        std.sort.pdq(f64, &samples, {}, std.sort.asc(f64));
        try out.print("{s:<28} {d:>10.2} µs/op\n", .{ c.name, samples[3] / 1000.0 });
        try out.flush();
    }

    // BN254 pairing components (fast instance).
    const B = zest.crypto.bn254.fast;
    const Fp = zest.crypto.bn254.MontFp;
    const g = B.generators();
    var x = Fp.fromInt(12345);
    const y = Fp.fromInt(67890);
    try component(io, out, "  Fp mul", 1_000_000, struct {
        fn f(a: *Fp, b: Fp) void {
            a.* = a.mul(b);
        }
    }.f, .{ &x, y });
    try component(io, out, "  Fp inv", 20_000, struct {
        fn f(a: *Fp) void {
            a.* = a.inv().add(Fp.one);
        }
    }.f, .{&x});
    var ml: B.Fp12 = undefined;
    try component(io, out, "  millerLoop (1 pair)", 200, struct {
        fn f(o: *B.Fp12, gg: @TypeOf(g)) void {
            o.* = B.millerLoop(gg.g2, gg.g1x, gg.g1y);
        }
    }.f, .{ &ml, g });
    var fe: B.Fp12 = undefined;
    try component(io, out, "  finalExp", 200, struct {
        fn f(o: *B.Fp12, m: B.Fp12) void {
            o.* = B.finalExp(m);
        }
    }.f, .{ &fe, ml });
    var ok: bool = false;
    try component(io, out, "  G2 subgroup check", 200, struct {
        fn f(o: *bool, gg: @TypeOf(g)) void {
            o.* = B.g2InSubgroup(gg.g2);
        }
    }.f, .{ &ok, g });
    std.mem.doNotOptimizeAway(x);
    std.mem.doNotOptimizeAway(fe);
    std.mem.doNotOptimizeAway(ok);
}

fn component(io: std.Io, out: *std.Io.Writer, name: []const u8, iters: usize, comptime func: anytype, args: anytype) !void {
    const t0 = std.Io.Timestamp.now(io, .awake);
    for (0..iters) |_| @call(.never_inline, func, args);
    const ns: f64 = @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds);
    try out.print("{s:<28} {d:>10.3} µs/op\n", .{ name, ns / @as(f64, @floatFromInt(iters)) / 1000.0 });
    try out.flush();
}

fn timeBatch(gpa: std.mem.Allocator, io: std.Io, c: Case, input: []const u8, iters: usize, res: *std.ArrayList(u8)) !i96 {
    const t0 = std.Io.Timestamp.now(io, .awake);
    for (0..iters) |_| {
        res.clearRetainingCapacity();
        std.mem.doNotOptimizeAway(try pre.run(gpa, .osaka, c.id, input, 10_000_000, res));
    }
    return t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds;
}
