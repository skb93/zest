//! zest-bench: micro-benchmarks for hot primitives (precompiles first).
//! Reports median µs/op over several timed batches.
//!
//!   zest-bench                         precompiles, pairing parts, in-memory root
//!   zest-bench --disk <dir> [record_min] [--overlap] [--exec-ms N]
//!                                      disk store footprint + block apply
//!                                      (<dir> is created and deleted);
//!                                      --overlap: overlapped commit (sync in
//!                                      the background); --exec-ms: sleep N ms
//!                                      between blocks (stands in for execution)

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

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len >= 3 and std.mem.eql(u8, args[1], "--disk")) {
        var record_min: u64 = 16;
        var bo: DiskOpts = .{};
        var i: usize = 3;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--overlap")) {
                bo.overlap = true;
            } else if (std.mem.eql(u8, args[i], "--exec-ms")) {
                i += 1;
                bo.exec_ms = try std.fmt.parseInt(u64, args[i], 10);
            } else record_min = try std.fmt.parseInt(u64, args[i], 10);
        }
        return diskBench(gpa, io, out, args[2], record_min, bo);
    }
    if (args.len >= 2 and std.mem.eql(u8, args[1], "keccak")) return keccakBench(io, out);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "stateroot")) return stateRootBench(gpa, io, out);
    if (args.len >= 2 and std.mem.eql(u8, args[1], "rootab")) return rootAbBench(gpa, io, out);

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
    try keccakBench(io, out);
    try stateRootBench(gpa, io, out);
}

/// keccak256 at the sizes the client hashes most (keys, slot preimages,
/// trie nodes, code). Chained so the compiler cannot hoist the work; median
/// of 7 batches, zest's hasher vs Zig std.
fn keccakBench(io: std.Io, out: *std.Io.Writer) !void {
    var data: [4096]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i *% 131 +% 7);
    // Warm-up: let the frequency governor ramp up before the first timing.
    {
        const t0 = std.Io.Timestamp.now(io, .awake);
        while (t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds < 300 * std.time.ns_per_ms) {
            for (0..1000) |_| data[0..32].* = zest.keccak.hash(data[0..64]);
        }
    }
    for ([_]usize{ 32, 64, 136, 300, 532, 4096 }) |len| {
        inline for (.{ "zest", "std" }) |which| {
            var samples: [7]f64 = undefined;
            const iters: usize = 200_000_000 / (len + 200) / 8;
            for (&samples) |*sm| {
                const t0 = std.Io.Timestamp.now(io, .awake);
                for (0..iters) |_| {
                    const h = if (comptime std.mem.eql(u8, which, "zest"))
                        zest.keccak.hash(data[0..len])
                    else blk: {
                        var hh: [32]u8 = undefined;
                        std.crypto.hash.sha3.Keccak256.hash(data[0..len], &hh, .{});
                        break :blk hh;
                    };
                    data[0..32].* = h;
                }
                sm.* = @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / @as(f64, @floatFromInt(iters));
            }
            std.sort.pdq(f64, &samples, {}, std.sort.asc(f64));
            try out.print("keccak256 {s:<4} {d:>5} B       {d:>10.1} ns/op (min {d:.1})\n", .{ which, len, samples[3], samples[0] });
            try out.flush();
        }
    }
    // Batch API: ns per message, keccakMany over n independent messages vs n scalar calls.
    var outs: [64][32]u8 = undefined;
    var ins: [64][]const u8 = undefined;
    for ([_]usize{ 32, 64, 110, 136, 300, 532 }) |len| {
        for ([_]usize{ 2, 3, 4, 16, 64 }) |n| {
            for (0..n) |k| ins[k] = data[k * 8 ..][0..len];
            var res: [2]f64 = undefined;
            inline for (.{ "scalar", "many" }, 0..) |which, wi| {
                var samples: [7]f64 = undefined;
                const iters: usize = 100_000_000 / (len + 200) / n / 8;
                for (&samples) |*sm| {
                    const t0 = std.Io.Timestamp.now(io, .awake);
                    for (0..iters) |_| {
                        if (comptime std.mem.eql(u8, which, "many")) {
                            zest.keccak.keccakMany(ins[0..n], outs[0..n]);
                        } else {
                            for (ins[0..n], outs[0..n]) |in, *o| o.* = zest.keccak.hash(in);
                        }
                        data[0..8].* = outs[n - 1][0..8].*; // chain: next round's inputs depend on this one
                    }
                    sm.* = @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / @as(f64, @floatFromInt(iters * n));
                }
                std.sort.pdq(f64, &samples, {}, std.sort.asc(f64));
                res[wi] = samples[3];
            }
            try out.print("keccakMany {d:>4} B x{d:<3} scalar {d:>7.1} ns/msg  many {d:>7.1} ns/msg  ({d:.2}x)\n", .{ len, n, res[0], res[1], res[0] / res[1] });
            try out.flush();
        }
    }
}

/// Synthetic state: 200k EOAs + one contract with 200k slots. A "block"
/// then touches 1,000 accounts and 2,000 slots. Compares the from-scratch
/// root with the incremental (cached-node) root.
fn stateRootBench(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer) !void {
    const State = zest.evm.State;
    var st = State.init(gpa);
    defer st.deinit();
    var prng = std.Random.DefaultPrng.init(7);
    const rnd = prng.random();
    const n_accounts = 200_000;
    const n_slots = 200_000;
    const addrs = try gpa.alloc(zest.primitives.Address, n_accounts);
    defer gpa.free(addrs);
    for (addrs) |*a| {
        rnd.bytes(a);
        const acct = try st.getOrCreate(a.*);
        acct.nonce = rnd.int(u8);
        acct.balance = rnd.int(u64);
    }
    const contract: zest.primitives.Address = @splat(0xcc);
    const c = try st.getOrCreate(contract);
    c.nonce = 1;
    for (0..n_slots) |i| try c.storage.put(gpa, i, rnd.int(u64) | 1);
    st.endTx();

    var t0 = std.Io.Timestamp.now(io, .awake);
    const full = try st.stateRoot(gpa);
    const full_ms = @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / 1e6;

    t0 = std.Io.Timestamp.now(io, .awake);
    try st.enableTracking();
    const built = try st.commitRoot();
    const build_ms = @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / 1e6;
    if (!std.mem.eql(u8, &full, &built)) return error.RootMismatch;
    try st.finalizeBlock();

    // One block's worth of changes.
    for (0..1000) |i| try st.addBalance(addrs[i * 97 % n_accounts], 1);
    for (0..2000) |i| try st.sstore(contract, (i * 89) % n_slots, rnd.int(u64) | 1);
    st.endTx();
    t0 = std.Io.Timestamp.now(io, .awake);
    const inc = try st.commitRoot();
    const inc_ms = @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / 1e6;
    t0 = std.Io.Timestamp.now(io, .awake);
    const full2 = try st.stateRoot(gpa);
    const full2_ms = @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / 1e6;
    if (!std.mem.eql(u8, &inc, &full2)) return error.RootMismatch;
    try st.finalizeBlock();

    try out.print("state root, 200k accounts + 200k slots:\n", .{});
    try out.print("  from scratch                {d:>10.1} ms\n", .{full_ms});
    try out.print("  build tries (one-off)       {d:>10.1} ms\n", .{build_ms});
    try out.print("  block (1k acct, 2k slots):\n", .{});
    try out.print("    incremental               {d:>10.1} ms\n", .{inc_ms});
    try out.print("    from scratch              {d:>10.1} ms\n", .{full2_ms});
    try out.flush();
}

/// Same-process A/B of batched (4-way) vs scalar node hashing in the
/// incremental state root: a mainnet-like block (600 accounts, 1,600 slots
/// spread over 150 small storage tries + 200 in one big one) on 100k accounts,
/// 500 contracts x 100 slots and one contract with 100k slots. Blocks
/// alternate between the two modes; median commitRoot time per mode.
fn rootAbBench(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer) !void {
    const State = zest.evm.State;
    var st = State.init(gpa);
    defer st.deinit();
    var prng = std.Random.DefaultPrng.init(11);
    const rnd = prng.random();
    const n_accounts = 100_000;
    const n_contracts = 500;
    const addrs = try gpa.alloc(zest.primitives.Address, n_accounts);
    defer gpa.free(addrs);
    for (addrs, 0..) |*a, i| {
        rnd.bytes(a);
        const acct = try st.getOrCreate(a.*);
        acct.nonce = rnd.int(u8);
        acct.balance = rnd.int(u64);
        if (i < n_contracts) for (0..100) |k| try acct.storage.put(gpa, k, rnd.int(u64) | 1);
    }
    const big: zest.primitives.Address = @splat(0xcc);
    const c = try st.getOrCreate(big);
    c.nonce = 1;
    for (0..100_000) |i| try c.storage.put(gpa, i, rnd.int(u64) | 1);
    st.endTx();
    try st.enableTracking();
    _ = try st.commitRoot();
    try st.finalizeBlock();

    const blocks = 40;
    var times: [2][blocks / 2]f64 = undefined;
    for (0..blocks) |b| {
        const mode = b % 2; // 0 = batched, 1 = scalar
        for (0..600) |_| try st.addBalance(addrs[rnd.uintLessThan(usize, n_accounts)], 1);
        for (0..150) |_| {
            const a = addrs[rnd.uintLessThan(usize, n_contracts)];
            for (0..10) |_| try st.sstore(a, rnd.uintLessThan(u256, 100), rnd.int(u64) | 1);
        }
        for (0..200) |_| try st.sstore(big, rnd.uintLessThan(u256, 100_000), rnd.int(u64) | 1);
        st.endTx();
        zest.keccak.force_scalar = mode == 1;
        const t0 = std.Io.Timestamp.now(io, .awake);
        _ = try st.commitRoot();
        times[mode][b / 2] = ms(io, t0);
        zest.keccak.force_scalar = false;
        try st.finalizeBlock();
    }
    for (&times) |*t| std.sort.pdq(f64, t, {}, std.sort.asc(f64));
    try out.print("incremental root, mainnet-like block (600 acct, 1.6k slots in 151 tries), {d} blocks per mode:\n", .{blocks / 2});
    try out.print("  batched (4-way)   median {d:>7.2} ms  (min {d:.2})\n", .{ times[0][blocks / 4], times[0][0] });
    try out.print("  scalar            median {d:>7.2} ms  (min {d:.2})\n", .{ times[1][blocks / 4], times[1][0] });
    try out.flush();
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

// ---------------------------------------------------------------------------
// Disk store: bytes per entry and per-block apply time
// ---------------------------------------------------------------------------

const sdb = zest.db.statedb;

fn ms(io: std.Io, t0: std.Io.Timestamp) f64 {
    return @as(f64, @floatFromInt(t0.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds)) / 1e6;
}

fn keyLess(_: void, a: sdb.AccountChange, b: sdb.AccountChange) bool {
    return std.mem.order(u8, &a.key, &b.key) == .lt;
}
fn slotLess(_: void, a: sdb.SlotChange, b: sdb.SlotChange) bool {
    return std.mem.order(u8, &a.key, &b.key) == .lt;
}

/// 1M EOAs, 10k small contracts × 10 slots, one big contract × 1M slots.
/// Then 20 blocks, each: 1,000 balance changes, 2,000 big-contract slot
/// writes, 100 small contracts × 3 slot writes.
const DiskOpts = struct { overlap: bool = false, exec_ms: u64 = 0 };

fn diskBench(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, dir: []const u8, record_min: u64, bo: DiskOpts) !void {
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    try std.Io.Dir.cwd().createDirPath(io, dir);
    const dirz = try gpa.dupeSentinel(u8, dir, 0);
    defer gpa.free(dirz);
    var db = try sdb.Db.open(gpa, dirz, .{ .record_min = record_min, .lmdb = .{ .no_sync = true } });
    var base_no: u64 = 0;
    defer db.close();
    var prng = std.Random.DefaultPrng.init(11);
    const rnd = prng.random();

    const n_eoa = 1_000_000;
    const n_small = 10_000;
    const n_big_slots = 1_000_000;
    const eoa = try gpa.alloc(sdb.Hash, n_eoa);
    defer gpa.free(eoa);
    for (eoa) |*k| rnd.bytes(k);
    const small = try gpa.alloc(sdb.Hash, n_small);
    defer gpa.free(small);
    for (small) |*k| rnd.bytes(k);
    var big: sdb.Hash = undefined;
    rnd.bytes(&big);
    const code: []const u8 = comptime blk: { // ~200-byte dummy contract
        var c: [200]u8 = undefined;
        for (&c, 0..) |*x, j| x.* = @intCast(0x60 + j % 7);
        const final = c;
        break :blk &final;
    };
    const code_hash = zest.primitives.keccak(code);

    var t0 = std.Io.Timestamp.now(io, .awake);
    {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        // EOAs in batches of 100k.
        var i: usize = 0;
        while (i < n_eoa) : (i += 100_000) {
            const ch = try ar.alloc(sdb.AccountChange, 100_000);
            for (ch, eoa[i..][0..100_000]) |*c, k| c.* = .{ .key = k, .account = .{ .nonce = rnd.uintLessThan(u64, 500), .balance = rnd.int(u64) } };
            std.sort.pdq(sdb.AccountChange, ch, {}, keyLess);
            _ = try db.apply(ch);
            try db.commitBase(base_no, @splat(0)); // a state import: no changesets
            base_no += 1;
        }
        const ch = try ar.alloc(sdb.AccountChange, n_small + 1);
        for (ch[0..n_small], small) |*c, k| {
            const sl = try ar.alloc(sdb.SlotChange, 10);
            for (sl) |*x| x.* = .{ .key = undefined, .value = rnd.int(u64) | 1 };
            for (sl) |*x| rnd.bytes(&x.key);
            std.sort.pdq(sdb.SlotChange, sl, {}, slotLess);
            c.* = .{ .key = k, .account = .{ .nonce = 1, .code_hash = code_hash }, .slots = sl, .code = code };
        }
        const bs = try ar.alloc(sdb.SlotChange, n_big_slots);
        for (bs, 0..) |*x, j| x.* = .{ .key = zest.primitives.keccak(&zest.primitives.u256ToBytes(j)), .value = rnd.int(u64) | 1 };
        std.sort.pdq(sdb.SlotChange, bs, {}, slotLess);
        ch[n_small] = .{ .key = big, .account = .{ .nonce = 1, .code_hash = code_hash }, .slots = bs, .code = code };
        std.sort.pdq(sdb.AccountChange, ch, {}, keyLess);
        _ = try db.apply(ch);
        try db.commitBase(base_no, @splat(0));
    }
    const load_ms = ms(io, t0);

    // True footprint: a compacted copy. Per-table B-tree stats exclude the
    // DUPSORT sub-trees, so storage = total - every other table.
    const cdir = try std.fmt.allocPrintSentinel(gpa, "{s}-compact", .{dir}, 0);
    defer gpa.free(cdir);
    std.Io.Dir.cwd().deleteTree(io, cdir) catch {};
    try std.Io.Dir.cwd().createDirPath(io, cdir);
    try db.copyCompact(cdir);
    {
        // Size before reopening: with MDB_WRITEMAP, open() extends the file to the map size.
        var cd = try std.Io.Dir.cwd().openDir(io, cdir, .{});
        const total: f64 = @floatFromInt((try cd.statFile(io, "data.mdb", .{})).size);
        cd.close(io);
        var cdb = try sdb.Db.open(gpa, cdir, .{ .record_min = record_min, .lmdb = .{ .no_sync = true, .write_map = false } });
        defer cdb.close();
        const sz = try cdb.sizes();
        const fb = struct {
            fn f(x: usize) f64 {
                return @floatFromInt(x);
            }
        }.f;
        const stor = total - fb(sz.bytes[0] + sz.bytes[1] + sz.bytes[3] + sz.bytes[4] + sz.bytes[5] + sz.bytes[6]);
        const tries = fb(sz.bytes[4] + sz.bytes[5]);
        try out.print("disk store (record_min {d}): {d} accounts, {d} slots, initial load {d:.0} ms\n", .{ record_min, sz.accounts, sz.slots, load_ms });
        try out.print("  compacted file            {d:>8.1} MB\n", .{total / 1e6});
        try out.print("  accounts                  {d:>8.1} MB  {d:>5.1} B/account\n", .{ fb(sz.bytes[1]) / 1e6, fb(sz.bytes[1]) / fb(sz.accounts) });
        try out.print("  storage (incl. dup trees) {d:>8.1} MB  {d:>5.1} B/slot\n", .{ stor / 1e6, stor / fb(sz.slots) });
        try out.print("  branch records            {d:>8.1} MB  ({d} account, {d} storage) = {d:.1} B/leaf\n", .{ tries / 1e6, sz.records_account, sz.records_storage, tries / fb(sz.accounts + sz.slots) });
        try out.print("  live file before compact  {d:>8.1} MB\n", .{fb((try db.sizes()).file_bytes) / 1e6});
        try out.flush();
    }
    std.Io.Dir.cwd().deleteTree(io, cdir) catch {};

    // Blocks.
    if (bo.overlap) {
        try db.env.sync(); // the load's pages: not part of the first block's sync
        db.close();
        db = try sdb.Db.open(gpa, dirz, .{ .record_min = record_min, .overlap_sync = true });
    }
    db.timing = .{};
    var samples: [20]f64 = undefined;
    var commit_ms: [20]f64 = undefined;
    for (&samples, &commit_ms) |*sm, *cm| {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();
        var picked: std.AutoArrayHashMapUnmanaged(sdb.Hash, void) = .empty;
        while (picked.count() < 1000) try picked.put(ar, eoa[rnd.uintLessThan(usize, n_eoa)], {});
        var ch: std.ArrayList(sdb.AccountChange) = .empty;
        for (picked.keys()) |k| try ch.append(ar, .{ .key = k, .account = .{ .nonce = rnd.uintLessThan(u64, 500), .balance = rnd.int(u64) } });
        const bs = try ar.alloc(sdb.SlotChange, 2000);
        for (bs) |*x| x.* = .{ .key = zest.primitives.keccak(&zest.primitives.u256ToBytes(rnd.uintLessThan(usize, n_big_slots))), .value = rnd.int(u64) };
        std.sort.pdq(sdb.SlotChange, bs, {}, slotLess);
        // Dedupe slot keys (last write wins is irrelevant for timing).
        var nb: usize = 0;
        for (bs) |x| if (nb == 0 or !std.mem.eql(u8, &bs[nb - 1].key, &x.key)) {
            bs[nb] = x;
            nb += 1;
        };
        try ch.append(ar, .{ .key = big, .account = .{ .nonce = 1, .code_hash = code_hash }, .slots = bs[0..nb] });
        var sp: std.AutoArrayHashMapUnmanaged(sdb.Hash, void) = .empty;
        while (sp.count() < 100) try sp.put(ar, small[rnd.uintLessThan(usize, n_small)], {});
        for (sp.keys()) |k| {
            const sl = try ar.alloc(sdb.SlotChange, 3);
            for (sl) |*x| {
                rnd.bytes(&x.key);
                x.value = rnd.int(u64);
            }
            std.sort.pdq(sdb.SlotChange, sl, {}, slotLess);
            try ch.append(ar, .{ .key = k, .account = .{ .nonce = 2, .code_hash = code_hash }, .slots = sl });
        }
        std.sort.pdq(sdb.AccountChange, ch.items, {}, keyLess);
        t0 = std.Io.Timestamp.now(io, .awake);
        _ = try db.apply(ch.items);
        sm.* = ms(io, t0);
        t0 = std.Io.Timestamp.now(io, .awake);
        try db.commit();
        if (!bo.overlap) try db.env.sync();
        cm.* = ms(io, t0);
        if (bo.exec_ms > 0) {
            const ts: std.c.timespec = .{ .sec = 0, .nsec = @intCast(bo.exec_ms * std.time.ns_per_ms) };
            _ = std.c.nanosleep(&ts, null);
        }
    }
    std.sort.pdq(f64, &samples, {}, std.sort.asc(f64));
    std.sort.pdq(f64, &commit_ms, {}, std.sort.asc(f64));
    try out.print("block (1k accounts, ~2k big-contract slots, 100×3 small slots):\n", .{});
    try out.print("  apply + roots (median)    {d:>6.1} ms   (min {d:.1}, max {d:.1})\n", .{ samples[10], samples[0], samples[19] });
    if (bo.overlap) {
        try out.print("  commit, sync in background (median) {d:>6.2} ms; first write waited for the previous sync {d:.1} ms/block (mean, inside apply){s}\n", .{ commit_ms[10], @as(f64, @floatFromInt(db.timing.sync_wait)) / 20e6, if (bo.exec_ms > 0) "" else " — no execution gap" });
    } else try out.print("  commit + fsync (median)   {d:>6.1} ms   (incl. changeset encode + write)\n", .{commit_ms[10]});
    {
        // Changeset overhead of the 20 blocks.
        const sz = try db.sizes();
        const t = try db.tx();
        const c = try t.cursor(db.undo);
        defer c.close();
        var total: usize = 0;
        var it = try c.get(.first, null, null);
        while (it) |kv| : (it = try c.get(.next, null, null)) total += kv.val.len;
        try out.print("  changesets: {d} kept, {d:.1} kB/block encoded ({d:.1} kB/block in B-tree pages)\n", .{ sz.changesets, @as(f64, @floatFromInt(total)) / @as(f64, @floatFromInt(sz.changesets)) / 1e3, @as(f64, @floatFromInt(sz.bytes[6])) / @as(f64, @floatFromInt(sz.changesets)) / 1e3 });
        db.abort();
        // Undo: one block, then five more in one call.
        var u = std.Io.Timestamp.now(io, .awake);
        const top = (try db.getHead()).?.number;
        try db.unwind(top - 1);
        const one = ms(io, u);
        u = std.Io.Timestamp.now(io, .awake);
        try db.unwind(top - 6);
        try out.print("  unwind: 1 block {d:.1} ms, 5 blocks {d:.1} ms\n", .{ one, ms(io, u) });
    }
    {
        const tm = db.timing;
        const avg = struct {
            fn f(ns: u64, n: u64) f64 {
                return @as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(n)) / 1e6;
            }
        }.f;
        try out.print("  apply phases (mean, {d} threads): storage roots {d:.1} ms (flat writes alongside {d:.1}), account root {d:.1} ms (account + storage-record writes alongside {d:.1}), rest {d:.1} ms\n", .{
            db.workers.len,               avg(tm.storage, tm.applies),        avg(tm.flat_writes, tm.applies),
            avg(tm.accounts, tm.applies), avg(tm.account_writes, tm.applies), avg(tm.rest, tm.applies),
        });
    }

    // Reopen.
    db.close();
    t0 = std.Io.Timestamp.now(io, .awake);
    db = try sdb.Db.open(gpa, dirz, .{ .record_min = record_min, .lmdb = .{ .no_sync = true } });
    try out.print("  reopen                    {d:>6.2} ms\n", .{ms(io, t0)});
    try out.flush();
    // The data file is sparse at the map size (1 TB): don't leave it around
    // for backup tools to read.
    db.close();
    db = try sdb.Db.open(gpa, dirz, .{ .lmdb = .{ .no_sync = true } }); // closed by the defer
    std.Io.Dir.cwd().deleteTree(io, dir) catch {};
}
