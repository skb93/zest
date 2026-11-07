//! Shared pieces of the EEST fixture runners (`zest-blocktest`, `zest-enginetest`):
//! fixture-file collection, per-directory totals, hex helpers for the fixture
//! JSON, pre-state loading, and the per-block fork choice of transition networks.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const json = std.json;
const Allocator = std.mem.Allocator;
const Fork = zest.evm.interpreter.Fork;

pub const Stats = struct {
    pass: usize = 0,
    fail: usize = 0,
    unsupported: usize = 0,
    pub fn add(a: *Stats, b: Stats) void {
        a.pass += b.pass;
        a.fail += b.fail;
        a.unsupported += b.unsupported;
    }
};

pub fn parseFork(name: []const u8) !Fork {
    if (std.mem.eql(u8, name, "Osaka")) return .osaka;
    if (std.mem.eql(u8, name, "Prague")) return .prague;
    return error.UnsupportedFork;
}

/// Every `.json` file under each path (or the path itself), sorted.
pub fn collect(io: std.Io, arena: Allocator, path: []const u8, out: *std.ArrayList([]const u8)) !void {
    if (std.mem.endsWith(u8, path, ".json")) return out.append(arena, path);
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(arena);
    while (try walker.next(io)) |e| {
        if (e.kind == .file and std.mem.endsWith(u8, e.path, ".json"))
            try out.append(arena, try std.fs.path.join(arena, &.{ path, e.path }));
    }
}

pub fn sortPaths(files: [][]const u8) void {
    std.sort.pdq([]const u8, files, {}, struct {
        fn f(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.f);
}

/// `<fork>/<eip dir>` part of a fixture path, after `marker` (e.g. "blockchain_tests/").
fn dirKey(path: []const u8, marker: []const u8) []const u8 {
    const start = if (std.mem.indexOf(u8, path, marker)) |p| p + marker.len else 0;
    var slashes: usize = 0;
    var j = start;
    while (j < path.len) : (j += 1) if (path[j] == '/') {
        slashes += 1;
        if (slashes == 2) return path[start..j];
    };
    return path[start..];
}

/// Print per-directory lines (only failing ones unless `verbose`) and the
/// TOTAL line; exit non-zero on any failure or when nothing ran.
pub fn report(io: std.Io, arena: Allocator, files: []const []const u8, per_file: []const Stats, marker: []const u8, fork: []const u8, verbose: bool) !void {
    var dirs: std.array_hash_map.String(Stats) = .empty;
    var total: Stats = .{};
    for (files, per_file) |f, s| {
        total.add(s);
        const gop = try dirs.getOrPut(arena, dirKey(f, marker));
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.add(s);
    }
    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), io, &buf);
    const out = &w.interface;
    for (dirs.keys(), dirs.values()) |k, s| {
        if (s.fail == 0 and !verbose) continue;
        try out.print("{s:<60} pass {d:>6}  fail {d:>5}  unsupported {d:>5}\n", .{ k, s.pass, s.fail, s.unsupported });
    }
    try out.print("TOTAL ({s}): pass {d}  fail {d}  unsupported {d}\n", .{ fork, total.pass, total.fail, total.unsupported });
    try out.flush();
    // Non-zero exit on any failure (or nothing run), so `a && b` verification chains stop.
    if (total.fail > 0 or total.pass == 0) std.process.exit(1);
}

// --- fixture JSON (lenient hex: "0x00" style quantities appear in fixtures) ---

pub fn hexU256(s: []const u8) !u256 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}
pub fn hexU64(s: []const u8) !u64 {
    return std.math.cast(u64, try hexU256(s)) orelse error.Overflow;
}
pub fn hexBytes(ar: Allocator, s: []const u8) ![]u8 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    const out = try ar.alloc(u8, h.len / 2);
    return std.fmt.hexToBytes(out, h);
}
pub fn hexFixed(comptime n: usize, s: []const u8) ![n]u8 {
    if (s.len != 2 + 2 * n) return error.InvalidLength;
    var a: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&a, s[2..]);
    return a;
}
pub fn hexAddr(s: []const u8) !P.Address {
    return hexFixed(20, s);
}
pub fn hexHash(s: []const u8) !P.Hash {
    return hexFixed(32, s);
}

/// Load a fixture `pre` / `postState` allocation into `st` (then `endTx`).
pub fn loadAlloc(gpa: Allocator, ar: Allocator, st: *State, alloc: json.ObjectMap) !void {
    var pit = alloc.iterator();
    while (pit.next()) |kv| {
        const a = kv.value_ptr.object;
        const acct = try st.getOrCreate(try hexAddr(kv.key_ptr.*));
        acct.nonce = try hexU64(a.get("nonce").?.string);
        acct.balance = try hexU256(a.get("balance").?.string);
        const code = try hexBytes(ar, a.get("code").?.string);
        if (code.len > 0) {
            acct.code = code;
            acct.code_hash = P.keccak(code);
        }
        var sit = a.get("storage").?.object.iterator();
        while (sit.next()) |s| {
            const v = try hexU256(s.value_ptr.string);
            if (v != 0) try acct.storage.put(gpa, try hexU256(s.key_ptr.*), v);
        }
    }
    st.endTx();
}

// --- networks and fork choice ---

/// `<A>To<B>AtTime15k` or a single fork name.
pub const Network = struct {
    from: []const u8,
    to: ?[]const u8 = null,

    pub const switch_time: u64 = 15_000;
    const suffix = "AtTime15k";

    pub fn parse(s: []const u8) Network {
        if (std.mem.endsWith(u8, s, suffix)) {
            if (std.mem.indexOf(u8, s, "To")) |i| return .{ .from = s[0..i], .to = s[i + 2 .. s.len - suffix.len] };
        }
        return .{ .from = s };
    }

    /// Both sides implemented by zest, and the fork the network ends in.
    pub fn supported(n: Network) ?Fork {
        _ = forkOf(n.from) orelse return null;
        return forkOf(n.to orelse n.from);
    }
};

/// Execution rules for a fork name; BPO forks only change the blob schedule.
pub fn forkOf(name: []const u8) ?Fork {
    if (std.mem.eql(u8, name, "Prague")) return .prague;
    if (std.mem.eql(u8, name, "Osaka")) return .osaka;
    if (name.len == 4 and std.mem.startsWith(u8, name, "BPO") and std.ascii.isDigit(name[3])) return .osaka;
    return null;
}

pub fn forkConfig(cfg_j: json.ObjectMap, name: []const u8) !blk.Config {
    const sched = (cfg_j.get("blobSchedule").?.object.get(name) orelse return error.MissingBlobSchedule).object;
    return .{
        .fork = forkOf(name).?,
        .chain_id = try hexU256(cfg_j.get("chainid").?.string),
        .blobs = .{
            .target = try hexU64(sched.get("target").?.string),
            .max = try hexU64(sched.get("max").?.string),
            .update_fraction = try hexU64(sched.get("baseFeeUpdateFraction").?.string),
        },
    };
}

/// The two configurations of a (possibly transition) network.
pub const Schedule = struct {
    from: blk.Config,
    to: blk.Config,

    pub fn init(cfg_j: json.ObjectMap, net: Network) !Schedule {
        const from = try forkConfig(cfg_j, net.from);
        return .{ .from = from, .to = if (net.to) |name| try forkConfig(cfg_j, name) else from };
    }

    /// The fork is chosen by the block's own timestamp; its parent may still be on the old fork.
    pub fn at(s: *const Schedule, timestamp: u64) *const blk.Config {
        return if (timestamp >= Network.switch_time) &s.to else &s.from;
    }
};
