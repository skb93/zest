//! EIP-2124 fork identifiers: FORK_HASH = CRC32(genesis ‖ fork₁ ‖ fork₂ ‖ …) over the forks
//! already passed (each as a big-endian u64), FORK_NEXT = the next scheduled fork or 0.
//! Block-numbered forks come first, then timestamp forks (as go-ethereum / reth gather them);
//! duplicates and forks at genesis are skipped. `validate` implements the EIP's connection
//! rules with go-ethereum's head handling (a fork number above `timestamp_threshold` in
//! FORK_NEXT is compared with the head time).

const std = @import("std");
const Crc32 = std.hash.Crc32;

pub const ForkId = struct {
    hash: [4]u8,
    next: u64,

    pub fn hashInt(self: ForkId) u32 {
        return std.mem.readInt(u32, &self.hash, .big);
    }
};

pub const Schedule = struct {
    genesis: [32]u8,
    genesis_time: u64 = 0,
    /// Fork activation block numbers (any order, duplicates allowed).
    blocks: []const u64,
    /// Fork activation timestamps.
    times: []const u64,
};

/// Ethereum mainnet: Homestead … Gray Glacier by block, Shanghai … BPO2 by time.
pub const mainnet: Schedule = .{
    .genesis = @import("hex.zig").bytes(32, "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"),
    .blocks = &.{ 1_150_000, 1_920_000, 2_463_000, 2_675_000, 2_675_000, 4_370_000, 7_280_000, 7_280_000, 9_069_000, 9_200_000, 12_244_000, 12_965_000, 13_773_000, 15_050_000 },
    .times = &.{ 1_681_338_455, 1_710_338_135, 1_746_612_311, 1_764_798_551, 1_765_290_071, 1_767_747_671 },
};
pub const mainnet_network_id = 1;
/// Mainnet genesis difficulty (2^34), the total difficulty of a node that only has genesis.
pub const mainnet_genesis_td: u256 = 17_179_869_184;

/// A fork value above this is a timestamp (go-ethereum `timestampThreshold`).
pub const timestamp_threshold = 1_438_269_973;

pub const max_forks = 64;

/// The deduplicated, sorted fork list: blocks then times.
pub const Forks = struct {
    vals: [max_forks]u64 = undefined,
    n_blocks: usize = 0,
    len: usize = 0,

    pub fn slice(self: *const Forks) []const u64 {
        return self.vals[0..self.len];
    }
};

fn gather(dst: *Forks, src: []const u64, floor: u64) void {
    const start = dst.len;
    for (src) |f| {
        if (f <= floor) continue;
        if (std.mem.indexOfScalar(u64, dst.vals[start..dst.len], f) != null) continue;
        dst.vals[dst.len] = f;
        dst.len += 1;
    }
    std.mem.sort(u64, dst.vals[start..dst.len], {}, std.sort.asc(u64));
}

pub fn forks(s: *const Schedule) Forks {
    std.debug.assert(s.blocks.len + s.times.len <= max_forks);
    var f: Forks = .{};
    gather(&f, s.blocks, 0);
    f.n_blocks = f.len;
    gather(&f, s.times, s.genesis_time);
    return f;
}

fn update(crc: u32, fork: u64) u32 {
    var be: [8]u8 = undefined;
    std.mem.writeInt(u64, &be, fork, .big);
    var c: Crc32 = .{ .crc = ~crc };
    c.update(&be);
    return c.final();
}

/// sums[i] = checksum after the first i forks.
fn checksums(s: *const Schedule, f: *const Forks, out: *[max_forks + 1]u32) void {
    out[0] = Crc32.hash(&s.genesis);
    for (f.slice(), 0..) |fork, i| out[i + 1] = update(out[i], fork);
}

fn toBytes(v: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    return b;
}

/// The fork id of a node whose head is (`block`, `time`).
pub fn forkId(s: *const Schedule, block: u64, time: u64) ForkId {
    const f = forks(s);
    var hash = Crc32.hash(&s.genesis);
    for (f.slice(), 0..) |fork, i| {
        const head = if (i < f.n_blocks) block else time;
        if (head < fork) return .{ .hash = toBytes(hash), .next = fork };
        hash = update(hash, fork);
    }
    return .{ .hash = toBytes(hash), .next = 0 };
}

/// Is `hash` the fork hash of this chain at some point (genesis or after any fork)? Used to
/// accept nodes of the same network that run an older fork schedule (their early history is
/// the same chain).
pub fn isChainHash(s: *const Schedule, hash: [4]u8) bool {
    const f = forks(s);
    var sums: [max_forks + 1]u32 = undefined;
    checksums(s, &f, &sums);
    const h = std.mem.readInt(u32, &hash, .big);
    return std.mem.indexOfScalar(u32, sums[0 .. f.len + 1], h) != null;
}

pub const Verdict = enum {
    ok,
    /// Remote announced an older fork state and no (or the wrong) next fork: needs an update.
    remote_stale,
    /// Remote is on another chain, or announced a next fork we have already passed without it.
    local_incompatible_or_stale,
};

/// EIP-2124 validation of a remote fork id against the local schedule and head.
pub fn validate(s: *const Schedule, block: u64, time: u64, remote: ForkId) Verdict {
    const f = forks(s);
    var sums: [max_forks + 1]u32 = undefined;
    checksums(s, &f, &sums);
    const rh = remote.hashInt();
    const n = f.len;
    var i: usize = 0;
    while (i <= n) : (i += 1) {
        // forks[n] is a sentinel that only a head of exactly 2^64-1 passes. As in go-ethereum,
        // it is compared with the block number when there are no time forks (fuzzing: zest
        // used the time there, so a block-only chain accepted peers announcing a FORK_NEXT
        // its head block had already passed, rule 1a).
        const fork: u64 = if (i < n) f.vals[i] else std.math.maxInt(u64);
        const head = if (i < f.n_blocks or (i == n and f.n_blocks == n)) block else time;
        if (head >= fork) continue; // already passed
        // Rule 1: same current state.
        if (sums[i] == rh) {
            if (remote.next > 0 and (head >= remote.next or (remote.next > timestamp_threshold and time >= remote.next)))
                return .local_incompatible_or_stale; // 1a
            return .ok; // 1b
        }
        // Rule 2: remote is a subset of our past forks (it is syncing); its next must match ours.
        for (0..i) |j| if (sums[j] == rh) return if (f.vals[j] != remote.next) .remote_stale else .ok;
        // Rule 3: remote is a superset (we are syncing).
        for (i + 1..n + 1) |j| if (sums[j] == rh) return .ok;
        return .local_incompatible_or_stale; // Rule 4
    }
    // Head at 2^64-1 passed even the sentinel (was `unreachable`: a panic / UB on a corrupt or
    // hostile head value). go-ethereum logs "Impossible fork ID validation" and accepts.
    return .ok;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "mainnet fork ids (go-ethereum core/forkid TestCreation)" {
    const cases = [_]struct { block: u64, time: u64, hash: u32, next: u64 }{
        .{ .block = 0, .time = 0, .hash = 0xfc64ec04, .next = 1150000 },
        .{ .block = 1149999, .time = 0, .hash = 0xfc64ec04, .next = 1150000 },
        .{ .block = 1150000, .time = 0, .hash = 0x97c2c34c, .next = 1920000 },
        .{ .block = 1919999, .time = 0, .hash = 0x97c2c34c, .next = 1920000 },
        .{ .block = 1920000, .time = 0, .hash = 0x91d1f948, .next = 2463000 },
        .{ .block = 2462999, .time = 0, .hash = 0x91d1f948, .next = 2463000 },
        .{ .block = 2463000, .time = 0, .hash = 0x7a64da13, .next = 2675000 },
        .{ .block = 2674999, .time = 0, .hash = 0x7a64da13, .next = 2675000 },
        .{ .block = 2675000, .time = 0, .hash = 0x3edd5b10, .next = 4370000 },
        .{ .block = 4369999, .time = 0, .hash = 0x3edd5b10, .next = 4370000 },
        .{ .block = 4370000, .time = 0, .hash = 0xa00bc324, .next = 7280000 },
        .{ .block = 7279999, .time = 0, .hash = 0xa00bc324, .next = 7280000 },
        .{ .block = 7280000, .time = 0, .hash = 0x668db0af, .next = 9069000 },
        .{ .block = 9068999, .time = 0, .hash = 0x668db0af, .next = 9069000 },
        .{ .block = 9069000, .time = 0, .hash = 0x879d6e30, .next = 9200000 },
        .{ .block = 9199999, .time = 0, .hash = 0x879d6e30, .next = 9200000 },
        .{ .block = 9200000, .time = 0, .hash = 0xe029e991, .next = 12244000 },
        .{ .block = 12243999, .time = 0, .hash = 0xe029e991, .next = 12244000 },
        .{ .block = 12244000, .time = 0, .hash = 0x0eb440f6, .next = 12965000 },
        .{ .block = 12964999, .time = 0, .hash = 0x0eb440f6, .next = 12965000 },
        .{ .block = 12965000, .time = 0, .hash = 0xb715077d, .next = 13773000 },
        .{ .block = 13772999, .time = 0, .hash = 0xb715077d, .next = 13773000 },
        .{ .block = 13773000, .time = 0, .hash = 0x20c327fc, .next = 15050000 },
        .{ .block = 15049999, .time = 0, .hash = 0x20c327fc, .next = 15050000 },
        .{ .block = 15050000, .time = 0, .hash = 0xf0afd0e3, .next = 1681338455 },
        .{ .block = 20000000, .time = 1681338454, .hash = 0xf0afd0e3, .next = 1681338455 },
        .{ .block = 20000000, .time = 1681338455, .hash = 0xdce96c2d, .next = 1710338135 },
        .{ .block = 30000000, .time = 1710338134, .hash = 0xdce96c2d, .next = 1710338135 },
        .{ .block = 30000000, .time = 1710338135, .hash = 0x9f3d2254, .next = 1746612311 },
        .{ .block = 30000000, .time = 1746022486, .hash = 0x9f3d2254, .next = 1746612311 },
        .{ .block = 30000000, .time = 1746612311, .hash = 0xc376cf8b, .next = 1764798551 },
        .{ .block = 30000000, .time = 1764798550, .hash = 0xc376cf8b, .next = 1764798551 },
        .{ .block = 30000000, .time = 1764798551, .hash = 0x5167e2a6, .next = 1765290071 },
        .{ .block = 30000000, .time = 1765290070, .hash = 0x5167e2a6, .next = 1765290071 },
        .{ .block = 30000000, .time = 1765290071, .hash = 0xcba2a1c0, .next = 1767747671 },
        .{ .block = 30000000, .time = 1767747670, .hash = 0xcba2a1c0, .next = 1767747671 },
        .{ .block = 30000000, .time = 1767747671, .hash = 0x07c9462e, .next = 0 },
        .{ .block = 50000000, .time = 2000000000, .hash = 0x07c9462e, .next = 0 },
    };
    for (cases) |c| {
        const id = forkId(&mainnet, c.block, c.time);
        try testing.expectEqual(c.hash, id.hashInt());
        try testing.expectEqual(c.next, id.next);
    }
}

test "mainnet current fork id matches reth's eth_config (mainnet-50/config.json: 0x07c9462e)" {
    // Value recorded from reth's eth_config `current.forkId` (activation 1767747671, next null).
    try testing.expectEqual(@as(u32, 0x07c9462e), forkId(&mainnet, 26_359_721, 1_770_000_000).hashInt());
}

fn mkId(hash: u32, next: u64) ForkId {
    return .{ .hash = toBytes(hash), .next = next };
}

test "fork id validation (go-ethereum core/forkid TestValidation, mainnet timestamp cases)" {
    const max = std.math.maxInt(u64);
    const cases = [_]struct { block: u64, time: u64, id: ForkId, want: Verdict }{
        .{ .block = 15050000, .time = 0, .id = mkId(0xf0afd0e3, 0), .want = .ok },
        .{ .block = 15050000, .time = 0, .id = mkId(0xf0afd0e3, 1681338455), .want = .ok },
        .{ .block = 15050000, .time = 0, .id = mkId(0xf0afd0e3, max), .want = .ok },
        .{ .block = 20000000, .time = 1681338455, .id = mkId(0xf0afd0e3, 1681338455), .want = .ok },
        .{ .block = 20123456, .time = 1681338456, .id = mkId(0xf0afd0e3, 1681338455), .want = .ok },
        .{ .block = 20000000, .time = 1681338455, .id = mkId(0x20c327fc, 15050000), .want = .ok },
        .{ .block = 15050000, .time = 0, .id = mkId(0xdce96c2d, 0), .want = .ok },
        .{ .block = 13773000, .time = 0, .id = mkId(0xf0afd0e3, 0), .want = .ok },
        .{ .block = 20000000, .time = 1681338455, .id = mkId(0xf0afd0e3, 0), .want = .remote_stale },
        .{ .block = 15050000, .time = 0, .id = mkId(update(0xf0afd0e3, max), 0), .want = .local_incompatible_or_stale },
        .{ .block = 15050000, .time = 0, .id = mkId(update(0xdce96c2d, max), 0), .want = .local_incompatible_or_stale },
        .{ .block = 888888888, .time = 1660000000, .id = mkId(0xf0afd0e3, 1660000000), .want = .local_incompatible_or_stale },
        .{ .block = 19999999, .time = 1667999999, .id = mkId(0xf0afd0e3, 1667999999), .want = .local_incompatible_or_stale },
        .{ .block = 20000000, .time = 1681338455, .id = mkId(0xdce96c2d, 0), .want = .ok },
        .{ .block = 20000000, .time = 1681338455, .id = mkId(0xdce96c2d, max), .want = .ok },
        .{ .block = 20000000, .time = 1668000000, .id = mkId(0xdce96c2d, 0), .want = .ok },
        .{ .block = 20000000, .time = 1668000000, .id = mkId(0xdce96c2d, 1710338135), .want = .ok },
        .{ .block = 20000000, .time = 1668000000, .id = mkId(0xdce96c2d, max), .want = .ok },
        .{ .block = 21000000, .time = 1710338135, .id = mkId(0xdce96c2d, 1710338135), .want = .ok },
        .{ .block = 21123456, .time = 1710338136, .id = mkId(0xdce96c2d, 1710338135), .want = .ok },
        .{ .block = 0, .time = 0, .id = mkId(0x3edd5b10, 1710338135), .want = .ok },
        .{ .block = 21000000, .time = 1700000000, .id = mkId(0x9f3d2254, 0), .want = .ok },
        .{ .block = 21000000, .time = 1678000000, .id = mkId(0xc376cf8b, 0), .want = .ok },
        .{ .block = 21000000, .time = 1710338135, .id = mkId(0xdce96c2d, 0), .want = .remote_stale },
        .{ .block = 20000000, .time = 1681338455, .id = mkId(update(0xdce96c2d, max), 0), .want = .local_incompatible_or_stale },
        // A zest node at genesis announcing Frontier + Homestead next: a syncing remote, accepted
        // by an up-to-date node (rule 2), and the up-to-date id is accepted by the genesis node (rule 3).
        .{ .block = 23000000, .time = 1770000000, .id = mkId(0xfc64ec04, 1150000), .want = .ok },
        .{ .block = 0, .time = 0, .id = mkId(0x07c9462e, 0), .want = .ok },
        // Wrong next for a subset hash → stale; unknown hash → incompatible.
        .{ .block = 23000000, .time = 1770000000, .id = mkId(0xfc64ec04, 1150001), .want = .remote_stale },
        .{ .block = 23000000, .time = 1770000000, .id = mkId(0xdeadbeef, 0), .want = .local_incompatible_or_stale },
    };
    for (cases, 0..) |c, i| {
        const got = validate(&mainnet, c.block, c.time, c.id);
        if (got != c.want) {
            std.debug.print("case {d}: got {s} want {s}\n", .{ i, @tagName(got), @tagName(c.want) });
            return error.TestUnexpectedResult;
        }
    }
}

test "fork id validation: block-only schedule sentinel, head at 2^64-1 (fuzz regressions)" {
    const max = std.math.maxInt(u64);
    const s: Schedule = .{ .genesis = @splat(7), .blocks = &.{ 10, 20 }, .times = &.{} };
    const now = forkId(&s, 30, 0); // past both forks
    // Same state, remote announces block 25 as its next fork: our head block 30 passed it (1a).
    try std.testing.expectEqual(Verdict.local_incompatible_or_stale, validate(&s, 30, 0, .{ .hash = now.hash, .next = 25 }));
    try std.testing.expectEqual(Verdict.ok, validate(&s, 30, 0, .{ .hash = now.hash, .next = 31 }));
    // A head of 2^64-1 passes the sentinel too: accepted as go-ethereum does (was `unreachable`).
    try std.testing.expectEqual(Verdict.ok, validate(&s, max, 0, .{ .hash = now.hash, .next = 0 }));
    try std.testing.expectEqual(Verdict.ok, validate(&mainnet, max, max, mkId(0xdeadbeef, 0)));
}
