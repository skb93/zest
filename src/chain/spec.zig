//! Chain specification: chain id and the fork schedule, i.e. which rules
//! (`block.Config`) apply to a block with a given timestamp.
//!
//! Post-merge forks activate by timestamp. zest implements the Shanghai,
//! Cancun, Prague and Osaka rules; a blob-parameter-only fork (EIP-7892: BPO1,
//! BPO2, ...) runs the Osaka rules with its own blob schedule. Shanghai has no
//! blob schedule (all zero). Earlier (block-number) forks are listed only for
//! the EIP-2124 fork id: `configAt` returns null before the first timestamp fork.
//!
//! Built-in: `mainnet` (every number cross-checked by the fork-id unit test
//! below against reth's `eth_config`, EIP-7910, on this host) and `hoodi`
//! (sources next to it). `fromGenesis` reads a geth-format genesis config.
//! `fromFixture` builds the spec of an EEST fixture network (`Osaka`,
//! `PragueToOsakaAtTime15k`, ...), so the test runners take the same path.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("block.zig");
const interp = @import("../evm/interpreter.zig");
const Fork = interp.Fork;
const BlobSchedule = blk.BlobSchedule;
const Hash = P.Hash;

pub const Activation = struct {
    name: []const u8,
    /// First block timestamp the fork governs.
    time: u64,
    /// Execution rules; null for forks zest does not implement.
    rules: ?Fork,
    /// EIP-4844/7892 blob parameters (zero for forks without blobs: Shanghai).
    blobs: BlobSchedule = .{ .target = 0, .max = 0, .update_fraction = 0 },
};

pub const ChainSpec = struct {
    chain_id: u256,
    /// Timestamp forks, strictly ascending by `time`. A timestamp before the
    /// first entry is not covered (pre-Shanghai history).
    forks: []const Activation,
    /// Genesis hash and pre-merge block-number forks: only needed for the fork id.
    genesis_hash: ?Hash = null,
    block_forks: []const u64 = &.{},

    /// The fork that governs a block with timestamp `ts` (null: before the first fork).
    pub fn activationAt(s: *const ChainSpec, ts: u64) ?*const Activation {
        var i = s.forks.len;
        while (i > 0) {
            i -= 1;
            if (s.forks[i].time <= ts) return &s.forks[i];
        }
        return null;
    }

    /// Rules for a block with timestamp `ts`; null when zest does not implement that fork.
    pub fn configAt(s: *const ChainSpec, ts: u64) ?blk.Config {
        const a = s.activationAt(ts) orelse return null;
        return .{ .fork = a.rules orelse return null, .chain_id = s.chain_id, .blobs = a.blobs };
    }

    /// Every fork in the schedule is implemented (a test network zest can run end to end).
    pub fn supportsAll(s: *const ChainSpec) bool {
        for (s.forks) |a| if (a.rules == null) return false;
        return s.forks.len > 0;
    }

    /// Rules of the last fork in the schedule.
    pub fn finalRules(s: *const ChainSpec) ?Fork {
        if (s.forks.len == 0) return null;
        return s.forks[s.forks.len - 1].rules;
    }

    pub fn check(s: *const ChainSpec) error{InvalidChainSpec}!void {
        if (s.forks.len == 0) return error.InvalidChainSpec;
        for (s.forks[1..], s.forks[0 .. s.forks.len - 1]) |b, a| if (b.time <= a.time) return error.InvalidChainSpec;
        for (s.forks) |a| {
            const r = a.rules orelse continue;
            if (!r.atLeast(.cancun)) {
                // Shanghai: no blobs.
                if (a.blobs.max != 0 or a.blobs.target != 0) return error.InvalidChainSpec;
            } else if (a.blobs.max == 0 or a.blobs.update_fraction == 0 or a.blobs.target > a.blobs.max) return error.InvalidChainSpec;
        }
    }

    pub const ForkId = struct { hash: [4]u8, next: u64 };

    /// EIP-2124 fork id of a node whose head is block `number` at `time`:
    /// CRC32 over the genesis hash and every fork already active (block forks
    /// by number, then timestamp forks; duplicates and genesis forks skipped),
    /// and the first fork still ahead (0 if none).
    pub fn forkId(s: *const ChainSpec, number: u64, time: u64) error{NoGenesisHash}!ForkId {
        var crc = std.hash.Crc32.init();
        crc.update(&(s.genesis_hash orelse return error.NoGenesisHash));
        var last: u64 = 0;
        for (s.block_forks) |b| {
            if (b == 0 or b == last) continue;
            last = b;
            if (b > number) return .{ .hash = hashBytes(crc.final()), .next = b };
            crc.update(&std.mem.toBytes(std.mem.nativeToBig(u64, b)));
        }
        last = 0;
        for (s.forks) |a| {
            if (a.time == 0 or a.time == last) continue;
            last = a.time;
            if (a.time > time) return .{ .hash = hashBytes(crc.final()), .next = a.time };
            crc.update(&std.mem.toBytes(std.mem.nativeToBig(u64, a.time)));
        }
        return .{ .hash = hashBytes(crc.final()), .next = 0 };
    }
};

fn hashBytes(v: u32) [4]u8 {
    return std.mem.toBytes(std.mem.nativeToBig(u32, v));
}

/// Rules for a fork name as EEST and eth_config spell it; BPO forks change only the blob schedule.
pub fn rulesOf(name: []const u8) ?Fork {
    if (std.ascii.eqlIgnoreCase(name, "Shanghai")) return .shanghai;
    if (std.ascii.eqlIgnoreCase(name, "Cancun")) return .cancun;
    if (std.ascii.eqlIgnoreCase(name, "Prague")) return .prague;
    if (std.ascii.eqlIgnoreCase(name, "Osaka")) return .osaka;
    if (name.len >= 4 and std.ascii.eqlIgnoreCase(name[0..3], "BPO")) {
        for (name[3..]) |c| if (!std.ascii.isDigit(c)) return null;
        return .osaka;
    }
    return null;
}

// --- mainnet ---------------------------------------------------------------
//
// Sources (checked 2026-11-07):
//  * reth on this host, `eth_config` over IPC (/home/eth/zest-vectors/mainnet-50/config.json):
//    current = BPO2, activationTime 1767747671, blobSchedule 14/21/11684671, chainId 1,
//    forkId 0x07c9462e. The fork id is a CRC over *every* activation, so it pins all
//    timestamps below (unit test "mainnet fork ids").
//  * ethrex v30 binary on this host (embedded mainnet genesis config): shanghaiTime 1681338455,
//    cancunTime 1710338135, pragueTime 1746612311, osakaTime 1764798551, bpo1Time 1765290071,
//    bpo2Time 1767747671; blobSchedule cancun 3/6/3338477, prague and osaka 6/9/5007716,
//    bpo1 10/15/8346193, bpo2 14/21/11684671.

pub const mainnet_genesis_hash: Hash = P.hexBytes(32, "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3");

/// Homestead, DAO, Tangerine Whistle, Spurious Dragon, Byzantium, Constantinople = Petersburg,
/// Istanbul, Muir Glacier, Berlin, London, Arrow Glacier, Gray Glacier.
const mainnet_block_forks = [_]u64{ 1_150_000, 1_920_000, 2_463_000, 2_675_000, 4_370_000, 7_280_000, 7_280_000, 9_069_000, 9_200_000, 12_244_000, 12_965_000, 13_773_000, 15_050_000 };

const mainnet_forks = [_]Activation{
    .{ .name = "Shanghai", .time = 1_681_338_455, .rules = .shanghai },
    .{ .name = "Cancun", .time = 1_710_338_135, .rules = .cancun, .blobs = .{ .target = 3, .max = 6, .update_fraction = 3_338_477 } },
    .{ .name = "Prague", .time = 1_746_612_311, .rules = .prague, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } },
    .{ .name = "Osaka", .time = 1_764_798_551, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } },
    .{ .name = "BPO1", .time = 1_765_290_071, .rules = .osaka, .blobs = .{ .target = 10, .max = 15, .update_fraction = 8_346_193 } },
    .{ .name = "BPO2", .time = 1_767_747_671, .rules = .osaka, .blobs = .{ .target = 14, .max = 21, .update_fraction = 11_684_671 } },
};

pub const mainnet: ChainSpec = .{
    .chain_id = 1,
    .forks = &mainnet_forks,
    .genesis_hash = mainnet_genesis_hash,
    .block_forks = &mainnet_block_forks,
};

// --- Hoodi ---------------------------------------------------------------------
//
// Sources (checked 2026-11-08):
//  * eth-clients/hoodi `metadata/genesis.json` (the EL genesis every client ships;
//    copy in /home/eth/zest-vectors/hoodi/genesis.json, fetched by tools/fetch-hoodi-genesis.sh):
//    chainId 560048, shanghaiTime 0, cancunTime 0, pragueTime 1742999832, osakaTime 1761677592,
//    bpo1Time 1762365720, bpo2Time 1762955544; blobSchedule cancun 3/6/3338477,
//    prague 6/9/5007716 (Osaka has no entry: it inherits Prague's, EIP-7892),
//    bpo1 10/15/8346193, bpo2 14/21/11684671.
//  * eth-clients/hoodi `metadata/config.yaml` (CL): genesis 1742212800 + GENESIS_DELAY 600 =
//    1742213400; ELECTRA_FORK_EPOCH 2048, FULU_FORK_EPOCH 50688, BLOB_SCHEDULE epochs 52480
//    (max 15) and 54016 (max 21): × 384 s per epoch + 1742213400 = the four times above.
//  * Announcements: EF blog "Hoodi" (2025-03-18): Pectra at epoch 2048, 2025-03-26 14:37:12 UTC
//    (= 1742999832); Lodestar v1.35.0 release notes: Hoodi Fusaka at epoch 50688,
//    2025-10-28 18:53:12 UTC (= 1761677592).
//  * Genesis hash: eth-clients/hoodi `metadata/deposit_contract_block_hash.txt` (deposit contract
//    block 0), `eth_getBlockByNumber(0)` of rpc.hoodi.ethpandaops.io, and zest's own header
//    computed from genesis.json (`chain.genesis`, test in tools/syncrpc.zig) all agree.

pub const hoodi_genesis_hash: Hash = P.hexBytes(32, "bbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b");

const hoodi_forks = [_]Activation{
    // Shanghai is also at genesis (time 0): the later fork at the same time governs.
    .{ .name = "Cancun", .time = 0, .rules = .cancun, .blobs = .{ .target = 3, .max = 6, .update_fraction = 3_338_477 } },
    .{ .name = "Prague", .time = 1_742_999_832, .rules = .prague, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } },
    .{ .name = "Osaka", .time = 1_761_677_592, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } },
    .{ .name = "BPO1", .time = 1_762_365_720, .rules = .osaka, .blobs = .{ .target = 10, .max = 15, .update_fraction = 8_346_193 } },
    .{ .name = "BPO2", .time = 1_762_955_544, .rules = .osaka, .blobs = .{ .target = 14, .max = 21, .update_fraction = 11_684_671 } },
};

pub const hoodi: ChainSpec = .{
    .chain_id = 560_048,
    .forks = &hoodi_forks,
    .genesis_hash = hoodi_genesis_hash,
};

// --- geth-format genesis config ------------------------------------------------

/// Timestamp forks a geth `config` object can name, in activation order, and the
/// key of each one's `blobSchedule` entry.
const genesis_time_forks = [_]struct { key: []const u8, name: []const u8, blob_key: ?[]const u8 }{
    .{ .key = "shanghaiTime", .name = "Shanghai", .blob_key = null },
    .{ .key = "cancunTime", .name = "Cancun", .blob_key = "cancun" },
    .{ .key = "pragueTime", .name = "Prague", .blob_key = "prague" },
    .{ .key = "osakaTime", .name = "Osaka", .blob_key = "osaka" },
    .{ .key = "bpo1Time", .name = "BPO1", .blob_key = "bpo1" },
    .{ .key = "bpo2Time", .name = "BPO2", .blob_key = "bpo2" },
    .{ .key = "bpo3Time", .name = "BPO3", .blob_key = "bpo3" },
    .{ .key = "bpo4Time", .name = "BPO4", .blob_key = "bpo4" },
    .{ .key = "bpo5Time", .name = "BPO5", .blob_key = "bpo5" },
};

/// Pre-merge block forks a geth `config` object can name (for the fork id).
const genesis_block_forks = [_][]const u8{
    "homesteadBlock",      "daoForkBlock",   "eip150Block",    "eip155Block", "eip158Block",
    "byzantiumBlock",      "constantinopleBlock", "petersburgBlock", "istanbulBlock", "muirGlacierBlock",
    "berlinBlock",         "londonBlock",    "arrowGlacierBlock", "grayGlacierBlock", "mergeNetsplitBlock",
};

/// Spec from a geth-format genesis `config` object (chainId, `<fork>Time`,
/// `blobSchedule`). Forks at the same timestamp collapse to the last one (it
/// governs); a fork without its own blob schedule inherits the previous one
/// (EIP-7892). Every implemented fork from Cancun on must end up with a blob
/// schedule (Shanghai has none).
/// `genesis_hash` is left null (the caller computes it). Memory from `ar`.
pub fn fromGenesis(ar: Allocator, config: std.json.ObjectMap) !ChainSpec {
    const chain_id = try jsonU256(config.get("chainId") orelse return error.MissingChainId);
    const sched = if (config.get("blobSchedule")) |v| switch (v) {
        .object => |o| o,
        else => return error.InvalidBlobSchedule,
    } else null;
    var forks: std.ArrayList(Activation) = .empty;
    var blobs: BlobSchedule = .{ .target = 0, .max = 0, .update_fraction = 0 };
    for (genesis_time_forks) |f| {
        const tv = config.get(f.key) orelse continue;
        const time = std.math.cast(u64, try jsonU256(tv)) orelse return error.Overflow;
        if (f.blob_key) |k| if (sched) |sc| if (sc.get(k)) |b| {
            const o = switch (b) {
                .object => |o| o,
                else => return error.InvalidBlobSchedule,
            };
            blobs = .{
                .target = try hexU64(o.get("target") orelse return error.InvalidBlobSchedule),
                .max = try hexU64(o.get("max") orelse return error.InvalidBlobSchedule),
                .update_fraction = try hexU64(o.get("baseFeeUpdateFraction") orelse return error.InvalidBlobSchedule),
            };
        };
        const a: Activation = .{ .name = f.name, .time = time, .rules = rulesOf(f.name), .blobs = if (f.blob_key == null) .{ .target = 0, .max = 0, .update_fraction = 0 } else blobs };
        if (forks.items.len > 0) {
            const last = &forks.items[forks.items.len - 1];
            if (time < last.time) return error.InvalidChainSpec;
            if (time == last.time) {
                last.* = a;
                continue;
            }
        }
        try forks.append(ar, a);
    }
    var block_forks: std.ArrayList(u64) = .empty;
    for (genesis_block_forks) |k| if (config.get(k)) |v| {
        if (v == .null) continue;
        try block_forks.append(ar, std.math.cast(u64, try jsonU256(v)) orelse return error.Overflow);
    };
    const spec: ChainSpec = .{ .chain_id = chain_id, .forks = forks.items, .block_forks = block_forks.items };
    try spec.check();
    return spec;
}

/// A JSON number or a decimal / 0x-hex string.
fn jsonU256(v: std.json.Value) !u256 {
    return switch (v) {
        .integer => |i| std.math.cast(u256, i) orelse error.Overflow,
        .string => |s| if (std.mem.startsWith(u8, s, "0x")) hexU256(s) else std.fmt.parseInt(u256, s, 10),
        .number_string => |s| std.fmt.parseInt(u256, s, 10),
        else => error.InvalidNumber,
    };
}

// --- EEST fixtures -----------------------------------------------------------

/// Fork switch time of EEST transition networks (`<A>To<B>AtTime15k`).
pub const fixture_switch_time: u64 = 15_000;

/// Spec of an EEST fixture: `network` is a fork name or `<A>To<B>AtTime15k`;
/// `config` is the fixture's `config` object (`chainid`, `blobSchedule`).
/// Unimplemented forks get `rules = null` (check `supportsAll`). Memory from `ar`.
pub fn fromFixture(ar: Allocator, network: []const u8, config: std.json.ObjectMap) !ChainSpec {
    const suffix = "AtTime15k";
    var names: [2][]const u8 = .{ network, "" };
    var n: usize = 1;
    if (std.mem.endsWith(u8, network, suffix)) {
        if (std.mem.indexOf(u8, network, "To")) |i| {
            names = .{ network[0..i], network[i + 2 .. network.len - suffix.len] };
            n = 2;
        }
    }
    const forks = try ar.alloc(Activation, n);
    const sched = if (config.get("blobSchedule")) |v| v.object else null;
    var spec: ChainSpec = .{ .chain_id = 0, .forks = forks };
    for (forks, names[0..n], 0..) |*a, name, i| {
        a.* = .{ .name = name, .time = if (i == 0) 0 else fixture_switch_time, .rules = rulesOf(name) };
    }
    // Only implemented networks need (and are checked for) chain parameters.
    if (!spec.supportsAll()) return spec;
    for (forks) |*a| {
        if (!a.rules.?.atLeast(.cancun)) continue; // Shanghai: no blob schedule
        const v = (if (sched) |s| s.get(a.name) else null) orelse return error.MissingBlobSchedule;
        a.blobs = .{
            .target = try hexU64(v.object.get("target") orelse return error.InvalidBlobSchedule),
            .max = try hexU64(v.object.get("max") orelse return error.InvalidBlobSchedule),
            .update_fraction = try hexU64(v.object.get("baseFeeUpdateFraction") orelse return error.InvalidBlobSchedule),
        };
    }
    spec.chain_id = try hexU256((config.get("chainid") orelse return error.MissingChainId).string);
    try spec.check();
    return spec;
}

fn hexU256(s: []const u8) !u256 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}

fn hexU64(v: std.json.Value) !u64 {
    return switch (v) {
        .string => |s| std.math.cast(u64, try hexU256(s)) orelse error.Overflow,
        .integer => |i| std.math.cast(u64, i) orelse error.Overflow,
        else => error.InvalidBlobSchedule,
    };
}

// --- tests -------------------------------------------------------------------

const testing = std.testing;

test "mainnet: valid schedule, boundaries exactly at activation and one second before" {
    try mainnet.check();
    try testing.expect(mainnet.supportsAll());
    for (mainnet.forks, 0..) |a, i| {
        const at = mainnet.configAt(a.time);
        const before = mainnet.configAt(a.time - 1);
        try testing.expectEqualStrings(a.name, mainnet.activationAt(a.time).?.name);
        if (a.rules) |r| {
            try testing.expectEqual(r, at.?.fork);
            try testing.expectEqual(a.blobs, at.?.blobs);
            try testing.expectEqual(@as(u256, 1), at.?.chain_id);
        } else try testing.expect(at == null);
        // One second before, the previous fork still governs (every activation changes something).
        try testing.expectEqualStrings(if (i == 0) "" else mainnet.forks[i - 1].name, if (mainnet.activationAt(a.time - 1)) |p| p.name else "");
        if (before != null and at != null) try testing.expect(!std.meta.eql(before.?, at.?));
    }
    try testing.expect(mainnet.activationAt(1_681_338_454) == null); // pre-Shanghai: not covered
    try testing.expect(mainnet.configAt(1_681_338_454) == null); // last Paris second: no rules
    try testing.expectEqual(Fork.shanghai, mainnet.configAt(1_681_338_455).?.fork);
    try testing.expectEqual(Fork.shanghai, mainnet.configAt(1_710_338_134).?.fork); // last Shanghai second
    try testing.expectEqual(@as(u64, 0), mainnet.configAt(1_710_338_134).?.blobs.max);
    try testing.expectEqual(Fork.cancun, mainnet.configAt(1_710_338_135).?.fork);
    try testing.expectEqual(Fork.cancun, mainnet.configAt(1_746_612_310).?.fork); // last Cancun second
    try testing.expectEqual(@as(u64, 3_338_477), mainnet.configAt(1_746_612_310).?.blobs.update_fraction);
    try testing.expectEqual(Fork.prague, mainnet.configAt(1_746_612_311).?.fork);
    try testing.expectEqual(Fork.prague, mainnet.configAt(1_764_798_550).?.fork);
    try testing.expectEqual(Fork.osaka, mainnet.configAt(1_764_798_551).?.fork);
    try testing.expectEqual(@as(u64, 9), mainnet.configAt(1_765_290_070).?.blobs.max);
    try testing.expectEqual(@as(u64, 15), mainnet.configAt(1_765_290_071).?.blobs.max);
    try testing.expectEqual(@as(u64, 15), mainnet.configAt(1_767_747_670).?.blobs.max);
    const bpo2 = mainnet.configAt(1_767_747_671).?;
    try testing.expectEqual(BlobSchedule{ .target = 14, .max = 21, .update_fraction = 11_684_671 }, bpo2.blobs);
    try testing.expectEqual(bpo2, mainnet.configAt(std.math.maxInt(u64)).?);
}

test "mainnet fork ids (EIP-2124) match published values and reth's eth_config" {
    const cases = [_]struct { number: u64, time: u64, hash: u32, next: u64 }{
        .{ .number = 0, .time = 0, .hash = 0xfc64ec04, .next = 1_150_000 }, // Frontier (EIP-2124 table)
        .{ .number = 15_050_000, .time = 0, .hash = 0xf0afd0e3, .next = 1_681_338_455 }, // Gray Glacier
        .{ .number = 20_000_000, .time = 1_710_338_135, .hash = 0x9f3d2254, .next = 1_746_612_311 }, // Cancun
        .{ .number = 22_431_084, .time = 1_746_612_311, .hash = 0xc376cf8b, .next = 1_764_798_551 }, // Prague
        .{ .number = 23_935_694, .time = 1_764_798_551, .hash = 0x5167e2a6, .next = 1_765_290_071 }, // Osaka
        .{ .number = 23_975_778, .time = 1_765_290_071, .hash = 0xcba2a1c0, .next = 1_767_747_671 }, // BPO1
        .{ .number = 26_359_721, .time = 1_767_747_671, .hash = 0x07c9462e, .next = 0 }, // BPO2 = reth eth_config forkId
    };
    for (cases) |c| {
        const id = try mainnet.forkId(c.number, c.time);
        try testing.expectEqual(c.hash, std.mem.readInt(u32, &id.hash, .big));
        try testing.expectEqual(c.next, id.next);
    }
    // One second before Osaka the id is still Prague's.
    try testing.expectEqual(@as(u32, 0xc376cf8b), std.mem.readInt(u32, &(try mainnet.forkId(23_935_693, 1_764_798_550)).hash, .big));
}

test "fromFixture: single fork, transition and unsupported networks" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const cfg_src =
        \\{"chainid":"0x01","blobSchedule":{
        \\ "Cancun":{"target":"0x03","max":"0x06","baseFeeUpdateFraction":"0x32f0ed"},
        \\ "Prague":{"target":"0x06","max":"0x09","baseFeeUpdateFraction":"0x4c6964"},
        \\ "Osaka":{"target":"0x06","max":"0x09","baseFeeUpdateFraction":"0x4c6964"},
        \\ "BPO1":{"target":"0x0a","max":"0x0f","baseFeeUpdateFraction":"0x7f5a51"}}}
    ;
    const cfg = (try std.json.parseFromSliceLeaky(std.json.Value, ar, cfg_src, .{})).object;

    const osaka = try fromFixture(ar, "Osaka", cfg);
    try testing.expect(osaka.supportsAll());
    try testing.expectEqual(Fork.osaka, osaka.configAt(0).?.fork);
    try testing.expectEqual(Fork.osaka, osaka.finalRules().?);

    const t = try fromFixture(ar, "OsakaToBPO1AtTime15k", cfg);
    try testing.expect(t.supportsAll());
    try testing.expectEqual(@as(u64, 9), t.configAt(14_999).?.blobs.max);
    try testing.expectEqual(@as(u64, 15), t.configAt(15_000).?.blobs.max);
    try testing.expectEqual(@as(u64, 8_346_193), t.configAt(15_000).?.blobs.update_fraction);

    const pt = try fromFixture(ar, "PragueToOsakaAtTime15k", cfg);
    try testing.expectEqual(Fork.prague, pt.configAt(14_999).?.fork);
    try testing.expectEqual(Fork.osaka, pt.configAt(15_000).?.fork);

    const cp = try fromFixture(ar, "CancunToPragueAtTime15k", cfg);
    try testing.expect(cp.supportsAll());
    try testing.expectEqual(Fork.cancun, cp.configAt(14_999).?.fork);
    try testing.expectEqual(@as(u64, 6), cp.configAt(14_999).?.blobs.max);
    try testing.expectEqual(Fork.prague, cp.configAt(15_000).?.fork);
    try testing.expectEqual(@as(u64, 9), cp.configAt(15_000).?.blobs.max);
    try testing.expectEqual(Fork.prague, cp.finalRules().?);
    try testing.expect((try fromFixture(ar, "Cancun", cfg)).supportsAll());
    const sc = try fromFixture(ar, "ShanghaiToCancunAtTime15k", cfg);
    try testing.expect(sc.supportsAll());
    try testing.expectEqual(Fork.shanghai, sc.configAt(14_999).?.fork);
    try testing.expectEqual(@as(u64, 0), sc.configAt(14_999).?.blobs.max);
    try testing.expectEqual(Fork.cancun, sc.configAt(15_000).?.fork);
    try testing.expectEqual(@as(u64, 6), sc.configAt(15_000).?.blobs.max);
    try testing.expect((try fromFixture(ar, "Shanghai", cfg)).supportsAll());
    try testing.expect(!(try fromFixture(ar, "ParisToShanghaiAtTime15k", cfg)).supportsAll());
    try testing.expectError(error.MissingBlobSchedule, fromFixture(ar, "BPO2", cfg));
}

test "hoodi fork ids (EIP-2124) match go-ethereum's table" {
    try hoodi.check();
    try testing.expect(hoodi.supportsAll());
    // go-ethereum core/forkid/forkid_test.go, "Hoodi test cases" (master, fetched 2026-11-08).
    const cases = [_]struct { number: u64, time: u64, hash: u32, next: u64 }{
        .{ .number = 0, .time = 0, .hash = 0xbef71d30, .next = 1_742_999_832 },
        .{ .number = 123, .time = 1_742_999_831, .hash = 0xbef71d30, .next = 1_742_999_832 },
        .{ .number = 123, .time = 1_742_999_832, .hash = 0x0929e24e, .next = 1_761_677_592 },
        .{ .number = 123, .time = 1_761_677_591, .hash = 0x0929e24e, .next = 1_761_677_592 },
        .{ .number = 123, .time = 1_761_677_592, .hash = 0xe7e0e7ff, .next = 1_762_365_720 },
        .{ .number = 123, .time = 1_762_365_719, .hash = 0xe7e0e7ff, .next = 1_762_365_720 },
        .{ .number = 123, .time = 1_762_365_720, .hash = 0x3893353e, .next = 1_762_955_544 },
        .{ .number = 123, .time = 1_762_955_543, .hash = 0x3893353e, .next = 1_762_955_544 },
        .{ .number = 123, .time = 1_762_955_544, .hash = 0x23aa1351, .next = 0 },
        .{ .number = 123, .time = 2_000_000_000, .hash = 0x23aa1351, .next = 0 },
    };
    for (cases) |c| {
        const id = try hoodi.forkId(c.number, c.time);
        try testing.expectEqual(c.hash, std.mem.readInt(u32, &id.hash, .big));
        try testing.expectEqual(c.next, id.next);
    }
    try testing.expectEqual(Fork.cancun, hoodi.configAt(0).?.fork);
    try testing.expectEqual(@as(u256, 560_048), hoodi.configAt(0).?.chain_id);
    try testing.expectEqual(Fork.cancun, hoodi.configAt(1_742_999_831).?.fork);
    try testing.expectEqual(Fork.prague, hoodi.configAt(1_742_999_832).?.fork);
    try testing.expectEqual(Fork.osaka, hoodi.configAt(1_761_677_592).?.fork);
}

test "fromGenesis: geth config (Hoodi's) gives the built-in Hoodi schedule" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    // eth-clients/hoodi metadata/genesis.json `config`.
    const src =
        \\{"chainId":560048,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,"eip158Block":0,
        \\ "byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,"istanbulBlock":0,"berlinBlock":0,
        \\ "londonBlock":0,"mergeNetsplitBlock":0,"terminalTotalDifficulty":0,"terminalTotalDifficultyPassed":true,
        \\ "shanghaiTime":0,"cancunTime":0,"pragueTime":1742999832,"osakaTime":1761677592,"bpo1Time":1762365720,
        \\ "bpo2Time":1762955544,"blobSchedule":{"cancun":{"target":3,"max":6,"baseFeeUpdateFraction":3338477},
        \\ "prague":{"target":6,"max":9,"baseFeeUpdateFraction":5007716},
        \\ "bpo1":{"target":10,"max":15,"baseFeeUpdateFraction":8346193},
        \\ "bpo2":{"target":14,"max":21,"baseFeeUpdateFraction":11684671}},
        \\ "depositContractAddress":"0x00000000219ab540356cBB839Cbe05303d7705Fa"}
    ;
    const cfg = (try std.json.parseFromSliceLeaky(std.json.Value, ar, src, .{})).object;
    var spec = try fromGenesis(ar, cfg);
    try testing.expectEqual(hoodi.chain_id, spec.chain_id);
    try testing.expectEqual(hoodi.forks.len, spec.forks.len);
    for (hoodi.forks, spec.forks) |a, b| {
        try testing.expectEqualStrings(a.name, b.name);
        try testing.expectEqual(a.time, b.time);
        try testing.expectEqual(a.rules, b.rules);
        try testing.expectEqual(a.blobs, b.blobs);
    }
    spec.genesis_hash = hoodi_genesis_hash;
    try testing.expectEqual(try hoodi.forkId(0, 1_762_955_544), try spec.forkId(0, 1_762_955_544));
    // Fork times out of order are refused.
    const bad = (try std.json.parseFromSliceLeaky(std.json.Value, ar,
        \\{"chainId":1,"cancunTime":10,"pragueTime":5,"blobSchedule":{"cancun":{"target":3,"max":6,"baseFeeUpdateFraction":3338477},"prague":{"target":6,"max":9,"baseFeeUpdateFraction":5007716}}}
    , .{})).object;
    try testing.expectError(error.InvalidChainSpec, fromGenesis(ar, bad));
    // An implemented fork without any blob schedule is refused.
    const noblobs = (try std.json.parseFromSliceLeaky(std.json.Value, ar,
        \\{"chainId":1,"cancunTime":0}
    , .{})).object;
    try testing.expectError(error.InvalidChainSpec, fromGenesis(ar, noblobs));
}
