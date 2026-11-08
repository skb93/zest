//! The devp2p networks the sync tools can join: Hoodi and mainnet. One descriptor per chain so
//! the peer filters (`forkid.isChainHash` on ENR `eth` entries), the Status (`Network`), the
//! discovery bootnodes, the genesis check of block 0 and the execution spec all come from the
//! same place (`zest-snap-sync --chain`, `zest-p2p-sync --chain`).

const std = @import("std");
const forkid = @import("forkid.zig");
const session = @import("session.zig");
const hoodi = @import("hoodi.zig");
const mainnet = @import("mainnet.zig");
const spec = @import("../chain/spec.zig");

pub const Bootnode = hoodi.Bootnode;

pub const Chain = struct {
    name: []const u8,
    chain_id: u64,
    network_id: u64,
    genesis_hash: [32]u8,
    schedule: *const forkid.Schedule,
    genesis_td: u256,
    bootnodes: []const Bootnode,
    /// EIP-1459 list (`tools/enrtree-fetch.py`).
    dns_tree: []const u8,
    /// Execution rules (chain id + timestamp forks).
    spec: *const spec.ChainSpec,
    /// zest can build block 0's state itself (genesis.json); false = only a snap-synced store.
    from_genesis: bool,

    pub fn net(c: *const Chain) session.Network {
        return .{ .network_id = c.network_id, .schedule = c.schedule, .genesis_td = c.genesis_td };
    }

    /// Is an ENR `eth` fork hash one of this chain's (genesis or any later fork)?
    pub fn matches(c: *const Chain, hash: [4]u8) bool {
        return forkid.isChainHash(c.schedule, hash);
    }
};

pub const hoodi_chain: Chain = .{
    .name = "hoodi",
    .chain_id = hoodi.chain_id,
    .network_id = hoodi.network_id,
    .genesis_hash = hoodi.genesis_hash,
    .schedule = &hoodi.schedule,
    .genesis_td = hoodi.genesis_td,
    .bootnodes = &hoodi.bootnodes,
    .dns_tree = "enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.hoodi.ethdisco.net",
    .spec = &spec.hoodi,
    .from_genesis = true,
};

pub const mainnet_chain: Chain = .{
    .name = "mainnet",
    .chain_id = mainnet.chain_id,
    .network_id = mainnet.network_id,
    .genesis_hash = mainnet.genesis_hash,
    .schedule = &mainnet.schedule,
    .genesis_td = mainnet.genesis_td,
    .bootnodes = &mainnet.bootnodes,
    .dns_tree = mainnet.dns_tree,
    .spec = &spec.mainnet,
    .from_genesis = false,
};

pub fn byName(name: []const u8) ?*const Chain {
    if (std.mem.eql(u8, name, "hoodi")) return &hoodi_chain;
    if (std.mem.eql(u8, name, "mainnet")) return &mainnet_chain;
    return null;
}

const testing = std.testing;

test "chains: the p2p and execution parameters agree" {
    for ([_]*const Chain{ &hoodi_chain, &mainnet_chain }) |c| {
        try testing.expectEqual(@as(u256, c.chain_id), c.spec.chain_id);
        try testing.expectEqualSlices(u8, &c.genesis_hash, &c.spec.genesis_hash.?);
        try testing.expectEqualSlices(u8, &c.genesis_hash, &c.schedule.genesis);
        // The p2p ForkID (forkid.zig) and the spec's ForkID (chain/spec.zig) are the same at
        // every fork boundary of the spec and today.
        for (c.spec.forks) |a| {
            const t = @max(a.time, c.schedule.genesis_time);
            const x = forkid.forkId(c.schedule, std.math.maxInt(u64), t);
            const y = try c.spec.forkId(std.math.maxInt(u64), t);
            try testing.expectEqualSlices(u8, &x.hash, &y.hash);
            try testing.expectEqual(x.next, y.next);
        }
        try testing.expect(byName(c.name) == c);
    }
    try testing.expect(byName("sepolia") == null);
    // Each chain's current fork hash matches only itself.
    const hm = forkid.forkId(mainnet_chain.schedule, std.math.maxInt(u64), 1_800_000_000).hash;
    const hh = forkid.forkId(hoodi_chain.schedule, std.math.maxInt(u64), 1_800_000_000).hash;
    try testing.expect(mainnet_chain.matches(hm) and !mainnet_chain.matches(hh));
    try testing.expect(hoodi_chain.matches(hh) and !hoodi_chain.matches(hm));
}
