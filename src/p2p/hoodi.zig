//! Hoodi testnet parameters, from github.com/eth-clients/hoodi `metadata/` (genesis.json,
//! enodes.yaml; fetched 2026-11-08). The genesis hash is re-derived from genesis.json by
//! `zest-p2p-crawl --genesis <genesis.json>` (state root of the 335-account alloc + the
//! header below) and matched the hash Hoodi peers announce in Status and serve as block 0.

const std = @import("std");
const rlp = @import("../rlp.zig");
const forkid = @import("forkid.zig");
const hex = @import("hex.zig");
const Allocator = std.mem.Allocator;

pub const chain_id = 560048;
pub const network_id = 560048;
pub const genesis_hash = hex.bytes(32, "bbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b");
pub const genesis_time = 1742212800;
pub const genesis_gas_limit = 0x2255100;
/// Difficulty 1 at genesis (merged from the start): a genesis-only node's total difficulty.
pub const genesis_td: u256 = 1;

/// All block forks at 0 (skipped by EIP-2124); Shanghai and Cancun at genesis time (skipped);
/// Prague, Osaka, BPO1, BPO2 by timestamp (genesis.json `config`).
pub const prague_time = 1742999832;
pub const osaka_time = 1761677592;
pub const bpo1_time = 1762365720;
pub const bpo2_time = 1762955544;

pub const schedule: forkid.Schedule = .{
    .genesis = genesis_hash,
    .genesis_time = genesis_time,
    .blocks = &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .times = &.{ 0, 0, prague_time, osaka_time, bpo1_time, bpo2_time },
};

/// Execution-layer bootnodes (enodes.yaml): the EF nodeops nodes are discovery-only
/// (TCP port 0, UDP `discport`), the Lodestar one serves both on 30303.
pub const Bootnode = struct { pubkey: []const u8, ip: [4]u8, udp: u16, tcp: u16, name: []const u8 };
pub const bootnodes = [_]Bootnode{
    .{ .pubkey = "70bab91175f9bbcebbfbf155644f46c03ed44ef4927d816e3601ba5fd32f7a240ffb8953e737dd8595cf3773a62230ca27dd5390d268570f980f7d47a40dd1a3", .ip = .{ 212, 99, 218, 66 }, .udp = 20153, .tcp = 0, .name = "EF nodeops-bootnode-dcl1-01" },
    .{ .pubkey = "afd50407db4562c5049f3af489743a24b732cba6af2195e62205be59ae645aa0a4179da81515bfcfd20d3fd1f12ffdfcf5d4853ff1ad39189c3bb97132cd0986", .ip = .{ 129, 212, 166, 61 }, .udp = 30503, .tcp = 0, .name = "EF nodeops-bootnode-sfo3-01" },
    .{ .pubkey = "f787af01c154fb0fe82798d5c72ca81e3f2a789798a476a6c93da7acbb3f58002e7494c916680035a5beed158092c10bb08b10917bbc3ac41784e7b01017b4a4", .ip = .{ 144, 126, 252, 24 }, .udp = 30503, .tcp = 0, .name = "EF nodeops-bootnode-blr1-01" },
    .{ .pubkey = "71c400e99baa31e91d8ea7bda5850ef143b9da94b07413dbd4c1c84c4b5fc474806234c123bc5e1a97b7ae3162115cad9ccdf290319b0710f9d40d81b967153e", .ip = .{ 178, 156, 215, 140 }, .udp = 30503, .tcp = 0, .name = "EF nodeops-bootnode-ash-01" },
    .{ .pubkey = "81aabd7223f345e713b7f355cc76680ba8ec3a7b098f100655a467e4049113586fb5ce052a6ef90033ec62b91ed63457c87aa49dd0f1338af963b85522176db7", .ip = .{ 5, 223, 94, 81 }, .udp = 30503, .tcp = 0, .name = "EF nodeops-bootnode-sin-01" },
    .{ .pubkey = "e9e62e53861ee404eaca33e5d3f110e6f6d45c34229ec8e83060b1b35959df8412267f1d73f0a37597b4e5c5c5cf1f69da8631c62d38da290139a7120ee15e37", .ip = .{ 65, 21, 201, 146 }, .udp = 30303, .tcp = 30303, .name = "Lodestar" },
};

const zero32: [32]u8 = @splat(0);
const empty_trie = hex.bytes(32, "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");
const empty_ommers = hex.bytes(32, "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

/// RLP of the Hoodi genesis header (Cancun layout, 20 fields) for a given state root:
/// genesis.json gives coinbase 0, difficulty 1, gasLimit 0x2255100, nonce 0x1234, mixhash 0,
/// extraData empty, timestamp 1742212800; London/Shanghai/Cancun at genesis add base fee 10⁹
/// (the default initial base fee), the empty withdrawals root, blob gas 0/0 and a zero parent
/// beacon root.
pub fn genesisHeader(gpa: Allocator, state_root: [32]u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const m = try rlp.beginList(&out, gpa);
    try rlp.appendBytes(&out, gpa, &zero32); // parent
    try rlp.appendBytes(&out, gpa, &empty_ommers);
    try rlp.appendBytes(&out, gpa, &@as([20]u8, @splat(0))); // coinbase
    try rlp.appendBytes(&out, gpa, &state_root);
    try rlp.appendBytes(&out, gpa, &empty_trie); // transactions
    try rlp.appendBytes(&out, gpa, &empty_trie); // receipts
    try rlp.appendBytes(&out, gpa, &@as([256]u8, @splat(0))); // bloom
    try rlp.appendUint(&out, gpa, @as(u64, 1)); // difficulty
    try rlp.appendUint(&out, gpa, @as(u64, 0)); // number
    try rlp.appendUint(&out, gpa, @as(u64, genesis_gas_limit));
    try rlp.appendUint(&out, gpa, @as(u64, 0)); // gas used
    try rlp.appendUint(&out, gpa, @as(u64, genesis_time));
    try rlp.appendBytes(&out, gpa, ""); // extra data
    try rlp.appendBytes(&out, gpa, &zero32); // mix hash
    try rlp.appendBytes(&out, gpa, &[8]u8{ 0, 0, 0, 0, 0, 0, 0x12, 0x34 }); // nonce
    try rlp.appendUint(&out, gpa, @as(u64, 1_000_000_000)); // base fee
    try rlp.appendBytes(&out, gpa, &empty_trie); // withdrawals
    try rlp.appendUint(&out, gpa, @as(u64, 0)); // blob gas used
    try rlp.appendUint(&out, gpa, @as(u64, 0)); // excess blob gas
    try rlp.appendBytes(&out, gpa, &zero32); // parent beacon block root
    rlp.endList(&out, m);
    return out.toOwnedSlice(gpa);
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "Hoodi fork ids" {
    // Genesis-only head: genesis checksum, next = Prague.
    const g = forkid.forkId(&schedule, 0, genesis_time);
    try testing.expectEqual(@as(u64, prague_time), g.next);
    try testing.expectEqual(@as(u32, 0xbef71d30), g.hashInt());
    try testing.expectEqual(@as(u32, 0x0929e24e), forkid.forkId(&schedule, 1, prague_time).hashInt());
    const now = forkid.forkId(&schedule, 2_000_000, bpo2_time + 1);
    try testing.expectEqual(@as(u64, 0), now.next);
    // A genesis-only node is accepted by a node at BPO2 (EIP-2124 rule: remote is syncing).
    try testing.expectEqual(forkid.Verdict.ok, forkid.validate(&schedule, 2_000_000, bpo2_time + 1, g));
}

test "bootnode keys are valid curve points" {
    const secp = @import("secp.zig");
    for (bootnodes) |b| {
        const k = try hex.parseFixed(64, b.pubkey);
        try testing.expect(secp.isValidPublicKey(&k));
    }
}
