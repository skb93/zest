//! Hoodi genesis: `test/hoodi/genesis.json` is eth-clients/hoodi `metadata/genesis.json`
//! (sha256 f1cb023a971540f1502d9115d1c3d2aae7912422d312e073f6de828140640083, fetched
//! 2026-11-08 by tools/fetch-hoodi-genesis.sh). The state root and block hash below are
//! `eth_getBlockByNumber(0)` of rpc.hoodi.ethpandaops.io; the hash is also
//! eth-clients/hoodi `metadata/deposit_contract_block_hash.txt` (deposit contract block 0).

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const genesis = zest.chain.genesis;
const spec = zest.chain.spec;
const testing = std.testing;

const src = @embedFile("hoodi/genesis.json");

test "hoodi genesis: alloc state root, header hash, fork schedule" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const g = try genesis.parse(ar, src);
    try testing.expectEqual(@as(usize, 335), g.alloc.count());

    var st = zest.evm.State.init(testing.allocator);
    defer st.deinit();
    try genesis.loadAlloc(testing.allocator, ar, &st, g.alloc);
    const root = try st.stateRoot(testing.allocator);
    try testing.expectEqualSlices(u8, &P.hexBytes(32, "da87d7f5f91c51508791bbcbd4aa5baf04917830b86985eeb9ad3d5bfb657576"), &root);

    const h = try genesis.header(ar, &g, root);
    try testing.expect(h.no_requests_hash); // Cancun at genesis: 20-field header
    try testing.expectEqual(@as(u256, 1_000_000_000), h.base_fee);
    try testing.expectEqualSlices(u8, &spec.hoodi.genesis_hash.?, &h.hash);
    try testing.expectEqualSlices(u8, &P.hexBytes(32, "bbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b"), &h.hash);

    try testing.expectEqual(spec.hoodi.chain_id, g.spec.chain_id);
    try testing.expectEqual(spec.hoodi.forks.len, g.spec.forks.len);
    for (spec.hoodi.forks, g.spec.forks) |a, b| {
        try testing.expectEqual(a.time, b.time);
        try testing.expectEqual(a.rules, b.rules);
        try testing.expectEqual(a.blobs, b.blobs);
    }

    // Block 1 (`hoodi/block1.rlp`, rebuilt from eth_getBlockByNumber(1); empty, Cancun): its state root
    // reflects the EIP-4788 call and *no* EIP-2935 call although Hoodi predeploys the 2935 contract
    // (the EEST Cancun fixtures have no code there, so they cannot catch a 2935 call in Cancun).
    const raw = @embedFile("hoodi/block1.rlp");
    const b1 = try zest.chain.block.decodeBlock(ar, raw, spec.hoodi.chain_id);
    try testing.expectEqualSlices(u8, &P.hexBytes(32, "c62962979a16131910a073095eadc7e458679bb9336299cd38a6e715c1c47996"), &b1.header.hash);
    try testing.expectEqualSlices(u8, &h.hash, &b1.header.parent_hash);
    const cfg = spec.hoodi.configAt(b1.header.timestamp).?;
    try zest.chain.block.validateHeader(&cfg, &b1.header, &h);
    try zest.chain.block.execute(testing.allocator, ar, &cfg, &st, &b1, &.{h.hash}, 0, raw.len);
}
