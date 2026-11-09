//! Ethereum mainnet devp2p parameters. Fork schedule / ForkID: `forkid.mainnet` (pinned by the
//! reth `eth_config` fork id 0x07c9462e, unit test in forkid.zig). Bootnodes and the DNS list:
//! go-ethereum `params/bootnodes.go` (master, fetched 2026-11-08): `MainnetBootnodes` = five EF
//! NodeOps ENRs (discovery only: no `tcp` key) + four legacy EF enodes; `dnsPrefix` +
//! "all.mainnet.ethdisco.net" (`KnownDNSNetwork`). The ENR texts are kept verbatim below and
//! the decoded table is checked against them (test "mainnet bootnodes = geth's ENRs").

const std = @import("std");
const forkid = @import("forkid.zig");
const hoodi = @import("hoodi.zig");

pub const chain_id = 1;
pub const network_id = forkid.mainnet_network_id;
pub const genesis_hash = forkid.mainnet.genesis;
pub const genesis_td = forkid.mainnet_genesis_td;
pub const schedule = forkid.mainnet;

/// EIP-1459 list (geth `KnownDNSNetwork(MainnetGenesisHash, "all")`).
pub const dns_tree = "enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.mainnet.ethdisco.net";

pub const Bootnode = hoodi.Bootnode;

/// geth `MainnetBootnodes`, EF NodeOps part (verbatim).
pub const enr_texts = [_][]const u8{
    "enr:-KG4QCF1Mj32xpKHjinNb6ocCtMZG6IR_tyF5dkio5Hkek7zVbT6MM5eJwhjJFdiksQl51T33IRgryE0XLXiy1QOqsUBgmlkgnY0gmlwhNRj2kKDaXA2kCoAHKALAA0CAAAAAAAAAF6Jc2VjcDI1NmsxoQLKlnQYuhZRBTA8-7cz37kr_KuA1lAJ1eXxWMjp5fLJB4N1ZHCCTreEdWRwNoJOtw",
    "enr:-KG4QMHihBfLI_tpXLWmfTi28HItJa4wDADDAaVjkfSELAb0BajqVWXM2GEMds5J63SCkpDRlqct5E8ftfQi4U93pigBgmlkgnY0gmlwhIHUpj2DaXA2kCYEqIAABAHQAAAAA2GdUACJc2VjcDI1NmsxoQLeQmW8OMuoUIoUImNW-r9IC4jaiAwZ2knfV4BqWyQvKoN1ZHCCdl-EdWRwNoJ2Xw",
    "enr:-KG4QKsHcKQvIX8UPbJgw2cIEP_9EislF1srNGdYom4dcSsobt-92iEDNkHTt9dcdKXHaDMVbCM8QQ4V1RP8HcExLDsBgmlkgnY0gmlwhJB-_BiDaXA2kCQAYYABAADQAAAAAYEgYAGJc2VjcDI1NmsxoQILdc6UClD5s_N8-hYhIGQtFqRYR3Qxf9qgLQ7sj4qvEYN1ZHCCdl-EdWRwNoJ2Xw",
    "enr:-KG4QFplptv1jVEhFeNNxRN7qe5p9rAGGlMeNnmGvUJV23W4Kr8hmiSzdWjZZHFqwi7nOuQrM32VO6uHBORXOdLG98gBgmlkgnY0gmlwhLKc14yDaXA2kCoBBP8A9DxKAAAAAAAAAAGJc2VjcDI1NmsxoQMBRycp4yiHbGzOqZPPMmuKGslp1NpOrFf_predLYM4-oN1ZHCCdl-EdWRwNoJ2Xw",
    "enr:-KG4QGY74qTrst5NbQDAMIF8B7jEC8CMBSo6C5Ljea5I4PxYV1VSYdsGUqqIBlOYRBfwhl6YpEyvvvZOqNCa4dvmSXgBgmlkgnY0gmlwhAXfXlGDaXA2kCoBBP8C8BytAAAAAAAAAAGJc2VjcDI1NmsxoQIMlJp7yNcblauYicEeSBpHQzFAk9Wg3lhx3ie9gpTohIN1ZHCCdl-EdWRwNoJ2Xw",
};

/// Decoded: the five ENRs above (in order), then the legacy enodes (TCP = UDP = 30303).
pub const bootnodes = [_]Bootnode{
    .{ .pubkey = "ca967418ba165105303cfbb733dfb92bfcab80d65009d5e5f158c8e9e5f2c90795ae396a28d2114d66b4001e123e8c2c0465b018aed619fff41faca2ab4d2e64", .ip = .{ 212, 99, 218, 66 }, .udp = 20151, .tcp = 0, .name = "EF nodeops-bootnode-dcl1-01" },
    .{ .pubkey = "de4265bc38cba8508a14226356fabf480b88da880c19da49df57806a5b242f2ada08c25e54725c5ce1a762436c8f89e91781787c6b153ef9da72d00b62048170", .ip = .{ 129, 212, 166, 61 }, .udp = 30303, .tcp = 0, .name = "EF nodeops-bootnode-sfo3-01" },
    .{ .pubkey = "0b75ce940a50f9b3f37cfa162120642d16a4584774317fdaa02d0eec8f8aaf11fac79ba9d4213f33da9d4c512a3e0716a286b1b8f715c0a2cf5ac630030e0672", .ip = .{ 144, 126, 252, 24 }, .udp = 30303, .tcp = 0, .name = "EF nodeops-bootnode-blr1-01" },
    .{ .pubkey = "01472729e328876c6ccea993cf326b8a1ac969d4da4eac57ffa6b79d2d8338fa21012ff6c05b7ed78811a2f91768944219d9a3f0d33cb97ee0c128a8ed26386b", .ip = .{ 178, 156, 215, 140 }, .udp = 30303, .tcp = 0, .name = "EF nodeops-bootnode-ash-01" },
    .{ .pubkey = "0c949a7bc8d71b95ab9889c11e481a4743314093d5a0de5871de27bd8294e884b8e3b230b7cecfaf421fa6617aeff897e414444d7b4bf5b249dc9604716077ba", .ip = .{ 5, 223, 94, 81 }, .udp = 30303, .tcp = 0, .name = "EF nodeops-bootnode-sin-01" },
    .{ .pubkey = "d860a01f9722d78051619d1e2351aba3f43f943f6f00718d1b9baa4101932a1f5011f16bb2b1bb35db20d6fe28fa0bf09636d26a87d31de9ec6203eeedb1f666", .ip = .{ 18, 138, 108, 67 }, .udp = 30303, .tcp = 30303, .name = "EF bootnode-aws-ap-southeast-1-001" },
    .{ .pubkey = "22a8232c3abc76a16ae9d6c3b164f98775fe226f0917b0ca871128a74a8e9630b458460865bab457221f1d448dd9791d24c4e5d88786180ac185df813a68d4de", .ip = .{ 3, 209, 45, 79 }, .udp = 30303, .tcp = 30303, .name = "EF bootnode-aws-us-east-1-001" },
    .{ .pubkey = "2b252ab6a1d0f971d9722cb839a42cb81db019ba44c08754628ab4a823487071b5695317c8ccd085219c3a03af063495b2f1da8d18218da2d6a82981b45e6ffc", .ip = .{ 65, 108, 70, 101 }, .udp = 30303, .tcp = 30303, .name = "EF bootnode-hetzner-hel" },
    .{ .pubkey = "4aeb4ab6c14b23e2c4cfdce879c04b0748a20d8e9b59e25ded2a08143e265c6c25936e74cbc8e641e3312ca288673d91f2f93f8e277de3cfa444ecdaaf982052", .ip = .{ 157, 90, 35, 166 }, .udp = 30303, .tcp = 30303, .name = "EF bootnode-hetzner-fsn" },
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "mainnet bootnodes = geth's ENRs" {
    const enr = @import("enr.zig");
    const hex = @import("hex.zig");
    const secp = @import("secp.zig");
    for (enr_texts, 0..) |t, i| {
        var buf: [enr.max_size]u8 = undefined;
        const rec = try enr.decodeText(&buf, t);
        const r = rec.record;
        const b = bootnodes[i];
        try testing.expectEqualSlices(u8, &(try hex.parseFixed(64, b.pubkey)), &r.pubkey);
        try testing.expectEqual(b.ip, r.ip4.?);
        try testing.expectEqual(b.udp, r.udp.?);
        try testing.expect(r.tcp == null); // discovery-only bootnodes
        try testing.expect(r.eth == null);
    }
    for (bootnodes) |b| try testing.expect(secp.isValidPublicKey(&(try hex.parseFixed(64, b.pubkey))));
}

test "mainnet fork ids for Status" {
    // A genesis-only node (what zest announces while snap syncing): genesis checksum
    // 0xfc64ec04, next = Homestead (EIP-2124 vectors).
    const g = forkid.forkId(&schedule, 0, 0);
    try testing.expectEqual(@as(u32, 0xfc64ec04), g.hashInt());
    try testing.expectEqual(@as(u64, 1_150_000), g.next);
    // Today's id (reth eth_config, 11-07) is accepted from a peer by a genesis-only node, and
    // ours by a node at the head: both directions of rule 3 / rule 2.
    const now = forkid.forkId(&schedule, std.math.maxInt(u64), 1_767_747_671);
    try testing.expectEqual(@as(u32, 0x07c9462e), now.hashInt());
    try testing.expectEqual(forkid.Verdict.ok, forkid.validate(&schedule, std.math.maxInt(u64), 1_800_000_000, now));
    try testing.expectEqual(forkid.Verdict.ok, forkid.validate(&schedule, std.math.maxInt(u64), 1_800_000_000, g));
    try testing.expect(forkid.isChainHash(&schedule, now.hash));
    try testing.expect(forkid.isChainHash(&schedule, g.hash));
    // Hoodi's current id is not a mainnet hash (and vice versa).
    try testing.expect(!forkid.isChainHash(&schedule, forkid.forkId(&hoodi.schedule, 1, hoodi.bpo2_time + 1).hash));
    try testing.expect(!forkid.isChainHash(&hoodi.schedule, now.hash));
}
