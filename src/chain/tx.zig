//! Transaction decoding: all five envelope types, strict field validation,
//! signing-hash construction and sender recovery.
//!
//!   legacy    rlp([nonce, gasPrice, gas, to, value, data, v, r, s])        (EIP-155 v)
//!   0x01      rlp([chainId, nonce, gasPrice, gas, to, value, data, accessList, y, r, s])
//!   0x02      rlp([chainId, nonce, tip, feeCap, gas, to, value, data, accessList, y, r, s])
//!   0x03      … accessList, maxFeePerBlobGas, blobHashes, y, r, s]          (to required)
//!   0x04      … accessList, authorizationList, y, r, s]                     (to required)

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const secp = @import("../secp256k1.zig");
const evm_tx = @import("../evm/transaction.zig");

pub const Error = rlp.Error || Allocator.Error || error{
    InvalidTxType,
    InvalidFieldCount,
    InvalidAddress,
    InvalidHashLength,
    InvalidSignature,
    WrongChainId,
    ContractCreationNotAllowed,
};

pub const Decoded = struct {
    tx_type: u8,
    tx: evm_tx.Tx,
    /// keccak256 of the canonical encoding (the envelope for typed txs).
    hash: P.Hash,
    /// Bytes that go into the transactions trie.
    encoding: []const u8,
};

fn expectCount(it: rlp.Iterator, n: usize) Error!void {
    if (try it.count() != n) return error.InvalidFieldCount;
}

fn next(it: *rlp.Iterator) Error!rlp.Item {
    return (try it.next()) orelse error.InvalidFieldCount;
}

fn uint(it: *rlp.Iterator, comptime T: type) Error!T {
    return (try next(it)).uint(T);
}

fn address(it: *rlp.Iterator) Error!P.Address {
    const b = try (try next(it)).bytes();
    if (b.len != 20) return error.InvalidAddress;
    return b[0..20].*;
}

fn optionalTo(it: *rlp.Iterator) Error!?P.Address {
    const b = try (try next(it)).bytes();
    if (b.len == 0) return null;
    if (b.len != 20) return error.InvalidAddress;
    return b[0..20].*;
}

fn hash32(item: rlp.Item) Error!P.Hash {
    const b = try item.bytes();
    if (b.len != 32) return error.InvalidHashLength;
    return b[0..32].*;
}

fn accessList(ar: Allocator, item: rlp.Item) Error![]const evm_tx.AccessListEntry {
    var it = try item.list();
    const n = try it.count();
    const out = try ar.alloc(evm_tx.AccessListEntry, n);
    for (out) |*e| {
        var ent = try (try next(&it)).list();
        try expectCount(ent, 2);
        const addr = try address(&ent);
        var keys_it = try (try next(&ent)).list();
        const nk = try keys_it.count();
        const keys = try ar.alloc(u256, nk);
        for (keys) |*k| k.* = P.u256FromBytes(&(try hash32(try next(&keys_it))));
        e.* = .{ .address = addr, .keys = keys };
    }
    return out;
}

fn authorizationList(ar: Allocator, item: rlp.Item) Error![]const evm_tx.Authorization {
    var it = try item.list();
    const n = try it.count();
    const out = try ar.alloc(evm_tx.Authorization, n);
    for (out) |*a| {
        var f = try (try next(&it)).list();
        try expectCount(f, 6);
        a.* = .{
            .chain_id = try uint(&f, u256),
            .address = try address(&f),
            .nonce = try uint(&f, u64),
            .y_parity = try uint(&f, u8),
            .r = try uint(&f, u256),
            .s = try uint(&f, u256),
        };
    }
    return out;
}

/// keccak256(prefix ‖ rlp(list of the first `n` raw items of `fields`) ‖ extra)
fn signingHash(ar: Allocator, prefix: ?u8, fields: []const u8, n: usize, extra: []const u8) Error!P.Hash {
    var it = rlp.Iterator{ .rest = fields };
    var payload_len: usize = 0;
    for (0..n) |_| payload_len += (try next(&it)).raw.len;
    payload_len += extra.len;
    var buf: std.ArrayList(u8) = .empty;
    if (prefix) |b| try buf.append(ar, b);
    try rlp.appendListHeader(&buf, ar, payload_len);
    try buf.appendSlice(ar, fields[0 .. fields.len - it.rest.len]);
    try buf.appendSlice(ar, extra);
    return P.keccak(buf.items);
}

fn recover(msg: P.Hash, y: u256, r: u256, s: u256) Error!P.Address {
    if (y > 1 or s > secp.half_n) return error.InvalidSignature;
    return secp.recoverAddress(msg, @intCast(y), r, s) orelse error.InvalidSignature;
}

/// Decode one transaction as it appears in a block body item.
pub fn decode(ar: Allocator, item: rlp.Item, chain_id: u256) Error!Decoded {
    if (item.kind == .list) return decodeLegacy(ar, item, chain_id);
    const env = item.payload;
    if (env.len == 0 or env[0] >= 0x7f) return error.InvalidTxType;
    const t = env[0];
    const body = try rlp.decode(env[1..]);
    var it = try body.list();
    const counts = [_]usize{ 0, 11, 12, 14, 13 };
    if (t < 1 or t > 4) return error.InvalidTxType;
    try expectCount(it, counts[t]);

    var tx: evm_tx.Tx = .{ .sender = undefined, .to = null, .nonce = 0, .gas_limit = 0, .value = 0, .data = "" };
    const cid = try uint(&it, u256);
    if (cid != chain_id) return error.WrongChainId;
    tx.nonce = try uint(&it, u64);
    if (t == 1) {
        tx.gas_price = try uint(&it, u256);
    } else {
        tx.max_priority_fee = try uint(&it, u256);
        tx.max_fee = try uint(&it, u256);
    }
    tx.gas_limit = try uint(&it, u64);
    tx.to = try optionalTo(&it);
    tx.value = try uint(&it, u256);
    tx.data = try (try next(&it)).bytes();
    tx.access_list = try accessList(ar, try next(&it));
    if (t == 3) {
        tx.max_fee_per_blob_gas = try uint(&it, u256);
        var hit = try (try next(&it)).list();
        const hs = try ar.alloc(P.Hash, try hit.count());
        for (hs) |*h| h.* = try hash32(try next(&hit));
        tx.blob_hashes = hs;
        if (tx.to == null) return error.ContractCreationNotAllowed;
    }
    if (t == 4) {
        tx.authorizations = try authorizationList(ar, try next(&it));
        if (tx.to == null) return error.ContractCreationNotAllowed;
    }
    const y = try uint(&it, u256);
    const r = try uint(&it, u256);
    const s = try uint(&it, u256);
    const msg = try signingHash(ar, t, body.payload, counts[t] - 3, "");
    tx.sender = try recover(msg, y, r, s);
    return .{ .tx_type = t, .tx = tx, .hash = P.keccak(env), .encoding = env };
}

fn decodeLegacy(ar: Allocator, item: rlp.Item, chain_id: u256) Error!Decoded {
    var it = try item.list();
    try expectCount(it, 9);
    var tx: evm_tx.Tx = .{ .sender = undefined, .to = null, .nonce = 0, .gas_limit = 0, .value = 0, .data = "" };
    tx.nonce = try uint(&it, u64);
    tx.gas_price = try uint(&it, u256);
    tx.gas_limit = try uint(&it, u64);
    tx.to = try optionalTo(&it);
    tx.value = try uint(&it, u256);
    tx.data = try (try next(&it)).bytes();
    const v = try uint(&it, u256);
    const r = try uint(&it, u256);
    const s = try uint(&it, u256);

    var y: u256 = undefined;
    var msg: P.Hash = undefined;
    if (v == 27 or v == 28) {
        y = v - 27;
        msg = try signingHash(ar, null, item.payload, 6, "");
    } else {
        // EIP-155: v = chainId·2 + 35 + y
        if (v < 35) return error.InvalidSignature;
        const cid = (v - 35) / 2;
        if (cid != chain_id) return error.WrongChainId;
        y = (v - 35) % 2;
        var extra: std.ArrayList(u8) = .empty;
        try rlp.appendUint(&extra, ar, cid);
        try extra.appendSlice(ar, &.{ 0x80, 0x80 });
        msg = try signingHash(ar, null, item.payload, 6, extra.items);
    }
    tx.sender = try recover(msg, y, r, s);
    return .{ .tx_type = 0, .tx = tx, .hash = P.keccak(item.raw), .encoding = item.raw };
}

test "decode EIP-155 legacy example" {
    // EIP-155 spec example (chain id 1, nonce 9).
    const raw = P.hexBytes(110, "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const d = try decode(arena.allocator(), try rlp.decode(&raw), 1);
    try std.testing.expectEqual(@as(u64, 9), d.tx.nonce);
    try std.testing.expectEqualSlices(u8, &P.hexBytes(20, "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"), &d.tx.sender);
}
