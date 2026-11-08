//! `eth_getProof` core (EIP-1186): account + storage Merkle proofs at the
//! state a `State` holds, plus an independent verifier and geth's JSON.
//!
//! Sources:
//!  * in memory (`State` with tracking): the incremental tries
//!    (`mpt.Trie.prove`); a state without tries gets temporary ones built from
//!    its accounts (tests); witness mode proves from the witness nodes.
//!  * on disk (`State.backend`): `statedb.Db.proveAccount` / `proveStorage`
//!    rebuild the nodes on the path from branch records + flat state (records
//!    may stop above the key when `record_min` > 1; see `Db.proveIn`). Reads the
//!    store's open transaction, i.e. the last committed block when clean.
//!
//! Output = geth's (`internal/ethapi` `GetProof` + `trie.Prove`): proof
//! lists hold the RLP of each node on the path, root first, only nodes
//! referenced by hash plus the root; an absent account or slot gets an
//! exclusion proof (the nodes up to where its path leaves the trie; none for
//! an empty trie); an absent account reports balance 0, nonce 0, the empty
//! code hash and the empty storage root, and its slots value 0 with empty
//! proofs. `writeJson` prints `{address, accountProof, balance, codeHash,
//! nonce, storageHash, storageProof: [{key, value, proof}]}` with geth's
//! number formats (quantities without leading zeros, keys as the caller
//! spelled them when given).
//!
//! `verifyProof` is written separately from `mpt` (no `NodeMap`, no
//! `lookup`): it walks from the root hash through the proof *in order*, each
//! hash reference must be the next element's keccak, and every element must
//! be used — a proof with a node dropped, added or reordered fails.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("primitives.zig");
const rlp = @import("rlp.zig");
const trie = @import("trie.zig");
const mpt = @import("mpt.zig");
const statedb = @import("db/statedb.zig");
const state_mod = @import("evm/state.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

pub const StorageProof = struct {
    /// The slot as a 32-byte big-endian word.
    key: Hash,
    value: u256,
    proof: []const []const u8,
};

pub const AccountProof = struct {
    address: Address,
    account_proof: []const []const u8,
    balance: u256 = 0,
    code_hash: Hash = P.empty_code_hash,
    nonce: u64 = 0,
    storage_hash: Hash = trie.empty_root,
    storage_proof: []const StorageProof = &.{},
};

/// Proof of `addr` and `slots` at the state `st` holds (disk: the store;
/// memory: the tries). Everything is allocated with `ar`.
pub fn prove(ar: Allocator, st: *State, addr: Address, slots: []const u256) !AccountProof {
    if (st.backend) |db| return proveDisk(ar, db, addr, slots);
    return proveMemory(ar, st, addr, slots);
}

pub fn proveDisk(ar: Allocator, db: *statedb.Db, addr: Address, slots: []const u256) !AccountProof {
    const akey = P.keccak(&addr);
    var nodes: std.ArrayList([]const u8) = .empty;
    try db.proveAccount(ar, &akey, &nodes);
    var r: AccountProof = .{ .address = addr, .account_proof = nodes.items };
    const a = try db.getAccount(&akey);
    if (a) |x| {
        r.balance = x.balance;
        r.nonce = x.nonce;
        r.code_hash = x.code_hash;
        r.storage_hash = x.storage_root;
    }
    const sp = try ar.alloc(StorageProof, slots.len);
    for (slots, sp) |s, *o| {
        const kb = P.u256ToBytes(s);
        o.* = .{ .key = kb, .value = 0, .proof = &.{} };
        if (a == null) continue;
        const skey = P.keccak(&kb);
        var sn: std.ArrayList([]const u8) = .empty;
        try db.proveStorage(ar, &akey, &skey, &sn);
        o.proof = sn.items;
        o.value = try db.getStorage(&akey, &skey);
    }
    r.storage_proof = sp;
    return r;
}

pub fn proveMemory(ar: Allocator, st: *State, addr: Address, slots: []const u256) !AccountProof {
    var tmp_acct: ?mpt.Trie = null;
    defer if (tmp_acct) |*t| t.deinit();
    const at: *mpt.Trie = if (st.account_trie) |*t| t else blk: {
        tmp_acct = try buildAccountTrie(st);
        break :blk &tmp_acct.?;
    };
    const akey = P.keccak(&addr);
    var nodes: std.ArrayList([]const u8) = .empty;
    try at.prove(&akey, ar, &nodes);
    var r: AccountProof = .{ .address = addr, .account_proof = nodes.items };
    const leaf = try at.get(&akey);
    if (leaf) |l| {
        const a = try state_mod.decodeAccountLeaf(l);
        r.balance = a.balance;
        r.nonce = a.nonce;
        r.code_hash = a.code_hash;
        r.storage_hash = a.storage_root;
    }
    const sp = try ar.alloc(StorageProof, slots.len);
    for (sp, slots) |*o, s| o.* = .{ .key = P.u256ToBytes(s), .value = 0, .proof = &.{} };
    r.storage_proof = sp;
    if (leaf == null or std.mem.eql(u8, &r.storage_hash, &trie.empty_root) or slots.len == 0) return r;

    var tmp_st: ?mpt.Trie = null;
    defer if (tmp_st) |*t| t.deinit();
    const stt: *mpt.Trie = if (st.account_trie != null and st.storage_tries.getPtr(addr) != null)
        st.storage_tries.getPtr(addr).?
    else if (st.witness_nodes) |wn| blk: {
        tmp_st = try mpt.Trie.fromRoot(st.gpa, r.storage_hash, wn);
        break :blk &tmp_st.?;
    } else blk: {
        if (st.account_trie != null) return error.MissingStorageTrie;
        tmp_st = try buildStorageTrie(st, addr);
        break :blk &tmp_st.?;
    };
    if (!std.mem.eql(u8, &(try stt.rootHash()), &r.storage_hash)) return error.StorageRootMismatch;
    for (sp) |*o| {
        const skey = P.keccak(&o.key);
        var sn: std.ArrayList([]const u8) = .empty;
        try stt.prove(&skey, ar, &sn);
        o.proof = sn.items;
        if (try stt.get(&skey)) |v| o.value = try state_mod.decodeSlotLeaf(v);
    }
    return r;
}

fn slotLeaf(buf: *std.ArrayList(u8), gpa: Allocator, v: u256) !void {
    buf.clearRetainingCapacity();
    try rlp.appendUint(buf, gpa, v);
}

fn buildStorageTrie(st: *State, addr: Address) !mpt.Trie {
    var t = mpt.Trie.init(st.gpa);
    errdefer t.deinit();
    const a = st.accounts.getPtr(addr) orelse return t;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(st.gpa);
    var it = a.storage.iterator();
    while (it.next()) |kv| {
        if (kv.value_ptr.* == 0) continue;
        try slotLeaf(&buf, st.gpa, kv.value_ptr.*);
        try t.put(&P.keccak(&P.u256ToBytes(kv.key_ptr.*)), buf.items);
    }
    return t;
}

/// An in-memory state without tracking: the account trie from scratch.
fn buildAccountTrie(st: *State) !mpt.Trie {
    var t = mpt.Trie.init(st.gpa);
    errdefer t.deinit();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(st.gpa);
    var it = st.accounts.iterator();
    while (it.next()) |kv| {
        var s = try buildStorageTrie(st, kv.key_ptr.*);
        defer s.deinit();
        const a = kv.value_ptr;
        try statedb.accountLeaf(&buf, st.gpa, .{ .nonce = a.nonce, .balance = a.balance, .code_hash = a.code_hash, .storage_root = try s.rootHash() });
        try t.put(&P.keccak(kv.key_ptr), buf.items);
    }
    return t;
}

// ---------------------------------------------------------------------------
// Independent verifier
// ---------------------------------------------------------------------------

pub const VerifyError = rlp.Error || error{ BadProof, ProofRootMismatch, ProofHashMismatch, ProofTooShort, ProofTooLong, ProofValueMismatch };

/// Walk `proof` from `root` along keccak-key `key`; the leaf value (RLP
/// payload) or null for a proven absence. Strict: element i must be the
/// i-th hash-referenced node on the path (element 0 = the root, hashed even
/// when shorter than 32 bytes) and every element must be used.
pub fn verifyProof(root: Hash, key: Hash, proof: []const []const u8) VerifyError!?[]const u8 {
    if (proof.len == 0) {
        if (std.mem.eql(u8, &root, &trie.empty_root)) return null;
        return error.ProofTooShort;
    }
    if (!std.mem.eql(u8, &P.keccak(proof[0]), &root)) return error.ProofRootMismatch;
    var nib: [64]u8 = undefined;
    for (key, 0..) |b, i| {
        nib[2 * i] = b >> 4;
        nib[2 * i + 1] = b & 0xf;
    }
    var next: usize = 1; // next proof element to consume
    var node = try rlp.decode(proof[0]);
    var pos: usize = 0;
    while (true) {
        var it = try node.list();
        var kids: [17]rlp.Item = undefined;
        var n: usize = 0;
        while (try it.next()) |x| {
            if (n == 17) return error.BadProof;
            kids[n] = x;
            n += 1;
        }
        const child: rlp.Item = switch (n) {
            17 => blk: {
                if ((try kids[16].bytes()).len != 0) return error.BadProof; // no values in branches (32-byte keys)
                if (pos >= 64) return error.BadProof;
                const c = kids[nib[pos]];
                pos += 1;
                if (c.kind == .bytes and c.payload.len == 0) return done(next, proof.len, null);
                break :blk c;
            },
            2 => blk: {
                const hp = try kids[0].bytes();
                if (hp.len == 0) return error.BadProof;
                const flag = hp[0] >> 4;
                if (flag > 3) return error.BadProof;
                var seg: [64]u8 = undefined;
                var sl: usize = 0;
                if (flag & 1 == 1) {
                    seg[0] = hp[0] & 0xf;
                    sl = 1;
                } else if (hp[0] & 0xf != 0) return error.BadProof;
                for (hp[1..]) |b| {
                    if (sl + 2 > 64) return error.BadProof;
                    seg[sl] = b >> 4;
                    seg[sl + 1] = b & 0xf;
                    sl += 2;
                }
                if (pos + sl > 64) return error.BadProof;
                const matches = std.mem.eql(u8, seg[0..sl], nib[pos..][0..sl]);
                if (flag >= 2) { // leaf
                    if (pos + sl != 64) return error.BadProof;
                    return done(next, proof.len, if (matches) try kids[1].bytes() else null);
                }
                if (sl == 0) return error.BadProof;
                if (!matches) return done(next, proof.len, null);
                pos += sl;
                break :blk kids[1];
            },
            else => return error.BadProof,
        };
        if (child.kind == .list) { // embedded node: part of its parent's element
            if (child.raw.len >= 32) return error.BadProof;
            node = child;
            continue;
        }
        const h = try child.bytes();
        if (h.len != 32) return error.BadProof;
        if (next >= proof.len) return error.ProofTooShort;
        if (!std.mem.eql(u8, &P.keccak(proof[next]), h)) return error.ProofHashMismatch;
        node = try rlp.decode(proof[next]);
        next += 1;
    }
}

fn done(used: usize, len: usize, v: ?[]const u8) VerifyError!?[]const u8 {
    if (used != len) return error.ProofTooLong;
    return v;
}

/// Check a whole `AccountProof` against `state_root`: the account proof proves
/// exactly the reported fields (or absence with the defaults), and every
/// storage proof proves its value under `storage_hash`.
pub fn verifyAccount(state_root: Hash, r: *const AccountProof) !void {
    const leaf = try verifyProof(state_root, P.keccak(&r.address), r.account_proof);
    if (leaf) |l| {
        const a = state_mod.decodeAccountLeaf(l) catch return error.BadProof;
        if (a.nonce != r.nonce or a.balance != r.balance or !std.mem.eql(u8, &a.code_hash, &r.code_hash) or
            !std.mem.eql(u8, &a.storage_root, &r.storage_hash)) return error.ProofValueMismatch;
    } else {
        if (r.nonce != 0 or r.balance != 0 or !std.mem.eql(u8, &r.code_hash, &P.empty_code_hash) or
            !std.mem.eql(u8, &r.storage_hash, &trie.empty_root)) return error.ProofValueMismatch;
    }
    for (r.storage_proof) |*s| {
        const v = try verifyProof(r.storage_hash, P.keccak(&s.key), s.proof);
        const got: u256 = if (v) |b| (state_mod.decodeSlotLeaf(b) catch return error.BadProof) else 0;
        if (got != s.value) return error.ProofValueMismatch;
    }
}

// ---------------------------------------------------------------------------
// geth JSON
// ---------------------------------------------------------------------------

/// geth's `eth_getProof` result object. `key_strings` (parallel to
/// `storage_proof`): the keys as the request spelled them (geth echoes the
/// input); null prints each key as 0x + 64 hex digits.
pub fn writeJson(w: *std.Io.Writer, r: *const AccountProof, key_strings: ?[]const []const u8) std.Io.Writer.Error!void {
    try w.print("{{\"address\":\"0x{x}\",\"accountProof\":", .{&r.address});
    try writeNodes(w, r.account_proof);
    try w.print(",\"balance\":\"0x{x}\",\"codeHash\":\"0x{x}\",\"nonce\":\"0x{x}\",\"storageHash\":\"0x{x}\",\"storageProof\":[", .{ r.balance, &r.code_hash, r.nonce, &r.storage_hash });
    for (r.storage_proof, 0..) |*s, i| {
        if (i > 0) try w.writeByte(',');
        if (key_strings) |ks| {
            try w.writeAll("{\"key\":");
            try std.json.Stringify.value(ks[i], .{}, w);
        } else try w.print("{{\"key\":\"0x{x}\"", .{&s.key});
        try w.print(",\"value\":\"0x{x}\",\"proof\":", .{s.value});
        try writeNodes(w, s.proof);
        try w.writeByte('}');
    }
    try w.writeAll("]}");
}

fn writeNodes(w: *std.Io.Writer, nodes: []const []const u8) std.Io.Writer.Error!void {
    try w.writeByte('[');
    for (nodes, 0..) |n, i| {
        if (i > 0) try w.writeByte(',');
        try w.print("\"0x{x}\"", .{n});
    }
    try w.writeByte(']');
}

// ---------------------------------------------------------------------------
// Tests: random states, memory vs disk vs the verifier
// ---------------------------------------------------------------------------

const testing = std.testing;

fn tmpPath(buf: []u8, tmp: *const std.testing.TmpDir) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
}

fn hashLess(_: void, a: statedb.AccountChange, b: statedb.AccountChange) bool {
    return std.mem.order(u8, &a.key, &b.key) == .lt;
}

fn slotLess(_: void, a: statedb.SlotChange, b: statedb.SlotChange) bool {
    return std.mem.order(u8, &a.key, &b.key) == .lt;
}

pub const DiffTotals = struct { proofs: usize = 0, absent: usize = 0, nodes: usize = 0, slots: usize = 0, mutations_caught: usize = 0 };

/// Differential round: random accounts/slots into a disk store (`opts`) and
/// an in-memory tracked `State`; every account (and some absent ones), every
/// slot (and absent slots) proven from both, proofs byte-identical, each one
/// verified against both roots; plus mutations (a node dropped / swapped /
/// truncated) must fail verification.
fn diffRound(gpa: Allocator, opts: statedb.Options, seed: u64, n_acct: usize, totals: *DiffTotals) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    var prng = std.Random.DefaultPrng.init(seed);
    const rnd = prng.random();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [256]u8 = undefined;
    var db = try statedb.Db.open(gpa, tmpPath(&pbuf, &tmp), opts);
    defer db.close();

    var mem = State.init(gpa);
    defer mem.deinit();

    var addrs: std.ArrayList(Address) = .empty;
    var slot_lists: std.ArrayList([]u256) = .empty;
    var changes: std.ArrayList(statedb.AccountChange) = .empty;
    for (0..n_acct) |i| {
        var a: Address = undefined;
        rnd.bytes(&a);
        try addrs.append(ar, a);
        const ns: usize = switch (i % 5) {
            0 => 0,
            1 => 1,
            2 => rnd.uintLessThan(usize, 6),
            else => rnd.uintLessThan(usize, 80),
        };
        const sl = try ar.alloc(u256, ns);
        var sc = try ar.alloc(statedb.SlotChange, ns);
        for (sl, 0..) |*s, j| {
            // small slot numbers + a few random ones; values small/large (embedded nodes)
            s.* = if (j % 3 == 0) rnd.int(u256) else j;
            const v: u256 = if (j % 2 == 0) rnd.uintLessThan(u256, 200) + 1 else rnd.int(u256) | 1;
            sc[j] = .{ .key = P.keccak(&P.u256ToBytes(s.*)), .value = v };
            try mem.sstore(a, s.*, v);
        }
        std.sort.pdq(statedb.SlotChange, sc, {}, slotLess);
        try slot_lists.append(ar, sl);
        const bal: u256 = rnd.uintLessThan(u256, 1 << 70) + 1;
        const nonce: u64 = rnd.uintLessThan(u64, 3);
        try mem.addBalance(a, bal);
        if (nonce != 0) try mem.setNonce(a, nonce);
        var code_hash = P.empty_code_hash;
        if (i % 7 == 3) {
            const code = try ar.alloc(u8, 5 + i % 9);
            rnd.bytes(code);
            try mem.setCode(a, code);
            code_hash = P.keccak(code);
        }
        try changes.append(ar, .{ .key = P.keccak(&a), .account = .{ .nonce = nonce, .balance = bal, .code_hash = code_hash }, .slots = sc });
    }
    std.sort.pdq(statedb.AccountChange, changes.items, {}, hashLess);
    // Two blocks: half the accounts, then the rest (records rewritten in between).
    const half = changes.items.len / 2;
    _ = try db.apply(changes.items[0..half]);
    try db.commit();
    const disk_root = try db.apply(changes.items[half..]);
    try db.commit();
    mem.endTx();
    try mem.enableTracking(); // tries built from the loaded state
    const mem_root = try mem.account_trie.?.rootHash();
    try testing.expectEqual(mem_root, disk_root);
    try testing.expectEqual(disk_root, try db.referenceRoot(gpa));

    // Absent accounts / slots too.
    for (0..8) |_| {
        var a: Address = undefined;
        rnd.bytes(&a);
        try addrs.append(ar, a);
        try slot_lists.append(ar, &.{});
    }
    for (addrs.items, slot_lists.items, 0..) |a, sl, i| {
        var want = try ar.alloc(u256, sl.len + 3);
        @memcpy(want[0..sl.len], sl);
        want[sl.len] = 1_000_000 + i; // absent slots
        want[sl.len + 1] = rnd.int(u256);
        want[sl.len + 2] = 0;
        const pd = try proveDisk(ar, &db, a, want);
        const pm = try proveMemory(ar, &mem, a, want);
        try expectSameProof(&pd, &pm);
        try verifyAccount(disk_root, &pd);
        totals.proofs += 1;
        if (pd.account_proof.len > 0 and i >= n_acct) totals.absent += 1;
        totals.nodes += pd.account_proof.len;
        for (pd.storage_proof) |s| {
            totals.slots += 1;
            totals.nodes += s.proof.len;
        }
        // Mutation checks: each must fail.
        if (pd.account_proof.len >= 2) {
            var m = pd;
            m.account_proof = pd.account_proof[0 .. pd.account_proof.len - 1]; // drop the last node
            try testing.expect(std.meta.isError(verifyAccount(disk_root, &m)));
            const dropped_mid = try ar.alloc([]const u8, pd.account_proof.len - 1);
            dropped_mid[0] = pd.account_proof[0];
            @memcpy(dropped_mid[1..], pd.account_proof[2..]); // drop node 1
            m.account_proof = dropped_mid;
            try testing.expect(std.meta.isError(verifyAccount(disk_root, &m)));
            totals.mutations_caught += 2;
        }
        if (i < n_acct and pd.account_proof.len > 0) {
            var m = pd;
            m.balance +%= 1;
            try testing.expect(std.meta.isError(verifyAccount(disk_root, &m)));
            totals.mutations_caught += 1;
        }
        for (pd.storage_proof, 0..) |s, j| if (s.proof.len >= 1 and s.value != 0) {
            var m = pd;
            const sp = try ar.dupe(StorageProof, pd.storage_proof);
            sp[j].proof = s.proof[1..];
            m.storage_proof = sp;
            try testing.expect(std.meta.isError(verifyAccount(disk_root, &m)));
            sp[j].proof = s.proof;
            sp[j].value +%= 1;
            try testing.expect(std.meta.isError(verifyAccount(disk_root, &m)));
            totals.mutations_caught += 2;
            break;
        };
    }
}

fn expectSameProof(a: *const AccountProof, b: *const AccountProof) !void {
    try testing.expectEqual(a.balance, b.balance);
    try testing.expectEqual(a.nonce, b.nonce);
    try testing.expectEqual(a.code_hash, b.code_hash);
    try testing.expectEqual(a.storage_hash, b.storage_hash);
    try testing.expectEqual(a.account_proof.len, b.account_proof.len);
    for (a.account_proof, b.account_proof) |x, y| try testing.expectEqualSlices(u8, x, y);
    try testing.expectEqual(a.storage_proof.len, b.storage_proof.len);
    for (a.storage_proof, b.storage_proof) |x, y| {
        try testing.expectEqual(x.key, y.key);
        try testing.expectEqual(x.value, y.value);
        try testing.expectEqual(x.proof.len, y.proof.len);
        for (x.proof, y.proof) |p, q| try testing.expectEqualSlices(u8, p, q);
    }
}

pub var test_totals: DiffTotals = .{};

test "proof: memory and disk proofs identical and verified (record_min 2, 4, 16, 64)" {
    const gpa = testing.allocator;
    const cfgs = [_]statedb.Options{
        .{ .record_min = 2, .ref_min = 2, .threads = 1 },
        .{ .record_min = 4, .ref_min = 2, .threads = 1 },
        .{ .record_min = 16, .ref_min = 4, .threads = 1 },
        .{ .record_min = 64, .ref_min = 2, .threads = 2, .parallel_min = 0, .split_min = 8 },
    };
    for (cfgs, 0..) |c, ci| {
        var o = c;
        o.lmdb = .{ .no_sync = true, .map_size = 1 << 28 };
        for (0..3) |r| try diffRound(gpa, o, 0x9f00 + ci * 16 + r, switch (r) {
            0 => 3,
            1 => 40,
            else => 300,
        }, &test_totals);
    }
    std.debug.print("proof differential: {d} account proofs ({d} exclusion), {d} slot proofs, {d} nodes, memory = disk, all verified; {d} mutations rejected\n", .{ test_totals.proofs, test_totals.absent, test_totals.slots, test_totals.nodes, test_totals.mutations_caught });
    try testing.expect(test_totals.proofs > 1000);
    try testing.expect(test_totals.absent > 0);
    try testing.expect(test_totals.mutations_caught > 1000);
}

test "proof: empty state, single account, embedded storage nodes" {
    const gpa = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    var st = State.init(gpa);
    defer st.deinit();
    try st.enableTracking();
    const a: Address = @splat(0x11);
    // Empty state: no nodes, absent defaults.
    var r = try proveMemory(ar, &st, a, &.{5});
    try testing.expectEqual(@as(usize, 0), r.account_proof.len);
    try verifyAccount(trie.empty_root, &r);
    // One account with two tiny slots: storage trie nodes are embedded (one proof element).
    try st.addBalance(a, 7);
    try st.sstore(a, 1, 1);
    try st.sstore(a, 2, 2);
    st.endTx();
    const root = try st.commitRoot();
    try st.finalizeBlock();
    r = try proveMemory(ar, &st, a, &.{ 1, 2, 3 });
    try testing.expectEqual(@as(usize, 1), r.account_proof.len); // the root leaf
    try verifyAccount(root, &r);
    try testing.expectEqual(@as(u256, 2), r.storage_proof[1].value);
    try testing.expectEqual(@as(u256, 0), r.storage_proof[2].value);
    // A trie without tracking proves the same (built from scratch).
    var plain = try st.clone();
    defer plain.deinit();
    const r2 = try proveMemory(ar, &plain, a, &.{ 1, 2, 3 });
    try expectSameProof(&r, &r2);
    // geth JSON shape.
    var out: std.Io.Writer.Allocating = .init(ar);
    try writeJson(&out.writer, &r, null);
    try testing.expect(std.mem.startsWith(u8, out.written(), "{\"address\":\"0x1111111111111111111111111111111111111111\",\"accountProof\":[\"0x"));
    try testing.expect(std.mem.indexOf(u8, out.written(), "\"balance\":\"0x7\"") != null);
    try testing.expect(std.mem.indexOf(u8, out.written(), "{\"key\":\"0x0000000000000000000000000000000000000000000000000000000000000003\",\"value\":\"0x0\",\"proof\":[\"0x") != null);
}
