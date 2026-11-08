//! Block tree: imported blocks by hash, so a block may extend *any* known
//! block (side chains), and the working state can be moved to the post-state
//! of any of them (reorg).
//!
//! The tree drives one working `State` (`st`), which always holds the
//! post-state of block `at`. Importing a block is the caller's job and is
//! unchanged (`checkout(parent)`, then `blk.validateHeader` + `blk.execute`
//! + `st.finalizeBlockAs(number, hash)` (in memory the same as
//! `st.finalizeBlock()`), then `add`). Choosing the head is the
//! caller's too (post-merge the consensus layer decides; `setHead`).
//!
//! How a state is reached (`checkout`):
//!  * in memory: from the nearest ancestor that has a post-state snapshot
//!    (a deep copy of the accounts, `State.clone`; the base always has one, and
//!    every block whose number is a multiple of `snapshot_interval` gets one) or
//!    from `at` itself if it is an ancestor, by re-executing the blocks in
//!    between. Re-executing an already accepted block must succeed; if it does
//!    not, that is `error.ReplayFailed` (a determinism bug, not a block fault).
//!  * disk mode (`st.backend != null`): the store holds exactly the chain
//!    from the base to `at` (every block committed with its real number and
//!    hash: `State.finalizeBase` for the base, `State.finalizeBlockAs` for
//!    each block; `add` checks the store head). `checkout` finds the fork
//!    point (the newest common ancestor of `at` and the target), undoes the
//!    blocks above it from their changesets (`State.unwind`), then
//!    re-executes the target branch's blocks (kept in the tree), committing
//!    each. Changesets cover the last `statedb.Options.history` blocks: a
//!    fork point further below the store head is `error.ReorgTooDeep`,
//!    returned before anything changes. No snapshots are taken.
//!
//! Block data (`blk.Block` slices) is not copied: it must outlive the tree.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("block.zig");
const spec_mod = @import("spec.zig");
const State = @import("../evm/state.zig").State;
const Hash = P.Hash;

pub const Error = error{
    UnknownBlock,
    AlreadyKnown,
    /// `add`: the block's parent is not the block whose post-state `st` holds.
    NotOnWorkingState,
    /// Disk mode: the fork point is older than the store's changeset history.
    ReorgTooDeep,
    /// Disk mode: the store's head is not the block the tree expects
    /// (`base` at `init`, the added block at `add`, `at` at `checkout`), e.g.
    /// a block was committed with `State.finalizeBlock` (zero hash).
    StoreHeadMismatch,
    ReplayFailed,
    UnsupportedFork,
    StateStore,
} || Allocator.Error;

pub const Node = struct {
    header: blk.Header,
    /// Null for the base block (the tree's root).
    block: ?blk.Block,
    raw_len: usize,
    children: u32 = 0,
    /// Post-state copy (in-memory mode only).
    snapshot: ?*State = null,
};

pub const Tree = struct {
    gpa: Allocator,
    spec: *const spec_mod.ChainSpec,
    st: *State,
    nodes: std.AutoHashMapUnmanaged(Hash, Node) = .empty,
    base: Hash,
    /// Block whose post-state `st` holds.
    at: Hash,
    /// Canonical head (set by the caller's fork choice).
    head: Hash,
    /// In memory: snapshot every block whose number is a multiple of this (0: base only).
    snapshot_interval: u64,
    /// Some block has more than one child: there is a side chain.
    forked: bool = false,
    /// Diagnostics: blocks re-executed and snapshots restored by `checkout`;
    /// disk mode: blocks undone from changesets.
    replays: usize = 0,
    restores: usize = 0,
    unwinds: usize = 0,

    /// `st` must hold the post-state of `base` (e.g. genesis); in disk mode
    /// committed as the store's base (`State.finalizeBase(base.number, base.hash)`).
    pub fn init(gpa: Allocator, spec: *const spec_mod.ChainSpec, st: *State, base: blk.Header, snapshot_interval: u64) Error!Tree {
        if (st.backend != null) try checkStoreHead(st, base.number, base.hash);
        var t: Tree = .{ .gpa = gpa, .spec = spec, .st = st, .base = base.hash, .at = base.hash, .head = base.hash, .snapshot_interval = snapshot_interval };
        try t.nodes.put(gpa, base.hash, .{ .header = base, .block = null, .raw_len = 0 });
        if (st.backend == null) t.nodes.getPtr(base.hash).?.snapshot = try t.snapshot();
        return t;
    }

    pub fn deinit(t: *Tree) void {
        var it = t.nodes.valueIterator();
        while (it.next()) |n| if (n.snapshot) |s| {
            s.deinit();
            t.gpa.destroy(s);
        };
        t.nodes.deinit(t.gpa);
    }

    pub fn get(t: *const Tree, hash: Hash) ?*const Node {
        return t.nodes.getPtr(hash);
    }

    pub fn header(t: *const Tree, hash: Hash) ?*const blk.Header {
        return if (t.nodes.getPtr(hash)) |n| &n.header else null;
    }

    pub fn setHead(t: *Tree, hash: Hash) Error!void {
        if (!t.nodes.contains(hash)) return error.UnknownBlock;
        t.head = hash;
    }

    pub const Ancestry = struct { hashes: []const Hash, base: u64 };

    /// BLOCKHASH window for a child of `parent`: the hashes of the (at most
    /// 256) blocks ending at `parent` along its own branch, oldest first, and
    /// the number of the first. Memory from `ar`.
    pub fn ancestry(t: *const Tree, ar: Allocator, parent: Hash) Error!Ancestry {
        const p = t.nodes.getPtr(parent) orelse return error.UnknownBlock;
        const n: usize = @intCast(@min(256, p.header.number + 1));
        const out = try ar.alloc(Hash, n);
        var cur = parent;
        var i = n;
        var got: usize = 0;
        while (i > 0) {
            const node = t.nodes.getPtr(cur) orelse break;
            i -= 1;
            out[i] = cur;
            got += 1;
            if (node.block == null) break; // the base: nothing older is known
            cur = node.header.parent_hash;
        }
        return .{ .hashes = out[i..], .base = p.header.number + 1 - got };
    }

    /// Record `block`, which the caller has just executed on the post-state of
    /// its parent (`at`) and finalized (disk mode: with
    /// `State.finalizeBlockAs(number, hash)`): `st` now holds `block`'s post-state.
    pub fn add(t: *Tree, block: *const blk.Block, raw_len: usize) Error!void {
        const parent = t.nodes.getPtr(block.header.parent_hash) orelse return error.UnknownBlock;
        if (!std.mem.eql(u8, &block.header.parent_hash, &t.at)) return error.NotOnWorkingState;
        if (t.nodes.contains(block.header.hash)) return error.AlreadyKnown;
        if (t.st.backend != null) try checkStoreHead(t.st, block.header.number, block.header.hash);
        parent.children += 1;
        if (parent.children > 1) t.forked = true;
        try t.nodes.put(t.gpa, block.header.hash, .{ .header = block.header, .block = block.*, .raw_len = raw_len });
        t.at = block.header.hash;
        try t.maybeSnapshot(t.nodes.getPtr(block.header.hash).?);
    }

    /// Move `st` to the post-state of the known block `hash`.
    pub fn checkout(t: *Tree, hash: Hash) Error!void {
        if (std.mem.eql(u8, &hash, &t.at)) return;
        if (!t.nodes.contains(hash)) return error.UnknownBlock;
        if (t.st.backend != null) return t.checkoutDisk(hash);

        // Blocks to re-execute, newest first, back to `at` or a snapshot.
        var path: std.ArrayList(Hash) = .empty;
        defer path.deinit(t.gpa);
        var cur = hash;
        const from: *const Node = while (true) {
            const n = t.nodes.getPtr(cur).?;
            if (std.mem.eql(u8, &cur, &t.at) or n.snapshot != null) break n;
            try path.append(t.gpa, cur);
            cur = n.header.parent_hash;
        };
        if (!std.mem.eql(u8, &cur, &t.at)) {
            try t.restore(from.snapshot.?);
            t.at = cur;
        }
        var i = path.items.len;
        while (i > 0) {
            i -= 1;
            try t.replay(path.items[i]);
        }
        std.debug.assert(std.mem.eql(u8, &t.at, &hash));
    }

    /// Disk mode: unwind to the fork point, re-execute the target branch.
    fn checkoutDisk(t: *Tree, hash: Hash) Error!void {
        // The target branch above the fork point, newest first.
        var path: std.ArrayList(Hash) = .empty;
        defer path.deinit(t.gpa);
        var a = t.at;
        var b = hash;
        var na = t.nodes.getPtr(a).?;
        var nb = t.nodes.getPtr(b).?;
        while (nb.header.number > na.header.number) {
            try path.append(t.gpa, b);
            b = nb.header.parent_hash;
            nb = t.nodes.getPtr(b) orelse return error.UnknownBlock;
        }
        while (na.header.number > nb.header.number) {
            a = na.header.parent_hash;
            na = t.nodes.getPtr(a) orelse return error.UnknownBlock;
        }
        while (!std.mem.eql(u8, &a, &b)) {
            // Every known block descends from the base, so this stops there at the latest.
            if (na.block == null or nb.block == null) return error.UnknownBlock;
            try path.append(t.gpa, b);
            b = nb.header.parent_hash;
            nb = t.nodes.getPtr(b) orelse return error.UnknownBlock;
            a = na.header.parent_hash;
            na = t.nodes.getPtr(a) orelse return error.UnknownBlock;
        }
        const fork = na.header.number;
        const at_number = t.nodes.getPtr(t.at).?.header.number;

        const db = t.st.backend.?;
        // Between blocks an open transaction holds at most an empty re-apply
        // (e.g. a `commitRoot` after a rejected block): discard it, so the
        // undo steps start from the last commit.
        if (db.txn != null and db.dirty) t.st.rollbackBlock() catch return error.StateStore;
        try checkStoreHead(t.st, at_number, t.at);
        if (fork < at_number) {
            // Checked here, before anything changes (`Db.unwind` checks the
            // changesets themselves too, also before changing anything).
            if (at_number - fork > db.opts.history) return error.ReorgTooDeep;
            t.st.unwind(fork) catch |e| {
                // Undone part-way (one transaction per block): follow the store.
                if (db.getHead() catch null) |h| {
                    if (t.nodes.contains(h.hash)) t.at = h.hash;
                }
                return switch (e) {
                    error.ChangesetPruned => error.ReorgTooDeep,
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.StateStore,
                };
            };
            t.at = a;
            t.unwinds += @intCast(at_number - fork);
        }
        var i = path.items.len;
        while (i > 0) {
            i -= 1;
            try t.replay(path.items[i]);
        }
        std.debug.assert(std.mem.eql(u8, &t.at, &hash));
    }

    fn checkStoreHead(st: *State, number: u64, hash: Hash) Error!void {
        const h = (st.backend.?.getHead() catch return error.StateStore) orelse return error.StoreHeadMismatch;
        if (h.number != number or !std.mem.eql(u8, &h.hash, &hash)) return error.StoreHeadMismatch;
    }

    fn snapshot(t: *Tree) Error!*State {
        const s = try t.gpa.create(State);
        errdefer t.gpa.destroy(s);
        s.* = try t.st.clone();
        return s;
    }

    fn maybeSnapshot(t: *Tree, n: *Node) Error!void {
        if (t.st.backend != null or n.snapshot != null or t.snapshot_interval == 0) return;
        if (n.header.number % t.snapshot_interval != 0) return;
        n.snapshot = try t.snapshot();
    }

    fn restore(t: *Tree, snap: *State) Error!void {
        const tracking = t.st.tracking;
        var fresh = try snap.clone();
        errdefer fresh.deinit();
        if (tracking) fresh.enableTracking() catch return error.OutOfMemory;
        t.st.deinit();
        t.st.* = fresh;
        t.restores += 1;
    }

    fn replay(t: *Tree, hash: Hash) Error!void {
        const n = t.nodes.getPtr(hash).?;
        std.debug.assert(std.mem.eql(u8, &n.header.parent_hash, &t.at));
        const cfg = t.spec.configAt(n.header.timestamp) orelse return error.UnsupportedFork;
        var arena = std.heap.ArenaAllocator.init(t.gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        const anc = try t.ancestry(ar, n.header.parent_hash);
        blk.execute(t.gpa, ar, &cfg, t.st, &n.block.?, anc.hashes, anc.base, n.raw_len) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            std.log.err("re-executing block {d} {x}: {t}", .{ n.header.number, &hash, e });
            t.st.rollbackBlock() catch {};
            return if (e == error.StateStore) error.StateStore else error.ReplayFailed;
        };
        t.st.finalizeBlockAs(n.header.number, hash) catch return error.StateStore;
        t.at = hash;
        t.replays += 1;
        try t.maybeSnapshot(n);
    }
};

// --- tests: a synthetic side chain -------------------------------------------

const testing = std.testing;
const trie = @import("../trie.zig");
const rlp = @import("../rlp.zig");

const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
const test_spec: spec_mod.ChainSpec = .{ .chain_id = 1, .forks = &osaka_only };

/// Genesis: the two EIP-7685 request contracts as `STOP` (no requests).
fn genesisState(gpa: Allocator) !State {
    var st = State.init(gpa);
    errdefer st.deinit();
    for ([_]P.Address{ blk.withdrawal_request_address, blk.consolidation_request_address }) |addr| {
        const a = try st.getOrCreate(addr);
        a.code = &.{0x00};
        a.code_hash = P.keccak(a.code);
    }
    st.endTx();
    return st;
}

fn genesisHeader(ar: Allocator, st: *State) !blk.Header {
    var h = std.mem.zeroes(blk.Header);
    h.ommers_hash = blk.empty_ommers_hash;
    h.state_root = try st.stateRoot(testing.allocator);
    h.transactions_root = trie.empty_root;
    h.receipts_root = trie.empty_root;
    h.withdrawals_root = trie.empty_root;
    h.gas_limit = 30_000_000;
    h.base_fee = 7;
    h.extra_data = "";
    h.requests_hash = std.mem.zeroes(Hash);
    std.crypto.hash.sha2.Sha256.hash("", &h.requests_hash, .{});
    h.hash = P.keccak(try blk.encodeHeader(ar, &h));
    return h;
}

/// A block on top of `parent` whose only content is one withdrawal of `gwei`
/// to `to`, sealed (state root) by executing it on `ref`, an independent
/// linear state holding `parent`'s post-state; `ref` then holds the new block's.
fn sealBlock(ar: Allocator, ref: *State, parent: *const blk.Header, hashes: []const Hash, ts: u64, to: P.Address, gwei: u64) !blk.Block {
    const cfg = test_spec.configAt(ts).?;
    var w_raw: std.ArrayList(u8) = .empty;
    const m = try rlp.beginList(&w_raw, ar);
    try rlp.appendUint(&w_raw, ar, parent.number); // index
    try rlp.appendUint(&w_raw, ar, @as(u64, 0));
    try rlp.appendBytes(&w_raw, ar, &to);
    try rlp.appendUint(&w_raw, ar, gwei);
    rlp.endList(&w_raw, m);
    const ws = try ar.dupe(blk.Withdrawal, &.{.{ .index = parent.number, .validator_index = 0, .address = to, .amount_gwei = gwei }});
    const ws_raw = try ar.dupe([]const u8, &.{w_raw.items});

    var h = parent.*;
    h.parent_hash = parent.hash;
    h.number = parent.number + 1;
    h.timestamp = ts;
    h.gas_used = 0;
    h.base_fee = blk.baseFee(parent);
    h.excess_blob_gas = blk.excessBlobGas(&cfg, parent);
    h.blob_gas_used = 0;
    h.withdrawals_root = try trie.orderedRoot(ar, ws_raw);
    h.parent_beacon_block_root = @splat(@truncate(ts));
    var b: blk.Block = .{ .header = h, .txs = &.{}, .withdrawals = ws, .withdrawals_raw = ws_raw };

    // State root: execute on a copy with a placeholder root, read the result.
    var scratch = try ref.clone();
    defer scratch.deinit();
    try testing.expectError(error.InvalidStateRoot, blk.execute(testing.allocator, ar, &cfg, &scratch, &b, hashes, 0, 1000));
    b.header.state_root = try scratch.stateRoot(testing.allocator);
    b.header.hash = P.keccak(try blk.encodeHeader(ar, &b.header));
    try blk.execute(testing.allocator, ar, &cfg, ref, &b, hashes, 0, 1000);
    try ref.finalizeBlock();
    return b;
}

/// Import `b` the way the runners do: parent's state, header rules, execute, add.
fn importBlock(ar: Allocator, t: *Tree, b: *const blk.Block) !void {
    const parent = t.header(b.header.parent_hash) orelse return error.UnknownBlock;
    try t.checkout(b.header.parent_hash);
    const cfg = t.spec.configAt(b.header.timestamp).?;
    try blk.validateHeader(&cfg, &b.header, parent);
    const anc = try t.ancestry(ar, b.header.parent_hash);
    try blk.execute(testing.allocator, ar, &cfg, t.st, b, anc.hashes, anc.base, 1000);
    try testing.expectEqualSlices(u8, &b.header.state_root, &(try t.st.commitRoot()));
    try t.st.finalizeBlockAs(b.header.number, b.header.hash);
    try t.add(b, 1000);
}

fn expectState(t: *Tree, b: *const blk.Block, x: P.Address, x_gwei: u64, y: P.Address, y_gwei: u64) !void {
    try t.checkout(b.header.hash);
    try testing.expectEqualSlices(u8, &b.header.state_root, &(try t.st.commitRoot()));
    try testing.expectEqualSlices(u8, &b.header.state_root, &(try t.st.stateRoot(testing.allocator)));
    try testing.expectEqual(@as(u256, x_gwei) * 1_000_000_000, t.st.balance(x));
    try testing.expectEqual(@as(u256, y_gwei) * 1_000_000_000, t.st.balance(y));
}

fn sideChainCase(interval: u64) !void {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const x: P.Address = @splat(0xaa);
    const y: P.Address = @splat(0xbb);

    // Reference chains, each on its own linear state: A = G-A1-A2-A3, B = G-A1-B2-B3-B4 (fork at block 1).
    var ref_a = try genesisState(gpa);
    defer ref_a.deinit();
    const g = try genesisHeader(ar, &ref_a);
    var ref_b = try ref_a.clone();
    defer ref_b.deinit();
    var a: [3]blk.Block = undefined;
    a[0] = try sealBlock(ar, &ref_a, &g, &.{g.hash}, 12, x, 1);
    a[1] = try sealBlock(ar, &ref_a, &a[0].header, &.{ g.hash, a[0].header.hash }, 24, x, 2);
    a[2] = try sealBlock(ar, &ref_a, &a[1].header, &.{ g.hash, a[0].header.hash, a[1].header.hash }, 36, x, 4);
    {
        const cfg = test_spec.configAt(12).?;
        try blk.execute(gpa, ar, &cfg, &ref_b, &a[0], &.{g.hash}, 0, 1000);
        try ref_b.finalizeBlock();
    }
    var b: [3]blk.Block = undefined;
    b[0] = try sealBlock(ar, &ref_b, &a[0].header, &.{ g.hash, a[0].header.hash }, 25, y, 8);
    b[1] = try sealBlock(ar, &ref_b, &b[0].header, &.{ g.hash, a[0].header.hash, b[0].header.hash }, 37, y, 16);
    b[2] = try sealBlock(ar, &ref_b, &b[1].header, &.{ g.hash, a[0].header.hash, b[0].header.hash, b[1].header.hash }, 49, y, 32);

    // The tree: import A, then B's blocks (a side chain off block 1).
    var st = try genesisState(gpa);
    defer st.deinit();
    try st.enableTracking();
    var t = try Tree.init(gpa, &test_spec, &st, g, interval);
    defer t.deinit();
    for (&a) |*blk_| try importBlock(ar, &t, blk_);
    try t.setHead(a[2].header.hash);
    try testing.expect(!t.forked);
    for (&b) |*blk_| try importBlock(ar, &t, blk_);
    try testing.expect(t.forked);

    // Fork choice for the test: the longer branch wins.
    const tip = if (b[2].header.number > a[2].header.number) &b[2] else &a[2];
    try t.setHead(tip.header.hash);
    try testing.expectEqualSlices(u8, &b[2].header.hash, &t.head);
    try expectState(&t, &b[2], x, 1, y, 8 + 16 + 32);
    // Back to the other branch, then to the middle of each.
    try expectState(&t, &a[2], x, 1 + 2 + 4, y, 0);
    try expectState(&t, &b[0], x, 1, y, 8);
    try expectState(&t, &a[1], x, 1 + 2, y, 0);
    try expectState(&t, &b[2], x, 1, y, 8 + 16 + 32);

    // BLOCKHASH window follows the block's own branch.
    const anc = try t.ancestry(ar, b[1].header.hash);
    try testing.expectEqual(@as(u64, 0), anc.base);
    try testing.expectEqualSlices(Hash, &.{ g.hash, a[0].header.hash, b[0].header.hash, b[1].header.hash }, anc.hashes);

    // A block whose parent is unknown cannot be checked out or added.
    var orphan = b[2];
    orphan.header.parent_hash = @splat(0x77);
    try testing.expectError(error.UnknownBlock, t.checkout(orphan.header.parent_hash));
    try testing.expectError(error.UnknownBlock, t.add(&orphan, 1000));
    // Every block snapshotted: reorgs only restore; otherwise they re-execute.
    if (interval == 1) try testing.expect(t.replays == 0 and t.restores > 0) else try testing.expect(t.replays > 0);
}

test "side chain: fork at block 1, longer branch wins, reorgs both ways (replay from genesis)" {
    try sideChainCase(0);
}

test "side chain: same with a snapshot after every block" {
    try sideChainCase(1);
}

test "side chain: snapshots every 2 blocks" {
    try sideChainCase(2);
}


// --- disk mode: reorgs through changesets ------------------------------------

const statedb = @import("../db/statedb.zig");

/// `n` blocks sealed on `ref` (holding `parent`'s post-state) on top of
/// `parent`, whose branch's hashes (oldest first, from genesis) are `hashes`.
/// Each pays `to` gwei_0, 2·gwei_0, 4·gwei_0, … ; timestamps 12·number + `ts_off`.
fn sealChain(ar: Allocator, ref: *State, parent: *const blk.Header, hashes: []const Hash, n: usize, ts_off: u64, to: P.Address, gwei0: u64) ![]blk.Block {
    const out = try ar.alloc(blk.Block, n);
    var anc: std.ArrayList(Hash) = .empty;
    try anc.appendSlice(ar, hashes);
    var p = parent;
    for (out, 0..) |*b, i| {
        b.* = try sealBlock(ar, ref, p, anc.items, 12 * (p.number + 1) + ts_off, to, gwei0 << @intCast(i));
        try anc.append(ar, b.header.hash);
        p = &b.header;
    }
    return out;
}

fn replayOn(ar: Allocator, ref: *State, blocks: []const blk.Block, hashes: []const Hash) !void {
    var anc: std.ArrayList(Hash) = .empty;
    try anc.appendSlice(ar, hashes);
    for (blocks) |*b| {
        const cfg = test_spec.configAt(b.header.timestamp).?;
        try blk.execute(testing.allocator, ar, &cfg, ref, b, anc.items, 0, 1000);
        try ref.finalizeBlock();
        try anc.append(ar, b.header.hash);
    }
}

/// A disk-backed working state: the genesis allocation committed as the base.
const DiskState = struct {
    tmp: std.testing.TmpDir,
    path_buf: [128]u8 = undefined,
    db: statedb.Db = undefined,
    st: State = undefined,

    fn open(d: *DiskState, history: u64, g: *const blk.Header) !void {
        const gpa = testing.allocator;
        d.tmp = testing.tmpDir(.{});
        errdefer d.tmp.cleanup();
        const path = try std.fmt.bufPrintSentinel(&d.path_buf, ".zig-cache/tmp/{s}", .{d.tmp.sub_path}, 0);
        d.db = try statedb.Db.open(gpa, path, .{ .record_min = 2, .ref_min = 2, .threads = 1, .history = history, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
        errdefer d.db.close();
        d.st = State.init(gpa);
        d.st.attach(&d.db);
        d.st.cache_limit = 0; // every read after a commit hits the database
        try d.st.enableTracking();
        for ([_]P.Address{ blk.withdrawal_request_address, blk.consolidation_request_address }) |addr| {
            const a = try d.st.getOrCreate(addr);
            a.code = &.{0x00};
            a.code_hash = P.keccak(a.code);
        }
        d.st.endTx();
        try testing.expectEqualSlices(u8, &g.state_root, &(try d.st.commitRoot()));
        try d.st.finalizeBase(g.number, g.hash);
    }

    fn close(d: *DiskState) void {
        d.st.deinit();
        d.db.close();
        d.tmp.cleanup();
    }
};

/// Move both trees to `b`; the disk tree must reach the in-memory tree's state.
fn expectBoth(td: *Tree, tm: *Tree, b: *const blk.Block, x: P.Address, x_gwei: u64, y: P.Address, y_gwei: u64) !void {
    try expectState(td, b, x, x_gwei, y, y_gwei);
    try expectState(tm, b, x, x_gwei, y, y_gwei);
    try testing.expectEqualSlices(u8, &(try tm.st.commitRoot()), &(try td.st.commitRoot()));
    const db = td.st.backend.?;
    const h = (try db.getHead()).?;
    try testing.expectEqual(b.header.number, h.number);
    try testing.expectEqualSlices(u8, &b.header.hash, &h.hash);
    _ = try db.checkRecords(testing.allocator);
}

test "side chain on disk: fork at block 1, longer branch wins, reorgs both ways (= in-memory tree)" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const x: P.Address = @splat(0xaa);
    const y: P.Address = @splat(0xbb);

    // A = G-A1-A2-A3, B = G-A1-B2-B3-B4 (fork at block 1), each sealed on its own linear state.
    var ref_a = try genesisState(gpa);
    defer ref_a.deinit();
    const g = try genesisHeader(ar, &ref_a);
    var ref_b = try ref_a.clone();
    defer ref_b.deinit();
    const a = try sealChain(ar, &ref_a, &g, &.{g.hash}, 3, 0, x, 1);
    try replayOn(ar, &ref_b, a[0..1], &.{g.hash});
    const b = try sealChain(ar, &ref_b, &a[0].header, &.{ g.hash, a[0].header.hash }, 3, 1, y, 8);

    var mem = try genesisState(gpa);
    defer mem.deinit();
    try mem.enableTracking();
    var tm = try Tree.init(gpa, &test_spec, &mem, g, 0);
    defer tm.deinit();
    var disk: DiskState = .{ .tmp = undefined };
    try disk.open(128, &g);
    defer disk.close();
    var td = try Tree.init(gpa, &test_spec, &disk.st, g, 0);
    defer td.deinit();

    for (a) |*blk_| {
        try importBlock(ar, &tm, blk_);
        try importBlock(ar, &td, blk_);
    }
    try testing.expect(!td.forked and td.unwinds == 0);
    for (b) |*blk_| {
        try importBlock(ar, &tm, blk_);
        try importBlock(ar, &td, blk_); // B2: unwinds A3, A2 first
    }
    try testing.expect(td.forked);
    try testing.expectEqual(@as(usize, 2), td.unwinds);
    try testing.expectEqual(@as(usize, 0), td.replays);

    const tip = if (b[2].header.number > a[2].header.number) &b[2] else &a[2];
    try td.setHead(tip.header.hash);
    try expectBoth(&td, &tm, &b[2], x, 1, y, 8 + 16 + 32);
    // To the other branch (unwind 3, replay 2), back, then the middle of each.
    try expectBoth(&td, &tm, &a[2], x, 1 + 2 + 4, y, 0);
    try expectBoth(&td, &tm, &b[0], x, 1, y, 8);
    try expectBoth(&td, &tm, &a[1], x, 1 + 2, y, 0);
    try expectBoth(&td, &tm, &b[2], x, 1, y, 8 + 16 + 32);
    // Straight down a branch (unwind only) and up it again (replay only).
    try expectBoth(&td, &tm, &a[0], x, 1, y, 0);
    try expectBoth(&td, &tm, &b[1], x, 1, y, 8 + 16);
    try testing.expectEqual(@as(usize, 2 + 3 + 2 + 1 + 1 + 3), td.unwinds);
    try testing.expectEqual(@as(usize, 2 + 1 + 1 + 3 + 2), td.replays);

    // The changesets are keyed by the real blocks.
    var cs_arena = std.heap.ArenaAllocator.init(gpa);
    defer cs_arena.deinit();
    const cs = (try disk.db.changeset(cs_arena.allocator(), 2)).?;
    try testing.expectEqualSlices(u8, &b[0].header.hash, &cs.hash);
    try testing.expectEqualSlices(u8, &a[0].header.hash, &cs.prev.?.hash);
    disk.db.abort();
}

test "side chain on disk: reorg past the changeset history fails cleanly" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const x: P.Address = @splat(0xaa);
    const y: P.Address = @splat(0xbb);
    const z: P.Address = @splat(0xcc);

    // A = G-A1-A2-A3-A4, B = A2-B3-B4-B5, C = A1-C2.
    var ref_a = try genesisState(gpa);
    defer ref_a.deinit();
    const g = try genesisHeader(ar, &ref_a);
    var ref_b = try ref_a.clone();
    defer ref_b.deinit();
    var ref_c = try ref_a.clone();
    defer ref_c.deinit();
    const a = try sealChain(ar, &ref_a, &g, &.{g.hash}, 4, 0, x, 1);
    try replayOn(ar, &ref_b, a[0..2], &.{g.hash});
    const b = try sealChain(ar, &ref_b, &a[1].header, &.{ g.hash, a[0].header.hash, a[1].header.hash }, 3, 1, y, 8);
    try replayOn(ar, &ref_c, a[0..1], &.{g.hash});
    const c = try sealChain(ar, &ref_c, &a[0].header, &.{ g.hash, a[0].header.hash }, 1, 2, z, 64);

    var disk: DiskState = .{ .tmp = undefined };
    try disk.open(2, &g);
    defer disk.close();
    // The tree's base must be the store's head.
    var wrong = g;
    wrong.hash[0] ^= 1;
    try testing.expectError(error.StoreHeadMismatch, Tree.init(gpa, &test_spec, &disk.st, wrong, 0));
    var td = try Tree.init(gpa, &test_spec, &disk.st, g, 0);
    defer td.deinit();
    var mem = try genesisState(gpa);
    defer mem.deinit();
    try mem.enableTracking();
    var tm = try Tree.init(gpa, &test_spec, &mem, g, 0);
    defer tm.deinit();

    for (a) |*blk_| {
        try importBlock(ar, &tm, blk_);
        try importBlock(ar, &td, blk_);
    }
    // B3's parent A2 is 2 below the head (A4): exactly the history.
    for (b) |*blk_| {
        try importBlock(ar, &tm, blk_);
        try importBlock(ar, &td, blk_);
    }
    try expectBoth(&td, &tm, &b[2], x, 1 + 2, y, 8 + 16 + 32);

    // Fork points 3 and 4 below the head (B5): refused, nothing changed.
    try testing.expectError(error.ReorgTooDeep, td.checkout(a[3].header.hash));
    try testing.expectError(error.ReorgTooDeep, td.checkout(c[0].header.parent_hash));
    try testing.expectEqualSlices(u8, &b[2].header.hash, &td.at);
    try expectBoth(&td, &tm, &b[2], x, 1 + 2, y, 8 + 16 + 32);

    // Down 2 (unwind only): fine. Unwinding deletes the changesets of the undone
    // blocks and B3's own was pruned when B5 was committed, so A4 (fork point A2,
    // only 1 below) is now out of reach too: history does not regrow by unwinding.
    try expectBoth(&td, &tm, &b[0], x, 1 + 2, y, 8);
    try testing.expectError(error.ReorgTooDeep, td.checkout(a[3].header.hash));
    try expectBoth(&td, &tm, &b[0], x, 1 + 2, y, 8);
    // Forward along the branch needs no changeset.
    try expectBoth(&td, &tm, &b[2], x, 1 + 2, y, 8 + 16 + 32);
    // A side block that cannot be imported: its parent is out of reach.
    try testing.expectError(error.ReorgTooDeep, importBlock(ar, &td, &c[0]));
    try expectBoth(&td, &tm, &b[2], x, 1 + 2, y, 8 + 16 + 32);
    try importBlock(ar, &tm, &c[0]);
    try expectState(&tm, &c[0], x, 1, z, 64);
}
