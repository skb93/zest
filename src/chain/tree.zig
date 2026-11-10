//! Block tree: imported blocks by hash, so a block may extend *any* known
//! block (side chains), and the working state can be moved to the post-state
//! of any of them (reorg).
//!
//! The tree drives one working `State` (`st`), which always holds the
//! post-state of block `at`. Importing a block: `checkout(parent)`, then
//! `blk.validateHeader` + `blk.execute` (the caller's), then
//! `commitBlock(block, raw_len, st.last_receipts, .{})`, which commits the
//! state (`st.finalizeBlockAs(number, hash)`) and records the block. Choosing
//! the head is the caller's too (post-merge the consensus layer decides:
//! `setForkChoice` / `setHead`, or `.make_head` on `commitBlock`).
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
//!    hash). `checkout` finds the fork point (the newest common ancestor of
//!    `at` and the target), undoes the blocks above it from their changesets
//!    (`State.unwind`), then re-executes the target branch's blocks (kept in
//!    the tree), committing each. Changesets cover the last
//!    `statedb.Options.history` blocks: a fork point further below the store
//!    head is `error.ReorgTooDeep`, returned before anything changes. No
//!    snapshots are taken.
//!
//! Disk mode persists the tree (`db/chaindb.zig`, same LMDB environment):
//!  * `commitBase` stores the base header with the base state commit;
//!  * `commitBlock` stores the block (header, body, receipts; side-chain
//!    blocks too) in the SAME transaction as its state commit, so the state
//!    head is always a stored block, whatever the crash point;
//!  * `setForkChoice` / `setHead` (and `.make_head`) rewrite the canonical
//!    index (number → hash, tx-hash index) from the fork point up, store the
//!    head / safe / finalized pointers and, when the finalized block moves,
//!    prune (`chaindb.prune`: side blocks that can no longer become
//!    canonical, changesets ≤ finalized, one bounded history-expiry batch
//!    per `chain_opts.history`), in one transaction; `expireHistory` runs
//!    further expiry batches in their own transactions (catching up);
//!  * `open` rebuilds the tree from the store after a restart or crash:
//!    the blocks above the finalized block (or the last `keep`), the fork
//!    choice, and `at` = the state head; if the state is not at the head it
//!    is moved there (`checkout`: unwind and/or re-execute).
//!
//! Block data (`blk.Block` slices) given to `add` / `commitBlock` is not
//! copied: it must outlive the tree. Blocks restored by `open` live in the
//! tree's own arena.

const std = @import("std");
const mustPtr = @import("../primitives.zig").mustPtr;
const must = @import("../primitives.zig").must;
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("block.zig");
const spec_mod = @import("spec.zig");
const State = @import("../evm/state.zig").State;
const chaindb = @import("../db/chaindb.zig");
const Hash = P.Hash;
const zero_hash: Hash = @splat(0);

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
    /// Disk mode `add`: the block is not in the chain store (use `commitBlock`).
    NotStored,
    /// Disk mode: the store has no chain data for this (`init`: the base was
    /// not committed with `commitBase`; `open`: no base / fork choice).
    NoChainData,
    /// `open`: the store holds no state at all (nothing was committed).
    NoState,
    /// `open`: the state head is not a stored block with the store's root
    /// (chain data and state were not committed together: never expected).
    ChainStateMismatch,
    /// `setForkChoice`: safe / finalized is not the head or an ancestor of it.
    InvalidForkChoice,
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

pub const CommitOptions = struct {
    /// Make the block the head in the same transaction (canonical index +
    /// fork-choice pointer; safe/finalized unchanged).
    make_head: bool = false,
};

pub const OpenOptions = struct {
    /// Without a finalized block, restore the blocks from this many below
    /// min(head, state head) (default: the changeset history, the reorg
    /// reach of the store).
    keep: ?u64 = null,
    snapshot_interval: u64 = 0,
    chain: chaindb.Options = .{},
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
    /// Fork-choice safe / finalized blocks (zero: unset).
    safe: Hash = zero_hash,
    finalized: Hash = zero_hash,
    /// In memory: snapshot every block whose number is a multiple of this (0: base only).
    snapshot_interval: u64,
    /// Disk mode: chain-store policy (tx index, receipts).
    chain_opts: chaindb.Options = .{},
    /// Some block has more than one child: there is a side chain.
    forked: bool = false,
    /// Diagnostics: blocks re-executed and snapshots restored by `checkout`;
    /// disk mode: blocks undone from changesets.
    replays: usize = 0,
    restores: usize = 0,
    unwinds: usize = 0,
    /// `open`: blocks restored from the store; the state had to be moved
    /// to the head (`checkout`).
    restored: usize = 0,
    repaired: bool = false,
    /// Disk mode: blocks dropped by pruning (store + tree).
    pruned: usize = 0,
    /// Disk mode: canonical blocks whose history (body, receipts, tx index) expired.
    expired: u64 = 0,
    /// Blocks restored by `open` (their bytes).
    store_arena: ?*std.heap.ArenaAllocator = null,
    /// Disk mode: the fork choice in memory is ahead of the store (`setForkChoiceLazy`);
    /// the next `setForkChoice` / `flushForkChoice` persists it. `fc_prune`: the finalized
    /// block moved meanwhile (prune then).
    fc_unpersisted: bool = false,
    fc_prune: bool = false,

    /// Disk mode: commit the working state (the post-state of `base`, e.g.
    /// genesis, already `commitRoot`-ed) as the store's base, together with
    /// the base header as the whole chain (canonical, fork-choice head).
    /// Then `init` the tree on it.
    pub fn commitBase(st: *State, base: *const blk.Header) Error!void {
        const db = must(st.backend, "disk mode: state has a backend");
        var arena = std.heap.ArenaAllocator.init(st.gpa);
        defer arena.deinit();
        chaindb.putBase(db, arena.allocator(), base) catch |e| return storeErr(e);
        st.finalizeBase(base.number, base.hash) catch |e| return storeErr(e);
    }

    /// `st` must hold the post-state of `base` (e.g. genesis); in disk mode
    /// committed as the store's base with `commitBase`.
    pub fn init(gpa: Allocator, spec: *const spec_mod.ChainSpec, st: *State, base: blk.Header, snapshot_interval: u64) Error!Tree {
        if (st.backend) |db| {
            try checkStoreHead(st, base.number, base.hash);
            const r = chaindb.Reader.of(db) catch return error.StateStore;
            const b = (r.base() catch return error.StateStore) orelse return error.NoChainData;
            if (b.number != base.number or !std.mem.eql(u8, &b.hash, &base.hash)) return error.NoChainData;
        }
        var t: Tree = .{ .gpa = gpa, .spec = spec, .st = st, .base = base.hash, .at = base.hash, .head = base.hash, .snapshot_interval = snapshot_interval };
        try t.nodes.put(gpa, base.hash, .{ .header = base, .block = null, .raw_len = 0 });
        if (st.backend == null) must(t.nodes.getPtr(base.hash), "base block in the tree").snapshot = try t.snapshot();
        return t;
    }

    /// Disk mode: rebuild the tree from the store (after a restart or a
    /// crash). The tree's root is the finalized block, or `keep` blocks below
    /// min(head, state head) (never below the store's base, and low enough
    /// that the state head's branch meets the canonical chain above it);
    /// every stored block descending from the root is restored. `at` = the
    /// state head (which must be a stored block with the store's root, else
    /// `error.ChainStateMismatch`); if it is not the fork-choice head, the
    /// state is moved there (`repaired`). `st` must be attached, tracking.
    pub fn open(gpa: Allocator, spec: *const spec_mod.ChainSpec, st: *State, opts: OpenOptions) Error!Tree {
        const db = must(st.backend, "disk mode: state has a backend");
        if (db.txn != null) db.abort();
        const store = try gpa.create(std.heap.ArenaAllocator);
        store.* = .init(gpa);
        var t: Tree = .{ .gpa = gpa, .spec = spec, .st = st, .base = undefined, .at = undefined, .head = undefined, .snapshot_interval = opts.snapshot_interval, .chain_opts = opts.chain, .store_arena = store };
        errdefer t.deinit();
        const ar = store.allocator();
        var tmp_state = std.heap.ArenaAllocator.init(gpa);
        defer tmp_state.deinit();
        const tmp = tmp_state.allocator();

        const r = chaindb.Reader.of(db) catch |e| return storeErr(e);
        const sh = (db.getHead() catch |e| return storeErr(e)) orelse return error.NoState;
        const cbase = (r.base() catch |e| return storeErr(e)) orelse return error.NoChainData;
        const fc = (r.forkChoice() catch |e| return storeErr(e)) orelse return error.NoChainData;
        const shh = (r.header(tmp, &sh.hash) catch |e| return storeErr(e)) orelse return error.ChainStateMismatch;
        if (shh.number != sh.number or !std.mem.eql(u8, &shh.state_root, &sh.state_root)) return error.ChainStateMismatch;
        const hh = (r.header(tmp, &fc.head) catch |e| return storeErr(e)) orelse return error.StateStore;

        // The root.
        const lo = @min(hh.number, shh.number);
        var root_n = @max(cbase.number, lo -| (opts.keep orelse db.opts.history));
        if (!std.mem.eql(u8, &fc.finalized, &zero_hash)) {
            if (r.header(tmp, &fc.finalized) catch |e| return storeErr(e)) |fh| {
                if (fh.number > root_n and fh.number <= lo) root_n = fh.number;
            }
        }
        // The state head's branch must meet the canonical chain at or above the root.
        var cur = shh;
        while (true) {
            const c = (r.canonicalHash(cur.number) catch |e| return storeErr(e)) orelse zero_hash;
            if (std.mem.eql(u8, &c, &cur.hash)) break;
            if (cur.number <= cbase.number) return error.ChainStateMismatch;
            cur = (r.header(tmp, &cur.parent_hash) catch |e| return storeErr(e)) orelse return error.ChainStateMismatch;
        }
        root_n = @min(root_n, cur.number);
        const root_hash = (r.canonicalHash(root_n) catch |e| return storeErr(e)) orelse return error.StateStore;
        const root_h = (r.header(ar, &root_hash) catch |e| return storeErr(e)) orelse return error.StateStore;
        t.base = root_hash;
        try t.nodes.put(gpa, root_hash, .{ .header = root_h, .block = null, .raw_len = 0 });

        // Every stored block above the root that descends from it, in number order.
        {
            const c = r.t.cursor(db.chain.blocks) catch |e| return storeErr(e);
            defer c.close();
            var key: [8]u8 = undefined;
            std.mem.writeInt(u64, &key, root_n + 1, .big);
            var it = c.get(.set_range, &key, null) catch |e| return storeErr(e);
            while (it) |kv| : (it = c.get(.next, null, null) catch |e| return storeErr(e)) {
                const hash: Hash = kv.key[8..40].*;
                const raw_len = std.mem.readInt(u64, kv.val[0..8], .big);
                const h = (r.header(tmp, &hash) catch |e| return storeErr(e)) orelse return error.StateStore;
                const parent = t.nodes.getPtr(h.parent_hash) orelse continue;
                parent.children += 1;
                if (parent.children > 1) t.forked = true;
                const sb = (r.block(ar, &hash, spec.chain_id) catch |e| return storeErr(e)) orelse return error.StateStore;
                try t.nodes.put(gpa, hash, .{ .header = sb.block.header, .block = sb.block, .raw_len = @intCast(raw_len) });
                t.restored += 1;
            }
        }
        if (!t.nodes.contains(sh.hash) or !t.nodes.contains(fc.head)) return error.StateStore;
        t.at = sh.hash;
        t.head = fc.head;
        t.safe = if (t.nodes.contains(fc.safe)) fc.safe else zero_hash;
        t.finalized = if (t.nodes.contains(fc.finalized)) fc.finalized else zero_hash;
        if (!std.mem.eql(u8, &t.at, &t.head)) {
            try t.checkout(t.head);
            t.repaired = true;
        }
        return t;
    }

    pub fn deinit(t: *Tree) void {
        var it = t.nodes.valueIterator();
        while (it.next()) |n| if (n.snapshot) |s| {
            s.deinit();
            t.gpa.destroy(s);
        };
        t.nodes.deinit(t.gpa);
        if (t.store_arena) |a| {
            a.deinit();
            t.gpa.destroy(a);
        }
    }

    pub fn get(t: *const Tree, hash: Hash) ?*const Node {
        return t.nodes.getPtr(hash);
    }

    /// In the tree, or (disk mode) in the chain store: e.g. a canonical block
    /// below the tree's root (finalized, or not restored by `open`).
    pub fn isKnown(t: *const Tree, hash: Hash) Error!bool {
        if (t.nodes.contains(hash)) return true;
        const db = t.st.backend orelse return false;
        const r = chaindb.Reader.of(db) catch return error.StateStore;
        return r.hasBlock(&hash) catch error.StateStore;
    }

    pub fn header(t: *const Tree, hash: Hash) ?*const blk.Header {
        return if (t.nodes.getPtr(hash)) |n| &n.header else null;
    }

    /// Make `hash` the head (safe / finalized unchanged).
    pub fn setHead(t: *Tree, hash: Hash) Error!void {
        return t.setForkChoice(hash, t.safe, t.finalized);
    }

    /// Fork choice: head, safe and finalized (zero: unset). Safe and
    /// finalized must be the head or its ancestors. Disk mode: persisted in
    /// one transaction with the canonical-index rewrite and, when the
    /// finalized block moved, pruning (see the file comment).
    pub fn setForkChoice(t: *Tree, head: Hash, safe: Hash, finalized: Hash) Error!void {
        if (!t.nodes.contains(head)) return error.UnknownBlock;
        for ([_]Hash{ safe, finalized }) |h| {
            if (std.mem.eql(u8, &h, &zero_hash)) continue;
            if (!t.isAncestor(h, head)) return error.InvalidForkChoice;
        }
        var prune_fin = false;
        if (t.st.backend) |db| {
            // Between blocks an open transaction holds at most an empty
            // re-apply (after a rejected block): discard it.
            if (db.txn != null and db.dirty) t.st.rollbackBlock() catch return error.StateStore;
            var arena = std.heap.ArenaAllocator.init(t.gpa);
            defer arena.deinit();
            const fin_moved = !std.mem.eql(u8, &finalized, &zero_hash) and (t.fc_prune or !std.mem.eql(u8, &finalized, &t.finalized));
            const ps = persistForkChoice(db, arena.allocator(), t.chain_opts, .{ .head = head, .safe = safe, .finalized = finalized }, fin_moved) catch |e| {
                db.abort();
                return storeErr(e);
            };
            prune_fin = fin_moved and !ps.deferred;
            t.pruned += ps.blocks;
            t.expired += ps.expired.blocks;
            t.fc_unpersisted = false;
            t.fc_prune = false;
        }
        t.head = head;
        t.safe = safe;
        t.finalized = finalized;
        if (prune_fin) try t.pruneMemory(finalized);
    }

    /// `setForkChoice`, except in disk mode while the last commit's overlapped sync is
    /// still running (`statedb.Db.syncInFlight`): then the fork choice changes in memory
    /// only (head / safe / finalized; pruning waits) and is persisted later by
    /// `flushForkChoice` or the next `setForkChoice`, instead of this call waiting for the
    /// sync (live mainnet: the fcU right after a newPayload waited 0.3–1.5 s for the
    /// sync of that payload's commit). A crash before the flush leaves the store's fork
    /// choice behind the answered one, like a crash between a newPayload and its fcU
    /// (the state head ahead of the fork-choice head), which `open` handles.
    /// Returns whether it was deferred.
    pub fn setForkChoiceLazy(t: *Tree, head: Hash, safe: Hash, finalized: Hash) Error!bool {
        const db = t.st.backend orelse {
            try t.setForkChoice(head, safe, finalized);
            return false;
        };
        // At most ONE fork choice may sit unpersisted: a second deferral on top of a pending
        // one would let acknowledged updates pile up in memory without bound (nodetest,
        // 2026-11-10). With one pending, persist now (this waits for the sync).
        // Crash bound in overlap mode: an unclean reopen steps back one commit (statedb file
        // comment), so the reopened fork choice is at most TWO acknowledged updates behind —
        // one in memory + one stepped back; the state stays consistent and the CL re-sends.
        if (t.fc_unpersisted or !db.syncInFlight()) {
            try t.setForkChoice(head, safe, finalized);
            return false;
        }
        if (!t.nodes.contains(head)) return error.UnknownBlock;
        for ([_]Hash{ safe, finalized }) |h| {
            if (std.mem.eql(u8, &h, &zero_hash)) continue;
            if (!t.isAncestor(h, head)) return error.InvalidForkChoice;
        }
        if (!std.mem.eql(u8, &finalized, &zero_hash) and !std.mem.eql(u8, &finalized, &t.finalized)) t.fc_prune = true;
        t.head = head;
        t.safe = safe;
        t.finalized = finalized;
        t.fc_unpersisted = true;
        return true;
    }

    /// Persist a fork choice `setForkChoiceLazy` left in memory (no-op otherwise). Waits
    /// for an overlapped sync still running.
    pub fn flushForkChoice(t: *Tree) Error!void {
        if (!t.fc_unpersisted) return;
        return t.setForkChoice(t.head, t.safe, t.finalized);
    }

    fn persistForkChoice(db: *chaindb.Db, ar: Allocator, opts: chaindb.Options, fc: chaindb.ForkChoice, prune: bool) !chaindb.PruneStats {
        _ = try chaindb.setCanonical(db, ar, opts, &fc.head);
        try chaindb.putForkChoice(db, fc);
        const ps: chaindb.PruneStats = if (prune) try chaindb.prune(db, ar, opts, &fc.finalized) else .{};
        try db.commitWrites();
        return ps;
    }

    /// Disk mode: one history-expiry batch (`chaindb.expire`, at most
    /// `max_blocks` blocks / about `max_txs` tx-index entries) in its own
    /// transaction, committed only if it expired something. For catching up
    /// (a policy switched on, a long finalization jump): call while
    /// `!stats.done()` between blocks. Nothing in the tree changes (expiry
    /// stays below its root).
    pub fn expireHistory(t: *Tree, max_blocks: u64, max_txs: u64) Error!chaindb.ExpireStats {
        const db = t.st.backend orelse return .{};
        if (db.txn != null and db.dirty) t.st.rollbackBlock() catch return error.StateStore;
        var arena = std.heap.ArenaAllocator.init(t.gpa);
        defer arena.deinit();
        const s = chaindb.expire(db, arena.allocator(), t.chain_opts, max_blocks, max_txs) catch |e| {
            db.abort();
            return storeErr(e);
        };
        if (s.blocks > 0) db.commitWrites() catch |e| {
            db.abort();
            return storeErr(e);
        };
        t.expired += s.blocks;
        return s;
    }

    /// Is `anc` the block `desc` or one of its ancestors (both known)?
    fn isAncestor(t: *const Tree, anc: Hash, desc: Hash) bool {
        const a = t.nodes.getPtr(anc) orelse return false;
        var cur = desc;
        while (true) {
            if (std.mem.eql(u8, &cur, &anc)) return true;
            const node = t.nodes.getPtr(cur) orelse return false;
            if (node.block == null or node.header.number <= a.header.number) return false;
            cur = node.header.parent_hash;
        }
    }

    /// Disk mode, after `chaindb.prune`: the finalized block becomes the
    /// tree's root; blocks that do not descend from it are dropped (their
    /// memory, if restored by `open`, stays in the arena until `deinit`).
    fn pruneMemory(t: *Tree, fin: Hash) Error!void {
        const fnode = must(t.nodes.getPtr(fin), "finalized block in the tree");
        const at_n = must(t.nodes.getPtr(t.at), "the state's block in the tree").header.number;
        if (at_n < fnode.header.number) return; // the state lags below: keep its ancestry
        var dead: std.ArrayList(Hash) = .empty;
        defer dead.deinit(t.gpa);
        var it = t.nodes.iterator();
        while (it.next()) |kv| {
            if (t.isAncestor(fin, kv.key_ptr.*)) continue;
            try dead.append(t.gpa, kv.key_ptr.*);
        }
        for (dead.items) |h| {
            if (std.mem.eql(u8, &h, &t.at)) return; // never expected (chaindb.prune deferred)
        }
        for (dead.items) |h| {
            const kv = must(t.nodes.fetchRemove(h), "pruned block in the tree");
            if (kv.value.snapshot) |s| {
                s.deinit();
                t.gpa.destroy(s);
            }
            if (t.nodes.getPtr(kv.value.header.parent_hash)) |p| p.children -|= 1;
        }
        const f = must(t.nodes.getPtr(fin), "finalized block in the tree");
        f.block = null; // the new root
        t.base = fin;
    }

    pub const Ancestry = struct { hashes: []const Hash, base: u64 };

    /// BLOCKHASH window for a child of `parent`: the hashes of the (at most
    /// 256) blocks ending at `parent` along its own branch, oldest first, and
    /// the number of the first. Below the tree's root (disk mode) the
    /// canonical index supplies the older hashes. Memory from `ar`.
    pub fn ancestry(t: *const Tree, ar: Allocator, parent: Hash) Error!Ancestry {
        const p = t.nodes.getPtr(parent) orelse return error.UnknownBlock;
        const n: usize = @intCast(@min(256, p.header.number + 1));
        const out = try ar.alloc(Hash, n);
        var cur = parent;
        var i = n;
        var got: usize = 0;
        var last: u64 = p.header.number;
        while (i > 0) {
            const node = t.nodes.getPtr(cur) orelse break;
            i -= 1;
            out[i] = cur;
            got += 1;
            last = node.header.number;
            if (node.block == null) break; // the root: nothing older in the tree
            cur = node.header.parent_hash;
        }
        if (i > 0 and last > 0) if (t.st.backend) |db| {
            const r = chaindb.Reader.of(db) catch return error.StateStore;
            while (i > 0 and last > 0) {
                last -= 1;
                const h = (r.canonicalHash(last) catch return error.StateStore) orelse break;
                i -= 1;
                out[i] = h;
                got += 1;
            }
        };
        return .{ .hashes = out[i..], .base = p.header.number + 1 - got };
    }

    /// Record `block`, which the caller has just executed on the post-state of
    /// its parent (`at`) and finalized (in memory: `st.finalizeBlock*`). Disk
    /// mode: the block must already be stored (`commitBlock` does both).
    pub fn add(t: *Tree, block: *const blk.Block, raw_len: usize) Error!void {
        const parent = t.nodes.getPtr(block.header.parent_hash) orelse return error.UnknownBlock;
        if (!std.mem.eql(u8, &block.header.parent_hash, &t.at)) return error.NotOnWorkingState;
        if (t.nodes.contains(block.header.hash)) return error.AlreadyKnown;
        if (t.st.backend) |db| {
            try checkStoreHead(t.st, block.header.number, block.header.hash);
            const r = chaindb.Reader.of(db) catch return error.StateStore;
            if (!(r.hasBlock(&block.header.hash) catch return error.StateStore)) return error.NotStored;
        }
        parent.children += 1;
        if (parent.children > 1) t.forked = true;
        try t.nodes.put(t.gpa, block.header.hash, .{ .header = block.header, .block = block.*, .raw_len = raw_len });
        t.at = block.header.hash;
        try t.maybeSnapshot(must(t.nodes.getPtr(block.header.hash), "inserted block in the tree"));
    }

    /// Commit `block`, just executed on the post-state of its parent (`at`,
    /// state root already computed by `blk.execute`), and record it. Disk
    /// mode: the block's header, body and `receipts` (consensus encodings,
    /// e.g. `st.last_receipts`) go into the same LMDB transaction as its
    /// state (`st.finalizeBlockAs`), plus, with `make_head`, the canonical
    /// index and the fork-choice head. In memory: `finalizeBlockAs` + `add`.
    pub fn commitBlock(t: *Tree, block: *const blk.Block, raw_len: usize, receipts: []const []const u8, opts: CommitOptions) Error!void {
        const hash = block.header.hash;
        if (t.nodes.contains(hash)) return error.AlreadyKnown;
        if (!t.nodes.contains(block.header.parent_hash)) return error.UnknownBlock;
        if (!std.mem.eql(u8, &block.header.parent_hash, &t.at)) return error.NotOnWorkingState;
        if (t.st.backend) |db| {
            var arena = std.heap.ArenaAllocator.init(t.gpa);
            defer arena.deinit();
            const ar = arena.allocator();
            chaindb.putBlock(db, ar, block, raw_len, receipts) catch |e| return storeErr(e);
            if (opts.make_head) {
                _ = chaindb.setCanonical(db, ar, t.chain_opts, &hash) catch |e| return storeErr(e);
                chaindb.putForkChoice(db, .{ .head = hash, .safe = t.safe, .finalized = t.finalized }) catch |e| return storeErr(e);
            }
        }
        t.st.finalizeBlockAs(block.header.number, hash) catch |e| return storeErr(e);
        try t.add(block, raw_len);
        if (opts.make_head) t.head = hash;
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
            const n = must(t.nodes.getPtr(cur), "ancestor in the tree");
            if (std.mem.eql(u8, &cur, &t.at) or n.snapshot != null) break n;
            try path.append(t.gpa, cur);
            cur = n.header.parent_hash;
        };
        if (!std.mem.eql(u8, &cur, &t.at)) {
            try t.restore(must(from.snapshot, "snapshot at the restore point"));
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
        var na = must(t.nodes.getPtr(a), "fork-point search: block a in the tree");
        var nb = must(t.nodes.getPtr(b), "fork-point search: block b in the tree");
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
        const at_number = must(t.nodes.getPtr(t.at), "the state's block in the tree").header.number;

        const db = must(t.st.backend, "disk mode: state has a backend");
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

    fn storeErr(e: anyerror) Error {
        if (e == error.OutOfMemory) return error.OutOfMemory;
        std.log.err("chain store: {t}", .{e});
        return error.StateStore;
    }

    fn checkStoreHead(st: *State, number: u64, hash: Hash) Error!void {
        const h = (must(st.backend, "disk mode: state has a backend").getHead() catch return error.StateStore) orelse return error.StoreHeadMismatch;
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
        const n = must(t.nodes.getPtr(hash), "block to execute in the tree");
        std.debug.assert(std.mem.eql(u8, &n.header.parent_hash, &t.at));
        const cfg = t.spec.configAt(n.header.timestamp) orelse return error.UnsupportedFork;
        var arena = std.heap.ArenaAllocator.init(t.gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        const anc = try t.ancestry(ar, n.header.parent_hash);
        blk.execute(t.gpa, ar, &cfg, t.st, mustPtr(&n.block, "block body kept for re-execution"), anc.hashes, anc.base, n.raw_len) catch |e| {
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
    const len: usize = @intCast(try chaindb.blockRlpLen(ar, b));
    try blk.execute(testing.allocator, ar, &cfg, t.st, b, anc.hashes, anc.base, len);
    try testing.expectEqualSlices(u8, &b.header.state_root, &(try t.st.commitRoot()));
    try t.commitBlock(b, len, t.st.last_receipts, .{});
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
        try Tree.commitBase(&d.st, g);
    }

    fn close(d: *DiskState) void {
        d.st.deinit();
        d.db.close();
        d.tmp.cleanup();
    }

    /// Close and reopen the store (a restart): a fresh `State` on it.
    fn reopen(d: *DiskState) !void {
        const gpa = testing.allocator;
        const history = d.db.opts.history;
        d.st.deinit();
        d.db.close();
        const path = std.mem.sliceTo(&d.path_buf, 0);
        d.db = try statedb.Db.open(gpa, d.path_buf[0..path.len :0], .{ .record_min = 2, .ref_min = 2, .threads = 1, .history = history, .lmdb = .{ .no_sync = true, .map_size = 1 << 30 } });
        d.st = State.init(gpa);
        d.st.attach(&d.db);
        d.st.cache_limit = 0;
        try d.st.enableTracking();
    }
};

fn verifyStore(db: *statedb.Db) !chaindb.Verified {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const v = try chaindb.verify(db, arena.allocator(), .{});
    _ = try db.checkRecords(testing.allocator);
    return v;
}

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

// --- disk mode: the persisted tree -------------------------------------------

fn expectCanonical(db: *statedb.Db, chain: []const *const blk.Block, g: *const blk.Header) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const r = try chaindb.Reader.of(db);
    try testing.expectEqualSlices(u8, &g.hash, &(try r.canonicalHash(g.number)).?);
    for (chain) |b| {
        try testing.expectEqualSlices(u8, &b.header.hash, &(try r.canonicalHash(b.header.number)).?);
        const sb = (try r.blockByNumber(ar, b.header.number, test_spec.chain_id)).?;
        try testing.expectEqualSlices(u8, &b.header.hash, &sb.block.header.hash);
        try testing.expectEqual(b.withdrawals.len, sb.block.withdrawals.len);
        try testing.expectEqual(try chaindb.blockRlpLen(ar, b), sb.raw_len);
        try testing.expectEqual(@as(usize, 0), (try r.receipts(ar, &b.header.hash)).?.len);
    }
    try testing.expectEqual(@as(?Hash, null), try r.canonicalHash(chain[chain.len - 1].header.number + 1));
    try testing.expectEqual(chain[chain.len - 1].header.number, (try r.canonicalTop()).?);
}

test "chain store: blocks + fork choice persisted, canonical index rewritten on reorg, tree restored on open" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const x: P.Address = @splat(0xaa);
    const y: P.Address = @splat(0xbb);

    // A = G-A1-A2-A3, B = G-A1-B2-B3-B4.
    var ref_a = try genesisState(gpa);
    defer ref_a.deinit();
    const g = try genesisHeader(ar, &ref_a);
    var ref_b = try ref_a.clone();
    defer ref_b.deinit();
    const a = try sealChain(ar, &ref_a, &g, &.{g.hash}, 3, 0, x, 1);
    try replayOn(ar, &ref_b, a[0..1], &.{g.hash});
    const b = try sealChain(ar, &ref_b, &a[0].header, &.{ g.hash, a[0].header.hash }, 3, 1, y, 8);

    var disk: DiskState = .{ .tmp = undefined };
    try disk.open(128, &g);
    defer disk.close();
    // A store without chain data is refused (e.g. a version-2 store).
    {
        var td = try Tree.init(gpa, &test_spec, &disk.st, g, 0);
        defer td.deinit();
        for (a) |*blk_| {
            try importBlock(ar, &td, blk_);
            try td.setHead(blk_.header.hash);
        }
        try expectCanonical(&disk.db, &.{ &a[0], &a[1], &a[2] }, &g);
        _ = try verifyStore(&disk.db);
        // B: side blocks (the state follows them; the head stays A3) ...
        for (b) |*blk_| try importBlock(ar, &td, blk_);
        try expectCanonical(&disk.db, &.{ &a[0], &a[1], &a[2] }, &g);
        try testing.expectEqualSlices(u8, &b[2].header.hash, &(try disk.db.getHead()).?.hash);
        _ = try verifyStore(&disk.db);
        // ... until the fork choice moves: the index is rewritten from the fork point (block 1).
        try td.setHead(b[2].header.hash);
        try expectCanonical(&disk.db, &.{ &a[0], &b[0], &b[1], &b[2] }, &g);
        const v = try verifyStore(&disk.db);
        try testing.expectEqual(@as(u64, 5), v.canonical);
        try testing.expectEqual(@as(u64, 7), v.stored);
        // A side block is still readable by hash.
        const r = try chaindb.Reader.of(&disk.db);
        try testing.expectEqual(a[2].header.number, (try r.block(ar, &a[2].header.hash, 1)).?.block.header.number);
        // Back to A with the head moving down first (a shorter canonical chain), then up.
        try td.setHead(a[1].header.hash);
        try expectCanonical(&disk.db, &.{ &a[0], &a[1] }, &g);
        try td.setHead(a[2].header.hash);
        try expectCanonical(&disk.db, &.{ &a[0], &a[1], &a[2] }, &g);
        // Leave the state on B4 while the head is A3: `open` must repair that.
        try testing.expectEqualSlices(u8, &b[2].header.hash, &td.at);
    }
    try disk.reopen();
    {
        var td = try Tree.open(gpa, &test_spec, &disk.st, .{});
        defer td.deinit();
        try testing.expect(td.repaired);
        try testing.expectEqual(@as(usize, 6), td.restored);
        try testing.expectEqualSlices(u8, &a[2].header.hash, &td.at);
        try testing.expectEqualSlices(u8, &a[2].header.hash, &td.head);
        try testing.expect(td.forked);
        _ = try verifyStore(&disk.db);
        // Restored blocks replay: both branches reachable.
        try expectState(&td, &b[2], x, 1, y, 8 + 16 + 32);
        try expectState(&td, &a[1], x, 1 + 2, y, 0);
        try td.setHead(b[2].header.hash);
        try expectState(&td, &b[2], x, 1, y, 8 + 16 + 32);
        try testing.expectEqual(@as(Hash, b[1].header.hash), (try td.ancestry(ar, b[1].header.hash)).hashes[3]);
    }
    try disk.reopen();
    {
        var td = try Tree.open(gpa, &test_spec, &disk.st, .{});
        defer td.deinit();
        try testing.expect(!td.repaired);
        try expectCanonical(&disk.db, &.{ &a[0], &b[0], &b[1], &b[2] }, &g);
        // A known block is not imported twice; an unstored one can't be `add`ed in disk mode.
        try testing.expectError(error.AlreadyKnown, td.commitBlock(&b[2], 0, &.{}, .{}));
    }
}

test "chain store: finalized block prunes side blocks + changesets; open restores above it" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const x: P.Address = @splat(0xaa);
    const y: P.Address = @splat(0xbb);

    // A = G-A1-A2-A3, B = G-A1-B2-B3-B4.
    var ref_a = try genesisState(gpa);
    defer ref_a.deinit();
    const g = try genesisHeader(ar, &ref_a);
    var ref_b = try ref_a.clone();
    defer ref_b.deinit();
    const a = try sealChain(ar, &ref_a, &g, &.{g.hash}, 3, 0, x, 1);
    try replayOn(ar, &ref_b, a[0..1], &.{g.hash});
    const b = try sealChain(ar, &ref_b, &a[0].header, &.{ g.hash, a[0].header.hash }, 3, 1, y, 8);

    var disk: DiskState = .{ .tmp = undefined };
    try disk.open(128, &g);
    defer disk.close();
    {
        var td = try Tree.init(gpa, &test_spec, &disk.st, g, 0);
        defer td.deinit();
        for (a) |*blk_| try importBlock(ar, &td, blk_);
        for (b) |*blk_| try importBlock(ar, &td, blk_);
        // Safe / finalized must be ancestors of the head.
        try testing.expectError(error.InvalidForkChoice, td.setForkChoice(b[2].header.hash, a[1].header.hash, zero_hash));
        try td.setForkChoice(b[2].header.hash, b[1].header.hash, a[0].header.hash);
        try testing.expectEqual(@as(usize, 0), td.pruned); // A2, A3 still descend from A1
        // Finalize B2: A2 and A3 can never be canonical.
        try td.setForkChoice(b[2].header.hash, b[1].header.hash, b[0].header.hash);
        try testing.expectEqual(@as(usize, 2), td.pruned);
        const r = try chaindb.Reader.of(&disk.db);
        try testing.expect(!try r.hasBlock(&a[1].header.hash) and !try r.hasBlock(&a[2].header.hash));
        try testing.expect(try r.hasBlock(&a[0].header.hash)); // canonical below finalized: kept
        try testing.expectEqual(@as(?statedb.Changeset, null), try disk.db.changeset(ar, 2));
        try testing.expect((try disk.db.changeset(ar, 3)) != null);
        try testing.expect(td.get(a[1].header.hash) == null and td.get(g.hash) == null);
        try testing.expectEqualSlices(u8, &b[0].header.hash, &td.base);
        const v = try verifyStore(&disk.db);
        try testing.expectEqual(@as(u64, 5), v.stored);
        // The BLOCKHASH window reaches below the new root through the canonical index.
        const anc = try td.ancestry(ar, b[2].header.hash);
        try testing.expectEqual(@as(u64, 0), anc.base);
        try testing.expectEqualSlices(Hash, &.{ g.hash, a[0].header.hash, b[0].header.hash, b[1].header.hash, b[2].header.hash }, anc.hashes);
        try expectState(&td, &b[1], x, 1, y, 8 + 16);
        try expectState(&td, &b[2], x, 1, y, 8 + 16 + 32);
    }
    try disk.reopen();
    {
        var td = try Tree.open(gpa, &test_spec, &disk.st, .{});
        defer td.deinit();
        try testing.expectEqualSlices(u8, &b[0].header.hash, &td.base);
        try testing.expectEqualSlices(u8, &b[0].header.hash, &td.finalized);
        try testing.expectEqualSlices(u8, &b[1].header.hash, &td.safe);
        try testing.expectEqual(@as(usize, 2), td.restored);
        const anc = try td.ancestry(ar, b[2].header.hash);
        try testing.expectEqualSlices(Hash, &.{ g.hash, a[0].header.hash, b[0].header.hash, b[1].header.hash, b[2].header.hash }, anc.hashes);
        try expectState(&td, &b[0], x, 1, y, 8);
        // Unwinding to the finalized block itself still works (changesets 3, 4 kept).
        try expectState(&td, &b[2], x, 1, y, 8 + 16 + 32);
    }
    // `keep`: without finalized-based limits the root is `keep` below the head.
    try disk.reopen();
    {
        var td = try Tree.open(gpa, &test_spec, &disk.st, .{ .keep = 1 });
        defer td.deinit();
        try testing.expectEqualSlices(u8, &b[1].header.hash, &td.base);
    }
}

test "chain store: a store without chain data is refused" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var ref = try genesisState(gpa);
    defer ref.deinit();
    const g = try genesisHeader(ar, &ref);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0);
    var db = try statedb.Db.open(gpa, path, .{ .threads = 1, .lmdb = .{ .no_sync = true, .map_size = 1 << 26 } });
    defer db.close();
    var st = State.init(gpa);
    defer st.deinit();
    // An empty store: no state.
    st.attach(&db);
    try expectOpenError(error.NoState, &st);
    // State committed without the chain half (as by a version-2 store).
    var st2 = State.init(gpa);
    defer st2.deinit();
    st2.attach(&db);
    try st2.enableTracking();
    for ([_]P.Address{ blk.withdrawal_request_address, blk.consolidation_request_address }) |addr| {
        const acc = try st2.getOrCreate(addr);
        acc.code = &.{0x00};
        acc.code_hash = P.keccak(acc.code);
    }
    st2.endTx();
    _ = try st2.commitRoot();
    try st2.finalizeBase(g.number, g.hash);
    try testing.expectError(error.NoChainData, Tree.init(gpa, &test_spec, &st2, g, 0));
    try expectOpenError(error.NoChainData, &st2);
}

fn expectOpenError(want: anyerror, st: *State) !void {
    if (Tree.open(testing.allocator, &test_spec, st, .{})) |t_| {
        var t = t_;
        t.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(want, e);
}
