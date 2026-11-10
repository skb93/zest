//! snap/1 state sync driver: download the state of a recent pivot block from snap peers into
//! the disk store, verify it, heal it to the latest pivot, commit it as the store's base.
//!
//! Phases:
//!   1. **Pivot**: the highest head announced by the eth/69 snap peers (Status / BlockRange-
//!      Update) minus `pivot_offset`; its header is fetched from two peers that must agree on
//!      its hash; its state root is the target. (`Options.pivot_fn` replaces this in tests.)
//!   2. **Ranges** (all peers in parallel, one request per peer): the account keyspace in 16
//!      tasks; every AccountRange is verified with `rangeproof.verify` against the pivot root
//!      (edges = task origin and the last key) and written with `snapshot.Writer` (the range
//!      replaces what the store held there). Accounts with storage queue a storage task
//!      (batched 128 accounts per GetStorageRanges; a truncated trie continues as a "large"
//!      task, split into 16 chunks when its first answer covered < 1/16 of the keyspace);
//!      every slot list is verified (whole trie without a proof, or a range proof for the
//!      last, truncated one). Code hashes not in the store are fetched with GetByteCodes
//!      (keccak checked). Progress (pivot, account tasks, pending storage tasks, pending
//!      codes) is kept in `meta` under `snap/…` keys in the same transactions as the data,
//!      so a restart resumes where the last commit left off.
//!   3. **Pivot moves**: peers serve only recent states (geth: the last 128 blocks). When
//!      `stale_peers` peers answer a root with an empty response (or the pivot is older
//!      than `pivot_max_age` blocks below the best announced head), a new pivot is chosen;
//!      unfinished tasks continue against the new root. Ranges already written stay as they
//!      are (from older roots): the healing phase fixes them. A storage task fetched under a
//!      different root than its account that fails verification is dropped (healing fixes
//!      that account), not blamed on the peer.
//!   4. **Build + check**: `snapshot.buildRecords` (every storage root recomputed from the
//!      stored slots, records built) → local root. Equal to the pivot root → done.
//!   5. **Healing** (GetTrieNodes): walk the pivot's account trie top-down from the root; a
//!      node whose reference equals the local subtree's reference at the same path
//!      (`Db.snapSlotRef`: flat state + records) is skipped, otherwise it is fetched (hash
//!      checked) and its children compared; absent children / paths delete the local keys
//!      under them; a leaf sets that account, and its storage trie is healed the same way
//!      (path sets `[account hash, storage path…]`) when the local storage root differs;
//!      missing code is fetched. The changes go through `Db.apply` (records maintained) and
//!      the root is compared again; rounds repeat (with a fresh pivot when the old one went
//!      stale) until it matches.
//!   6. **Commit**: `Db.snapCommitBase` / `commitBase` = head (pivot number, hash, root), so the
//!      chain can continue from the pivot.
//!
//! Peers: every answer is verified before it is written; bad data → `report(.bad)` (ban);
//! empty → `.empty` (and counted towards a pivot move); timeouts → requeued.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const p2p = @import("../p2p/p2p.zig");
const peers = p2p.peers;
const eth = p2p.eth;
const snapw = p2p.snap;
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const statedb = @import("../db/statedb.zig");
const snapshot = @import("../db/snapshot.zig");
const bld = @import("../db/builder.zig");
const rangeproof = @import("rangeproof.zig");
const keccak = @import("../keccak.zig").hash;

pub const Hash = [32]u8;
const zero: Hash = @splat(0);
const ones: Hash = @splat(0xff);

pub const Pivot = struct { number: u64, hash: Hash, root: Hash };

pub const Options = struct {
    account_bytes: u64 = 2 << 20, // geth's softResponseLimit (it caps larger asks)
    storage_bytes: u64 = 2 << 20,
    code_bytes: u64 = 1 << 20,
    trie_bytes: u64 = 512 * 1024,
    storage_batch: usize = 128,
    code_batch: usize = 256,
    trie_batch: usize = 384,
    /// Commit the flat writes after this many bytes (and at the end).
    commit_bytes: u64 = 64 << 20,
    pivot_offset: u64 = 8,
    /// Move the pivot once it is this many blocks below the best announced head.
    pivot_max_age: u64 = 96,
    /// An empty GetTrieNodes answer slower than this is a serving time-out, not "root gone".
    stale_trie_ms: i64 = 1000,
    /// Move the pivot once this many distinct peers answered its root with nothing.
    stale_peers: u32 = 2,
    max_heal_rounds: u32 = 12,
    /// End a heal round (apply + commit, then continue from the root) after this many healed
    /// slots / deletes, so a round's changes stay well inside the memory cap.
    heal_round_items: u64 = 3_000_000,
    /// Healing re-downloads a storage trie with GetStorageRanges (range proofs against the
    /// pivot's storage root, written with the snapshot writer, records rebuilt) instead of
    /// walking it with GetTrieNodes when the local trie is empty, or once its walk has fetched
    /// more than max(`heal_range_min_nodes`, local slots / `heal_range_ratio`) nodes — the diff
    /// is then not small. Rationale (mainnet 11-08): a GetTrieNodes walk heals ~8 k nodes/s
    /// (~12 k slots/s), GetStorageRanges deliver ~145 k slots/s, so one trie node costs about
    /// as much as 16–18 range slots. false = node by node only (the 7e behaviour).
    heal_ranges: bool = true,
    heal_range_min_nodes: u64 = 64,
    heal_range_ratio: u64 = 16,
    /// A heal round also ends after this many slots written by range re-downloads (they sit in
    /// the round's open write transaction until its commit).
    heal_round_range_slots: u64 = 20_000_000,
    max_ms: i64 = 3600_000,
    verbose: bool = false,
    /// Stop request (e.g. SIGTERM): checked wherever the deadline is; the phase returns
    /// error.Interrupted (progress is committed by the caller, as on a timeout).
    cancel: ?*const std.atomic.Value(u32) = null,
    /// Reject a pivot header older than this (wall clock − header timestamp, seconds; 0 = no
    /// check). Peers that are stuck days behind the chain (mainnet has many: their slots stay
    /// free because nobody wants them) can agree on an old header; the chain head is ~now.
    max_pivot_age_s: u64 = 0,
    /// Disconnect (and do not redial) eth/69 snap peers whose announced head is this many
    /// blocks below the robust best head (0 = never): they cannot serve a recent state.
    max_behind: u64 = 0,
    /// Tests: the pivot to use (called whenever a new pivot is needed).
    pivot_fn: ?struct { ctx: *anyopaque, f: *const fn (ctx: *anyopaque, n: u32) ?Pivot } = null,
};

pub const Stats = struct {
    account_reqs: u64 = 0,
    storage_reqs: u64 = 0,
    code_reqs: u64 = 0,
    trie_reqs: u64 = 0,
    header_reqs: u64 = 0,
    accounts: u64 = 0,
    slots: u64 = 0,
    codes: u64 = 0,
    code_bytes: u64 = 0,
    trie_nodes: u64 = 0,
    bytes_in: u64 = 0,
    empty: u64 = 0,
    timeouts: u64 = 0,
    gone: u64 = 0,
    bad: u64 = 0,
    stale_storage: u64 = 0,
    /// Pivot headers rejected as too old; peers dismissed as stuck behind the head.
    old_pivots: u32 = 0,
    /// Most requests seen outstanding at one peer (≤ `peers.Config.pipeline`).
    max_pipelined: u32 = 0,
    stuck_peers: u32 = 0,
    large_tries: u64 = 0,
    chunks: u64 = 0,
    pivots: u32 = 0,
    heal_rounds: u32 = 0,
    /// Heal rounds committed as progress (`persistHealRound`).
    heal_commits: u32 = 0,
    heal_accounts: u64 = 0,
    heal_slots: u64 = 0,
    heal_deletes: u64 = 0,
    /// Download: storage tasks of older roots whose lists failed, re-targeted to the current
    /// root (one-account AccountRange `refreshes` → the account's current storage root).
    refreshes: u64 = 0,
    retargeted: u64 = 0,
    /// Healing: storage tries re-downloaded with ranges (started / completed / continued from
    /// an earlier round), slots written that way, completed tries whose rebuilt root ≠ target.
    heal_ranged: u64 = 0,
    heal_ranged_done: u64 = 0,
    heal_ranged_resumed: u64 = 0,
    heal_range_slots: u64 = 0,
    heal_range_mismatch: u64 = 0,
    /// Largest number of healed slots / deletes held in memory by one round, and of slots
    /// written by range re-downloads in one round (the memory bounds).
    max_round_items: u64 = 0,
    max_round_range_slots: u64 = 0,
    build_ms: i64 = 0,
    heal_ms: i64 = 0,
    last_bad: ?anyerror = null,
};

const AccTask = struct { lo: Hash, hi: Hash, done: bool = false, busy: bool = false };

/// A storage task: the whole trie of `acct` (lo = 0, hi = ff…, batched with others while
/// `whole`) or a chunk [lo, hi] of a large one.
const StTask = struct {
    acct: Hash,
    sroot: Hash,
    /// State root the account was downloaded under.
    from: Hash,
    lo: Hash = zero,
    hi: Hash = ones,
    whole: bool = true,
    /// From an older root and ambiguous in a batch answer: ask for it alone.
    solo: bool = false,
};

const Inflight = struct {
    slot: u32,
    gen: u32,
    key: peers.Id,
    root: Hash,
    sent_ms: i64,
    kind: union(enum) {
        account: usize, // task index
        storage: []StTask, // owned
        codes: []Hash, // owned
        header: u64,
        trie: []HealReq, // owned
        refresh: Hash, // account (one-account AccountRange)
    },
};

/// A storage trie being re-downloaded with ranges during healing: the account's (pivot)
/// value, the number of its tasks not finished yet; `root` once every range is in.
const Ranged = struct { account: statedb.Account, tasks: u32, done: bool = false, root: Hash = undefined };

/// A storage trie being walked node by node during healing, and when to switch to ranges.
const WalkBudget = struct { nodes: u64 = 0, limit: u64, account: statedb.Account };

/// The current storage root of an account under `root` (from a refresh).
const Refreshed = struct { root: Hash, sroot: Hash };

const HealReq = struct { storage: ?Hash, path: []const u8, hash: Hash };

const HealItem = struct { storage: ?Hash, path: []const u8, ref: rangeproof_Child };
const rangeproof_Child = union(enum) { hash: Hash, embedded: []const u8 };

/// A store belongs to one chain: meta `net/genesis` = its genesis hash, written on first use
/// (fresh store); a store bound to another chain → error.WrongChain. A store from before the
/// key (snap progress or a head, no `net/genesis`) is taken to be `legacy`'s (every store made
/// before mainnet support was a Hoodi one).
pub fn bindChain(db: *statedb.Db, genesis: Hash, legacy: Hash) !void {
    const t = try db.tx();
    if (try t.get(db.meta, "net/genesis")) |v| {
        if (!std.mem.eql(u8, v, &genesis)) return error.WrongChain;
        return;
    }
    const old = (try t.get(db.meta, "snap/pivot")) != null or (try db.getHead()) != null;
    if (old) {
        if (!std.mem.eql(u8, &genesis, &legacy)) return error.WrongChain;
        return;
    }
    const w = try db.writeTxn();
    try w.put(db.meta, "net/genesis", &genesis, 0);
    try db.commitWrites();
}

pub const Syncer = struct {
    gpa: Allocator,
    io: Io,
    mgr: *peers.Manager,
    db: *statedb.Db,
    opts: Options,
    w: snapshot.Writer,
    pivot: ?Pivot = null,
    tasks: [16]AccTask = undefined,
    storage: std.ArrayList(StTask) = .empty,
    codes: std.ArrayList(Hash) = .empty,
    code_seen: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    inflight: std.AutoHashMapUnmanaged(u64, Inflight) = .empty,
    next_tag: u64 = 1,
    stale: std.AutoHashMapUnmanaged(peers.Id, void) = .empty,
    backlog: std.ArrayList(peers.Completion) = .empty,
    done_buf: std.ArrayList(peers.Completion) = .empty,
    committed_bytes: u64 = 0,
    st: Stats = .{},
    t0: i64 = 0,
    last_log: i64 = 0,
    last_net: i64 = 0,
    last_stuck_check: i64 = 0,
    // healing state
    heal_queue: std.ArrayList(HealItem) = .empty,
    heal_ar: std.heap.ArenaAllocator,
    heal_changes: std.AutoArrayHashMapUnmanaged(Hash, HealAcct) = .empty,
    heal_codes: std.ArrayList(Hash) = .empty,
    /// In the heal phase (storage tasks are heal range tasks: meta `snap/hr/…`).
    healing: bool = false,
    heal_ranged: std.AutoArrayHashMapUnmanaged(Hash, Ranged) = .empty,
    heal_walk: std.AutoHashMapUnmanaged(Hash, WalkBudget) = .empty,
    /// Range tasks of tries not finished when a round ended: continued (re-targeted to the
    /// pivot's storage root) when the next walk reaches their account's leaf.
    heal_left: std.ArrayList(StTask) = .empty,
    heal_left_accts: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    heal_toggle: bool = false,
    // download: older-root storage tasks waiting for their account's current storage root
    parked: std.ArrayList(StTask) = .empty,
    refresh_q: std.ArrayList(Hash) = .empty,
    refresh_set: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    refreshed: std.AutoHashMapUnmanaged(Hash, Refreshed) = .empty,

    const HealAcct = struct {
        account: ?statedb.Account, // null = delete
        slots: std.AutoArrayHashMapUnmanaged(Hash, u256) = .empty,
        /// Storage heal still running for this account.
        pending_storage: bool = false,
    };

    pub fn init(gpa: Allocator, io: Io, mgr: *peers.Manager, db: *statedb.Db, opts: Options) Syncer {
        return .{ .gpa = gpa, .io = io, .mgr = mgr, .db = db, .opts = opts, .w = .{ .db = db }, .heal_ar = .init(gpa) };
    }

    pub fn deinit(s: *Syncer) void {
        var it = s.inflight.valueIterator();
        while (it.next()) |f| s.freeKind(f);
        s.inflight.deinit(s.gpa);
        s.storage.deinit(s.gpa);
        s.codes.deinit(s.gpa);
        s.code_seen.deinit(s.gpa);
        s.stale.deinit(s.gpa);
        for (s.backlog.items) |c| if (c.result == .ok) s.gpa.free(c.result.ok.payload);
        s.backlog.deinit(s.gpa);
        s.done_buf.deinit(s.gpa);
        s.heal_queue.deinit(s.gpa);
        s.heal_codes.deinit(s.gpa);
        s.heal_ar.deinit();
        s.heal_ranged.deinit(s.gpa);
        s.heal_walk.deinit(s.gpa);
        s.heal_left.deinit(s.gpa);
        s.heal_left_accts.deinit(s.gpa);
        s.parked.deinit(s.gpa);
        s.refresh_q.deinit(s.gpa);
        s.refresh_set.deinit(s.gpa);
        s.refreshed.deinit(s.gpa);
    }

    fn freeKind(s: *Syncer, f: *const Inflight) void {
        switch (f.kind) {
            .storage => |x| s.gpa.free(x),
            .codes => |x| s.gpa.free(x),
            .trie => |x| s.gpa.free(x),
            else => {},
        }
    }

    pub fn cancelled(s: *const Syncer) bool {
        const c = s.opts.cancel orelse return false;
        return c.load(.acquire) > 0;
    }

    fn over(s: *const Syncer, deadline: i64) bool {
        return s.nowMs() > deadline or s.cancelled();
    }

    pub fn nowMs(s: *const Syncer) i64 {
        return s.mgr.nowMs();
    }

    fn log(s: *Syncer, comptime fmt: []const u8, args: anytype) void {
        if (!s.opts.verbose) return;
        std.debug.print("[snap {d:>6.1}s] " ++ fmt ++ "\n", .{@as(f64, @floatFromInt(s.nowMs() - s.t0)) / 1000.0} ++ args);
    }

    // --- progress (meta "snap/…") ----------------------------------------------------------

    const meta_pivot = "snap/pivot";
    const meta_tasks = "snap/tasks";
    const meta_st = "snap/st/"; // ‖ acct ‖ lo → sroot ‖ from ‖ hi ‖ whole
    const meta_hr = "snap/hr/"; // the same for heal range tasks (after the records were built)
    const meta_code = "snap/code/"; // ‖ hash

    fn saveProgress(s: *Syncer) !void {
        const t = try s.db.writeTxn();
        if (s.pivot) |p| {
            var v: [72]u8 = undefined;
            std.mem.writeInt(u64, v[0..8], p.number, .big);
            v[8..40].* = p.hash;
            v[40..72].* = p.root;
            try t.put(s.db.meta, meta_pivot, &v, 0);
        }
        var tv: [16 * 65]u8 = undefined;
        for (s.tasks, 0..) |tk, i| {
            tv[i * 65 ..][0..32].* = tk.lo;
            tv[i * 65 + 32 ..][0..32].* = tk.hi;
            tv[i * 65 + 64] = @intFromBool(tk.done);
        }
        try t.put(s.db.meta, meta_tasks, &tv, 0);
    }

    fn stKey(s: *const Syncer, buf: *[8 + 64]u8, x: *const StTask) []const u8 {
        @memcpy(buf[0..8], if (s.healing) meta_hr else meta_st);
        buf[8..40].* = x.acct;
        buf[40..72].* = x.lo;
        return buf;
    }

    fn putStTask(s: *Syncer, x: *const StTask) !void {
        const t = try s.db.writeTxn();
        var k: [72]u8 = undefined;
        var v: [97]u8 = undefined;
        v[0..32].* = x.sroot;
        v[32..64].* = x.from;
        v[64..96].* = x.hi;
        v[96] = @intFromBool(x.whole);
        try t.put(s.db.meta, s.stKey(&k, x), &v, 0);
    }

    fn delStTask(s: *Syncer, x: *const StTask) !void {
        const t = try s.db.writeTxn();
        var k: [72]u8 = undefined;
        _ = try t.del(s.db.meta, s.stKey(&k, x), null);
    }

    fn putCodeTask(s: *Syncer, h: *const Hash, add: bool) !void {
        const t = try s.db.writeTxn();
        var k: [10 + 32]u8 = undefined;
        @memcpy(k[0..10], meta_code);
        k[10..].* = h.*;
        if (add) try t.put(s.db.meta, &k, "", 0) else _ = try t.del(s.db.meta, &k, null);
    }

    /// Load saved progress; false if there is none (fresh start).
    pub fn loadProgress(s: *Syncer) !bool {
        const t = try s.db.tx();
        const pv = try t.get(s.db.meta, meta_pivot) orelse return false;
        if (pv.len != 72) return error.CorruptProgress;
        s.pivot = .{ .number = std.mem.readInt(u64, pv[0..8], .big), .hash = pv[8..40].*, .root = pv[40..72].* };
        const tv = try t.get(s.db.meta, meta_tasks) orelse return error.CorruptProgress;
        if (tv.len != 16 * 65) return error.CorruptProgress;
        for (&s.tasks, 0..) |*tk, i| tk.* = .{ .lo = tv[i * 65 ..][0..32].*, .hi = tv[i * 65 + 32 ..][0..32].*, .done = tv[i * 65 + 64] != 0 };
        const c = try t.cursor(s.db.meta);
        defer c.close();
        // From "snap/": "snap/code/…" sorts before "snap/st/…" — starting at meta_st (as before
        // 11-09) skipped every saved code task, so a resumed run never fetched them.
        var it = try c.get(.set_range, "snap/", null);
        while (it) |kv| : (it = try c.get(.next, null, null)) {
            const hr = std.mem.startsWith(u8, kv.key, meta_hr);
            if ((hr or std.mem.startsWith(u8, kv.key, meta_st)) and kv.key.len == 72 and kv.val.len == 97) {
                const x: StTask = .{ .acct = kv.key[8..40].*, .lo = kv.key[40..72].*, .sroot = kv.val[0..32].*, .from = kv.val[32..64].*, .hi = kv.val[64..96].*, .whole = kv.val[96] != 0 };
                if (hr) {
                    try s.heal_left.append(s.gpa, x);
                    try s.heal_left_accts.put(s.gpa, x.acct, {});
                } else try s.storage.append(s.gpa, x);
            } else if (std.mem.startsWith(u8, kv.key, meta_code) and kv.key.len == 42) {
                const h = kv.key[10..42].*;
                try s.codes.append(s.gpa, h);
                try s.code_seen.put(s.gpa, h, {});
            } else if (!std.mem.startsWith(u8, kv.key, "snap/")) break;
        }
        return true;
    }

    fn clearProgress(s: *Syncer) !void {
        const t = try s.db.writeTxn();
        const c = try t.cursor(s.db.meta);
        defer c.close();
        while (try c.get(.set_range, "snap/", null)) |kv| {
            if (!std.mem.startsWith(u8, kv.key, "snap/")) break;
            try c.del(false);
        }
    }

    pub fn maybeCommit(s: *Syncer, force: bool) !void {
        if (!force and s.w.bytes - s.committed_bytes < s.opts.commit_bytes) return;
        try s.saveProgress();
        try s.w.commit();
        s.committed_bytes = s.w.bytes;
    }

    // --- pivot ---------------------------------------------------------------------------

    /// The best head at least two snap peers announce (eth/69 Status / BlockRangeUpdate): the
    /// second highest, so one peer announcing a far (bogus) head cannot steer the pivot; 0 with
    /// fewer than two announcing peers.
    fn bestHead(s: *Syncer) u64 {
        var heads: [64]u64 = undefined;
        var n: usize = 0;
        for (0..s.mgr.slots.len) |i| {
            const sl = s.mgr.slotCopy(i);
            if (!sl.used or !sl.snap or n == heads.len) continue;
            heads[n] = sl.latest;
            n += 1;
        }
        return robustHead(heads[0..n]);
    }

    /// Can this peer serve the pivot's state? eth/69 peers announcing a head well below it
    /// cannot (eth/68 peers announce no number: tried).
    fn canServe(s: *const Syncer, pi: peers.PeerInfo) bool {
        const p = s.pivot orelse return true;
        // A pivot from `pivot_fn` (tests) is not a chain height peers announce.
        if (s.opts.pivot_fn != null) return true;
        if (pi.latest == std.math.maxInt(u64) or pi.latest == 0) return true;
        return pi.latest + 128 >= p.number;
    }

    /// Drop snap peers stuck more than `max_behind` blocks below the best head.
    fn dismissStuck(s: *Syncer) void {
        if (s.opts.max_behind == 0) return;
        const best = s.bestHead();
        if (best <= s.opts.max_behind) return;
        s.dismissAtOrBelow(best - s.opts.max_behind - 1, "more than max_behind below the best head");
    }

    /// Disconnect (no redial) snap peers announcing a head ≤ `limit`.
    fn dismissAtOrBelow(s: *Syncer, limit: u64, why: []const u8) void {
        for (0..s.mgr.slots.len) |i| {
            const sl = s.mgr.slotCopy(i);
            if (!sl.used or sl.quit != null or sl.latest == std.math.maxInt(u64) or sl.latest == 0) continue;
            if (sl.latest <= limit) {
                s.log("dismissing {s}: announced head {d} ({s})", .{ sl.client()[0..@min(sl.client().len, 40)], sl.latest, why });
                s.mgr.dismiss(@intCast(i), sl.gen);
                s.st.stuck_peers += 1;
            }
        }
    }

    fn realSecs(s: *const Syncer) u64 {
        return @intCast(@divFloor(Io.Clock.real.now(s.io).nanoseconds, std.time.ns_per_s));
    }

    /// Choose a (new) pivot: from `pivot_fn`, or the best announced head − offset with its
    /// header confirmed by two peers. Blocks (other completions are kept in `backlog`).
    fn choosePivot(s: *Syncer, deadline: i64) !Pivot {
        s.st.pivots += 1;
        if (s.opts.pivot_fn) |pf| {
            while (!s.over(deadline)) {
                if (pf.f(pf.ctx, s.st.pivots)) |p| return p;
                try s.pump(50);
            }
            return error.NoPivot;
        }
        var waited_log = s.nowMs();
        while (!s.over(deadline)) {
            const best = s.bestHead();
            if (s.nowMs() - waited_log >= 30_000) {
                waited_log = s.nowMs();
                s.log("pivot: still choosing (best announced eth/69 head {d}, {d} snap peers, pivots tried {d})", .{ best, s.snapPeers(), s.st.pivots });
                s.netLine();
            }
            if (best <= s.opts.pivot_offset) {
                try s.pump(500);
                continue;
            }
            const num = best - s.opts.pivot_offset;
            var got: [2]?eth.Header = .{ null, null };
            var raws: [2][]u8 = undefined;
            var keys: [2]peers.Id = undefined;
            var n: usize = 0;
            var asked: std.AutoHashMapUnmanaged(peers.Id, void) = .empty;
            defer asked.deinit(s.gpa);
            defer for (raws[0..n]) |r| s.gpa.free(r);
            const t_end = @min(deadline, s.nowMs() + 30_000);
            while (n < 2 and s.nowMs() < t_end) {
                var buf: [16]peers.PeerInfo = undefined;
                for (s.mgr.idlePeers(&buf)) |pi| {
                    // Not `busyPeer`: requests of the old pivot still in `inflight` may already be answered
                    // (their completions wait in `backlog`); the manager refuses a full peer itself.
                    if (asked.contains(pi.key)) continue;
                    // Any peer may be asked (its announced head can be stale: eth/69 peers send
                    // BlockRangeUpdate only every few dozen blocks); one without the header answers empty.
                    const tag = s.next_tag;
                    if (!s.mgr.submit(pi.slot, pi.gen, tag, .{ .headers = .{ .origin = .{ .number = num }, .limit = 1 } })) continue;
                    s.next_tag += 1;
                    try asked.put(s.gpa, pi.key, {});
                    try s.inflight.put(s.gpa, tag, .{ .slot = pi.slot, .gen = pi.gen, .key = pi.key, .root = zero, .sent_ms = s.nowMs(), .kind = .{ .header = num } });
                    s.st.header_reqs += 1;
                }
                // Collect header answers; other kinds go to the backlog.
                s.mgr.tick();
                s.done_buf.clearRetainingCapacity();
                try s.mgr.waitCompletions(&s.done_buf, 200);
                for (s.done_buf.items) |c| {
                    const f = s.inflight.get(c.tag) orelse {
                        if (c.result == .ok) s.gpa.free(c.result.ok.payload);
                        continue;
                    };
                    if (f.kind != .header) {
                        try s.backlog.append(s.gpa, c);
                        continue;
                    }
                    _ = s.inflight.remove(c.tag);
                    if (c.result != .ok) continue;
                    const payload = c.result.ok.payload;
                    var ok = false;
                    if (oneHeader(payload)) |h| if (h.number == f.kind.header and n < 2) {
                        raws[n] = payload;
                        got[n] = h;
                        keys[n] = f.key;
                        n += 1;
                        ok = true;
                    };
                    if (!ok) s.gpa.free(payload);
                    s.mgr.report(c.slot, c.gen, if (ok) .good else .empty, c.result.ok.latency_ms);
                }
            }
            if (n == 2) {
                const a = got[0].?;
                const b = got[1].?;
                if (std.mem.eql(u8, &a.hash, &b.hash)) {
                    const now = s.realSecs();
                    if (!pivotFresh(a.timestamp, now, s.opts.max_pivot_age_s)) {
                        s.log("pivot {d}: header is {d} s old (> {d}): the announcing peers are behind the chain; waiting for current peers", .{ num, now -| a.timestamp, s.opts.max_pivot_age_s });
                        s.st.old_pivots += 1;
                        // The header's own timestamp shows these heads are old: every peer
                        // announcing about that height is stuck behind the chain.
                        s.dismissAtOrBelow(num + s.opts.pivot_offset + 256, "its head is a stale header");
                        try s.pump(2000);
                        continue;
                    }
                    const root = try stateRootOf(a.raw);
                    return .{ .number = a.number, .hash = a.hash, .root = root };
                }
                s.log("pivot {d}: peers disagree on the hash, retrying", .{num});
            }
        }
        return error.NoPivot;
    }

    fn snapPeers(s: *Syncer) u32 {
        var n: u32 = 0;
        for (0..s.mgr.slots.len) |i| {
            const sl = s.mgr.slotCopy(i);
            if (sl.used and sl.snap) n += 1;
        }
        return n;
    }

    /// The peer has as many requests out as the manager pipelines (`peers.Config.pipeline`).
    fn busyPeer(s: *Syncer, slot: u32) bool {
        return s.peerInflight(slot) >= s.mgr.pipelineDepth();
    }

    fn peerInflight(s: *Syncer, slot: u32) usize {
        var n: usize = 0;
        var it = s.inflight.valueIterator();
        while (it.next()) |f| if (f.slot == slot) {
            n += 1;
        };
        return n;
    }

    fn noteInflight(s: *Syncer, slot: u32) void {
        s.st.max_pipelined = @max(s.st.max_pipelined, @as(u32, @intCast(s.peerInflight(slot))));
    }

    /// Move completions into the backlog while waiting (used while choosing a pivot).
    fn pump(s: *Syncer, ms: i64) !void {
        s.mgr.tick();
        try s.mgr.waitCompletions(&s.backlog, ms);
    }

    fn setPivot(s: *Syncer, p: Pivot) void {
        s.pivot = p;
        s.stale.clearRetainingCapacity();
        s.log("pivot {d} 0x{x} state root 0x{x}", .{ p.number, &p.hash, &p.root });
    }

    fn pivotStale(s: *Syncer) bool {
        const p = s.pivot orelse return true;
        // Enough distinct peers (and at least half of the snap peers: a peer that is itself
        // still syncing answers every root with nothing) lack the root.
        if (s.stale.count() >= @max(s.opts.stale_peers, (s.snapPeers() + 1) / 2)) return true;
        if (s.opts.pivot_fn != null) return false;
        const best = s.bestHead();
        return best > p.number + s.opts.pivot_max_age;
    }

    // --- download --------------------------------------------------------------------------

    pub fn initTasks(s: *Syncer) void {
        for (&s.tasks, 0..) |*t, i| {
            var lo = zero;
            var hi = ones;
            lo[0] = @intCast(i << 4);
            hi[0] = @intCast((i << 4) | 0x0f);
            t.* = .{ .lo = lo, .hi = hi };
        }
    }

    /// Every range is downloaded (after `loadProgress`: all account tasks done, no pending
    /// storage task or code).
    pub fn downloadComplete(s: *const Syncer) bool {
        return s.rangesDone();
    }

    fn rangesDone(s: *const Syncer) bool {
        for (s.tasks) |t| if (!t.done) return false;
        return s.storage.items.len == 0 and s.codes.items.len == 0 and s.inflight.count() == 0 and s.parked.items.len == 0 and s.refresh_q.items.len == 0;
    }

    /// Phase 2–3. Returns when every range is downloaded (or on timeout).
    pub fn download(s: *Syncer, deadline: i64) !void {
        if (s.pivot == null) s.setPivot(try s.choosePivot(deadline));
        while (!s.rangesDone()) {
            if (s.over(deadline)) return if (s.cancelled()) error.Interrupted else error.Timeout;
            if (s.pivotStale()) {
                s.log("pivot {d} stale: {d} peers answered its root empty ({d} snap peers), best announced head {d}", .{ s.pivot.?.number, s.stale.count(), s.snapPeers(), s.bestHead() });
                try s.maybeCommit(true);
                s.setPivot(try s.choosePivot(deadline));
            }
            s.mgr.tick();
            try s.schedule();
            s.done_buf.clearRetainingCapacity();
            try s.done_buf.appendSlice(s.gpa, s.backlog.items);
            s.backlog.clearRetainingCapacity();
            try s.mgr.waitCompletions(&s.done_buf, 100);
            for (s.done_buf.items) |c| try s.handle(c);
            s.expire();
            if (s.nowMs() - s.last_stuck_check >= 30_000) {
                s.last_stuck_check = s.nowMs();
                s.dismissStuck();
            }
            try s.maybeCommit(false);
            s.progress(false);
        }
        try s.maybeCommit(true);
    }

    fn expire(s: *Syncer) void {
        // The manager times requests out itself; this only catches lost completions.
        const now = s.nowMs();
        var it = s.inflight.iterator();
        while (it.next()) |e| if (now - e.value_ptr.sent_ms > 120_000) {
            s.requeue(e.value_ptr);
            s.freeKind(e.value_ptr);
            s.inflight.removeByPtr(e.key_ptr);
            return; // iterator invalidated
        };
    }

    /// One line about the peer side: dial outcomes, disconnect reasons at dial, and every
    /// session (client, eth version, snap, served answers, RTT, announced head).
    pub fn netLine(s: *Syncer) void {
        const ms = s.mgr.statsCopy();
        var buf: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        w.print("[snap {d:>6.1}s] net: dials {d} ({d} distinct), sessions so far {d} |", .{ @as(f64, @floatFromInt(s.nowMs() - s.t0)) / 1000.0, ms.attempts, ms.distinct, ms.established_total }) catch {};
        inline for (@typeInfo(peers.DialOutcome).@"enum".field_names, 0..) |name, k| {
            if (ms.outcomes[k] > 0) w.print(" {s}={d}", .{ name, ms.outcomes[k] }) catch {};
        }
        w.print(" | dc at dial:", .{}) catch {};
        for (ms.dc_dial, 0..) |n, i| if (n > 0) w.print(" {d}={d}", .{ i, n }) catch {};
        w.print(" | dc in session:", .{}) catch {};
        for (ms.dc_session, 0..) |n, i| if (n > 0) w.print(" {d}={d}", .{ i, n }) catch {};
        w.print(" | peers:", .{}) catch {};
        for (0..s.mgr.slots.len) |i| {
            const sl = s.mgr.slotCopy(i);
            if (!sl.used) continue;
            const cl = sl.client();
            w.print(" [{s} eth/{d}{s} served {d} empty {d} to {d} rtt {d}ms head {d}]", .{ cl[0..@min(cl.len, 28)], sl.eth_version, if (sl.snap) "+snap" else "", sl.served, sl.empty, sl.timeouts, sl.latency_ms, if (sl.latest == std.math.maxInt(u64)) 0 else sl.latest }) catch {};
        }
        std.debug.print("{s}\n", .{w.buffered()});
    }

    pub fn progress(s: *Syncer, force: bool) void {
        const now = s.nowMs();
        if (!force and now - s.last_log < 10_000) return;
        s.last_log = now;
        if (force or now - s.last_net >= 60_000) {
            s.last_net = now;
            s.netLine();
        }
        var done: u32 = 0;
        var cover: f64 = 0;
        for (s.tasks, 0..) |t, i| {
            if (t.done) {
                done += 1;
                cover += 1;
                continue;
            }
            const start: u64 = @as(u64, i) << 60;
            const lo = std.mem.readInt(u64, t.lo[0..8], .big);
            const hi = std.mem.readInt(u64, t.hi[0..8], .big);
            cover += @as(f64, @floatFromInt(lo -| start)) / @as(f64, @floatFromInt(hi -| start + 1));
        }
        const c = self_counts(s.mgr);
        std.debug.print("[snap {d:>6.1}s] pivot {d} | accounts {d} ({d:.1}% of keyspace, {d}/16 tasks) slots {d} codes {d} | queued storage {d} codes {d} inflight {d} | {d:.1} MB written | peers {d} (dials {d}) | empty {d} timeouts {d} bad {d} stale-st {d}\n", .{
            @as(f64, @floatFromInt(now - s.t0)) / 1000.0, if (s.pivot) |p| p.number else 0, s.w.accounts, cover / 16.0 * 100.0, done, s.w.slots, s.w.codes,
            s.storage.items.len,                          s.codes.items.len,               s.inflight.count(), @as(f64, @floatFromInt(s.w.bytes)) / 1e6, c[0], c[1], s.st.empty, s.st.timeouts, s.st.bad, s.st.stale_storage,
        });
    }

    fn self_counts(m: *peers.Manager) [2]u64 {
        const c = m.counts();
        return .{ c.established, m.stats.attempts };
    }

    fn schedule(s: *Syncer) !void {
        const p = s.pivot.?;
        var buf: [16]peers.PeerInfo = undefined;
        const idle = s.mgr.idlePeers(&buf);
        for (idle) |pi| {
            if (!pi.snap or s.busyPeer(pi.slot)) continue;
            if (s.stale.contains(pi.key) or !s.canServe(pi)) continue;
            const tag = s.next_tag;
            var f: Inflight = .{ .slot = pi.slot, .gen = pi.gen, .key = pi.key, .root = p.root, .sent_ms = s.nowMs(), .kind = undefined };
            var req: snapw.Request = undefined;
            // Priority: codes and storage first (keep the queues short), then account ranges.
            if (s.codes.items.len >= s.opts.code_batch or (s.codes.items.len > 0 and s.allAccountsBusyOrDone())) {
                const n = @min(s.codes.items.len, s.opts.code_batch);
                const hs = try s.gpa.dupe(Hash, s.codes.items[s.codes.items.len - n ..]);
                s.codes.shrinkRetainingCapacity(s.codes.items.len - n);
                f.kind = .{ .codes = hs };
                req = .{ .byte_codes = .{ .hashes = hs, .bytes = s.opts.code_bytes } };
                s.st.code_reqs += 1;
            } else if (s.refresh_q.items.len > 0) {
                const a = s.refresh_q.pop().?;
                f.kind = .{ .refresh = a };
                req = .{ .account_range = .{ .root = p.root, .origin = a, .limit = a, .bytes = 4096 } };
                s.st.refreshes += 1;
            } else if (s.storage.items.len > 0 and (s.storage.items.len >= s.opts.storage_batch or s.allAccountsBusyOrDone() or !s.storage.items[s.storage.items.len - 1].whole)) {
                _ = try s.submitStorage(pi, p.root, tag, &f);
                continue;
            } else if (s.freeAccountTask()) |ti| {
                s.tasks[ti].busy = true;
                f.kind = .{ .account = ti };
                req = .{ .account_range = .{ .root = p.root, .origin = s.tasks[ti].lo, .limit = s.tasks[ti].hi, .bytes = s.opts.account_bytes } };
                s.st.account_reqs += 1;
            } else continue;
            if (!s.mgr.submit(pi.slot, pi.gen, tag, .{ .snap = req })) {
                s.requeue(&f);
                s.freeKind(&f);
                continue;
            }
            s.next_tag += 1;
            try s.inflight.put(s.gpa, tag, f);
            s.noteInflight(pi.slot);
        }
    }

    /// Send the next storage batch to `pi` (a chunk of a large trie alone, else up to
    /// `storage_batch` whole tries; a `solo` task alone). false: the manager refused it (the
    /// tasks are back in the queue).
    fn submitStorage(s: *Syncer, pi: peers.PeerInfo, root: Hash, tag: u64, f: *Inflight) !bool {
        const last = s.storage.items[s.storage.items.len - 1];
        var batch: []StTask = undefined;
        if (!last.whole) {
            batch = try s.gpa.dupe(StTask, &.{last});
            s.storage.items.len -= 1;
        } else {
            var n: usize = 0;
            while (n < @min(s.storage.items.len, if (last.solo) 1 else s.opts.storage_batch)) : (n += 1) {
                const y = s.storage.items[s.storage.items.len - 1 - n];
                if (!y.whole or (n > 0 and y.solo)) break;
            }
            if (n == 0) n = 1;
            batch = try s.gpa.dupe(StTask, s.storage.items[s.storage.items.len - n ..]);
            s.storage.items.len -= n;
        }
        const accts = try s.gpa.alloc(Hash, batch.len);
        defer s.gpa.free(accts);
        for (batch, accts) |b, *a| a.* = b.acct;
        f.kind = .{ .storage = batch };
        const big = !batch[0].whole;
        const req: snapw.Request = .{ .storage_ranges = .{ .root = root, .accounts = accts, .origin = if (big) &batch[0].lo else &.{}, .limit = if (big) &batch[0].hi else &.{}, .bytes = s.opts.storage_bytes } };
        s.st.storage_reqs += 1;
        if (!s.mgr.submit(pi.slot, pi.gen, tag, .{ .snap = req })) {
            try s.storage.appendSlice(s.gpa, batch);
            s.gpa.free(batch);
            return false;
        }
        s.next_tag += 1;
        try s.inflight.put(s.gpa, tag, f.*);
        s.noteInflight(pi.slot);
        return true;
    }

    fn allAccountsBusyOrDone(s: *const Syncer) bool {
        for (s.tasks) |t| if (!t.done and !t.busy) return false;
        return true;
    }

    fn freeAccountTask(s: *const Syncer) ?usize {
        for (s.tasks, 0..) |t, i| if (!t.done and !t.busy) return i;
        return null;
    }

    fn requeue(s: *Syncer, f: *const Inflight) void {
        switch (f.kind) {
            .account => |i| s.tasks[i].busy = false,
            .storage => |b| s.storage.appendSlice(s.gpa, b) catch {},
            .codes => |b| s.codes.appendSlice(s.gpa, b) catch {},
            .header => {},
            .trie => |b| for (b) |r| s.heal_queue.append(s.gpa, .{ .storage = r.storage, .path = r.path, .ref = .{ .hash = r.hash } }) catch {},
            .refresh => |a| s.refresh_q.append(s.gpa, a) catch {},
        }
    }

    fn handle(s: *Syncer, c: peers.Completion) !void {
        const kv = s.inflight.fetchRemove(c.tag) orelse {
            if (c.result == .ok) s.gpa.free(c.result.ok.payload);
            return;
        };
        const f = kv.value;
        defer s.freeKind(&f);
        switch (c.result) {
            .timeout => {
                s.st.timeouts += 1;
                s.mgr.report(c.slot, c.gen, .timeout, 0);
                s.requeue(&f);
            },
            .gone => {
                s.st.gone += 1;
                s.requeue(&f);
            },
            .ok => |ok| {
                defer s.gpa.free(ok.payload);
                s.st.bytes_in += ok.payload.len;
                var arena = std.heap.ArenaAllocator.init(s.gpa);
                defer arena.deinit();
                const r = s.process(arena.allocator(), &f, ok.payload) catch |e| switch (e) {
                    error.OutOfMemory => return e,
                    error.Lmdb, error.LmdbMapFull, error.LmdbKeyExist => return e,
                    else => blk: {
                        s.st.bad += 1;
                        s.st.last_bad = e;
                        s.log("bad answer ({s}) from slot {d}: {s}", .{ @tagName(f.kind), c.slot, @errorName(e) });
                        break :blk Outcome.bad;
                    },
                };
                switch (r) {
                    .good => s.mgr.report(c.slot, c.gen, .good, ok.latency_ms),
                    .empty => {
                        s.st.empty += 1;
                        if (s.st.empty <= 200) s.log("empty {s} answer from slot {d} ({d} ms) for root 0x{x}", .{ @tagName(f.kind), c.slot, ok.latency_ms, f.root[0..4] });
                        s.mgr.report(c.slot, c.gen, .empty, ok.latency_ms);
                        // Only an empty account range (or trie-node answer) says "I lack this root": some
                        // peers (Nethermind, mainnet 11-08) answer storage requests empty in ~20 ms while
                        // serving the root; those empties only cost them score.
                        // An empty answer to a request for an older root (sent before the last pivot
                        // move) says nothing about the current one.
                        const current = if (s.pivot) |p| std.mem.eql(u8, &f.root, &p.root) else false;
                        // A GetTrieNodes answer can also be empty because geth ran out of its serving time budget
                        // (mainnet 11-08: empty after 2–8 s while it serves the root; a missing root is answered
                        // at once): only a quick empty trie answer counts.
                        const quick = ok.latency_ms < s.opts.stale_trie_ms;
                        if ((f.kind == .account or f.kind == .refresh or (f.kind == .trie and quick)) and current) s.stale.put(s.gpa, f.key, {}) catch {};
                        if (f.kind != .storage) s.requeue(&f);
                    },
                    .bad => {
                        s.mgr.report(c.slot, c.gen, .bad, 0);
                        if (f.kind != .storage) s.requeue(&f);
                    },
                }
            },
        }
    }

    const Outcome = enum { good, empty, bad };

    fn process(s: *Syncer, ar: Allocator, f: *const Inflight, payload: []const u8) !Outcome {
        switch (f.kind) {
            .account => |ti| return s.onAccounts(ar, f, ti, payload),
            .storage => |b| return s.onStorage(ar, f, b, payload),
            .codes => |b| return s.onCodes(ar, b, payload),
            .trie => |b| return s.onTrieNodes(ar, b, payload),
            .refresh => |a| return s.onRefresh(ar, f, a, payload),
            .header => return .good,
        }
    }

    fn onAccounts(s: *Syncer, ar: Allocator, f: *const Inflight, ti: usize, payload: []const u8) !Outcome {
        const t = &s.tasks[ti];
        t.busy = false;
        const r = try snapw.decodeAccountRange(ar, payload);
        if (r.hashes.len == 0 and r.proof.len == 0) return .empty;
        const res = try rangeproof.verify(ar, f.root, t.lo, r.hashes, r.leaves, r.proof);
        // Keep the keys in this task's range.
        var n: usize = 0;
        while (n < r.hashes.len and std.mem.order(u8, &r.hashes[n], &t.hi) != .gt) n += 1;
        const beyond = n < r.hashes.len;
        const done = !res.more or beyond or (n > 0 and std.mem.eql(u8, &r.hashes[n - 1], &t.hi));
        const upper: Hash = if (done) t.hi else r.hashes[n - 1];
        const accs = try ar.alloc(statedb.Account, n);
        for (accs, r.accounts[0..n]) |*a, x| a.* = .{ .nonce = x.nonce, .balance = x.balance, .code_hash = x.code_hash, .storage_root = x.storage_root };
        try s.w.putAccounts(t.lo, upper, r.hashes[0..n], accs);
        for (r.hashes[0..n], r.accounts[0..n]) |h, a| {
            if (!std.mem.eql(u8, &a.storage_root, &trie.empty_root)) {
                const x: StTask = .{ .acct = h, .sroot = a.storage_root, .from = f.root };
                try s.storage.append(s.gpa, x);
                try s.putStTask(&x);
            }
            try s.wantCode(&a.code_hash);
        }
        s.st.accounts += n;
        if (done) t.done = true else t.lo = increment(r.hashes[n - 1]);
        return .good;
    }

    fn wantCode(s: *Syncer, h: *const Hash) !void {
        if (std.mem.eql(u8, h, &snapw.empty_code_hash)) return;
        const g = try s.code_seen.getOrPut(s.gpa, h.*);
        if (g.found_existing) return;
        if (try s.w.hasCode(h)) return;
        try s.codes.append(s.gpa, h.*);
        try s.putCodeTask(h, true);
    }

    fn onStorage(s: *Syncer, ar: Allocator, f: *const Inflight, batch: []StTask, payload: []const u8) !Outcome {
        const r = snapw.decodeStorageRanges(ar, payload) catch |e| {
            try s.storage.appendSlice(s.gpa, batch);
            return e;
        };
        if (r.slots.len > batch.len) {
            try s.storage.appendSlice(s.gpa, batch);
            return error.TooManySlotLists;
        }
        if (r.slots.len == 0 and r.proof.len == 0) {
            // Nothing: the peer lacks the root — or every account asked for has no storage in
            // it (accounts from an older root, deleted or emptied since; geth skips those).
            var current: usize = 0;
            for (batch) |x| {
                if (std.mem.eql(u8, &x.from, &f.root)) {
                    try s.storage.append(s.gpa, x);
                    current += 1;
                } else if (batch.len == 1) {
                    try s.staleTask(x);
                } else {
                    var y = x;
                    y.solo = true;
                    try s.storage.append(s.gpa, y);
                }
            }
            return if (current > 0) .empty else .good;
        }
        // Lists are matched to the requested accounts in order. geth sends no list for an
        // account without storage in the served state, so a task from an older root (deleted /
        // emptied since) can shift the lists: processing stops at the first list that does not
        // verify. If that task is from an older root it is ambiguous (changed storage, or the
        // shift): it is retried alone (`solo`; alone, no list or a failing list = its storage
        // changed — left to healing, no blame) and the rest are requeued. A failing list for a
        // task of the root asked has no excuse (every earlier list matched, so no shift): bad.
        var served: usize = 0;
        var ti: usize = 0;
        for (r.slots, 0..) |sl, i| {
            const x = batch[ti];
            ti += 1;
            const last = i == r.slots.len - 1;
            const proof: []const []const u8 = if (last) r.proof else &.{};
            const first: Hash = x.lo;
            const res = rangeproof.verify(ar, x.sroot, first, sl.hashes, sl.values, proof) catch |e| {
                if (!std.mem.eql(u8, &x.from, &f.root)) {
                    if (batch.len > 1) {
                        // Ambiguous: retry it alone, requeue the rest.
                        var y = x;
                        y.solo = true;
                        try s.putStTask(&y);
                        try s.storage.append(s.gpa, y);
                        try s.storage.appendSlice(s.gpa, batch[ti..]);
                        return .good;
                    }
                    try s.staleTask(x);
                    served = ti;
                    continue;
                }
                try s.storage.appendSlice(s.gpa, batch[ti - 1 ..]);
                return e;
            };
            var n: usize = 0;
            while (n < sl.hashes.len and std.mem.order(u8, &sl.hashes[n], &x.hi) != .gt) n += 1;
            const beyond = n < sl.hashes.len;
            const done = !res.more or beyond or (n > 0 and std.mem.eql(u8, &sl.hashes[n - 1], &x.hi));
            const slots = try ar.alloc(snapshot.Slot, n);
            for (slots, sl.hashes[0..n], sl.values[0..n]) |*o, h, v| o.* = .{ .key = h, .value = try snapw.slotValue(v) };
            const upper: Hash = if (done) x.hi else sl.hashes[n - 1];
            try s.w.putStorage(x.acct, x.lo, upper, slots);
            s.st.slots += n;
            if (s.healing) s.st.heal_range_slots += n;
            try s.delStTask(&x);
            served = ti;
            var created: u32 = 0;
            if (!done) {
                // Truncated: continue as a large trie (split when the answer covered < 1/16).
                const next = increment(sl.hashes[n - 1]);
                if (x.whole and next[0] < 0x10) {
                    s.st.large_tries += 1;
                    for (0..16) |k| {
                        var lo = zero;
                        var hi = ones;
                        lo[0] = @intCast(k << 4);
                        hi[0] = @intCast((k << 4) | 0x0f);
                        if (k == 0) lo = next;
                        const y: StTask = .{ .acct = x.acct, .sroot = x.sroot, .from = x.from, .lo = lo, .hi = hi, .whole = false };
                        try s.storage.append(s.gpa, y);
                        try s.putStTask(&y);
                        s.st.chunks += 1;
                        created += 1;
                    }
                } else {
                    if (x.whole) s.st.large_tries += 1;
                    const y: StTask = .{ .acct = x.acct, .sroot = x.sroot, .from = x.from, .lo = next, .hi = x.hi, .whole = false };
                    try s.storage.append(s.gpa, y);
                    try s.putStTask(&y);
                    created += 1;
                }
            }
            if (s.healing) try s.rangedServed(x.acct, created);
        }
        if (served < batch.len) try s.storage.appendSlice(s.gpa, batch[served..]);
        return .good;
    }

    /// A storage task of an older root whose list is gone or fails under the current one: its
    /// storage changed. Kept (mainnet 11-08 dropped 8,380 of them to healing, and healing a
    /// whole trie node by node is ~12× slower than ranges): re-targeted to the account's
    /// current storage root, learnt with a one-account AccountRange (`refresh`).
    fn staleTask(s: *Syncer, x: StTask) !void {
        s.st.stale_storage += 1;
        if (s.healing) {
            // (Heal range tasks are always sent under their own root; kept for the next round.)
            try s.heal_left.append(s.gpa, x);
            try s.heal_left_accts.put(s.gpa, x.acct, {});
            return;
        }
        const p = s.pivot.?;
        if (s.refreshed.get(x.acct)) |r| if (std.mem.eql(u8, &r.root, &p.root)) {
            // Already refreshed under the current root.
            if (!std.mem.eql(u8, &x.from, &r.root) or !std.mem.eql(u8, &x.sroot, &r.sroot)) return s.retarget(x, r.root, r.sroot);
            return s.storage.append(s.gpa, x);
        };
        try s.parked.append(s.gpa, x);
        const g = try s.refresh_set.getOrPut(s.gpa, x.acct);
        if (!g.found_existing) try s.refresh_q.append(s.gpa, x.acct);
    }

    /// Continue task `x` under `root`, where its account's storage root is `sroot` (empty: the
    /// storage is gone — the task ends; the slots were deleted by the refresh).
    fn retarget(s: *Syncer, x: StTask, root: Hash, sroot: Hash) !void {
        if (std.mem.eql(u8, &sroot, &trie.empty_root)) return s.delStTask(&x);
        var y = x;
        y.sroot = sroot;
        y.from = root;
        y.solo = false;
        try s.putStTask(&y);
        try s.storage.append(s.gpa, y);
        s.st.retargeted += 1;
    }

    /// A one-account AccountRange (origin = limit = the account): its current value under
    /// `f.root` (proof-checked) is written, and the parked / queued storage tasks of the account
    /// continue against its current storage root.
    fn onRefresh(s: *Syncer, ar: Allocator, f: *const Inflight, acct: Hash, payload: []const u8) !Outcome {
        const r = try snapw.decodeAccountRange(ar, payload);
        if (r.hashes.len == 0 and r.proof.len == 0) return .empty;
        _ = try rangeproof.verify(ar, f.root, acct, r.hashes, r.leaves, r.proof);
        const exists = r.hashes.len > 0 and std.mem.eql(u8, &r.hashes[0], &acct);
        var sroot = trie.empty_root;
        if (exists) {
            const x = r.accounts[0];
            sroot = x.storage_root;
            try s.w.putAccounts(acct, acct, r.hashes[0..1], &.{.{ .nonce = x.nonce, .balance = x.balance, .code_hash = x.code_hash, .storage_root = x.storage_root }});
            try s.wantCode(&x.code_hash);
        } else try s.w.putAccounts(acct, acct, &.{}, &.{});
        if (std.mem.eql(u8, &sroot, &trie.empty_root)) try s.w.putStorage(acct, zero, ones, &.{});
        try s.refreshed.put(s.gpa, acct, .{ .root = f.root, .sroot = sroot });
        _ = s.refresh_set.remove(acct);
        var i: usize = 0;
        while (i < s.parked.items.len) {
            if (std.mem.eql(u8, &s.parked.items[i].acct, &acct)) {
                try s.retarget(s.parked.swapRemove(i), f.root, sroot);
            } else i += 1;
        }
        // Queued chunks of the same trie (not sent yet) carry the old storage root too.
        i = 0;
        while (i < s.storage.items.len) {
            const y = &s.storage.items[i];
            if (!std.mem.eql(u8, &y.acct, &acct) or std.mem.eql(u8, &y.from, &f.root)) {
                i += 1;
                continue;
            }
            if (std.mem.eql(u8, &sroot, &trie.empty_root)) {
                try s.delStTask(y);
                _ = s.storage.swapRemove(i);
                continue;
            }
            y.sroot = sroot;
            y.from = f.root;
            y.solo = false;
            try s.putStTask(y);
            s.st.retargeted += 1;
            i += 1;
        }
        return .good;
    }

    fn onCodes(s: *Syncer, ar: Allocator, want: []Hash, payload: []const u8) !Outcome {
        const r = try snapw.decodeBytesResponse(ar, payload);
        if (r.items.len == 0) return .empty;
        if (r.items.len > want.len) return error.TooManyCodes;
        var got: std.AutoHashMapUnmanaged(Hash, void) = .empty;
        for (r.items) |code| {
            const h = keccak(code);
            var found = false;
            for (want) |x| if (std.mem.eql(u8, &x, &h)) {
                found = true;
            };
            if (!found) return error.UnrequestedCode;
            try got.put(ar, h, {});
            try s.w.putCode(h, code);
            try s.putCodeTask(&h, false);
            s.st.codes += 1;
            s.st.code_bytes += code.len;
        }
        for (want) |x| if (!got.contains(x)) try s.codes.append(s.gpa, x);
        return .good;
    }

    // --- build + heal ------------------------------------------------------------------------

    /// Phases 4–6: build the records, compare, heal until the root is the pivot's; commit as
    /// the base. Returns the final pivot.
    pub fn finish(s: *Syncer, deadline: i64) !Pivot {
        var root = if (try builtRoot(s.db)) |r| blk: {
            std.debug.print("[snap] records already built (meta snap/built): root 0x{x}\n", .{&r});
            break :blk r;
        } else blk: {
            const t0 = s.nowMs();
            var bs: snapshot.BuildStats = .{};
            const r = try buildAndMark(s.db, s.gpa, &bs);
            s.st.build_ms = s.nowMs() - t0;
            std.debug.print("[snap] records built: {d} accounts, {d} storage tries, {d} slots, {d} records, {d} storage roots fixed, root 0x{x} ({d} ms)\n", .{ bs.accounts, bs.storage_tries, bs.slots, bs.records, bs.fixed_storage_roots, &r, s.st.build_ms });
            break :blk r;
        };
        const h0 = s.nowMs();
        defer s.st.heal_ms = s.nowMs() - h0;
        s.healing = true;
        var round: u32 = 0;
        while (!std.mem.eql(u8, &root, &s.pivot.?.root)) {
            if (round >= s.opts.max_heal_rounds) return error.HealFailed;
            if (s.over(deadline)) return if (s.cancelled()) error.Interrupted else error.Timeout;
            round += 1;
            s.st.heal_rounds = round;
            if (s.pivotStale()) s.setPivot(try s.choosePivot(deadline));
            std.debug.print("[snap] heal round {d}: local root 0x{x} ≠ pivot {d} root 0x{x}\n", .{ round, &root, s.pivot.?.number, &s.pivot.?.root });
            root = try s.healRound(deadline);
            if (!std.mem.eql(u8, &root, &s.pivot.?.root) and s.db.pending.active) try s.persistHealRound(root);
        }
        // The root matches; bytecodes may still be queued (a round that ended early, requests
        // in flight at its end, tasks of an earlier run): fetch them before the base commit
        // clears the progress keys — the trie commits to code hashes only, so the root check
        // cannot see a missing body.
        try s.drainCodes(deadline);
        const p = s.pivot.?;
        try s.clearProgress();
        if (s.db.pending.active) try s.db.commitBase(p.number, p.hash) else try s.db.snapCommitBase(p.number, p.hash, p.root);
        return p;
    }

    /// Commit a heal round that did not reach the pivot root yet: its changes (applied with the
    /// records maintained) become durable and leave memory — mainnet 11-08: 12 rounds of one
    /// uncommitted transaction held 80 M healed slots, 20 GB of the 24 GB cap, and a restart
    /// would have lost them. The head becomes (pivot, local root) — a root that is not the
    /// pivot header's, so the hand-off refuses it (`PivotRootMismatch`) — and `snap/built` the
    /// local root, so a rerun goes straight back to healing from here.
    fn persistHealRound(s: *Syncer, root: Hash) !void {
        const p = s.pivot.?;
        try s.saveProgress();
        const t = try s.db.writeTxn();
        try t.put(s.db.meta, meta_built, &root, 0);
        try s.db.commitBase(p.number, p.hash);
        s.st.heal_commits += 1;
        std.debug.print("[snap] heal round committed (local root 0x{x}, pivot {d})\n", .{ &root, p.number });
    }

    fn healRound(s: *Syncer, deadline: i64) !Hash {
        _ = s.heal_ar.reset(.retain_capacity);
        s.heal_changes = .empty;
        s.heal_queue.clearRetainingCapacity();
        s.heal_codes.clearRetainingCapacity();
        s.heal_ranged.clearRetainingCapacity();
        s.heal_walk.clearRetainingCapacity();
        const p = s.pivot.?;
        try s.heal_queue.append(s.gpa, .{ .storage = null, .path = "", .ref = .{ .hash = p.root } });
        const round_start = s.st.heal_slots + s.st.heal_deletes;
        const range_start = s.st.heal_range_slots;
        defer {
            s.st.max_round_items = @max(s.st.max_round_items, s.st.heal_slots + s.st.heal_deletes - round_start);
            s.st.max_round_range_slots = @max(s.st.max_round_range_slots, s.st.heal_range_slots - range_start);
        }
        var pend: std.ArrayList(HealReq) = .empty;
        defer pend.deinit(s.gpa);
        while (s.heal_queue.items.len > 0 or pend.items.len > 0 or s.inflight.count() > 0 or s.codes.items.len > 0 or s.storage.items.len > 0) {
            if (s.over(deadline)) return if (s.cancelled()) error.Interrupted else error.Timeout;
            if (s.pivotStale()) break; // apply what we have; the next round uses a new pivot
            // Bounded rounds: the changes of one round are held in memory and applied in one go
            // (mainnet 11-08: a 13.5 M-slot round was OOM-killed under the 24 GB cap while
            // applying); stop, apply and commit, and continue in the next round.
            if (s.st.heal_slots + s.st.heal_deletes - round_start >= s.opts.heal_round_items) break;
            // Range re-downloads write straight into the round's transaction: bounded the same way.
            if (s.st.heal_range_slots - range_start >= s.opts.heal_round_range_slots) break;
            // Compare queued items locally (embedded nodes are processed right away).
            var budget: usize = 4096;
            while (s.heal_queue.items.len > 0 and budget > 0 and pend.items.len < 8 * s.opts.trie_batch) : (budget -= 1) {
                const it = s.heal_queue.pop().?;
                try s.healCompare(it, &pend);
            }
            // Send requests.
            s.mgr.tick();
            var buf: [16]peers.PeerInfo = undefined;
            for (s.mgr.idlePeers(&buf)) |pi| {
                if (!pi.snap or s.busyPeer(pi.slot) or s.stale.contains(pi.key) or !s.canServe(pi)) continue;
                const tag = s.next_tag;
                var f: Inflight = .{ .slot = pi.slot, .gen = pi.gen, .key = pi.key, .root = p.root, .sent_ms = s.nowMs(), .kind = undefined };
                var req: snapw.Request = undefined;
                var arena = std.heap.ArenaAllocator.init(s.gpa);
                defer arena.deinit();
                // Paths of tries switched to ranges meanwhile are not asked for.
                while (pend.items.len > 0) {
                    const last = pend.items[pend.items.len - 1];
                    if (last.storage == null or !s.heal_ranged.contains(last.storage.?)) break;
                    pend.items.len -= 1;
                }
                if (s.codes.items.len > 0) {
                    const n = @min(s.codes.items.len, s.opts.code_batch);
                    const hs = try s.gpa.dupe(Hash, s.codes.items[s.codes.items.len - n ..]);
                    s.codes.shrinkRetainingCapacity(s.codes.items.len - n);
                    f.kind = .{ .codes = hs };
                    req = .{ .byte_codes = .{ .hashes = hs, .bytes = s.opts.code_bytes } };
                    s.st.code_reqs += 1;
                } else if (s.storage.items.len > 0 and (pend.items.len == 0 or s.heal_toggle)) {
                    // Range re-downloads and trie nodes take turns.
                    s.heal_toggle = false;
                    _ = try s.submitStorage(pi, p.root, tag, &f);
                    continue;
                } else if (pend.items.len > 0) {
                    s.heal_toggle = true;
                    const n = @min(pend.items.len, s.opts.trie_batch);
                    const rs = try s.gpa.dupe(HealReq, pend.items[pend.items.len - n ..]);
                    pend.shrinkRetainingCapacity(pend.items.len - n);
                    f.kind = .{ .trie = rs };
                    req = .{ .trie_nodes = .{ .root = p.root, .paths = try pathSets(arena.allocator(), rs), .bytes = s.opts.trie_bytes } };
                    s.st.trie_reqs += 1;
                } else break;
                if (!s.mgr.submit(pi.slot, pi.gen, tag, .{ .snap = req })) {
                    s.requeue(&f);
                    s.freeKind(&f);
                    continue;
                }
                s.next_tag += 1;
                try s.inflight.put(s.gpa, tag, f);
            }
            s.done_buf.clearRetainingCapacity();
            try s.done_buf.appendSlice(s.gpa, s.backlog.items);
            s.backlog.clearRetainingCapacity();
            try s.mgr.waitCompletions(&s.done_buf, if (s.heal_queue.items.len > 0) 0 else 100);
            for (s.done_buf.items) |c| try s.handle(c);
            if (s.nowMs() - s.last_log > 10_000) {
                s.last_log = s.nowMs();
                std.debug.print("[snap {d:>6.1}s] heal: queue {d} pending {d} inflight {d} | nodes {d} accounts {d} slots {d} deletes {d} codes {d} | ranged {d} ({d} done, {d} resumed) range tasks {d} range slots {d} (round {d})\n", .{ @as(f64, @floatFromInt(s.nowMs() - s.t0)) / 1000.0, s.heal_queue.items.len, pend.items.len, s.inflight.count(), s.st.trie_nodes, s.heal_changes.count(), s.st.heal_slots, s.st.heal_deletes, s.st.codes, s.st.heal_ranged, s.st.heal_ranged_done, s.st.heal_ranged_resumed, s.storage.items.len, s.st.heal_range_slots, s.st.heal_range_slots - range_start });
            }
        }
        // Requests still out reference this round's paths: forget them (late answers are dropped).
        var it = s.inflight.iterator();
        while (it.next()) |e| {
            if (e.value_ptr.kind == .codes or e.value_ptr.kind == .storage) s.requeue(e.value_ptr);
            s.freeKind(e.value_ptr);
        }
        s.inflight.clearRetainingCapacity();
        // Range tasks not finished: continued in a later round (their `snap/hr/` keys commit with it).
        for (s.storage.items) |x| {
            try s.heal_left.append(s.gpa, x);
            try s.heal_left_accts.put(s.gpa, x.acct, {});
        }
        s.storage.clearRetainingCapacity();
        return s.applyHeal();
    }

    /// Fetch every queued bytecode (`codes`, GetByteCodes, each checked against its hash by
    /// `onCodes`) and wait for the code requests in flight. The end of `finish`, and
    /// `zest-snap-sync --check-codes 1 --repair 1`.
    pub fn drainCodes(s: *Syncer, deadline: i64) !void {
        while (s.codes.items.len > 0 or s.inflight.count() > 0) {
            if (s.over(deadline)) return if (s.cancelled()) error.Interrupted else error.Timeout;
            s.mgr.tick();
            var buf: [16]peers.PeerInfo = undefined;
            for (s.mgr.idlePeers(&buf)) |pi| {
                if (s.codes.items.len == 0) break;
                if (!pi.snap or s.busyPeer(pi.slot)) continue;
                const n = @min(s.codes.items.len, s.opts.code_batch);
                const hs = try s.gpa.dupe(Hash, s.codes.items[s.codes.items.len - n ..]);
                s.codes.shrinkRetainingCapacity(s.codes.items.len - n);
                var f: Inflight = .{ .slot = pi.slot, .gen = pi.gen, .key = pi.key, .root = if (s.pivot) |p| p.root else @splat(0), .sent_ms = s.nowMs(), .kind = .{ .codes = hs } };
                if (!s.mgr.submit(pi.slot, pi.gen, s.next_tag, .{ .snap = .{ .byte_codes = .{ .hashes = hs, .bytes = s.opts.code_bytes } } })) {
                    s.requeue(&f);
                    s.freeKind(&f);
                    continue;
                }
                s.st.code_reqs += 1;
                try s.inflight.put(s.gpa, s.next_tag, f);
                s.next_tag += 1;
            }
            s.done_buf.clearRetainingCapacity();
            try s.done_buf.appendSlice(s.gpa, s.backlog.items);
            s.backlog.clearRetainingCapacity();
            try s.mgr.waitCompletions(&s.done_buf, 100);
            for (s.done_buf.items) |c| try s.handle(c);
            s.expire();
        }
    }

    fn pathSets(ar: Allocator, rs: []const HealReq) ![]const []const []const u8 {
        var sets: std.ArrayList([]const []const u8) = .empty;
        var i: usize = 0;
        while (i < rs.len) {
            if (rs[i].storage) |acct| {
                var set: std.ArrayList([]const u8) = .empty;
                try set.append(ar, try ar.dupe(u8, &acct));
                var j = i;
                while (j < rs.len and rs[j].storage != null and std.mem.eql(u8, &rs[j].storage.?, &acct)) : (j += 1) try set.append(ar, try snapw.compactPath(ar, rs[j].path));
                try sets.append(ar, set.items);
                i = j;
            } else {
                const set = try ar.alloc([]const u8, 1);
                set[0] = try snapw.compactPath(ar, rs[i].path);
                try sets.append(ar, set);
                i += 1;
            }
        }
        return sets.items;
    }

    fn refEq(a: trie.NodeRef, b: rangeproof_Child) bool {
        return switch (b) {
            .hash => |h| a.is_hash and std.mem.eql(u8, &a.buf, &h),
            .embedded => |raw| !a.is_hash and std.mem.eql(u8, a.buf[0..a.len], raw),
        };
    }

    fn healCompare(s: *Syncer, it: HealItem, pend: *std.ArrayList(HealReq)) !void {
        if (it.storage) |a| if (s.heal_ranged.contains(a)) return;
        const local = try s.db.snapSlotRef(s.gpa, if (it.storage) |*k| k else null, it.path);
        if (local) |l| {
            var lref = l.ref;
            if (it.path.len == 0 and !lref.is_hash) lref = .{ .len = 32, .is_hash = true, .buf = trie.keccak(lref.buf[0..lref.len]) };
            if (refEq(lref, it.ref)) return;
        }
        switch (it.ref) {
            .embedded => |raw| try s.healNode(it.storage, it.path, raw),
            .hash => |h| try pend.append(s.gpa, .{ .storage = it.storage, .path = it.path, .hash = h }),
        }
    }

    fn onTrieNodes(s: *Syncer, ar: Allocator, want: []HealReq, payload: []const u8) !Outcome {
        const r = try snapw.decodeBytesResponse(ar, payload);
        if (r.items.len == 0) return .empty;
        if (r.items.len > want.len) return error.TooManyNodes;
        var used = try ar.alloc(bool, want.len);
        @memset(used, false);
        for (r.items) |node| {
            const h = keccak(node);
            const i = for (want, 0..) |x, i| {
                if (!used[i] and std.mem.eql(u8, &x.hash, &h)) break i;
            } else return error.UnrequestedNode;
            used[i] = true;
            s.st.trie_nodes += 1;
            if (want[i].storage) |a| {
                if (s.heal_ranged.contains(a)) continue;
                if (s.heal_walk.getPtr(a)) |w| {
                    w.nodes += 1;
                    if (w.nodes > w.limit) {
                        // The diff is not small: re-download the whole trie as ranges.
                        const acc = w.account;
                        try s.startRanged(a, acc);
                        continue;
                    }
                }
            }
            try s.healNode(want[i].storage, want[i].path, node);
        }
        for (want, used) |x, u| if (!u) {
            if (x.storage) |a| if (s.heal_ranged.contains(a)) continue;
            try s.heal_queue.append(s.gpa, .{ .storage = x.storage, .path = x.path, .ref = .{ .hash = x.hash } });
        };
        return .good;
    }

    fn change(s: *Syncer, key: *const Hash) !*HealAcct {
        const g = try s.heal_changes.getOrPut(s.heal_ar.allocator(), key.*);
        if (!g.found_existing) g.value_ptr.* = .{ .account = (try s.db.getAccount(key)) };
        return g.value_ptr;
    }

    /// Delete every local key under `path` except `keep` (and except keys under `keep_prefix`).
    fn deleteUnder(s: *Syncer, storage: ?Hash, path: []const u8, keep: ?*const Hash, keep_prefix: ?[]const u8) !void {
        const t = try s.db.tx();
        var lb: Hash = zero;
        for (path, 0..) |n, i| {
            if (i & 1 == 0) lb[i / 2] = n << 4 else lb[i / 2] |= n;
        }
        const c = try t.cursor(if (storage != null) s.db.stor else s.db.acct);
        defer c.close();
        var kv = if (storage) |*a| try c.get(.get_both_range, a, &lb) else try c.get(.set_range, &lb, null);
        while (kv) |x| : (kv = try c.get(if (storage != null) .next_dup else .next, null, null)) {
            const k: *const Hash = if (storage != null) x.val[0..32] else x.key[0..32];
            const nib = bld.nibbles(k);
            if (!std.mem.startsWith(u8, &nib, path)) break;
            if (keep) |kp| if (std.mem.eql(u8, k, kp)) continue;
            if (keep_prefix) |kp| if (std.mem.startsWith(u8, &nib, kp)) continue;
            s.st.heal_deletes += 1;
            if (storage) |a| {
                const ch = try s.change(&a);
                try ch.slots.put(s.heal_ar.allocator(), k.*, 0);
            } else {
                const ch = try s.change(k);
                ch.account = null;
                if (s.heal_left_accts.contains(k.*)) try s.dropLeft(k);
            }
        }
    }

    fn healNode(s: *Syncer, storage: ?Hash, path: []const u8, raw: []const u8) !void {
        const ar = s.heal_ar.allocator();
        const node = try decodeHealNode(raw);
        switch (node) {
            .branch => |b| for (b, 0..) |c, i| {
                const p = try ar.alloc(u8, path.len + 1);
                @memcpy(p[0..path.len], path);
                p[path.len] = @intCast(i);
                switch (c) {
                    .none => try s.deleteUnder(storage, p, null, null),
                    .hash => |h| try s.heal_queue.append(s.gpa, .{ .storage = storage, .path = p, .ref = .{ .hash = h } }),
                    .embedded => |e| try s.heal_queue.append(s.gpa, .{ .storage = storage, .path = p, .ref = .{ .embedded = try ar.dupe(u8, e) } }),
                }
            },
            .ext => |e| {
                const p = try ar.alloc(u8, path.len + e.path.len);
                @memcpy(p[0..path.len], path);
                @memcpy(p[path.len..], e.path);
                try s.deleteUnder(storage, path, null, p);
                try s.heal_queue.append(s.gpa, .{ .storage = storage, .path = p, .ref = switch (e.child) {
                    .hash => |h| .{ .hash = h },
                    .embedded => |x| .{ .embedded = try ar.dupe(u8, x) },
                    .none => return error.BadNode,
                } });
            },
            .leaf => |l| {
                if (path.len + l.path.len != 64) return error.BadNode;
                var nib: [64]u8 = undefined;
                @memcpy(nib[0..path.len], path);
                @memcpy(nib[path.len..], l.path);
                var key: Hash = undefined;
                for (0..32) |i| key[i] = (nib[2 * i] << 4) | nib[2 * i + 1];
                try s.deleteUnder(storage, path, &key, null);
                if (storage) |a| {
                    const ch = try s.change(&a);
                    try ch.slots.put(ar, key, try snapw.slotValue(l.value));
                    s.st.heal_slots += 1;
                } else {
                    const acc = try snapw.parseAccount(try rlp.decode(l.value));
                    const ch = try s.change(&key);
                    const local = ch.account;
                    ch.account = .{ .nonce = acc.nonce, .balance = acc.balance, .code_hash = acc.code_hash, .storage_root = acc.storage_root };
                    s.st.heal_accounts += 1;
                    const local_sroot = if (local) |x| x.storage_root else trie.empty_root;
                    const new = ch.account.?;
                    if (!std.mem.eql(u8, &local_sroot, &acc.storage_root)) {
                        if (std.mem.eql(u8, &acc.storage_root, &trie.empty_root)) {
                            try s.deleteUnder(key, "", null, null);
                            if (s.heal_left_accts.contains(key)) try s.dropLeft(&key);
                        } else try s.healStorage(key, new);
                    }
                    // Persisted with the round (`snap/code/` task, same transaction as the healed
                    // account): a code only queued in memory was lost when a run stopped after a
                    // committed round, or when the last round ended (item cap, pivot move) with it
                    // still queued — mainnet 11-09: the node then met an account without its code.
                    try s.wantCode(&acc.code_hash);
                }
            },
        }
    }

    /// The account's storage trie differs from the pivot's (`account.storage_root`): continue
    /// its unfinished range re-download, re-download it as ranges (no local slots), or walk it
    /// node by node with a node budget (`heal_range_min_nodes`, `heal_range_ratio`).
    fn healStorage(s: *Syncer, key: Hash, account: statedb.Account) !void {
        const p = s.pivot.?;
        if (s.heal_left_accts.contains(key)) {
            _ = s.heal_left_accts.remove(key);
            var n: u32 = 0;
            var i: usize = 0;
            while (i < s.heal_left.items.len) {
                if (std.mem.eql(u8, &s.heal_left.items[i].acct, &key)) {
                    var y = s.heal_left.swapRemove(i);
                    y.sroot = account.storage_root;
                    y.from = p.root;
                    y.solo = false;
                    try s.putStTask(&y);
                    try s.storage.append(s.gpa, y);
                    n += 1;
                } else i += 1;
            }
            if (n > 0) {
                try s.heal_ranged.put(s.gpa, key, .{ .account = account, .tasks = n });
                const ch = try s.change(&key);
                ch.slots.clearRetainingCapacity();
                s.st.heal_ranged_resumed += 1;
                return;
            }
        }
        if (s.opts.heal_ranges) {
            const n = try snapshot.slotCount(s.db, &key);
            if (n == 0) return s.startRanged(key, account);
            try s.heal_walk.put(s.gpa, key, .{ .limit = @max(s.opts.heal_range_min_nodes, n / s.opts.heal_range_ratio), .account = account });
        }
        try s.heal_queue.append(s.gpa, .{ .storage = key, .path = "", .ref = .{ .hash = account.storage_root } });
    }

    /// Re-download `key`'s storage trie (pivot storage root `account.storage_root`) with
    /// GetStorageRanges: the ranges replace the local slots exactly; changes the node walk
    /// collected for it are dropped.
    fn startRanged(s: *Syncer, key: Hash, account: statedb.Account) !void {
        _ = s.heal_walk.remove(key);
        try s.heal_ranged.put(s.gpa, key, .{ .account = account, .tasks = 1 });
        const ch = try s.change(&key);
        ch.slots.clearRetainingCapacity();
        const x: StTask = .{ .acct = key, .sroot = account.storage_root, .from = s.pivot.?.root };
        try s.putStTask(&x);
        try s.storage.append(s.gpa, x);
        s.st.heal_ranged += 1;
    }

    /// A range of a re-downloaded trie is written (`created` follow-up tasks): when it was the
    /// last one, rebuild the trie's records from the slots.
    fn rangedServed(s: *Syncer, key: Hash, created: u32) !void {
        const e = s.heal_ranged.getPtr(key) orelse return;
        e.tasks = e.tasks + created - 1;
        if (e.tasks > 0) return;
        var bs: snapshot.BuildStats = .{};
        e.root = try snapshot.rebuildStorage(s.db, s.gpa, &key, &bs);
        e.done = true;
        s.st.heal_ranged_done += 1;
        if (!std.mem.eql(u8, &e.root, &e.account.storage_root)) {
            s.st.heal_range_mismatch += 1;
            s.log("heal: re-downloaded storage of 0x{x}: root 0x{x} != 0x{x} ({d} slots)", .{ key[0..8], e.root[0..8], e.account.storage_root[0..8], bs.slots });
        }
    }

    /// Forget the unfinished range tasks of `key` (its account is gone, or has no storage).
    fn dropLeft(s: *Syncer, key: *const Hash) !void {
        _ = s.heal_left_accts.remove(key.*);
        var i: usize = 0;
        while (i < s.heal_left.items.len) {
            if (std.mem.eql(u8, &s.heal_left.items[i].acct, key)) {
                const x = s.heal_left.swapRemove(i);
                try s.delStTask(&x);
            } else i += 1;
        }
    }

    fn localRoot(s: *Syncer) !Hash {
        return localRootOf(s.db, s.gpa);
    }

    fn applyHeal(s: *Syncer) !Hash {
        const ar = s.heal_ar.allocator();
        // Re-downloaded storage tries: records rebuilt (a trie not finished this round from what
        // it holds now: the local trie always describes the local data), the account record
        // written with that storage root (apply reads it: no slot changes for the account).
        for (s.heal_ranged.keys(), s.heal_ranged.values()) |k, *e| {
            var bs: snapshot.BuildStats = .{};
            const root = if (e.done) e.root else try snapshot.rebuildStorage(s.db, s.gpa, &k, &bs);
            var a = e.account;
            a.storage_root = root;
            var buf: [statedb.max_account_len]u8 = undefined;
            const t = try s.db.writeTxn();
            try t.put(s.db.acct, &k, statedb.encodeAccount(&buf, a), 0);
            const ch = try s.change(&k);
            ch.account = a;
            ch.slots.clearRetainingCapacity();
        }
        const keys = s.heal_changes.keys();
        const idx = try ar.alloc(usize, keys.len);
        for (idx, 0..) |*x, i| x.* = i;
        std.mem.sort(usize, idx, keys, struct {
            fn f(k: []const Hash, a: usize, b: usize) bool {
                return std.mem.order(u8, &k[a], &k[b]) == .lt;
            }
        }.f);
        var changes: std.ArrayList(statedb.AccountChange) = .empty;
        for (idx) |i| {
            const v = s.heal_changes.values()[i];
            const sk = v.slots.keys();
            const slots = try ar.alloc(statedb.SlotChange, sk.len);
            for (slots, sk, v.slots.values()) |*o, k, val| o.* = .{ .key = k, .value = val };
            std.mem.sort(statedb.SlotChange, slots, {}, struct {
                fn f(_: void, a: statedb.SlotChange, b: statedb.SlotChange) bool {
                    return std.mem.order(u8, &a.key, &b.key) == .lt;
                }
            }.f);
            try changes.append(ar, .{ .key = keys[i], .account = v.account, .wipe_storage = v.account == null, .slots = if (v.account == null) &.{} else slots });
        }
        std.debug.print("[snap] heal: applying {d} account changes ({d} slots, {d} deletes)\n", .{ changes.items.len, s.st.heal_slots, s.st.heal_deletes });
        if (changes.items.len == 0) return s.localRoot();
        return s.db.apply(changes.items);
    }
};

const meta_built = "snap/built";

/// The local root recorded when the branch records were built from a completely downloaded
/// store (meta `snap/built`; cleared with the other progress keys at the commit). Records are
/// only ever built once every range is in, and the flat state changes after that only through
/// healing (`Db.apply`, which maintains the records and commits together with the base), so
/// the marker stays valid across restarts: a rerun goes straight to healing.
pub fn builtRoot(db: *statedb.Db) !?Hash {
    const t = try db.tx();
    const v = try t.get(db.meta, meta_built) orelse return null;
    if (v.len != 32) return error.CorruptProgress;
    return v[0..32].*;
}

/// `snapshot.buildRecords` + the `snap/built` marker, committed. Usable without peers (e.g.
/// `zest-snap-sync --build-only 2`: the build then costs no live network time).
pub fn buildAndMark(db: *statedb.Db, gpa: Allocator, bs: *snapshot.BuildStats) !Hash {
    const r = try snapshot.buildRecords(db, gpa, bs);
    const t = try db.writeTxn();
    try t.put(db.meta, meta_built, &r, 0);
    try db.commitWrites();
    return r;
}

pub const CodeCheck = struct {
    accounts: u64 = 0,
    /// Accounts with a code hash ≠ keccak("").
    with_code: u64 = 0,
    /// Distinct code hashes looked up.
    distinct: u64 = 0,
    /// Distinct code hashes without a body in the store (appended to `out`).
    missing: u64 = 0,
};

/// Every account of the store whose code hash has no body in the code table: the distinct
/// hashes go to `out` (`zest-snap-sync --check-codes`). The state root commits to code
/// hashes only, so a VERIFIED snap store can still lack bodies (mainnet 11-09). One read
/// pass over the account table (a cursor; memory: the set of distinct code hashes seen —
/// mainnet ≈ 2.9 M). `progress_every` accounts: a progress line on stderr (0 = none).
pub fn missingCodes(db: *statedb.Db, gpa: Allocator, out: *std.ArrayList(Hash), progress_every: u64) !CodeCheck {
    var st: CodeCheck = .{};
    var seen: std.AutoHashMapUnmanaged(Hash, void) = .empty;
    defer seen.deinit(gpa);
    const t = try db.tx();
    const c = try t.cursor(db.acct);
    defer c.close();
    var it = try c.get(.first, null, null);
    while (it) |kv| : (it = try c.get(.next, null, null)) {
        st.accounts += 1;
        if (progress_every != 0 and st.accounts % progress_every == 0)
            std.debug.print("check-codes: {d} accounts, {d} with code, {d} distinct code hashes, {d} missing\n", .{ st.accounts, st.with_code, st.distinct, st.missing });
        const a = try statedb.decodeAccount(kv.val);
        if (std.mem.eql(u8, &a.code_hash, &snapw.empty_code_hash)) continue;
        st.with_code += 1;
        const g = try seen.getOrPut(gpa, a.code_hash);
        if (g.found_existing) continue;
        st.distinct += 1;
        if ((try t.get(db.code, &a.code_hash)) == null) {
            st.missing += 1;
            try out.append(gpa, a.code_hash);
        }
    }
    return st;
}

pub fn localRootOf(db: *statedb.Db, gpa: Allocator) !Hash {
    const r = try db.snapSlotRef(gpa, null, "") orelse return trie.empty_root;
    return if (r.ref.is_hash) r.ref.buf else trie.keccak(r.ref.buf[0..r.ref.len]);
}

/// The second highest announced head (maxInt / 0 = none announced: eth/68, genesis-only);
/// 0 with fewer than two announcements. Two peers must claim at least this height.
pub fn robustHead(heads: []const u64) u64 {
    var top: [2]u64 = .{ 0, 0 };
    var n: usize = 0;
    for (heads) |h| {
        if (h == std.math.maxInt(u64) or h == 0) continue;
        n += 1;
        if (h > top[0]) {
            top[1] = top[0];
            top[0] = h;
        } else if (h > top[1]) top[1] = h;
    }
    return if (n >= 2) top[1] else 0;
}

/// Is a pivot header with `timestamp` recent enough at wall-clock `now` (0 = no limit)?
pub fn pivotFresh(timestamp: u64, now: u64, max_age_s: u64) bool {
    return max_age_s == 0 or timestamp + max_age_s >= now;
}

test "snap: robust head and pivot freshness" {
    const max = std.math.maxInt(u64);
    try std.testing.expectEqual(@as(u64, 0), robustHead(&.{}));
    try std.testing.expectEqual(@as(u64, 0), robustHead(&.{26_371_716})); // one peer: not enough
    try std.testing.expectEqual(@as(u64, 0), robustHead(&.{ 26_371_716, max, 0 }));
    // One far-ahead (or simply the only current) peer cannot set the pivot alone.
    try std.testing.expectEqual(@as(u64, 26_238_405), robustHead(&.{ 26_238_405, 26_371_716, 26_238_400 }));
    try std.testing.expectEqual(@as(u64, 26_371_700), robustHead(&.{ 26_238_405, 26_371_716, 26_371_700, max }));
    try std.testing.expectEqual(@as(u64, 7), robustHead(&.{ 7, 7 }));
    // A header from 2026-10-21 (block 26,238,397 — what stuck peers agreed on) on 2026-11-08.
    try std.testing.expect(!pivotFresh(1_792_554_707, 1_794_150_000, 900));
    try std.testing.expect(pivotFresh(1_794_149_500, 1_794_150_000, 900));
    try std.testing.expect(pivotFresh(1, 1_794_150_000, 0));
}

fn oneHeader(payload: []const u8) ?eth.Header {
    const r = eth.decodeResponse(payload) catch return null;
    if (r.count != 1) return null;
    var items = r.items;
    const item = (items.next() catch return null) orelse return null;
    return eth.parseHeader(item) catch null;
}

fn increment(k: Hash) Hash {
    var x = k;
    var i: usize = 32;
    while (i > 0) {
        i -= 1;
        if (x[i] < 0xff) {
            x[i] += 1;
            return x;
        }
        x[i] = 0;
    }
    return ones;
}

/// The state root (4th field) of a header RLP.
pub fn stateRootOf(raw: []const u8) !Hash {
    const top = rlp.decode(raw) catch return error.BadHeader;
    var it = top.list() catch return error.BadHeader;
    for (0..3) |_| _ = (it.next() catch return error.BadHeader) orelse return error.BadHeader;
    const b = ((it.next() catch return error.BadHeader) orelse return error.BadHeader).bytes() catch return error.BadHeader;
    if (b.len != 32) return error.BadHeader;
    return b[0..32].*;
}

const HChild = union(enum) { none, hash: Hash, embedded: []const u8 };
const HNode = union(enum) {
    branch: [16]HChild,
    ext: struct { path: []const u8, child: HChild },
    leaf: struct { path: []const u8, value: []const u8 },
};

threadlocal var heal_path_buf: [64]u8 = undefined;

fn hchild(item: rlp.Item) !HChild {
    if (item.kind == .list) {
        if (item.raw.len >= 32) return error.BadNode;
        return .{ .embedded = item.raw };
    }
    if (item.payload.len == 0) return .none;
    if (item.payload.len != 32) return error.BadNode;
    return .{ .hash = item.payload[0..32].* };
}

/// Decode a trie node fetched for healing (strict; fixed-length keys). Short-node paths live
/// in a thread-local buffer until the next call.
fn decodeHealNode(raw: []const u8) !HNode {
    const top = rlp.decode(raw) catch return error.BadNode;
    var it = top.list() catch return error.BadNode;
    const n = it.count() catch return error.BadNode;
    if (n == 17) {
        var b: [16]HChild = undefined;
        for (&b) |*c| c.* = try hchild((it.next() catch return error.BadNode).?);
        const v = (it.next() catch return error.BadNode).?;
        if (v.kind != .bytes or v.payload.len != 0) return error.BadNode;
        return .{ .branch = b };
    }
    if (n != 2) return error.BadNode;
    const k = (it.next() catch return error.BadNode).?;
    const second = (it.next() catch return error.BadNode).?;
    if (k.kind != .bytes or k.payload.len == 0) return error.BadNode;
    const hp = k.payload;
    const flag = hp[0] >> 4;
    if (flag > 3) return error.BadNode;
    var len: usize = 0;
    if (flag & 1 == 1) {
        heal_path_buf[0] = hp[0] & 0x0f;
        len = 1;
    } else if (hp[0] & 0x0f != 0) return error.BadNode;
    for (hp[1..]) |x| {
        if (len + 2 > 64) return error.BadNode;
        heal_path_buf[len] = x >> 4;
        heal_path_buf[len + 1] = x & 0x0f;
        len += 2;
    }
    if (flag >= 2) {
        if (second.kind != .bytes or second.payload.len == 0) return error.BadNode;
        return .{ .leaf = .{ .path = heal_path_buf[0..len], .value = second.payload } };
    }
    if (len == 0) return error.BadNode;
    return .{ .ext = .{ .path = heal_path_buf[0..len], .child = try hchild(second) } };
}

// ---------------------------------------------------------------------------
// Tests: snap peers over loopback (testpeer.zig + an in-process snap server over full tries).

const testing = std.testing;
const mpt = @import("../mpt.zig");
const testpeer = p2p.testpeer;

pub const TStorage = struct { keys: []Hash, vals: [][]const u8, nodes: mpt.NodeMap, root: Hash };

/// A full state with every trie node (the server side of the tests).
pub const TState = struct {
    keys: []Hash,
    accounts: []snapw.Account,
    leaves: [][]const u8,
    storage: []?*TStorage,
    nodes: mpt.NodeMap,
    root: Hash,
    codes: std.AutoHashMapUnmanaged(Hash, []const u8) = .empty,

    pub fn storageTrie(ar: Allocator, keys: []Hash, vals: [][]const u8) !*TStorage {
        var t = mpt.Trie.init(testing.allocator);
        defer t.deinit();
        for (keys, vals) |*k, v| try t.put(k, v);
        const st = try ar.create(TStorage);
        st.* = .{ .keys = keys, .vals = vals, .nodes = .empty, .root = try t.rootHash() };
        try t.exportNodes(&st.nodes, ar);
        return st;
    }

    pub fn sortHashes(h: []Hash) void {
        std.mem.sort(Hash, h, {}, struct {
            fn f(_: void, a: Hash, b: Hash) bool {
                return std.mem.order(u8, &a, &b) == .lt;
            }
        }.f);
    }

    fn slotVal(ar: Allocator, v: u64) ![]const u8 {
        var e: std.ArrayList(u8) = .empty;
        try rlp.appendUint(&e, ar, v);
        return e.items;
    }

    /// `n` accounts; every 5th has storage (account 10: `big` slots), every 9th code.
    fn random(ar: Allocator, rnd: std.Random, n: usize, big: usize) !*TState {
        const s = try ar.create(TState);
        s.* = .{ .keys = try ar.alloc(Hash, n), .accounts = try ar.alloc(snapw.Account, n), .leaves = try ar.alloc([]const u8, n), .storage = try ar.alloc(?*TStorage, n), .nodes = .empty, .root = undefined };
        for (s.keys) |*k| rnd.bytes(k);
        sortHashes(s.keys);
        for (s.accounts, s.storage, 0..) |*a, *st, i| {
            a.* = .{ .nonce = i, .balance = rnd.int(u64) };
            st.* = null;
            if (i % 5 == 0) {
                const m: usize = if (i == 10) big else 1 + rnd.uintLessThan(usize, 40);
                const ks = try ar.alloc(Hash, m);
                for (ks) |*x| rnd.bytes(x);
                sortHashes(ks);
                const vs = try ar.alloc([]const u8, m);
                for (vs) |*v| v.* = try slotVal(ar, 1 + rnd.int(u32));
                st.* = try storageTrie(ar, ks, vs);
                a.storage_root = st.*.?.root;
            }
            if (i % 9 == 0) {
                const code = try ar.alloc(u8, 10 + i % 50);
                rnd.bytes(code);
                a.code_hash = keccak(code);
                try s.codes.put(ar, a.code_hash, code);
            }
        }
        try s.rebuild(ar);
        return s;
    }

    pub fn rebuild(s: *TState, ar: Allocator) !void {
        var t = mpt.Trie.init(testing.allocator);
        defer t.deinit();
        for (s.keys, s.accounts, s.leaves) |*k, a, *l| {
            var b: std.ArrayList(u8) = .empty;
            try snapw.fullAccount(&b, ar, a);
            l.* = b.items;
            try t.put(k, b.items);
        }
        s.nodes = .empty;
        try t.exportNodes(&s.nodes, ar);
        s.root = try t.rootHash();
    }

    /// A later state: balances changed, a few accounts deleted / added, storage edited
    /// (including the big trie), new code.
    fn mutate(a: *const TState, ar: Allocator, rnd: std.Random) !*TState {
        var keys: std.ArrayList(Hash) = .empty;
        var accs: std.ArrayList(snapw.Account) = .empty;
        var sts: std.ArrayList(?*TStorage) = .empty;
        const s = try ar.create(TState);
        s.* = .{ .keys = undefined, .accounts = undefined, .leaves = undefined, .storage = undefined, .nodes = .empty, .root = undefined, .codes = try a.codes.clone(ar) };
        for (a.keys, a.accounts, a.storage, 0..) |k, acc0, st0, i| {
            if (i % 37 == 3) continue; // deleted
            var acc = acc0;
            var st = st0;
            if (i % 11 == 1) acc.balance +%= 1;
            if (st0 != null and (i % 3 == 0 or i == 10)) {
                // Edit some slots, delete one, add one.
                var ks: std.ArrayList(Hash) = .empty;
                var vs: std.ArrayList([]const u8) = .empty;
                for (st0.?.keys, st0.?.vals, 0..) |sk, sv, j| {
                    if (j == 1) continue;
                    try ks.append(ar, sk);
                    try vs.append(ar, if (j % 4 == 0) try slotVal(ar, 99 + j) else sv);
                }
                var nk: Hash = undefined;
                rnd.bytes(&nk);
                var pos: usize = 0;
                while (pos < ks.items.len and std.mem.order(u8, &ks.items[pos], &nk) == .lt) pos += 1;
                try ks.insert(ar, pos, nk);
                try vs.insert(ar, pos, try slotVal(ar, 7));
                st = try storageTrie(ar, ks.items, vs.items);
                acc.storage_root = st.?.root;
            }
            try keys.append(ar, k);
            try accs.append(ar, acc);
            try sts.append(ar, st);
        }
        for (0..20) |j| {
            var k: Hash = undefined;
            rnd.bytes(&k);
            var pos: usize = 0;
            while (pos < keys.items.len and std.mem.order(u8, &keys.items[pos], &k) == .lt) pos += 1;
            var acc: snapw.Account = .{ .nonce = 1000 + j, .balance = 5 };
            var st: ?*TStorage = null;
            if (j % 4 == 0) {
                const ks = try ar.alloc(Hash, 3);
                for (ks) |*x| rnd.bytes(x);
                sortHashes(ks);
                const vs = try ar.alloc([]const u8, 3);
                for (vs) |*v| v.* = try slotVal(ar, 3);
                st = try storageTrie(ar, ks, vs);
                acc.storage_root = st.?.root;
                const code = try std.fmt.allocPrint(ar, "new contract code {d}", .{j});
                acc.code_hash = keccak(code);
                try s.codes.put(ar, acc.code_hash, code);
            }
            try keys.insert(ar, pos, k);
            try accs.insert(ar, pos, acc);
            try sts.insert(ar, pos, st);
        }
        s.keys = keys.items;
        s.accounts = accs.items;
        s.storage = sts.items;
        s.leaves = try ar.alloc([]const u8, keys.items.len);
        try s.rebuild(ar);
        return s;
    }

    /// `mutate` plus wholesale storage changes: account 10's trie (`big` slots in `random`)
    /// replaced by `big` new slots, and a new account with a `fresh`-slot trie.
    fn bigChanges(a: *const TState, ar: Allocator, rnd: std.Random, big: usize, fresh: usize) !*TState {
        const s = try mutate(a, ar, rnd);
        const idx10 = s.find(&a.keys[10]).?;
        s.storage[idx10] = try randomTrie(ar, rnd, big);
        s.accounts[idx10].storage_root = s.storage[idx10].?.root;
        var k: Hash = undefined;
        rnd.bytes(&k);
        var pos: usize = 0;
        while (pos < s.keys.len and std.mem.order(u8, &s.keys[pos], &k) == .lt) pos += 1;
        const n = s.keys.len + 1;
        const keys = try ar.alloc(Hash, n);
        const accs = try ar.alloc(snapw.Account, n);
        const sts = try ar.alloc(?*TStorage, n);
        for (0..n) |j| {
            if (j == pos) continue;
            const from = if (j < pos) j else j - 1;
            keys[j] = s.keys[from];
            accs[j] = s.accounts[from];
            sts[j] = s.storage[from];
        }
        keys[pos] = k;
        sts[pos] = try randomTrie(ar, rnd, fresh);
        accs[pos] = .{ .nonce = 7, .balance = 77, .storage_root = sts[pos].?.root };
        s.keys = keys;
        s.accounts = accs;
        s.storage = sts;
        s.leaves = try ar.alloc([]const u8, n);
        try s.rebuild(ar);
        return s;
    }

    fn randomTrie(ar: Allocator, rnd: std.Random, m: usize) !*TStorage {
        const ks = try ar.alloc(Hash, m);
        for (ks) |*x| rnd.bytes(x);
        sortHashes(ks);
        const vs = try ar.alloc([]const u8, m);
        for (vs) |*v| v.* = try slotVal(ar, 1 + rnd.int(u32));
        return storageTrie(ar, ks, vs);
    }

    fn find(s: *const TState, k: *const Hash) ?usize {
        var lo: usize = 0;
        var hi: usize = s.keys.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            switch (std.mem.order(u8, &s.keys[mid], k)) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => return mid,
            }
        }
        return null;
    }
};

pub const TServer = struct {
    states: []const *const TState,
    /// States served: bit i = states[i].
    mask: std.atomic.Value(u32) = .init(1),
    account_reqs: std.atomic.Value(u32) = .init(0),
    trie_reqs: std.atomic.Value(u32) = .init(0),
    /// After this many AccountRange answers, switch to serving only `states[switch_to]`
    /// (default: the last one).
    switch_after: u32 = std.math.maxInt(u32),
    /// Answer GetByteCodes empty (a peer that lacks the codes).
    no_codes: std.atomic.Value(bool) = .init(false),
    switch_to: ?usize = null,

    pub fn handler(self: *TServer) testpeer.SnapHandler {
        return .{ .ctx = self, .f = handle };
    }

    fn stateFor(self: *TServer, root: *const Hash) ?*const TState {
        const m = self.mask.load(.acquire);
        for (self.states, 0..) |st, i| if (m & (@as(u32, 1) << @intCast(i)) != 0 and std.mem.eql(u8, &st.root, root)) return st;
        return null;
    }

    fn proofs(ar: Allocator, nodes: *const mpt.NodeMap, root: Hash, a: Hash, b: ?Hash) ![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        try rangeproof.prove(ar, nodes, root, &a, &out);
        if (b) |x| try rangeproof.prove(ar, nodes, root, &x, &out);
        return out.items;
    }

    fn handle(ctx: *anyopaque, ar: Allocator, code: u64, payload: []const u8) anyerror!?testpeer.SnapAnswer {
        const self: *TServer = @ptrCast(@alignCast(ctx));
        const q = try snapw.decodeRequest(ar, code, payload);
        switch (q.req) {
            .account_range => |r| {
                const n = self.account_reqs.fetchAdd(1, .monotonic) + 1;
                if (n == self.switch_after) self.mask.store(@as(u32, 1) << @intCast(self.switch_to orelse self.states.len - 1), .release);
                const st = self.stateFor(&r.root) orelse return .{ .code = snapw.Code.account_range, .payload = try snapw.encodeAccountRange(ar, q.id, &.{}, &.{}, &.{}) };
                var i: usize = 0;
                while (i < st.keys.len and std.mem.order(u8, &st.keys[i], &r.origin) == .lt) i += 1;
                const start = i;
                var size: u64 = 0;
                while (i < st.keys.len) {
                    size += 32 + st.leaves[i].len;
                    i += 1;
                    if (std.mem.order(u8, &st.keys[i - 1], &r.limit) != .lt or size > r.bytes) break;
                }
                const proof = try proofs(ar, &st.nodes, st.root, r.origin, if (i > start) st.keys[i - 1] else null);
                return .{ .code = snapw.Code.account_range, .payload = try snapw.encodeAccountRange(ar, q.id, st.keys[start..i], st.accounts[start..i], proof) };
            },
            .storage_ranges => |r| {
                const st = self.stateFor(&r.root) orelse return .{ .code = snapw.Code.storage_ranges, .payload = try snapw.encodeStorageRanges(ar, q.id, &.{}, &.{}) };
                var lists: std.ArrayList(snapw.SlotList) = .empty;
                var proof: []const []const u8 = &.{};
                var size: u64 = 0;
                const hard = r.bytes + r.bytes / 10;
                for (r.accounts, 0..) |*acct, ai| {
                    if (size >= r.bytes) break;
                    const idx = st.find(acct) orelse continue; // geth: no list for an account without storage
                    const sto = st.storage[idx] orelse continue;
                    const origin: Hash = if (ai == 0 and r.origin.len == 32) r.origin[0..32].* else zero;
                    const limit: Hash = if (ai == 0 and r.limit.len == 32) r.limit[0..32].* else ones;
                    var j: usize = 0;
                    while (j < sto.keys.len and std.mem.order(u8, &sto.keys[j], &origin) == .lt) j += 1;
                    const sj = j;
                    var abort = false;
                    while (j < sto.keys.len) {
                        if (size >= hard) {
                            abort = true;
                            break;
                        }
                        size += 32 + sto.vals[j].len;
                        j += 1;
                        if (std.mem.order(u8, &sto.keys[j - 1], &limit) != .lt) {
                            abort = true;
                            break;
                        }
                    }
                    if (j > sj) try lists.append(ar, .{ .hashes = sto.keys[sj..j], .values = sto.vals[sj..j] });
                    if (!std.mem.eql(u8, &origin, &zero) or (abort and j > sj)) {
                        proof = try proofs(ar, &sto.nodes, sto.root, origin, if (j > sj) sto.keys[j - 1] else null);
                        break;
                    }
                }
                return .{ .code = snapw.Code.storage_ranges, .payload = try snapw.encodeStorageRanges(ar, q.id, lists.items, proof) };
            },
            .byte_codes => |r| {
                var out: std.ArrayList([]const u8) = .empty;
                if (!self.no_codes.load(.acquire)) {
                    for (r.hashes) |h| {
                        for (self.states) |st| if (st.codes.get(h)) |c| {
                            try out.append(ar, c);
                            break;
                        };
                    }
                }
                return .{ .code = snapw.Code.byte_codes, .payload = try snapw.encodeBytesResponse(ar, q.id, out.items) };
            },
            .trie_nodes => |r| {
                _ = self.trie_reqs.fetchAdd(1, .monotonic);
                var out: std.ArrayList([]const u8) = .empty;
                const st = self.stateFor(&r.root) orelse return .{ .code = snapw.Code.trie_nodes, .payload = try snapw.encodeBytesResponse(ar, q.id, &.{}) };
                for (r.paths) |set| {
                    var pb: [64]u8 = undefined;
                    if (set.len == 1) {
                        if (nodeAt(&st.nodes, st.root, try snapw.decodeCompactPath(&pb, set[0]))) |n| try out.append(ar, n);
                    } else {
                        if (set[0].len != 32) return error.BadRequest;
                        const idx = st.find(set[0][0..32]) orelse continue;
                        const sto = st.storage[idx] orelse continue;
                        for (set[1..]) |p| if (nodeAt(&sto.nodes, sto.root, try snapw.decodeCompactPath(&pb, p))) |n| try out.append(ar, n);
                    }
                }
                return .{ .code = snapw.Code.trie_nodes, .payload = try snapw.encodeBytesResponse(ar, q.id, out.items) };
            },
        }
    }

    /// The hashed node at nibble path `path` (null if the path ends inside a node or is absent).
    fn nodeAt(nodes: *const mpt.NodeMap, root: Hash, path: []const u8) ?[]const u8 {
        var raw = nodes.get(root) orelse return null;
        var d: usize = 0;
        while (d < path.len) {
            const n = decodeHealNode(raw) catch return null;
            const c: HChild = switch (n) {
                .branch => |b| blk: {
                    d += 1;
                    break :blk b[path[d - 1]];
                },
                .ext => |e| blk: {
                    if (d + e.path.len > path.len or !std.mem.eql(u8, e.path, path[d..][0..e.path.len])) return null;
                    d += e.path.len;
                    break :blk e.child;
                },
                .leaf => return null,
            };
            raw = switch (c) {
                .hash => |h| nodes.get(h) orelse return null,
                else => return null,
            };
        }
        return raw;
    }
};

const PivotSeq = struct {
    pivots: []const Pivot,
    server: *TServer,
    fn f(ctx: *anyopaque, n: u32) ?Pivot {
        _ = n;
        const self: *PivotSeq = @ptrCast(@alignCast(ctx));
        // The newest state the server still serves.
        const m = self.server.mask.load(.acquire);
        var i: usize = self.pivots.len;
        while (i > 0) {
            i -= 1;
            if (m & (@as(u32, 1) << @intCast(i)) != 0) return self.pivots[i];
        }
        return null;
    }
};

fn runSync(gpa: Allocator, states: []const *const TState, switch_after: u32, opts: Options, expect_heal: bool) !Stats {
    return runSyncPipelined(gpa, states, switch_after, opts, expect_heal, 1, false, false);
}

/// `prebuild`: build the records offline after the download (`buildAndMark`, as
/// `zest-snap-sync --build-only 2` does) — `finish` must then reuse them (no second build).
/// `heal_switch`: the download switches from states[0] to states[len − 2]; once it is done
/// the last state becomes the pivot (healing has the whole last diff to do).
fn runSyncPipelined(gpa: Allocator, states: []const *const TState, switch_after: u32, opts: Options, expect_heal: bool, pipeline: u32, prebuild: bool, heal_switch: bool) !Stats {
    const io = testing.io;
    var chain = try testpeer.Chain.init(gpa, 20);
    defer chain.deinit();
    var srv: TServer = .{ .states = states, .switch_after = switch_after, .switch_to = if (heal_switch) states.len - 2 else null };
    var servers: [3]*testpeer.Server = undefined;
    for (&servers, 0..) |*sv, i| sv.* = try testpeer.Server.start(gpa, io, &chain, .{ .snap = srv.handler(), .eth68 = i == 2 }, @intCast(0x71 + i));
    defer for (servers) |sv| sv.stop();
    var cfg: peers.Config = .{ .net = chain.network(), .sk = @splat(0x6a), .allow_private = true, .dial_interval_ms = 0, .dial_timeout_ms = 2000, .request_timeout_ms = 2000, .snap = true, .require_snap = true };
    cfg.redial_min_ms = 300;
    cfg.pipeline = pipeline;
    const m = try peers.Manager.init(gpa, io, cfg);
    defer m.deinit();
    defer m.stop();
    for (servers) |sv| _ = m.addCandidate(sv.node(), 1);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [256]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
    var db = try statedb.Db.open(gpa, path, .{ .record_min = 8, .threads = 1 });
    defer db.close();

    var pivots: [4]Pivot = undefined;
    for (states, 0..) |st, i| pivots[i] = .{ .number = 100 + i * 50, .hash = @splat(@intCast(0xa0 + i)), .root = st.root };
    var seq: PivotSeq = .{ .pivots = pivots[0..states.len], .server = &srv };
    var o = opts;
    o.pivot_fn = .{ .ctx = &seq, .f = PivotSeq.f };
    var s = Syncer.init(gpa, io, m, &db, o);
    defer s.deinit();
    s.t0 = s.nowMs();
    s.initTasks();
    const deadline = s.nowMs() + 60_000;
    try s.download(deadline);
    if (prebuild) {
        try testing.expect(s.downloadComplete());
        var bs: snapshot.BuildStats = .{};
        const r = try buildAndMark(&db, gpa, &bs);
        try testing.expectEqual(r, (try builtRoot(&db)).?);
        try testing.expect(bs.accounts > 0);
        // A committed heal round (`persistHealRound`) that left the state wrong — one account's
        // balance off — must be durable (head + snap/built = its root) and healed back by the
        // next `finish`.
        const k = states[0].keys[0];
        var acc = (try db.getAccount(&k)).?;
        acc.balance +%= 1;
        const bogus = try db.apply(&.{.{ .key = k, .account = acc }});
        if (s.pivot == null) s.pivot = .{ .number = 1, .hash = @splat(1), .root = r };
        try s.persistHealRound(bogus);
        try testing.expectEqual(bogus, (try builtRoot(&db)).?);
        try testing.expectEqual(bogus, (try db.getHead()).?.state_root);
        try testing.expectEqual(@as(u32, 1), s.st.heal_commits);
    }
    if (heal_switch) {
        srv.mask.store(@as(u32, 1) << @intCast(states.len - 1), .release);
        s.setPivot(pivots[states.len - 1]);
    }
    const p = try s.finish(deadline);
    if (prebuild) try testing.expectEqual(@as(i64, 0), s.st.build_ms);
    try testing.expect((try builtRoot(&db)) == null); // cleared with the progress keys
    const want = states[states.len - 1];
    try testing.expectEqual(want.root, p.root);
    // The store: head = pivot, root exact (from scratch too), records consistent, every account.
    const h = (try db.getHead()).?;
    try testing.expectEqual(p.number, h.number);
    try testing.expectEqual(want.root, h.state_root);
    try testing.expectEqual(want.root, try db.referenceRoot(gpa));
    _ = try db.checkRecords(gpa);
    for (want.keys, want.accounts) |*k, a| {
        const got = (try db.getAccount(k)).?;
        try testing.expectEqual(a.balance, got.balance);
        try testing.expectEqual(a.storage_root, got.storage_root);
        if (!std.mem.eql(u8, &a.code_hash, &snapw.empty_code_hash)) try testing.expect((try db.getCode(&a.code_hash)) != null);
    }
    // No progress keys left behind.
    {
        const t = try db.tx();
        const c = try t.cursor(db.meta);
        defer c.close();
        if (try c.get(.set_range, "snap/", null)) |kv| try testing.expect(!std.mem.startsWith(u8, kv.key, "snap/"));
    }
    if (expect_heal) try testing.expect(s.st.heal_rounds >= 1 and s.st.trie_nodes > 0) else try testing.expectEqual(@as(u32, 0), s.st.heal_rounds);
    return s.st;
}

test "snap sync: a known state from three loopback snap peers, root exact, no healing" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var prng = std.Random.DefaultPrng.init(31);
    const a = try TState.random(arena.allocator(), prng.random(), 1500, 3000);
    const st = try runSync(gpa, &.{a}, std.math.maxInt(u32), .{ .account_bytes = 6000, .storage_bytes = 4000, .code_batch = 16, .storage_batch = 16 }, false);
    try testing.expect(st.account_reqs > 16);
    try testing.expect(st.large_tries >= 1);
    try testing.expectEqual(@as(u64, 0), st.bad);
}

test "snap sync: pipelined requests (3 per peer): root exact, then a pivot move + healing" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(33);
    const a = try TState.random(ar, prng.random(), 1500, 3000);
    const o: Options = .{ .account_bytes = 6000, .storage_bytes = 4000, .code_batch = 16, .storage_batch = 16, .stale_peers = 1 };
    const st1 = try runSyncPipelined(gpa, &.{a}, std.math.maxInt(u32), o, false, 3, false, false);
    try testing.expect(st1.max_pipelined >= 2 and st1.max_pipelined <= 3);
    try testing.expectEqual(@as(u64, 0), st1.bad);
    const b = try TState.mutate(a, ar, prng.random());
    const st2 = try runSyncPipelined(gpa, &.{ a, b }, 20, o, true, 3, false, false);
    // Records built offline after the download (snap/built), then healing in small committed
    // rounds (`heal_round_items`): many rounds, each durable, root exact at the end.
    var o4 = o;
    o4.heal_round_items = 40;
    o4.max_heal_rounds = 500;
    const st4 = try runSyncPipelined(gpa, &.{ a, b }, 20, o4, true, 2, true, false);
    try testing.expect(st4.heal_rounds >= 3 and st4.heal_commits >= 3);
    try testing.expect(st2.pivots >= 2 and st2.max_pipelined >= 2);
    // Depth 1 never has two out at one peer.
    const st3 = try runSync(gpa, &.{a}, std.math.maxInt(u32), o, false);
    try testing.expectEqual(@as(u32, 1), st3.max_pipelined);
}

test "snap sync: the pivot moves mid-download, healing converges on the new root" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(32);
    const a = try TState.random(ar, prng.random(), 1500, 3000);
    const b = try TState.mutate(a, ar, prng.random());
    const st = try runSync(gpa, &.{ a, b }, 20, .{ .account_bytes = 6000, .storage_bytes = 4000, .code_batch = 16, .storage_batch = 16, .stale_peers = 1 }, true);
    try testing.expect(st.pivots >= 2);
    try testing.expect(st.heal_accounts > 0);
}

test "snap sync: bytecodes found while healing survive a stopped run and are all fetched before the base commit" {
    // Mainnet 11-09: a VERIFIED store lacked a bytecode (the node panicked on EXTCODESIZE):
    // codes of healed accounts were only queued in memory — lost when a run stopped after a
    // committed round, or when the last round ended early with them queued. Here: the pivot
    // moves (new contracts arrive by healing, in committed 40-item rounds) while the peers
    // answer GetByteCodes empty; the first run must not finish (codes outstanding) — it stops
    // at its deadline — and a second run on the store must end with every code present.
    const gpa = testing.allocator;
    const io = testing.io;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(34);
    const a = try TState.random(ar, prng.random(), 1500, 3000);
    const b = try TState.mutate(a, ar, prng.random());
    const states = [_]*const TState{ a, b };

    var chain = try testpeer.Chain.init(gpa, 20);
    defer chain.deinit();
    var srv: TServer = .{ .states = &states, .switch_after = 20 };
    var servers: [2]*testpeer.Server = undefined;
    for (&servers, 0..) |*sv, i| sv.* = try testpeer.Server.start(gpa, io, &chain, .{ .snap = srv.handler() }, @intCast(0x91 + i));
    defer for (servers) |sv| sv.stop();
    var cfg: peers.Config = .{ .net = chain.network(), .sk = @splat(0x6b), .allow_private = true, .dial_interval_ms = 0, .dial_timeout_ms = 2000, .request_timeout_ms = 2000, .snap = true, .require_snap = true };
    cfg.redial_min_ms = 300;
    const m = try peers.Manager.init(gpa, io, cfg);
    defer m.deinit();
    defer m.stop();
    for (servers) |sv| _ = m.addCandidate(sv.node(), 1);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [256]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
    var db = try statedb.Db.open(gpa, path, .{ .record_min = 8, .threads = 1 });
    defer db.close();
    var pivots: [2]Pivot = undefined;
    for (&states, 0..) |st, i| pivots[i] = .{ .number = 100 + i * 50, .hash = @splat(@intCast(0xb0 + i)), .root = st.root };
    var seq: PivotSeq = .{ .pivots = &pivots, .server = &srv };
    const o: Options = .{ .account_bytes = 6000, .storage_bytes = 4000, .code_batch = 16, .storage_batch = 16, .stale_peers = 1, .heal_round_items = 40, .max_heal_rounds = 500, .pivot_fn = .{ .ctx = &seq, .f = PivotSeq.f } };

    // Run 1: download (codes served), then heal with the codes withheld.
    {
        var s = Syncer.init(gpa, io, m, &db, o);
        defer s.deinit();
        s.t0 = s.nowMs();
        s.initTasks();
        try s.download(s.nowMs() + 60_000);
        srv.no_codes.store(true, .release);
        try testing.expectError(error.Timeout, s.finish(s.nowMs() + 4_000));
        try testing.expect(s.st.heal_commits >= 1);
        db.abort(); // the round in progress is not durable
    }
    // Run 2 (a restart): resumes from the store; the codes are served again.
    srv.no_codes.store(false, .release);
    var s = Syncer.init(gpa, io, m, &db, o);
    defer s.deinit();
    s.t0 = s.nowMs();
    try testing.expect(try s.loadProgress());
    const deadline = s.nowMs() + 60_000;
    try s.download(deadline);
    const p = try s.finish(deadline);
    try testing.expectEqual(b.root, p.root);
    try testing.expectEqual(b.root, (try db.getHead()).?.state_root);
    var n_code: usize = 0;
    for (b.accounts) |acc| {
        if (std.mem.eql(u8, &acc.code_hash, &snapw.empty_code_hash)) continue;
        n_code += 1;
        try testing.expect((try db.getCode(&acc.code_hash)) != null);
    }
    try testing.expect(n_code > 0);
    // The store-wide check agrees: nothing missing.
    var miss: std.ArrayList(Hash) = .empty;
    defer miss.deinit(gpa);
    const cc = try missingCodes(&db, gpa, &miss, 0);
    try testing.expectEqual(@as(u64, 0), cc.missing);
    try testing.expect(cc.with_code >= n_code);

    // Repair (`zest-snap-sync --check-codes 1 --repair 1`): two bodies deleted from the finished
    // store are found by `missingCodes`, fetched by `drainCodes`, committed.
    {
        const t = try db.writeTxn();
        var k: usize = 0;
        for (b.accounts) |acc| {
            if (k == 2) break;
            if (std.mem.eql(u8, &acc.code_hash, &snapw.empty_code_hash)) continue;
            if (try t.del(db.code, &acc.code_hash, null)) k += 1;
        }
        try testing.expectEqual(@as(usize, 2), k);
        try db.commitWrites();
    }
    miss.clearRetainingCapacity();
    try testing.expectEqual(@as(u64, 2), (try missingCodes(&db, gpa, &miss, 0)).missing);
    var r = Syncer.init(gpa, io, m, &db, o);
    defer r.deinit();
    r.t0 = r.nowMs();
    try r.codes.appendSlice(gpa, miss.items);
    try r.drainCodes(r.nowMs() + 30_000);
    try r.w.commit();
    miss.clearRetainingCapacity();
    try testing.expectEqual(@as(u64, 0), (try missingCodes(&db, gpa, &miss, 0)).missing);
    try testing.expectEqual(@as(u64, 2), r.st.codes);
}

test "snap: missingCodes finds the accounts' code hashes without a body" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [256]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
    var db = try statedb.Db.open(gpa, path, .{ .record_min = 8, .threads = 1 });
    defer db.close();
    const have = "present code";
    const h_have = keccak(have);
    const h_gone = keccak("absent code");
    var changes: [4]statedb.AccountChange = undefined;
    for (&changes, 0..) |*ch, i| {
        var k: Hash = @splat(0);
        k[0] = @intCast(i + 1);
        ch.* = .{ .key = k, .account = .{ .nonce = 1, .balance = 1, .code_hash = switch (i) {
            0 => snapw.empty_code_hash,
            1, 2 => h_gone, // two accounts, one missing hash
            else => h_have,
        } } };
    }
    changes[3].code = have;
    _ = try db.apply(&changes);
    try db.commit();
    var miss: std.ArrayList(Hash) = .empty;
    defer miss.deinit(gpa);
    const cc = try missingCodes(&db, gpa, &miss, 0);
    try testing.expectEqual(@as(u64, 4), cc.accounts);
    try testing.expectEqual(@as(u64, 3), cc.with_code);
    try testing.expectEqual(@as(u64, 2), cc.distinct);
    try testing.expectEqual(@as(u64, 1), cc.missing);
    try testing.expectEqualSlices(u8, &h_gone, &miss.items[0]);
}

test "snap sync: wholesale storage changes are healed with ranges, older-root storage tasks re-targeted, rounds bounded" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var prng = std.Random.DefaultPrng.init(34);
    const a = try TState.random(ar, prng.random(), 1500, 3000);
    // Mid-download a → b (storage edits: older-root storage tasks fail and are re-targeted);
    // after the download the pivot is c: account 10's 3,000-slot trie replaced by 4,000 new
    // slots, a new account with a 5,000-slot trie, and `mutate`'s edits.
    const b = try TState.mutate(a, ar, prng.random());
    const c = try TState.bigChanges(b, ar, prng.random(), 4000, 5000);
    var o: Options = .{ .account_bytes = 6000, .storage_bytes = 16000, .code_batch = 16, .storage_batch = 16, .stale_peers = 1, .trie_batch = 64 };
    // Small rounds: a round ends after 300 healed items or 2,500 range slots, so the big tries
    // span several rounds (their range tasks continue from the last committed round).
    o.heal_round_items = 300;
    o.heal_round_range_slots = 2500;
    o.max_heal_rounds = 400;
    const st = try runSyncPipelined(gpa, &.{ a, b, c }, 20, o, true, 2, false, true);
    std.debug.print("ranged heal test: trie reqs {d} nodes {d} storage reqs {d} heal rounds {d} commits {d} ranged {d}/{d} resumed {d} range slots {d} mismatch {d} refreshes {d} retargeted {d} stale {d} max round items {d} max round range slots {d}\n", .{ st.trie_reqs, st.trie_nodes, st.storage_reqs, st.heal_rounds, st.heal_commits, st.heal_ranged, st.heal_ranged_done, st.heal_ranged_resumed, st.heal_range_slots, st.heal_range_mismatch, st.refreshes, st.retargeted, st.stale_storage, st.max_round_items, st.max_round_range_slots });
    // Request budget (11-09: 86 trie requests / 3,633 nodes with ranges; forced node by node —
    // `heal_ranges = false` — 772 / 32,398 and 30 rounds): the 9,000 new slots alone are
    // > 9,000 trie nodes node by node.
    try testing.expect(st.trie_nodes < 8000);
    try testing.expect(st.trie_reqs < 200);
    // Both big tries went as ranges (the new one at once, the replaced one after its walk
    // exceeded its node budget), across rounds, every finished one exact.
    try testing.expect(st.heal_ranged >= 2);
    try testing.expect(st.heal_ranged_done >= 2);
    try testing.expect(st.heal_ranged_resumed >= 1);
    try testing.expect(st.heal_range_slots >= 9000);
    try testing.expectEqual(@as(u64, 0), st.heal_range_mismatch);
    // Download: no older-root storage task dropped, all re-targeted.
    try testing.expect(st.refreshes > 0 and st.retargeted > 0);
    // Memory: one round holds ≤ the cap + the answers in flight (3 peers × 2 pipelined).
    try testing.expect(st.max_round_items <= 300 + 64 * 16);
    try testing.expect(st.max_round_range_slots <= 2500 + 6 * 16000 / 32);
    try testing.expectEqual(@as(u64, 0), st.bad);
}

test {
    _ = @import("snapserve_test.zig");
}
