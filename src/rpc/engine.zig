//! Engine API methods over the in-memory chain (`chain.tree` + one `State`).
//!
//! A `Node` starts from a genesis block whose post-state the caller supplies
//! (an EEST fixture's pre-state, for now: mainnet needs state sync). Every
//! method runs under one mutex, so calls are processed strictly in arrival
//! order (common.md: forkchoiceUpdated calls MUST be processed in order).
//!
//! Methods and their edge cases:
//!  * `engine_newPayloadV2` (Shanghai) / `engine_newPayloadV3` (Cancun) /
//!    `engine_newPayloadV4` (Prague / Osaka; Osaka has no V5): params → -32602, the payload's timestamp not in an
//!    implemented fork, or in a fork of the other version → -38005, then the
//!    `chain.payload` path. blockHash / transaction decoding / blob versioned
//!    hashes failing → INVALID with `latestValidHash: null`; header or
//!    execution failing on a known parent → INVALID with `latestValidHash` =
//!    the parent (every block in the tree is valid); a parent that was itself
//!    INVALID → INVALID with that block's `latestValidHash`; an unknown parent →
//!    SYNCING (nothing is fetched or kept); an already imported block → VALID.
//!    A payload extending any known block (side chain) is fully validated, so
//!    ACCEPTED is never returned. Does not move the head.
//!  * `engine_forkchoiceUpdatedV2` (Shanghai attributes) / `V3` (Cancun and later; the
//!    other version's attribute structure → -38003): forkchoiceState malformed → -32602;
//!    payloadAttributes malformed → -38003, its timestamp not in an implemented
//!    fork → -38005 (both before anything changes). Unknown head → SYNCING
//!    (or INVALID if it is a known-invalid payload); known head → safe and
//!    finalized must each be zero or a known block on the head's chain (else
//!    -38002), then head/safe/finalized are updated together and the answer is
//!    VALID with `payloadId: null`. The tx pool follows (best effort, after the
//!    update): a head that moved → `Pool.onNewHead` on the head's state (stale
//!    nonces dropped, blob txs of blocks a reorg left re-injected from the
//!    limbo, v0 sidecars converted at Osaka); a new finalized block →
//!    `Pool.finalize(number)` (limbo sidecars of blocks ≤ it freed). With payloadAttributes, after the update:
//!    timestamp ≤ head's → -38003; otherwise a block is built on the head
//!    right away (`chain.builder`, txs from the pool; the state is returned to
//!    the head) and the answer carries its `payloadId` = the first 8 bytes of
//!    sha256(head ‖ timestamp ‖ prevRandao ‖ feeRecipient ‖ withdrawals ‖
//!    parentBeaconBlockRoot), so the same attributes on the same head give the
//!    same id (and reuse the job). A block that cannot be built (e.g. a system
//!    contract without code) → -32000 with `data.err` = the reason. The last
//!    `max_payloads` jobs are kept.
//!  * `engine_getPayloadV2` (Shanghai) / `V3` (Cancun) / `V4` (Prague) / `V5` (Osaka and BPO forks): unknown id
//!    → -38001; the job's fork does not match the version → -38005. If the
//!    pool changed since the job was built, the block is rebuilt on the same
//!    parent and replaces the old one when its value is not lower. Answer:
//!    `executionPayload` (V2 shape for V2, else V3), `blockValue` (Σ priority fees, wei);
//!    from V3: `blobsBundle` (the block's blob txs' sidecars in block order: V1 = one
//!    blob proof per blob for V3 / V4, V2 = 128 cell proofs per blob for V5;
//!    0x-hex `commitments` / `proofs` / `blobs`), `shouldOverrideBuilder:
//!    false`; from V4: `executionRequests`.
//!    Nothing is imported: the CL sends the payload back via newPayload.
//!  * `eth_sendRawTransaction`: decode, recover the sender and check it against
//!    the head state (`chain.pool`: chain id, nonce, intrinsic gas, fee cap vs
//!    the next base fee, balance, replacement +10 %, per-sender cap) → the tx
//!    hash, or -32000 with `data.err` = the reason. Blob txs only in the network
//!    form (`0x03 ‖ rlp([body, blobs, commitments, proofs])` = wrapper v0, or
//!    `[body, 1, blobs, commitments, cell_proofs]` = v1; KZG-verified) → the
//!    blob pool (`chain/blobpool.zig`: v1 before Osaka rejected, v0 under Osaka
//!    converted to cell proofs); a canonical type-3 tx → -32000. Txs leave the
//!    pool when a block including them is imported (newPayload VALID); blob
//!    txs then wait in the limbo (sidecars still served) until finality.
//!  * `engine_getBlobsV1`: params not one array of 32-byte hashes → -32602;
//!    > 128 hashes → -38004; Osaka active at the head → -38005 (osaka.md);
//!    else per hash `{blob, proof}` from a v0 sidecar (pool or limbo) or `null`.
//!  * `engine_getBlobsV2`: > 128 → -38004; `[{blob, proofs: [128 cell
//!    proofs]}]` in request order, or `null` if any hash is missing or only
//!    known with a v0 sidecar. `engine_getBlobsV3`: the same objects with
//!    `null` at each missing position.
//!  * `engine_exchangeCapabilities`, `engine_getClientVersionV1`.
//!  * Every other method (`eth_`, `net_`, `web3_`: `eth_chainId`,
//!    `eth_blockNumber`, `eth_getBlockByNumber`, `eth_call`, `eth_getLogs`, ...)
//!    is answered by `eth.zig`, the same code as the user RPC port.
//!
//! Disk mode (`Node.openDisk`, the `zest` node binary): the tree is the
//! persisted one (`Tree.open` on a `statedb.Db` + chain DB). A VALID payload
//! is committed with `Tree.commitBlock` (state + header + body + receipts in
//! one LMDB transaction); forkchoiceUpdated moves the working state to the
//! head (`Tree.checkout`: -38006 "too deep reorg" when the fork point is
//! older than the changeset history, before anything changes), then
//! `Tree.setForkChoice` (canonical index + pointers + pruning in one
//! transaction; a safe / finalized block that is canonical but already below
//! the tree's root — e.g. older than the node's own finalization during a
//! sync — is taken as the root: finalization never moves back). A side
//! payload whose fork point is out of reach → ACCEPTED (well-formed, not
//! executable here). Receipts and the tx index come from the chain DB
//! (`chaindata.ChainDb`), blocks below the tree's root from `chaindb.Reader`
//! (`blockNode` / `headerOf`). Every call leaves no LMDB write transaction
//! open (`leave`): the transaction is bound to the thread that began it, and
//! calls (and the sync executor, see `src/node`) run on different threads.
//!
//! SYNCING (the CL is ahead of us): a payload whose parent is unknown is kept
//! (`pending`, ≤ `max_pending`, oldest dropped) and `sync_hook.target` is told
//! its parent (number − 1, which peers already have); forkchoiceUpdated to an
//! unknown head tells the hook that hash (or, for a kept payload, its parent).
//! Kept payloads are imported as soon as their parent is known (`drainPending`:
//! after every VALID import, at every forkchoiceUpdated, and by the sync
//! driver after it executed blocks) — a later newPayload / forkchoiceUpdated
//! for them then answers VALID.
//!
//! Receipts: every VALID payload's receipts (the consensus encodings
//! `blk.execute` leaves in `State.last_receipts`, copied into the block's
//! arena) are handed to `chain` (`chaindata.ChainData`, in memory today)
//! together with the block; the user RPC reads receipts and the tx-hash
//! index from there.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("../chain/block.zig");
const pl = @import("../chain/payload.zig");
const spec_mod = @import("../chain/spec.zig");
const tree_mod = @import("../chain/tree.zig");
const pool_mod = @import("../chain/pool.zig");
const builder = @import("../chain/builder.zig");
const Fork = @import("../evm/interpreter.zig").Fork;
const State = @import("../evm/state.zig").State;
const rpc = @import("jsonrpc.zig");
const eth = @import("eth.zig");
const debug = @import("debug.zig");
const chaindata = @import("chaindata.zig");
const subs_mod = @import("subs.zig");
const chaindb = @import("../db/chaindb.zig");
const statedb = @import("../db/statedb.zig");
const prefetch = @import("../chain/prefetch.zig");
const Hash = P.Hash;
const Outcome = rpc.Outcome;

const zero_hash: Hash = @splat(0);

pub const ClientVersion = struct {
    /// Two-letter client code (not registered in execution-apis: "ZS").
    code: []const u8 = "ZS",
    name: []const u8 = "zest",
    version: []const u8 = "0.5.0",
    /// First 4 bytes of the commit.
    commit: [4]u8 = .{ 0, 0, 0, 0 },
};

/// The methods `engine_exchangeCapabilities` reports.
pub const capabilities = [_][]const u8{
    "engine_newPayloadV2",
    "engine_newPayloadV3",
    "engine_newPayloadV4",
    "engine_forkchoiceUpdatedV2",
    "engine_forkchoiceUpdatedV3",
    "engine_getPayloadV2",
    "engine_getPayloadV3",
    "engine_getPayloadV4",
    "engine_getPayloadV5",
    "engine_getBlobsV1",
    "engine_getBlobsV2",
    "engine_getBlobsV3",
    "engine_getClientVersionV1",
};

pub const max_blob_request = 128;
/// Payloads with an unknown parent kept for later import (SYNCING).
pub const max_pending = 64;
/// Disk mode: blocks below the tree's root decoded for the user RPC, kept per call.
const max_cold = 64;

/// The node's sync driver (`src/node`): called with `Node.mutex` held.
pub const SyncHook = struct {
    ctx: *anyopaque,
    /// The CL's chain reaches a block we do not have: `hash` (number if known).
    target: *const fn (ctx: *anyopaque, hash: Hash, number: ?u64) void,
};

/// A payload whose parent was unknown when it arrived.
pub const Pending = struct {
    arena: *std.heap.ArenaAllocator,
    np: pl.NewPayload,
    hash: Hash,
    parent: Hash,
    number: u64,
    /// Parent known, but executing it needs this bytecode, missing from the store: retried
    /// once the code is there (`drainPending`).
    code: ?Hash = null,
};

/// Per-method request count and time (for `/metrics`).
pub const MethodStat = struct {
    count: std.atomic.Value(u64) = .init(0),
    errors: std.atomic.Value(u64) = .init(0),
    ns: std.atomic.Value(u64) = .init(0),
};
const engine_method_names = @typeInfo(Node.Method).@"enum".field_names;
const eth_method_names = @typeInfo(eth.Method).@"enum".field_names;
const debug_method_names = @typeInfo(debug.Method).@"enum".field_names;
/// Names of `Node.rpc_stats` entries: engine methods, eth methods, debug methods, then "other".
pub const stat_names = engine_method_names ++ eth_method_names ++ debug_method_names ++ [_][]const u8{"other"};

pub fn statIndex(method: []const u8) usize {
    if (std.meta.stringToEnum(Node.Method, method)) |m| return @intFromEnum(m);
    if (std.meta.stringToEnum(eth.Method, method)) |m| return engine_method_names.len + @intFromEnum(m);
    if (std.meta.stringToEnum(debug.Method, method)) |m| return engine_method_names.len + eth_method_names.len + @intFromEnum(m);
    return stat_names.len - 1;
}

const DiskArena = struct { arena: *std.heap.ArenaAllocator, hash: Hash };

/// Diagnostics: where an engine_newPayload / engine_forkchoiceUpdated call spent its time
/// (ns; `flt_*` = major page faults of the process). Filled while the call runs, logged
/// by `call` (one line per call, "engine phases") and summed into `Node.prof_sums`.
pub const Prof = struct {
    kind: enum { none, new_payload, fcu } = .none,
    number: u64 = 0,
    txs: u64 = 0,
    gas: u64 = 0,
    /// Waiting for the node lock.
    wait: u64 = 0,
    /// newPayload: JSON → payload params.
    decode: u64 = 0,
    /// Moving the working state to the parent / the head.
    checkout: u64 = 0,
    /// `pl.toBlock`: tx decoding + sender recovery + block hash.
    block: u64 = 0,
    /// Executing the transactions (system calls, withdrawals, receipts) — reads included.
    exec: u64 = 0,
    /// Point reads of the store during it (cache misses): count, time.
    reads: u64 = 0,
    reads_ns: u64 = 0,
    /// State root (`statedb.Db.apply`: flat writes + walks + record writes).
    root: u64 = 0,
    /// Commit (chain data + changeset + LMDB commit) / fcU: fork-choice persistence.
    commit: u64 = 0,
    /// Waiting for the previous commit's overlapped sync (inside `root` / `commit`).
    sync_wait: u64 = 0,
    /// Kept payloads imported afterwards / before.
    drain: u64 = 0,
    /// fcU: the tx pool following the head (sender nonces re-read, blob pool).
    pool: u64 = 0,
    /// Prefetch workers: transactions executed speculatively, record paths touched.
    pf_txs: u64 = 0,
    pf_records: u64 = 0,
    /// Joining the prefetch workers after the root.
    join: u64 = 0,
    flt_exec: u64 = 0,
    flt_root: u64 = 0,
    flt_total: u64 = 0,
    total: u64 = 0,
};
/// Build jobs kept for getPayload (oldest dropped first).
pub const max_payloads = 16;

/// One payload build process (forkchoiceUpdated with attributes).
pub const Job = struct {
    id: [8]u8,
    arena: std.heap.ArenaAllocator,
    parent: Hash,
    attrs: builder.Attributes,
    fork: Fork,
    built: builder.Built,
    pool_version: u64,
    rebuilds: usize = 0,
};

/// Engine API payload id: the first 8 bytes of sha256 over the parent and the attributes.
pub fn payloadId(parent: Hash, a: *const builder.Attributes) [8]u8 {
    var hs = std.crypto.hash.sha2.Sha256.init(.{});
    hs.update(&parent);
    var b8: [8]u8 = undefined;
    std.mem.writeInt(u64, &b8, a.timestamp, .big);
    hs.update(&b8);
    hs.update(&a.prev_randao);
    hs.update(&a.fee_recipient);
    std.mem.writeInt(u64, &b8, a.withdrawals.len, .big);
    hs.update(&b8);
    for (a.withdrawals) |w| {
        for ([_]u64{ w.index, w.validator_index, w.amount_gwei }) |x| {
            std.mem.writeInt(u64, &b8, x, .big);
            hs.update(&b8);
        }
        hs.update(&w.address);
    }
    hs.update(&a.parent_beacon_block_root);
    return hs.finalResult()[0..8].*;
}

pub const Node = struct {
    gpa: Allocator,
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    spec: spec_mod.ChainSpec,
    st: *State,
    tree: tree_mod.Tree,
    safe: Hash = zero_hash,
    finalized: Hash = zero_hash,
    /// Payloads found INVALID after their blockHash was verified → their latestValidHash.
    invalid: std.AutoHashMapUnmanaged(Hash, Hash) = .empty,
    /// One arena per imported block (the tree keeps slices into it).
    block_arenas: std.ArrayList(*std.heap.ArenaAllocator) = .empty,
    client: ClientVersion = .{},
    pool: pool_mod.Pool,
    /// Gas limit target and extra data of built blocks.
    build_opts: builder.Options = .{},
    /// Build jobs, oldest first.
    jobs: std.ArrayList(*Job) = .empty,
    /// Receipts + tx lookup of executed blocks (`chain` points at `chain_mem`).
    chain_mem: chaindata.Mem,
    chain: chaindata.ChainData = undefined,
    /// User RPC (`eth.zig`) options and caches.
    user_opts: eth.Options = .{},
    eth_cache: eth.Cache = .{},
    /// Subscriptions + polling filters (`subs.zig`): fed by `leave`.
    subs: subs_mod.Hub = undefined,
    /// Diagnostics.
    stats: struct { new_payload: usize = 0, fcu: usize = 0, valid: usize = 0, invalid: usize = 0, syncing: usize = 0, accepted: usize = 0, built: usize = 0, rebuilt: usize = 0, txs_added: usize = 0, pending_imported: usize = 0, too_deep: usize = 0, old_head: usize = 0, fc_deferred: usize = 0, codes_missing: usize = 0, codes_fetched: usize = 0 } = .{},
    /// Disk mode (`openDisk`).
    disk: bool = false,
    chain_db: chaindata.ChainDb = undefined,
    /// Disk mode: imported blocks' arenas, freed once the block left the tree (pruned).
    disk_arenas: std.ArrayList(DiskArena) = .empty,
    /// Disk mode: blocks below the tree's root decoded for the user RPC (`blockNode`).
    cold: std.AutoHashMapUnmanaged(Hash, *tree_mod.Node) = .empty,
    cold_hdr: std.AutoHashMapUnmanaged(Hash, *blk.Header) = .empty,
    cold_arena: std.heap.ArenaAllocator = undefined,
    /// SYNCING: payloads with an unknown parent, oldest first.
    pending: std.ArrayList(Pending) = .empty,
    /// Disk mode: bytecodes blocks needed but the store lacks (`wantCode`), fetched by the
    /// sync driver (`takeMissingCodes` / `codesArrived`).
    missing_codes: std.AutoArrayHashMapUnmanaged(Hash, void) = .empty,
    sync_hook: ?SyncHook = null,
    /// Set when a read hit expired history (`chaindb` `HistoryExpired`): the user RPC answers 4444.
    expired_hit: bool = false,
    draining: bool = false,
    /// Called by `leave` with the lock still held (e.g. publish the head to the p2p side).
    on_leave: ?struct { ctx: *anyopaque, f: *const fn (ctx: *anyopaque, n: *Node) void } = null,
    /// Called (lock held) after `eth_sendRawTransaction` pooled a tx: the p2p tx gossip
    /// propagates it (`node.zig` `NodeTxPool.onLocalTx`).
    on_local_tx: ?struct { ctx: *anyopaque, f: *const fn (ctx: *anyopaque, n: *Node, hash: Hash) void } = null,
    /// Set by the node binary: established devp2p sessions; sync progress
    /// (`sync_highest` 0 = no target) for `eth_syncing`.
    peer_count: std.atomic.Value(u32) = .init(0),
    sync_start: std.atomic.Value(u64) = .init(0),
    sync_highest: std.atomic.Value(u64) = .init(0),
    /// The head's number as of the last `leave` (maxInt = not published yet): `eth_syncing`
    /// answers from it without the node lock (`lockFree`).
    head_number: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    /// Requests per method (both ports).
    rpc_stats: [stat_names.len]MethodStat = @splat(.{}),
    /// Phase timing of the Engine API call in progress (lock held), and the sums over
    /// all newPayload ([0]) / forkchoiceUpdated ([1]) calls.
    prof: Prof = .{},
    prof_sums: [2]Prof = .{ .{}, .{} },
    prof_calls: [2]u64 = .{ 0, 0 },
    /// Log one "engine phases" line per newPayload / forkchoiceUpdated.
    prof_log: bool = true,
    /// Disk mode: prefetch worker threads per executed payload (0: off; `chain/prefetch.zig`).
    prefetch_threads: usize = 0,
    /// A forkchoiceUpdated left its fork choice unpersisted (`Tree.setForkChoiceLazy`):
    /// `flushForkChoice` writes it.
    fc_flush: std.atomic.Value(bool) = .init(false),

    /// `st` holds the post-state of `genesis` (it is switched to tracking
    /// mode here) and must outlive the node; `spec` is copied. Heap-allocated:
    /// the tree points at `st` and the handler at the node.
    pub fn create(gpa: Allocator, io: std.Io, spec: spec_mod.ChainSpec, st: *State, genesis: blk.Header) !*Node {
        const n = try gpa.create(Node);
        errdefer gpa.destroy(n);
        if (!st.tracking) try st.enableTracking();
        n.* = .{ .gpa = gpa, .io = io, .spec = spec, .st = st, .tree = undefined, .pool = .init(gpa, .{}), .chain_mem = .init(gpa), .subs = .init(gpa) };
        n.chain = n.chain_mem.chainData();
        n.tree = try tree_mod.Tree.init(gpa, &n.spec, st, genesis, 32);
        return n;
    }

    /// Disk mode: `st` is attached to a store that holds a chain (a base
    /// committed with `Tree.commitBase`, e.g. genesis, and whatever was
    /// imported since): the tree is rebuilt from it (`Tree.open`: the same
    /// head, safe and finalized blocks as before the restart or crash).
    pub fn openDisk(gpa: Allocator, io: std.Io, spec: spec_mod.ChainSpec, st: *State, chain_opts: chaindb.Options) !*Node {
        const db = st.backend orelse return error.NeedsDiskStore;
        const n = try gpa.create(Node);
        errdefer gpa.destroy(n);
        if (!st.tracking) try st.enableTracking();
        n.* = .{ .gpa = gpa, .io = io, .spec = spec, .st = st, .tree = undefined, .pool = .init(gpa, .{}), .chain_mem = .init(gpa), .disk = true, .chain_db = .{ .db = db }, .cold_arena = .init(gpa), .subs = .init(gpa) };
        n.chain = n.chain_db.chainData();
        n.tree = try tree_mod.Tree.open(gpa, &n.spec, st, .{ .chain = chain_opts });
        n.safe = n.tree.safe;
        n.finalized = n.tree.finalized;
        n.closeTxn();
        return n;
    }

    /// Take the node lock (every method call, the user RPC, the sync executor).
    pub fn enter(n: *Node) void {
        n.mutex.lockUncancelable(n.io);
    }

    /// Release the lock: no LMDB write transaction may stay open (it is bound
    /// to this thread); `on_leave` runs first.
    pub fn leave(n: *Node) void {
        // `on_leave` may read the store (e.g. headers below the root): before closing.
        n.subs.onLeave(n);
        if (n.on_leave) |h| h.f(h.ctx, n);
        if (n.tree.header(n.tree.head)) |h| n.head_number.store(h.number, .monotonic);
        n.closeTxn();
        if (n.cold.count() + n.cold_hdr.count() > max_cold) {
            n.cold.clearRetainingCapacity();
            n.cold_hdr.clearRetainingCapacity();
            _ = n.cold_arena.reset(.retain_capacity);
        }
        n.mutex.unlock(n.io);
    }

    /// forkchoiceUpdated: a set finalized block may not be newer than a set safe block.
    fn fcOrderOk(n: *Node, safe: Hash, fin: Hash) bool {
        if (std.mem.eql(u8, &safe, &zero_hash) or std.mem.eql(u8, &fin, &zero_hash)) return true;
        if (std.mem.eql(u8, &safe, &fin)) return true;
        if (n.tree.get(safe) != null and n.tree.get(fin) != null) return n.isAncestor(fin, safe);
        // At least one below the tree's root (canonical there, or rejected later): by number.
        const sh = n.headerOf(safe) orelse return true; // unknown: the per-hash checks decide
        const fh = n.headerOf(fin) orelse return true;
        return fh.number <= sh.number;
    }

    /// Persist a fork choice a forkchoiceUpdated deferred (`fc_flush`), once the overlapped
    /// sync it would have waited for is done (`force`: wait for it, e.g. at shutdown).
    /// Takes the lock; called by the node's main loop.
    pub fn flushForkChoice(n: *Node, force: bool) void {
        if (!n.fc_flush.load(.acquire)) return;
        n.enter();
        defer n.leave();
        if (n.st.backend) |db| if (!force and db.syncInFlight()) return;
        n.fc_flush.store(false, .release);
        n.tree.flushForkChoice() catch |e| std.log.err("persisting the fork choice: {t}", .{e});
        n.freePrunedArenas();
    }

    /// Disk mode: end the open write transaction (a clean one is aborted; one
    /// holding writes can only be a rejected block's leftovers: rolled back).
    pub fn closeTxn(n: *Node) void {
        const db = n.st.backend orelse return;
        if (db.txn == null) return;
        if (db.dirty) n.st.rollbackBlock() catch db.abort() else db.abort();
    }

    pub fn destroy(n: *Node) void {
        for (n.pending.items) |p| {
            p.arena.deinit();
            n.gpa.destroy(p.arena);
        }
        n.pending.deinit(n.gpa);
        n.missing_codes.deinit(n.gpa);
        for (n.disk_arenas.items) |d| {
            d.arena.deinit();
            n.gpa.destroy(d.arena);
        }
        n.disk_arenas.deinit(n.gpa);
        n.cold.deinit(n.gpa);
        n.cold_hdr.deinit(n.gpa);
        if (n.disk) n.cold_arena.deinit();
        n.tree.deinit();
        n.invalid.deinit(n.gpa);
        for (n.block_arenas.items) |a| {
            a.deinit();
            n.gpa.destroy(a);
        }
        n.block_arenas.deinit(n.gpa);
        for (n.jobs.items) |j| n.freeJob(j);
        n.jobs.deinit(n.gpa);
        n.pool.deinit();
        n.chain_mem.deinit();
        n.eth_cache.deinit(n.gpa);
        n.subs.deinit();
        n.gpa.destroy(n);
    }

    pub fn handler(n: *Node) rpc.Handler {
        return .{ .ctx = n, .call = call };
    }

    /// Lock held: put the working state where the tx pool validates against — the head, or
    /// (disk mode) a block on top of it the CL has not made the head yet (a VALID payload
    /// awaiting its fcU). Moving back to the head there would unwind that block from its
    /// changeset, and the fcU would re-execute it (live mainnet 11-09: every gossiped tx
    /// between a newPayload and its fcU did that — ~250 ms of each fcU, plus the unwind
    /// holding the lock).
    pub fn poolState(n: *Node) !void {
        if (n.disk and n.isAncestor(n.tree.head, n.tree.at)) return;
        try n.tree.checkout(n.tree.head);
    }

    /// Move the working state to the head (e.g. to inspect it after a replay).
    pub fn checkoutHead(n: *Node) !void {
        n.enter();
        defer n.leave();
        try n.tree.checkout(n.tree.head);
    }

    /// Count a finished call (`t0` = `nowNs` when it started).
    pub fn recordCall(n: *Node, method: []const u8, t0: i96, failed: bool) void {
        const s = &n.rpc_stats[statIndex(method)];
        _ = s.count.fetchAdd(1, .monotonic);
        if (failed) _ = s.errors.fetchAdd(1, .monotonic);
        _ = s.ns.fetchAdd(@intCast(@max(0, std.Io.Clock.awake.now(n.io).nanoseconds - t0)), .monotonic);
    }

    fn call(ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) Outcome {
        const n: *Node = @ptrCast(@alignCast(ctx));
        const t0 = std.Io.Clock.awake.now(n.io).nanoseconds;
        // Without the node lock: the CL's liveness probes. Lighthouse's upcheck (`eth_syncing`)
        // and `engine_exchangeCapabilities` / `engine_getClientVersionV1` time out after 1 s;
        // queued behind a newPayload holding the lock (mainnet: 0.5–2 s on two cores) they
        // did, and the CL marked the EL offline between blocks (live, 11-09).
        if (lockFree(n, ar, method, params)) |r| {
            const o: Outcome = r catch .fail(rpc.internal_error);
            n.recordCall(method, t0, o == .err);
            return o;
        }
        const m0 = blk.monoNs();
        const f0 = blk.majorFaults();
        n.enter();
        defer n.leave();
        n.prof = .{ .wait = blk.monoNs() - m0 };
        const o: Outcome = n.dispatch(ar, method, params) catch |e| switch (e) {
            error.OutOfMemory => .fail(rpc.internal_error),
            else => .{ .err = .{ .code = rpc.internal_error, .detail = @errorName(e) } },
        };
        n.recordCall(method, t0, o == .err);
        if (n.prof.kind != .none) n.finishProf(m0, f0);
        return o;
    }

    /// The call `prof` describes ended: total time, sums, the log line.
    fn finishProf(n: *Node, m0: u64, f0: u64) void {
        const p = &n.prof;
        p.total = blk.monoNs() - m0;
        p.flt_total = blk.majorFaults() - f0;
        const k: usize = if (p.kind == .new_payload) 0 else 1;
        n.prof_calls[k] += 1;
        const s = &n.prof_sums[k];
        inline for (@typeInfo(Prof).@"struct".field_names) |name| {
            if (@TypeOf(@field(p, name)) == u64) @field(s, name) += @field(p, name);
        }
        if (!n.prof_log) return;
        const ms = struct {
            fn f(x: u64) f64 {
                return @as(f64, @floatFromInt(x)) / 1e6;
            }
        }.f;
        if (p.kind == .new_payload) {
            std.log.info("engine phases newPayload number={d} txs={d} mgas={d:.1} total_ms={d:.1} wait={d:.1} decode={d:.1} checkout={d:.1} block={d:.1} exec={d:.1} reads={d} reads_ms={d:.1} root={d:.1} commit={d:.1} sync_wait={d:.1} drain={d:.1} join={d:.1} pf_txs={d} pf_records={d} flt_exec={d} flt_root={d} flt_total={d}", .{ p.number, p.txs, @as(f64, @floatFromInt(p.gas)) / 1e6, ms(p.total), ms(p.wait), ms(p.decode), ms(p.checkout), ms(p.block), ms(p.exec), p.reads, ms(p.reads_ns), ms(p.root), ms(p.commit), ms(p.sync_wait), ms(p.drain), ms(p.join), p.pf_txs, p.pf_records, p.flt_exec, p.flt_root, p.flt_total });
        } else {
            std.log.info("engine phases forkchoiceUpdated number={d} total_ms={d:.1} wait={d:.1} drain={d:.1} checkout={d:.1} persist={d:.1} sync_wait={d:.1} pool={d:.1} flt_total={d}", .{ p.number, ms(p.total), ms(p.wait), ms(p.drain), ms(p.checkout), ms(p.commit), ms(p.sync_wait), ms(p.pool), p.flt_total });
        }
    }

    /// The methods `call` answers without the node lock (null: take it). They read only
    /// constants and atomics: the capabilities, the client version, and `eth_syncing` from
    /// `head_number` (published by `leave`) + `sync_start` / `sync_highest`.
    fn lockFree(n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) ?Allocator.Error!Outcome {
        if (std.mem.eql(u8, method, "engine_exchangeCapabilities")) return exchangeCapabilities(ar, params);
        if (std.mem.eql(u8, method, "engine_getClientVersionV1")) return n.getClientVersion(ar, params);
        if (std.mem.eql(u8, method, "eth_syncing")) {
            const head = n.head_number.load(.monotonic);
            if (head == std.math.maxInt(u64)) return null;
            if (params.len != 0) return Outcome.fail(rpc.invalid_params);
            return eth.syncingAt(ar, head, n.sync_start.load(.monotonic), n.sync_highest.load(.monotonic));
        }
        return null;
    }

    pub const Method = enum {
        engine_newPayloadV2,
        engine_newPayloadV3,
        engine_newPayloadV4,
        engine_forkchoiceUpdatedV2,
        engine_forkchoiceUpdatedV3,
        engine_getPayloadV2,
        engine_getPayloadV3,
        engine_getPayloadV4,
        engine_getPayloadV5,
        engine_getBlobsV1,
        engine_getBlobsV2,
        engine_getBlobsV3,
        engine_exchangeCapabilities,
        engine_getClientVersionV1,
    };

    fn dispatch(n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) !Outcome {
        const m = std.meta.stringToEnum(Method, method) orelse {
            // Only the eth_ subset the Engine API spec puts on this port (execution-apis
            // engine/common.md): the rest (sendRawTransaction aside, which the spec lists) has
            // the user port's limits and namespaces; this port has a 128 MiB body and no JSON
            // value cap (review 2026-11-12 #12).
            const allowed = [_][]const u8{ "eth_blockNumber", "eth_call", "eth_chainId", "eth_getCode", "eth_getBlockByHash", "eth_getBlockByNumber", "eth_getLogs", "eth_sendRawTransaction", "eth_syncing" };
            for (allowed) |a| if (std.mem.eql(u8, a, method)) return try eth.dispatch(n, ar, method, params) orelse .fail(rpc.method_not_found);
            return .fail(rpc.method_not_found);
        };
        return switch (m) {
            .engine_newPayloadV2 => n.newPayload(ar, params, 2),
            .engine_newPayloadV3 => n.newPayload(ar, params, 3),
            .engine_newPayloadV4 => n.newPayload(ar, params, 4),
            .engine_forkchoiceUpdatedV2 => n.forkchoiceUpdated(ar, params, 2),
            .engine_forkchoiceUpdatedV3 => n.forkchoiceUpdated(ar, params, 3),
            .engine_getPayloadV2 => n.getPayload(ar, params, 2),
            .engine_getPayloadV3 => n.getPayload(ar, params, 3),
            .engine_getPayloadV4 => n.getPayload(ar, params, 4),
            .engine_getPayloadV5 => n.getPayload(ar, params, 5),
            .engine_getBlobsV1 => n.getBlobs(ar, params, 1),
            .engine_getBlobsV2 => n.getBlobs(ar, params, 2),
            .engine_getBlobsV3 => n.getBlobs(ar, params, 3),
            .engine_exchangeCapabilities => exchangeCapabilities(ar, params),
            .engine_getClientVersionV1 => n.getClientVersion(ar, params),
        };
    }

    // --- engine_newPayloadV2 / V3 / V4 ------------------------------------------

    fn newPayload(n: *Node, ar: Allocator, params: []const json.Value, version: u8) !Outcome {
        n.stats.new_payload += 1;
        n.prof.kind = .new_payload;
        const t_dec = blk.monoNs();
        defer if (n.prof.decode == 0) {
            n.prof.decode = blk.monoNs() - t_dec;
        };
        // The block's own arena: kept with the block if it is imported (or the payload kept).
        const bar = try n.gpa.create(std.heap.ArenaAllocator);
        bar.* = .init(n.gpa);
        var keep = false;
        defer if (!keep) {
            bar.deinit();
            n.gpa.destroy(bar);
        };
        const ba = bar.allocator();

        const np = pl.fromJson(ba, version, params) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .fail(rpc.invalid_params),
        };
        pl.checkParams(&np) catch return .fail(rpc.invalid_params);
        n.prof.decode = @max(1, blk.monoNs() - t_dec);
        n.prof.number = np.payload.block_number;
        n.prof.txs = np.payload.transactions.len;
        n.prof.gas = np.payload.gas_used;
        const cfg = n.spec.configAt(np.payload.timestamp) orelse return .fail(rpc.unsupported_fork);
        // V2 ⇔ Shanghai, V3 ⇔ Cancun, V4 ⇔ Prague / Osaka (and the BPO forks).
        const want: u8 = if (cfg.fork.atLeast(.prague)) 4 else if (cfg.fork.atLeast(.cancun)) 3 else 2;
        if (version != want) return .fail(rpc.unsupported_fork);

        const hash = np.payload.block_hash;
        const parent_hash = np.payload.parent_hash;
        // Known: in the tree, or (disk mode) a block of the chain DB below the tree's root — an
        // already imported, finalized payload sent again (hive "Re-Execute Payload") is VALID.
        const known = n.tree.get(hash) != null or (n.disk and n.headerOf(hash) != null);
        if (known or n.invalid.contains(hash) or n.tree.get(parent_hash) == null) {
            // Not executed here: still verify blockHash / transactions / blob hashes (even while syncing).
            _ = pl.toBlock(ar, &np, cfg.chain_id) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return n.status(ar, .invalid, null, e),
            };
            if (known) return n.status(ar, .valid, hash, null);
            if (n.invalid.get(hash)) |lvh| return n.status(ar, .invalid, lvh, error.KnownInvalidPayload);
            if (n.invalid.get(parent_hash)) |lvh| {
                try n.noteInvalid(hash, lvh);
                return n.status(ar, .invalid, lvh, error.InvalidAncestor);
            }
            // Unknown parent: keep the payload, ask the sync driver for its parent.
            if (n.disk and np.payload.block_number > 0) {
                if (n.pendingIndex(hash) == null) {
                    try n.keepPending(bar, np, null);
                    keep = true;
                }
                if (n.sync_hook) |hk| hk.target(hk.ctx, parent_hash, np.payload.block_number - 1);
            }
            return n.status(ar, .syncing, null, null);
        }
        // Kept because a bytecode it needs is missing (and still is): no point executing again.
        if (n.pendingIndex(hash)) |i| if (n.pending.items[i].code) |c| if (!n.haveCode(c)) return n.status(ar, .syncing, null, null);
        keep = true; // `importPayload` owns `bar` from here
        return n.importPayload(ar, bar, &np, &cfg);
    }

    /// Execute a payload whose parent is known and answer its PayloadStatus.
    /// Takes `bar` (kept with the block if VALID, freed otherwise).
    fn importPayload(n: *Node, ar: Allocator, bar: *std.heap.ArenaAllocator, np: *const pl.NewPayload, cfg: *const blk.Config) anyerror!Outcome {
        var keep = false;
        defer if (!keep) {
            bar.deinit();
            n.gpa.destroy(bar);
        };
        const ba = bar.allocator();
        const hash = np.payload.block_hash;
        const parent_hash = np.payload.parent_hash;
        const prof = !n.draining; // the call's own payload (not a kept one imported after it)
        const t_co = blk.monoNs();
        // Known parent: move the state there (side chain or not) and import.
        n.tree.checkout(parent_hash) catch |e| switch (e) {
            // A side chain forking below the changeset history: well-formed, not executable here.
            error.ReorgTooDeep => {
                _ = pl.toBlock(ar, np, cfg.chain_id) catch |e2| switch (e2) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return n.status(ar, .invalid, null, e2),
                };
                n.stats.too_deep += 1;
                return n.status(ar, .accepted, null, null);
            },
            else => return e,
        };
        const parent = n.tree.header(parent_hash).?.*;
        const anc = try n.tree.ancestry(ar, parent_hash);
        const db = n.st.backend;
        const t_np = blk.monoNs();
        const f_np = blk.majorFaults();
        const rd0: statedb.Db.Reads = if (db) |d| d.reads else .{};
        const sw0 = if (db) |d| d.timing.sync_wait else 0;
        blk.exec_end_ns = 0;
        var t_root_end: u64 = 0;
        var f_root_end: u64 = 0;
        var t_commit_end: u64 = 0;
        defer if (prof) {
            const t_end = blk.monoNs();
            const p = &n.prof;
            p.checkout = t_np - t_co;
            p.block = pl.to_block_ns;
            const ee = if (blk.exec_end_ns != 0) blk.exec_end_ns else t_end;
            p.exec = (ee - t_np) -| p.block;
            p.flt_exec = (if (blk.exec_end_ns != 0) blk.exec_end_majflt else blk.majorFaults()) - f_np;
            if (db) |d| {
                p.reads = (d.reads.accounts + d.reads.slots + d.reads.codes) - (rd0.accounts + rd0.slots + rd0.codes);
                p.reads_ns = d.reads.ns - rd0.ns;
                p.sync_wait = d.timing.sync_wait - sw0;
            }
            if (t_root_end != 0) {
                p.root = t_root_end - ee;
                p.flt_root = f_root_end - (f_np + p.flt_exec);
                p.commit = t_commit_end -| t_root_end;
            }
        };
        // Disk mode: prefetch workers execute the block speculatively beside the executor
        // (`chain/prefetch.zig`), started once it is decoded and its header checked.
        var armed: ?prefetch.Armed = if (db) |d| (if (n.disk and n.prefetch_threads > 0) prefetch.Armed{ .gpa = n.gpa, .db = d, .cfg = cfg, .hashes = anc.hashes, .hashes_base = anc.base, .threads = n.prefetch_threads } else null) else null;
        if (armed) |*a| a.arm();
        const r_or = pl.newPayloadIn(n.gpa, ba, ar, cfg, n.st, &parent, np, anc.hashes, anc.base);
        if (blk.exec_end_ns != 0) {
            t_root_end = blk.monoNs();
            f_root_end = blk.majorFaults();
        }
        if (armed) |*a| {
            const t_j = blk.monoNs();
            const s = a.disarm();
            if (prof) {
                n.prof.pf_txs = s.txs;
                n.prof.pf_records = s.records;
                n.prof.join = blk.monoNs() - t_j;
            }
            if (t_root_end != 0) t_root_end = blk.monoNs(); // `commit` starts after the join
        }
        const r = r_or catch |e| {
            // Disk mode: a bytecode the store lacks (a snap-synced store missing a body) is no
            // verdict on the block: keep the payload, have the sync driver fetch the code
            // (GetByteCodes), import it then (`drainPending`). SYNCING meanwhile — never
            // INVALID for a canonical block.
            const h = if (e == error.StateStore) n.st.missingCode() else null;
            if (h == null) return e;
            try n.wantCode(h.?);
            try n.keepPending(bar, np.*, h.?);
            keep = true;
            return n.status(ar, .syncing, null, null);
        };
        switch (r.status) {
            .valid => {
                const b = try ba.create(blk.Block);
                b.* = r.block.?;
                if (n.disk) {
                    // State + header + body + receipts in one transaction.
                    try n.disk_arenas.ensureUnusedCapacity(n.gpa, 1);
                    try n.tree.commitBlock(b, r.rlp_len, n.st.last_receipts, .{});
                    n.disk_arenas.appendAssumeCapacity(.{ .arena = bar, .hash = hash });
                    keep = true;
                    t_commit_end = blk.monoNs();
                } else {
                    // The receipts live in `ar` (execution scratch): keep a copy with the block.
                    const rs = try ba.alloc([]const u8, n.st.last_receipts.len);
                    for (rs, n.st.last_receipts) |*d, s| d.* = try ba.dupe(u8, s);
                    try n.st.finalizeBlock();
                    try n.block_arenas.append(n.gpa, bar);
                    keep = true;
                    try n.tree.add(b, r.rlp_len);
                    try n.chain.putBlock(b, rs);
                }
                n.pool.removeIncluded(b);
                const t_dr = blk.monoNs();
                try n.drainPending(ar);
                if (prof) n.prof.drain = blk.monoNs() - t_dr;
                return n.status(ar, .valid, hash, null);
            },
            .invalid => {
                if (!r.on_parent) return n.status(ar, .invalid, null, r.err);
                try n.noteInvalid(hash, parent_hash);
                return n.status(ar, .invalid, parent_hash, r.err);
            },
            .syncing => return n.status(ar, .syncing, null, null),
            .invalid_params => return .fail(rpc.invalid_params),
            .unsupported_fork => return .fail(rpc.unsupported_fork),
        }
    }

    pub const ImportResult = union(enum) {
        /// Executed and committed; the new head.
        imported: u64,
        /// Already in the tree (nothing done).
        known,
        /// Rejected (decode, unknown parent, no implemented fork, header or execution).
        rejected: anyerror,
    };

    /// `zest import`: one RLP-encoded block (consensus form, as in `chain.rlp`)
    /// decoded, validated against its parent, executed and committed as the
    /// new head (canonical index + fork-choice head in the same transaction) —
    /// the `zest-blocktest --db` path. Lock held; the caller `leave`s after.
    pub fn importBlockRlp(n: *Node, raw: []const u8) !ImportResult {
        const bar = try n.gpa.create(std.heap.ArenaAllocator);
        bar.* = .init(n.gpa);
        var keep = false;
        defer if (!keep) {
            bar.deinit();
            n.gpa.destroy(bar);
        };
        const ba = bar.allocator();
        var scratch = std.heap.ArenaAllocator.init(n.gpa);
        defer scratch.deinit();
        const ar = scratch.allocator();
        const block = try ba.create(blk.Block);
        block.* = blk.decodeBlock(ba, try ba.dupe(u8, raw), n.spec.chain_id) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .rejected = e },
        };
        if (n.tree.get(block.header.hash) != null) return .known;
        const parent = (n.tree.header(block.header.parent_hash) orelse return .{ .rejected = error.UnknownParent }).*;
        const cfg = n.spec.configAt(block.header.timestamp) orelse return .{ .rejected = error.UnsupportedFork };
        blk.validateHeader(&cfg, &block.header, &parent) catch |e| return .{ .rejected = e };
        try n.tree.checkout(parent.hash);
        const anc = try n.tree.ancestry(ar, parent.hash);
        blk.execute(n.gpa, ar, &cfg, n.st, block, anc.hashes, anc.base, raw.len) catch |e| {
            if (e == error.StateStore or e == error.OutOfMemory) return e;
            try n.st.rollbackBlock();
            try n.noteInvalid(block.header.hash, parent.hash);
            return .{ .rejected = e };
        };
        if (n.disk) {
            try n.disk_arenas.ensureUnusedCapacity(n.gpa, 1);
            try n.tree.commitBlock(block, raw.len, n.st.last_receipts, .{ .make_head = true });
            n.disk_arenas.appendAssumeCapacity(.{ .arena = bar, .hash = block.header.hash });
        } else {
            const rs = try ba.alloc([]const u8, n.st.last_receipts.len);
            for (rs, n.st.last_receipts) |*d, s| d.* = try ba.dupe(u8, s);
            try n.st.finalizeBlock();
            try n.block_arenas.append(n.gpa, bar);
            try n.tree.add(block, raw.len);
            try n.chain.putBlock(block, rs);
            keep = true;
            try n.tree.setHead(block.header.hash);
        }
        keep = true;
        return .{ .imported = block.header.number };
    }

    fn pendingIndex(n: *const Node, hash: Hash) ?usize {
        for (n.pending.items, 0..) |p, i| if (std.mem.eql(u8, &p.hash, &hash)) return i;
        return null;
    }

    /// Import every kept payload whose parent is now known (repeatedly: a kept
    /// chain is imported in order). Lock held.
    pub fn drainPending(n: *Node, ar: Allocator) anyerror!void {
        if (n.draining) return; // an import inside the loop below
        n.draining = true;
        defer n.draining = false;
        var progress = true;
        while (progress) {
            progress = false;
            var i: usize = 0;
            while (i < n.pending.items.len) {
                const p = n.pending.items[i];
                if (n.tree.get(p.hash) != null or n.invalid.contains(p.hash)) {
                    _ = n.pending.orderedRemove(i);
                    p.arena.deinit();
                    n.gpa.destroy(p.arena);
                    continue;
                }
                if (n.tree.get(p.parent) == null or (p.code != null and !n.haveCode(p.code.?))) {
                    i += 1;
                    continue;
                }
                _ = n.pending.orderedRemove(i);
                const cfg = n.spec.configAt(p.np.payload.timestamp) orelse {
                    p.arena.deinit();
                    n.gpa.destroy(p.arena);
                    continue;
                };
                _ = try n.importPayload(ar, p.arena, &p.np, &cfg);
                n.stats.pending_imported += 1;
                progress = true;
            }
        }
    }

    /// Keep a payload (taking `arena`, which holds `np`) for later: its parent is unknown
    /// (`code` null) or executing it needs the bytecode `code`, missing from the store. A kept
    /// payload with the same hash is replaced; beyond `max_pending` the oldest is dropped.
    fn keepPending(n: *Node, arena: *std.heap.ArenaAllocator, np: pl.NewPayload, code: ?Hash) !void {
        const hash = np.payload.block_hash;
        try n.pending.ensureUnusedCapacity(n.gpa, 1);
        if (n.pendingIndex(hash)) |i| {
            const old = n.pending.orderedRemove(i);
            if (old.arena != arena) {
                old.arena.deinit();
                n.gpa.destroy(old.arena);
            }
        } else if (n.pending.items.len >= max_pending) {
            const old = n.pending.orderedRemove(0);
            old.arena.deinit();
            n.gpa.destroy(old.arena);
        }
        n.pending.appendAssumeCapacity(.{ .arena = arena, .np = np, .hash = hash, .parent = np.payload.parent_hash, .number = np.payload.block_number, .code = code });
    }

    /// Disk mode: is the bytecode `h` in the store?
    pub fn haveCode(n: *Node, h: Hash) bool {
        const db = n.st.backend orelse return true;
        return (db.getCode(&h) catch return false) != null;
    }

    /// Lock held: a block needs the bytecode `h`, which the store lacks — queue it for the
    /// sync driver (GetByteCodes from snap peers: `takeMissingCodes` / `codesArrived`).
    pub fn wantCode(n: *Node, h: Hash) !void {
        const g = try n.missing_codes.getOrPut(n.gpa, h);
        if (!g.found_existing) {
            n.stats.codes_missing += 1;
            std.log.warn("bytecode 0x{x} missing from the store: fetching it from peers", .{&h});
        }
    }

    /// Lock held: up to `out.len` wanted bytecode hashes (they stay wanted until they arrive).
    pub fn takeMissingCodes(n: *Node, out: []Hash) []Hash {
        var k: usize = 0;
        for (n.missing_codes.keys()) |h| {
            if (k == out.len) break;
            if (n.haveCode(h)) continue; // arrived another way (e.g. a block deployed it)
            out[k] = h;
            k += 1;
        }
        return out[0..k];
    }

    /// Lock held: bytecodes fetched for wanted hashes (each checked: keccak = a wanted
    /// hash; others ignored) — stored in one committed transaction, then the kept payloads
    /// that waited for them are imported. Returns how many were stored.
    pub fn codesArrived(n: *Node, codes: []const []const u8) !usize {
        const db = n.st.backend orelse return 0;
        var stored: usize = 0;
        var hs: [256]Hash = undefined;
        var good: [256][]const u8 = undefined;
        for (codes) |c| {
            if (stored == hs.len) break;
            const h = P.keccak(c);
            if (!n.missing_codes.contains(h)) continue;
            hs[stored] = h;
            good[stored] = c;
            stored += 1;
        }
        if (stored == 0) return 0;
        try db.putMissingCodes(hs[0..stored], good[0..stored]);
        for (hs[0..stored]) |h| _ = n.missing_codes.swapRemove(h);
        n.stats.codes_fetched += stored;
        n.drainPendingLocked();
        return stored;
    }

    /// Lock held: import kept payloads (the sync driver, after it executed blocks).
    pub fn drainPendingLocked(n: *Node) void {
        if (n.pending.items.len == 0) return;
        var arena = std.heap.ArenaAllocator.init(n.gpa);
        defer arena.deinit();
        n.drainPending(arena.allocator()) catch |e| std.log.err("importing kept payloads: {t}", .{e});
    }

    const PStatus = enum { valid, invalid, syncing, accepted };

    fn writeStatus(w: *std.Io.Writer, s: PStatus, lvh: ?Hash, err: ?anyerror) std.Io.Writer.Error!void {
        try w.print("{{\"status\":\"{s}\",\"latestValidHash\":", .{switch (s) {
            .valid => "VALID",
            .invalid => "INVALID",
            .syncing => "SYNCING",
            .accepted => "ACCEPTED",
        }});
        if (lvh) |h| try w.print("\"0x{x}\"", .{&h}) else try w.writeAll("null");
        if (err) |e| try w.print(",\"validationError\":\"{s}\"}}", .{@errorName(e)}) else try w.writeAll(",\"validationError\":null}");
    }

    fn status(n: *Node, ar: Allocator, s: PStatus, lvh: ?Hash, err: ?anyerror) !Outcome {
        switch (s) {
            .valid => n.stats.valid += 1,
            .invalid => n.stats.invalid += 1,
            .syncing => n.stats.syncing += 1,
            .accepted => n.stats.accepted += 1,
        }
        var out: std.Io.Writer.Allocating = .init(ar);
        writeStatus(&out.writer, s, lvh, err) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    // --- engine_forkchoiceUpdatedV3 ------------------------------------------

    fn fcuResult(ar: Allocator, s: PStatus, lvh: ?Hash) !Outcome {
        return fcuResultId(ar, s, lvh, null);
    }

    fn fcuResultId(ar: Allocator, s: PStatus, lvh: ?Hash, id: ?[8]u8) !Outcome {
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        (struct {
            fn f(w_: *std.Io.Writer, s_: PStatus, l: ?Hash, id_: ?[8]u8) std.Io.Writer.Error!void {
                try w_.writeAll("{\"payloadStatus\":");
                try writeStatus(w_, s_, l, null);
                if (id_) |x| try w_.print(",\"payloadId\":\"0x{x}\"}}", .{&x}) else try w_.writeAll(",\"payloadId\":null}");
            }
        }).f(w, s, lvh, id) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    /// Is `anc` the block `desc` or one of its ancestors (both known)?
    fn isAncestor(n: *const Node, anc: Hash, desc: Hash) bool {
        const a = n.tree.get(anc) orelse return false;
        var cur = desc;
        while (true) {
            if (std.mem.eql(u8, &cur, &anc)) return true;
            const node = n.tree.get(cur) orelse return false;
            if (node.block == null or node.header.number <= a.header.number) return false;
            cur = node.header.parent_hash;
        }
    }

    const max_invalid = 1024;

    /// Remember an invalid block. Full: forget them all (a forgotten one is simply executed
    /// and rejected again; its children get SYNCING until then).
    fn noteInvalid(n: *Node, hash: Hash, latest_valid: Hash) !void {
        if (n.invalid.count() >= max_invalid) n.invalid.clearRetainingCapacity();
        try n.invalid.put(n.gpa, hash, latest_valid);
    }

    /// Disk mode: `h` is a canonical block at or below the tree's root (chain DB).
    fn canonicalBelowRoot(n: *Node, h: Hash) !bool {
        // Own arena: the header is only looked at here (in `cold_arena`, with nothing added to
        // `cold`, every call's copy stayed until enough cold blocks were cached).
        var tmp = std.heap.ArenaAllocator.init(n.gpa);
        defer tmp.deinit();
        const db = n.st.backend orelse return false;
        const r = chaindb.Reader.of(db) catch return error.StateStore;
        const hdr = (r.header(tmp.allocator(), &h) catch return error.StateStore) orelse return false;
        if (hdr.number > n.tree.header(n.tree.base).?.number) return false;
        const c = (r.canonicalHash(hdr.number) catch return error.StateStore) orelse return false;
        return std.mem.eql(u8, &c, &h);
    }

    /// Disk mode: free the arenas of blocks the tree dropped (pruned below
    /// finalized, or side blocks that can no longer be canonical).
    pub fn freePrunedArenas(n: *Node) void {
        var keep: usize = 0;
        for (n.disk_arenas.items) |d| {
            if (n.tree.get(d.hash) == null) {
                d.arena.deinit();
                n.gpa.destroy(d.arena);
            } else {
                n.disk_arenas.items[keep] = d;
                keep += 1;
            }
        }
        n.disk_arenas.shrinkRetainingCapacity(keep);
    }

    /// Disk mode: a block by hash — the tree's node, or (below the tree's
    /// root) decoded from the chain DB into a per-call cache. Lock held.
    pub fn blockNode(n: *Node, hash: Hash) ?*const tree_mod.Node {
        if (n.tree.get(hash)) |x| return x;
        if (!n.disk) return null;
        if (n.cold.get(hash)) |x| return x;
        const db = n.st.backend.?;
        const ca = n.cold_arena.allocator();
        const r = chaindb.Reader.of(db) catch return null;
        const sb = (r.block(ca, &hash, n.spec.chain_id) catch |e| {
            if (e == error.HistoryExpired) n.expired_hit = true;
            return null;
        }) orelse {
            // The base has no body: its header alone.
            const h = (r.header(ca, &hash) catch return null) orelse return null;
            const node = ca.create(tree_mod.Node) catch return null;
            node.* = .{ .header = h, .block = .{ .header = h, .txs = &.{}, .withdrawals = &.{}, .withdrawals_raw = &.{} }, .raw_len = 0 };
            n.cold.put(n.gpa, hash, node) catch return null;
            return node;
        };
        const node = ca.create(tree_mod.Node) catch return null;
        node.* = .{ .header = sb.block.header, .block = sb.block, .raw_len = @intCast(sb.raw_len) };
        n.cold.put(n.gpa, hash, node) catch return null;
        return node;
    }

    /// Like `blockNode`, the header only (below the root: not the body).
    pub fn headerOf(n: *Node, hash: Hash) ?*const blk.Header {
        if (n.tree.header(hash)) |x| return x;
        if (!n.disk) return null;
        if (n.cold.get(hash)) |x| return &x.header;
        if (n.cold_hdr.get(hash)) |x| return x;
        const ca = n.cold_arena.allocator();
        const r = chaindb.Reader.of(n.st.backend.?) catch return null;
        const h = ca.create(blk.Header) catch return null;
        h.* = (r.header(ca, &hash) catch return null) orelse return null;
        n.cold_hdr.put(n.gpa, hash, h) catch return null;
        return h;
    }

    /// `earliest`: the chain DB's base (disk mode), else the tree's root.
    pub fn earliestHash(n: *Node) Hash {
        if (n.st.backend) |db| {
            const r = chaindb.Reader.of(db) catch return n.tree.base;
            if (r.base() catch null) |b| return b.hash;
        }
        return n.tree.base;
    }

    /// Disk mode: the canonical hash of a number below the tree's root.
    pub fn canonicalBelow(n: *Node, number: u64) ?Hash {
        const db = n.st.backend orelse return null;
        const r = chaindb.Reader.of(db) catch return null;
        return r.canonicalHash(number) catch null;
    }

    /// V2: Shanghai attributes (no `parentBeaconBlockRoot`); V3: Cancun and later.
    fn forkchoiceUpdated(n: *Node, ar: Allocator, params: []const json.Value, version: u8) !Outcome {
        n.stats.fcu += 1;
        if (params.len < 1 or params.len > 2) return .fail(rpc.invalid_params);
        const fcs = switch (params[0]) {
            .object => |o| o,
            else => return .fail(rpc.invalid_params),
        };
        const fieldHash = struct {
            fn f(o: json.ObjectMap, name: []const u8) ?Hash {
                return pl.fixedData(32, o.get(name) orelse return null) catch null;
            }
        }.f;
        const head = fieldHash(fcs, "headBlockHash") orelse return .fail(rpc.invalid_params);
        const safe = fieldHash(fcs, "safeBlockHash") orelse return .fail(rpc.invalid_params);
        const fin = fieldHash(fcs, "finalizedBlockHash") orelse return .fail(rpc.invalid_params);

        // payloadAttributes: structure (-38003) and fork (-38005) before anything changes.
        var attrs: ?builder.Attributes = null;
        if (params.len == 2 and params[1] != .null) {
            // The attributes structure of the other version (V3 without parentBeaconBlockRoot,
            // V2 with one) is invalid payload attributes, -38003, before the fork check (what
            // hive's engine-cancun suite expects, like geth).
            // (`"parentBeaconBlockRoot": null` counts as absent: hive's CL mocker sends V2 that way.)
            if (version < 3 and params[1] == .object) if (params[1].object.get("parentBeaconBlockRoot")) |br| if (br != .null)
                return .fail(rpc.invalid_payload_attributes);
            const a = parseAttributes(ar, params[1], version >= 3) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .fail(rpc.invalid_payload_attributes),
            };
            const cfg = n.spec.configAt(a.timestamp) orelse return .fail(rpc.unsupported_fork);
            // V2 ⇔ Shanghai, V3 ⇔ Cancun and later.
            if (cfg.fork.atLeast(.cancun) != (version >= 3)) return .fail(rpc.unsupported_fork);
            attrs = a;
        }

        n.prof.kind = .fcu;
        const sw0 = if (n.st.backend) |d| d.timing.sync_wait else 0;
        defer if (n.st.backend) |d| {
            n.prof.sync_wait = d.timing.sync_wait - sw0;
        };
        const t_dr = blk.monoNs();
        if (n.disk) try n.drainPending(ar); // a kept payload may be the head
        n.prof.drain = blk.monoNs() - t_dr;
        if (n.tree.header(head)) |h| n.prof.number = h.number;
        const old_head = n.tree.head;
        const old_fin = n.finalized;
        // Disk mode, no attributes: a head that is a canonical ancestor of ours (in the tree, or
        // canonical below its root) — a CL resyncing from a checkpoint behind us (a fresh
        // checkpoint sync, a CL restart) — is VALID and changes nothing, like geth ("Ignoring
        // beacon update to old head"). Moving there would unwind the state block by block and
        // re-execute every block forward again as the CL catches up, holding the node lock for
        // minutes (live: 122 blocks on mainnet → every Engine API call timed out). A real reorg
        // to an ancestor arrives as a payload on it, then fcU to that payload: the normal path.
        if (n.disk and attrs == null and !std.mem.eql(u8, &head, &old_head)) {
            const ancestor = if (n.tree.get(head) != null) n.isAncestor(head, old_head) else try n.canonicalBelowRoot(head);
            if (ancestor) {
                n.stats.old_head += 1;
                return fcuResult(ar, .valid, head);
            }
        }
        const head_node = n.tree.get(head) orelse {
            if (n.invalid.get(head)) |lvh| return fcuResult(ar, .invalid, lvh);
            if (n.sync_hook) |hk| {
                if (n.pendingIndex(head)) |i| {
                    const p = n.pending.items[i];
                    hk.target(hk.ctx, p.parent, p.number - 1);
                } else hk.target(hk.ctx, head, null);
            }
            return fcuResult(ar, .syncing, null);
        };
        // Finalized must not be newer than safe (both on the head's chain; checked below). Both
        // modes check it before anything is applied (review 2026-11-12 #8: memory mode never
        // checked it; disk mode clamped both to the root first and so lost the order).
        if (!n.fcOrderOk(safe, fin)) return .fail(rpc.invalid_forkchoice_state);
        if (n.disk) {
            // Safe / finalized: on the head's chain in the tree, or canonical below its root
            // (then the root: finalization does not move back).
            var fc = [2]Hash{ safe, fin };
            for (&fc) |*h| {
                if (std.mem.eql(u8, h, &zero_hash) or n.isAncestor(h.*, head)) continue;
                if (!try n.canonicalBelowRoot(h.*)) return .fail(rpc.invalid_forkchoice_state);
                h.* = n.tree.base;
            }
            // Move the state first: a reorg out of reach changes nothing.
            const t_co = blk.monoNs();
            n.tree.checkout(head) catch |e| switch (e) {
                error.ReorgTooDeep => {
                    n.stats.too_deep += 1;
                    return .fail(rpc.too_deep_reorg);
                },
                else => return e,
            };
            const t_fc = blk.monoNs();
            n.prof.checkout = t_fc - t_co;
            // Persisted now, or (the payload's commit still syncing) later by the main loop
            // (`flushForkChoice`): the CL's answer does not wait for the disk.
            const deferred = n.tree.setForkChoiceLazy(head, fc[0], fc[1]) catch |e| switch (e) {
                error.InvalidForkChoice => return .fail(rpc.invalid_forkchoice_state),
                else => return e,
            };
            if (deferred) {
                n.stats.fc_deferred += 1;
                n.fc_flush.store(true, .release);
            }
            n.safe = safe;
            n.finalized = fin;
            n.freePrunedArenas();
            const t_pool = blk.monoNs();
            n.prof.commit = t_pool - t_fc;
            n.poolForkchoice(old_head, old_fin, fc[1]);
            n.prof.pool = blk.monoNs() - t_pool;
        } else {
            for ([_]Hash{ safe, fin }) |h| {
                if (std.mem.eql(u8, &h, &zero_hash)) continue;
                if (!n.isAncestor(h, head)) return .fail(rpc.invalid_forkchoice_state);
            }
            // Apply atomically (nothing below can fail: memory mode, the head is in the tree).
            n.tree.setHead(head) catch |e| std.debug.panic("zest invariant violated: memory-mode setHead failed: {t}", .{e});
            n.safe = safe;
            n.finalized = fin;
            n.poolForkchoice(old_head, old_fin, fin);
        }

        if (attrs) |*a| {
            if (a.timestamp <= head_node.header.timestamp) return .fail(rpc.invalid_payload_attributes);
            const id = payloadId(head, a);
            if (n.findJob(id) == null) n.startJob(id, head, a) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StateStore => return error.StateStore,
                else => return .{ .err = .{ .code = rpc.server_error, .detail = @errorName(e) } },
            };
            return fcuResultId(ar, .valid, head, id);
        }
        return fcuResult(ar, .valid, head);
    }

    /// The pool follows a forkchoice change (after it was applied): a moved head
    /// → `Pool.onNewHead` on the head's state (in memory the state is moved there
    /// first: setHead does not move it); a new finalized block → `Pool.finalize`
    /// (`fin_eff` = the finalized hash as stored; disk mode may map it to the root).
    /// Best effort: the forkchoice answer does not depend on it.
    fn poolForkchoice(n: *Node, old_head: Hash, old_fin: Hash, fin_eff: Hash) void {
        const head = n.tree.head;
        if (!std.mem.eql(u8, &old_head, &head)) {
            n.tree.checkout(head) catch |e| {
                std.log.err("tx pool: moving the state to the new head: {t}", .{e});
                return;
            };
            const h = n.tree.header(head).?;
            if (n.spec.configAt(h.timestamp)) |cfg| n.pool.onNewHead(n.st, &cfg, h) catch |e| std.log.err("tx pool: new head: {t}", .{e});
        }
        if (!std.mem.eql(u8, &fin_eff, &zero_hash) and !std.mem.eql(u8, &old_fin, &n.finalized)) {
            const f = n.headerOf(fin_eff) orelse return;
            n.tree.checkout(head) catch return;
            n.pool.finalize(n.st, f.number) catch |e| std.log.err("tx pool: finalize: {t}", .{e});
        }
    }

    /// PayloadAttributesV2 / V3: timestamp, prevRandao, suggestedFeeRecipient,
    /// withdrawals (+ parentBeaconBlockRoot for V3; zero for V2). Withdrawals in `ar`.
    fn parseAttributes(ar: Allocator, v: json.Value, v3: bool) (pl.ParamsError || Allocator.Error)!builder.Attributes {
        const o = switch (v) {
            .object => |o| o,
            else => return error.InvalidData,
        };
        var a: builder.Attributes = .{
            .timestamp = try pl.quantity(u64, o.get("timestamp") orelse return error.MissingField),
            .prev_randao = try pl.fixedData(32, o.get("prevRandao") orelse return error.MissingField),
            .fee_recipient = try pl.fixedData(20, o.get("suggestedFeeRecipient") orelse return error.MissingField),
            .parent_beacon_block_root = if (v3) try pl.fixedData(32, o.get("parentBeaconBlockRoot") orelse return error.MissingField) else @splat(0),
            .withdrawals = &.{},
        };
        const ws = o.get("withdrawals") orelse return error.MissingField;
        if (ws != .array) return error.InvalidData;
        const out = try ar.alloc(blk.Withdrawal, ws.array.items.len);
        for (ws.array.items, out) |w, *x| {
            if (w != .object) return error.InvalidData;
            const wo = w.object;
            x.* = .{
                .index = try pl.quantity(u64, wo.get("index") orelse return error.MissingField),
                .validator_index = try pl.quantity(u64, wo.get("validatorIndex") orelse return error.MissingField),
                .address = try pl.fixedData(20, wo.get("address") orelse return error.MissingField),
                .amount_gwei = try pl.quantity(u64, wo.get("amount") orelse return error.MissingField),
            };
        }
        a.withdrawals = out;
        return a;
    }

    // --- payload building ------------------------------------------------------

    fn findJob(n: *Node, id: [8]u8) ?*Job {
        for (n.jobs.items) |j| if (std.mem.eql(u8, &j.id, &id)) return j;
        return null;
    }

    fn freeJob(n: *Node, j: *Job) void {
        j.arena.deinit();
        n.gpa.destroy(j);
    }

    /// Build on the known block `parent_hash`, everything in `arena`.
    fn buildInto(n: *Node, arena: *std.heap.ArenaAllocator, parent_hash: Hash, attrs: *const builder.Attributes) !builder.Built {
        const ja = arena.allocator();
        const cfg = n.spec.configAt(attrs.timestamp) orelse return error.UnsupportedFork;
        try n.tree.checkout(parent_hash);
        const parent = n.tree.header(parent_hash).?.*;
        const anc = try n.tree.ancestry(ja, parent_hash);
        var it = try n.pool.iterator(ja, n.st, blk.baseFee(&parent));
        return builder.build(n.gpa, ja, &cfg, n.st, &parent, attrs, n.build_opts, anc.hashes, anc.base, &it);
    }

    fn startJob(n: *Node, id: [8]u8, parent: Hash, attrs: *const builder.Attributes) !void {
        const j = try n.gpa.create(Job);
        j.* = .{ .id = id, .arena = .init(n.gpa), .parent = parent, .attrs = attrs.*, .fork = undefined, .built = undefined, .pool_version = n.pool.version };
        errdefer n.freeJob(j);
        const ja = j.arena.allocator();
        j.attrs.withdrawals = try ja.dupe(blk.Withdrawal, attrs.withdrawals);
        j.fork = (n.spec.configAt(attrs.timestamp) orelse return error.UnsupportedFork).fork;
        j.built = try n.buildInto(&j.arena, parent, &j.attrs);
        try n.jobs.ensureUnusedCapacity(n.gpa, 1);
        if (n.jobs.items.len >= max_payloads) n.freeJob(n.jobs.orderedRemove(0));
        n.jobs.appendAssumeCapacity(j);
        n.stats.built += 1;
    }

    fn getPayload(n: *Node, ar: Allocator, params: []const json.Value, version: u8) !Outcome {
        if (params.len != 1) return .fail(rpc.invalid_params);
        const id = pl.fixedData(8, params[0]) catch return .fail(rpc.invalid_params);
        const j = n.findJob(id) orelse return .fail(rpc.unknown_payload);
        // V2 = Shanghai, V3 = Cancun, V4 = Prague, V5 = Osaka (and the BPO forks, which run Osaka rules).
        const want: u8 = if (j.fork.atLeast(.osaka)) 5 else if (j.fork.atLeast(.prague)) 4 else if (j.fork.atLeast(.cancun)) 3 else 2;
        if (version != want) return .fail(rpc.unsupported_fork);
        if (j.pool_version != n.pool.version and n.tree.get(j.parent) != null) {
            // Txs arrived (or left) since the build: rebuild, keep the better block.
            var fresh = std.heap.ArenaAllocator.init(n.gpa);
            var keep = false;
            defer if (!keep) fresh.deinit();
            var attrs = j.attrs;
            attrs.withdrawals = try fresh.allocator().dupe(blk.Withdrawal, j.attrs.withdrawals);
            if (n.buildInto(&fresh, j.parent, &attrs)) |b| {
                if (b.block_value >= j.built.block_value) {
                    keep = true;
                    j.arena.deinit();
                    j.arena = fresh;
                    j.attrs = attrs;
                    j.built = b;
                    j.rebuilds += 1;
                    n.stats.rebuilt += 1;
                }
            } else |e| switch (e) {
                error.OutOfMemory, error.StateStore => |x| return x,
                else => {}, // keep the earlier block
            }
            j.pool_version = n.pool.version;
        }
        var out: std.Io.Writer.Allocating = .init(ar);
        writePayloadV(&out.writer, &j.built, version) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    /// The GetPayloadV4 / V5 response object. `blobsBundle` = the built block's
    /// sidecars in block order (`Built.blobs`): V1 (V4, one blob proof per blob)
    /// and V2 (V5, 128 cell proofs per blob, blob-major) have the same three fields.
    pub fn writePayload(w: *std.Io.Writer, b: *const builder.Built) std.Io.Writer.Error!void {
        return writePayloadV(w, b, 4);
    }

    /// GetPayloadV2 (Shanghai: ExecutionPayloadV2 + blockValue), V3 (Cancun: V3 payload +
    /// blobsBundle + shouldOverrideBuilder), V4 / V5 (+ executionRequests).
    pub fn writePayloadV(w: *std.Io.Writer, b: *const builder.Built, version: u8) std.Io.Writer.Error!void {
        const h = &b.block.header;
        try w.print("{{\"executionPayload\":{{\"parentHash\":\"0x{x}\",\"feeRecipient\":\"0x{x}\",\"stateRoot\":\"0x{x}\",\"receiptsRoot\":\"0x{x}\",", .{ &h.parent_hash, &h.coinbase, &h.state_root, &h.receipts_root });
        try w.print("\"logsBloom\":\"0x{x}\",\"prevRandao\":\"0x{x}\",\"blockNumber\":\"0x{x}\",\"gasLimit\":\"0x{x}\",\"gasUsed\":\"0x{x}\",", .{ &h.logs_bloom, &h.prev_randao, h.number, h.gas_limit, h.gas_used });
        try w.print("\"timestamp\":\"0x{x}\",\"extraData\":\"0x{x}\",\"baseFeePerGas\":\"0x{x}\",\"blockHash\":\"0x{x}\",\"transactions\":[", .{ h.timestamp, h.extra_data, h.base_fee, &h.hash });
        for (b.block.txs, 0..) |*t, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", t.encoding });
        try w.writeAll("],\"withdrawals\":[");
        for (b.block.withdrawals, 0..) |wd, i| {
            try w.print("{s}{{\"index\":\"0x{x}\",\"validatorIndex\":\"0x{x}\",\"address\":\"0x{x}\",\"amount\":\"0x{x}\"}}", .{ if (i == 0) "" else ",", wd.index, wd.validator_index, &wd.address, wd.amount_gwei });
        }
        if (version == 2) return w.print("]}},\"blockValue\":\"0x{x}\"}}", .{b.block_value});
        try w.print("],\"blobGasUsed\":\"0x{x}\",\"excessBlobGas\":\"0x{x}\"}},\"blockValue\":\"0x{x}\",", .{ h.blob_gas_used, h.excess_blob_gas, b.block_value });
        // The blobs of the included blob txs, in block order (V1: one proof per blob; V2 from
        // getPayloadV5: 128 cell proofs per blob, blob-major — `builder.BlobsBundle`).
        const bb = &b.blobs;
        try w.writeAll("\"blobsBundle\":{\"commitments\":[");
        for (bb.commitments, 0..) |*c, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", c });
        try w.writeAll("],\"proofs\":[");
        for (bb.proofs, 0..) |*p, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", p });
        try w.writeAll("],\"blobs\":[");
        for (bb.blobs, 0..) |*x, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", x });
        try w.writeAll("]},\"shouldOverrideBuilder\":false");
        if (version == 3) return w.writeAll("}");
        try w.writeAll(",\"executionRequests\":[");
        for (b.requests, 0..) |r, i| try w.print("{s}\"0x{x}\"", .{ if (i == 0) "" else ",", r });
        try w.writeAll("]}");
    }

    // --- eth_sendRawTransaction --------------------------------------------------

    pub fn sendRawTransaction(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        if (params.len != 1) return .fail(rpc.invalid_params);
        const raw = pl.data(ar, params[0]) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .fail(rpc.invalid_params),
        };
        const head = n.tree.header(n.tree.head).?.*;
        const cfg = n.spec.configAt(head.timestamp) orelse return .{ .err = .{ .code = rpc.server_error, .detail = "fork of the head not supported" } };
        try n.poolState();
        const hash = n.pool.add(n.st, &cfg, &head, raw) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .err = .{ .code = rpc.server_error, .detail = pool_mod.reason(e) } },
        };
        n.stats.txs_added += 1;
        n.subs.pendingTx(hash);
        if (n.on_local_tx) |h| h.f(h.ctx, n, hash);
        return .{ .result = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{&hash}) };
    }

    // --- blobs, capabilities, client version ---------------------------------

    /// engine_getBlobsV1 / V2 / V3 (`version` 3 = V2's objects with per-hash nulls).
    fn getBlobs(n: *Node, ar: Allocator, params: []const json.Value, version: u8) !Outcome {
        if (params.len != 1 or params[0] != .array) return .fail(rpc.invalid_params);
        const hs = params[0].array.items;
        if (hs.len > max_blob_request) return .fail(rpc.too_large_request);
        const hashes = try ar.alloc(Hash, hs.len);
        for (hs, hashes) |h, *d| d.* = pl.fixedData(32, h) catch return .fail(rpc.invalid_params);
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        switch (version) {
            1 => {
                // V1 is retired once Osaka is active (osaka.md); judged at the head's timestamp.
                const head_ts = n.tree.header(n.tree.head).?.timestamp;
                if (n.spec.configAt(head_ts)) |cfg| if (cfg.fork.atLeast(.osaka)) return .fail(rpc.unsupported_fork);
                const r = try n.pool.blobs.getBlobsV1(ar, hashes);
                writeBlobsV1(w, r) catch return error.OutOfMemory;
            },
            2 => {
                const r = try n.pool.blobs.getBlobsV2(ar, hashes) orelse return .{ .result = "null" };
                const opt = try ar.alloc(?pool_mod.blobpool.BlobAndProofV2, r.len);
                for (opt, r) |*o, x| o.* = x;
                writeBlobsV2(w, opt) catch return error.OutOfMemory;
            },
            else => {
                const r = try n.pool.blobs.getBlobsV2Partial(ar, hashes);
                writeBlobsV2(w, r) catch return error.OutOfMemory;
            },
        }
        return .{ .result = out.written() };
    }

    fn writeBlobsV1(w: *std.Io.Writer, r: []const ?pool_mod.blobpool.BlobAndProofV1) std.Io.Writer.Error!void {
        try w.writeByte('[');
        for (r, 0..) |x, i| {
            if (i > 0) try w.writeByte(',');
            const b = x orelse {
                try w.writeAll("null");
                continue;
            };
            try w.print("{{\"blob\":\"0x{x}\",\"proof\":\"0x{x}\"}}", .{ b.blob, b.proof });
        }
        try w.writeByte(']');
    }

    fn writeBlobsV2(w: *std.Io.Writer, r: []const ?pool_mod.blobpool.BlobAndProofV2) std.Io.Writer.Error!void {
        try w.writeByte('[');
        for (r, 0..) |x, i| {
            if (i > 0) try w.writeByte(',');
            const b = x orelse {
                try w.writeAll("null");
                continue;
            };
            try w.print("{{\"blob\":\"0x{x}\",\"proofs\":[", .{b.blob});
            for (b.proofs, 0..) |*p, k| try w.print("{s}\"0x{x}\"", .{ if (k == 0) "" else ",", p });
            try w.writeAll("]}");
        }
        try w.writeByte(']');
    }

    fn exchangeCapabilities(ar: Allocator, params: []const json.Value) !Outcome {
        if (params.len != 1 or params[0] != .array) return .fail(rpc.invalid_params);
        for (params[0].array.items) |m| if (m != .string) return .fail(rpc.invalid_params);
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        w.writeByte('[') catch return error.OutOfMemory;
        for (capabilities, 0..) |c, i| w.print("{s}\"{s}\"", .{ if (i == 0) "" else ",", c }) catch return error.OutOfMemory;
        w.writeByte(']') catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }

    fn getClientVersion(n: *Node, ar: Allocator, params: []const json.Value) !Outcome {
        // One ClientVersionV1 object (the caller's); its contents are not used.
        if (params.len != 1 or params[0] != .object) return .fail(rpc.invalid_params);
        for ([_][]const u8{ "code", "name", "version", "commit" }) |f| {
            const v = params[0].object.get(f) orelse return .fail(rpc.invalid_params);
            if (v != .string) return .fail(rpc.invalid_params);
        }
        const c = n.client;
        var out: std.Io.Writer.Allocating = .init(ar);
        const w = &out.writer;
        w.writeAll("[{\"code\":") catch return error.OutOfMemory;
        json.Stringify.value(c.code, .{}, w) catch return error.OutOfMemory;
        w.writeAll(",\"name\":") catch return error.OutOfMemory;
        json.Stringify.value(c.name, .{}, w) catch return error.OutOfMemory;
        w.writeAll(",\"version\":") catch return error.OutOfMemory;
        json.Stringify.value(c.version, .{}, w) catch return error.OutOfMemory;
        w.print(",\"commit\":\"0x{x}\"}}]", .{&c.commit}) catch return error.OutOfMemory;
        return .{ .result = out.written() };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const trie = @import("../trie.zig");
const server = @import("server.zig");

test "engine: routing and forkchoice edge cases on a genesis-only chain" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
    const spec: spec_mod.ChainSpec = .{ .chain_id = 7, .forks = &osaka_only };
    var st = State.init(gpa);
    defer st.deinit();
    var g = std.mem.zeroes(blk.Header);
    g.ommers_hash = blk.empty_ommers_hash;
    g.state_root = try st.stateRoot(gpa);
    g.transactions_root = trie.empty_root;
    g.receipts_root = trie.empty_root;
    g.withdrawals_root = trie.empty_root;
    g.gas_limit = 30_000_000;
    g.base_fee = 7;
    g.timestamp = 100;
    g.extra_data = "";
    g.hash = P.keccak(try blk.encodeHeader(ar, &g));
    const n = try Node.create(gpa, testing.io, spec, &st, g);
    defer n.destroy();
    const h = n.handler();

    const Case = struct { body: []const u8, want: []const u8 };
    const gh = try std.fmt.allocPrint(ar, "0x{x}", .{&g.hash});
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const u = "0x1111111111111111111111111111111111111111111111111111111111111111";
    const fcu = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_forkchoiceUpdatedV3\",\"params\":";
    const fcu_f = "{" ++ fcu; // as a format string
    const attrs = "{{\"timestamp\":\"0x{x}\",\"prevRandao\":\"" ++ z ++ "\",\"suggestedFeeRecipient\":\"0x0000000000000000000000000000000000000000\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"" ++ z ++ "\"}}";
    const cases = [_]Case{
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}", .want = "\"result\":\"0x7\"" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_blockNumber\",\"params\":[]}", .want = "\"result\":\"0x0\"" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[1]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV1\",\"params\":[]}", .want = "-32601" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV2\",\"params\":[]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV3\",\"params\":[]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV4\",\"params\":[]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_exchangeCapabilities\",\"params\":[[]]}", .want = "\"result\":[\"engine_newPayloadV2\",\"engine_newPayloadV3\",\"engine_newPayloadV4\"," },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_exchangeCapabilities\",\"params\":[[1]]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getClientVersionV1\",\"params\":[{\"code\":\"LH\",\"name\":\"l\",\"version\":\"1\",\"commit\":\"0x00000000\"}]}", .want = "\"result\":[{\"code\":\"ZS\",\"name\":\"zest\"" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getBlobsV1\",\"params\":[[\"" ++ z ++ "\"]]}", .want = "-38005" }, // Osaka active
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getBlobsV2\",\"params\":[[\"" ++ z ++ "\"]]}", .want = "\"result\":null" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getBlobsV2\",\"params\":[[\"0x00\"]]}", .want = "-32602" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getPayloadV5\",\"params\":[\"0x0000000000000001\"]}", .want = "-38001" },
        .{ .body = fcu ++ "[{\"headBlockHash\":\"" ++ u ++ "\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"},null]}", .want = "{\"payloadStatus\":{\"status\":\"SYNCING\",\"latestValidHash\":null,\"validationError\":null},\"payloadId\":null}" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]}}", .{ gh, gh }), .want = try std.fmt.allocPrint(ar, "{{\"payloadStatus\":{{\"status\":\"VALID\",\"latestValidHash\":\"{s}\",\"validationError\":null}},\"payloadId\":null}}", .{gh}) },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ u ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]}}", .{gh}), .want = "-38002" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},null]}}", .{gh}), .want = "-32602" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]}}", .{ gh, 100 }), .want = "-38003" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}},{{\"timestamp\":\"0x65\"}}]}}", .{gh}), .want = "-38003" },
        .{ .body = try std.fmt.allocPrint(ar, fcu_f ++ "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]}}", .{ gh, 112 }), .want = "\"error\":{\"code\":-32000,\"message\":\"Server error\",\"data\":{\"err\":\"SystemContractEmpty\"}}" }, // no 7002 code: unbuildable
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"latest\",false]}", .want = try std.fmt.allocPrint(ar, "\"hash\":\"{s}\"", .{gh}) },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x1\",false]}", .want = "\"result\":null" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"finalized\",false]}", .want = "\"result\":null" },
        .{ .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByHash\",\"params\":[\"" ++ u ++ "\",false]}", .want = "\"result\":null" },
    };
    for (cases) |c| {
        const got = (try rpc.handle(ar, c.body, h)).?;
        if (std.mem.indexOf(u8, got, c.want) == null) {
            std.debug.print("request {s}\n  got  {s}\n  want …{s}…\n", .{ c.body, got, c.want });
            return error.TestUnexpectedResult;
        }
    }
    try testing.expectEqualSlices(u8, &g.hash, &n.tree.head);
}

test "engine: the CL's liveness probes (eth_syncing, exchangeCapabilities, getClientVersion) answer while the node lock is held" {
    // Lighthouse's upcheck gives them 1 s; a mainnet newPayload holds the lock for 0.5–2 s.
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
    const spec: spec_mod.ChainSpec = .{ .chain_id = 7, .forks = &osaka_only };
    var st = State.init(gpa);
    defer st.deinit();
    var g = std.mem.zeroes(blk.Header);
    g.ommers_hash = blk.empty_ommers_hash;
    g.state_root = try st.stateRoot(gpa);
    g.transactions_root = trie.empty_root;
    g.receipts_root = trie.empty_root;
    g.withdrawals_root = trie.empty_root;
    g.gas_limit = 30_000_000;
    g.timestamp = 100;
    g.extra_data = "";
    g.hash = P.keccak(try blk.encodeHeader(ar, &g));
    const n = try Node.create(gpa, testing.io, spec, &st, g);
    defer n.destroy();
    const h = n.handler();
    n.enter();
    n.leave(); // publishes the head's number
    n.sync_highest.store(5, .monotonic); // a sync target above the head: eth_syncing is an object
    const Probe = struct {
        fn run(hd: rpc.Handler, done: *std.atomic.Value(u32), ok: *std.atomic.Value(u32)) void {
            var a = std.heap.ArenaAllocator.init(testing.allocator);
            defer a.deinit();
            const bodies = [_][]const u8{
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_syncing\",\"params\":[]}",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_exchangeCapabilities\",\"params\":[[]]}",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_getClientVersionV1\",\"params\":[{\"code\":\"LH\",\"name\":\"l\",\"version\":\"1\",\"commit\":\"0x00000000\"}]}",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_syncing\",\"params\":[1]}",
            };
            const wants = [_][]const u8{ "\"currentBlock\":\"0x0\",\"highestBlock\":\"0x5\"", "\"result\":[\"engine_newPayloadV2\"", "\"code\":\"ZS\"", "-32602" };
            for (bodies, wants) |b, w| {
                const got = (rpc.handle(a.allocator(), b, hd) catch null) orelse continue;
                if (std.mem.indexOf(u8, got, w) != null) _ = ok.fetchAdd(1, .monotonic);
            }
            done.store(1, .release);
        }
    };
    var done = std.atomic.Value(u32).init(0);
    var ok = std.atomic.Value(u32).init(0);
    n.enter(); // held, as by a newPayload executing
    const t = try std.Thread.spawn(.{}, Probe.run, .{ h, &done, &ok });
    const t0 = std.Io.Clock.awake.now(testing.io).nanoseconds;
    while (done.load(.acquire) == 0 and std.Io.Clock.awake.now(testing.io).nanoseconds - t0 < 2 * std.time.ns_per_s)
        try testing.io.sleep(.fromMilliseconds(5), .awake);
    const answered = done.load(.acquire) == 1;
    n.leave();
    t.join();
    try testing.expect(answered);
    try testing.expectEqual(@as(u32, 4), ok.load(.monotonic));
    // No sync target: false.
    n.sync_highest.store(0, .monotonic);
    try testing.expect(std.mem.indexOf(u8, (try rpc.handle(ar, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_syncing\",\"params\":[]}", h)).?, "\"result\":false") != null);
}

test "engine: sendRawTransaction → forkchoiceUpdated(attributes) → getPayload → newPayload → forkchoiceUpdated" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk: [32]u8 = @splat(0x11);
    const sender = try pool_mod.testAddress(&sk);
    var c: builder.Chain = undefined;
    try builder.testChain(&c, ar, &.{sender});
    defer c.st.deinit();
    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
    const n = try Node.create(gpa, testing.io, .{ .chain_id = 1, .forks = &osaka_only }, &c.st, c.genesis);
    defer n.destroy();
    const h = n.handler();
    const S = struct {
        fn call(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !json.Value {
            const body = try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
            const got = (try rpc.handle(a, body, hd)).?;
            return (try json.parseFromSliceLeaky(json.Value, a, got, .{})).object.get("result") orelse {
                std.debug.print("{s} → {s}\n", .{ method, got });
                return error.RpcError;
            };
        }
        fn code(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !i64 {
            const body = try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
            const got = (try rpc.handle(a, body, hd)).?;
            const e = (try json.parseFromSliceLeaky(json.Value, a, got, .{})).object.get("error") orelse return 0;
            return e.object.get("code").?.integer;
        }
    };
    const gwei: u256 = 1_000_000_000;
    const to: P.Address = @splat(0x77);
    const raw = try pool_mod.signDynamicFee(ar, &sk, 1, 0, 2 * gwei, 10 * gwei, 21000, to, 5, "");
    const raw_hex = try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{raw});
    const txh = try S.call(ar, h, "eth_sendRawTransaction", raw_hex);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&P.keccak(raw)}), txh.string);
    try testing.expectEqual(@as(i64, -32000), try S.code(ar, h, "eth_sendRawTransaction", raw_hex)); // already known
    try testing.expectEqual(@as(i64, -32602), try S.code(ar, h, "eth_sendRawTransaction", "[\"0x0\"]"));

    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const gh = try std.fmt.allocPrint(ar, "0x{x}", .{&c.genesis.hash});
    const fcu = try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},{{\"timestamp\":\"0x3f4\",\"prevRandao\":\"0x{x}\",\"suggestedFeeRecipient\":\"0x{x}\",\"withdrawals\":[{{\"index\":\"0x0\",\"validatorIndex\":\"0x1\",\"address\":\"0x{x}\",\"amount\":\"0x20\"}}],\"parentBeaconBlockRoot\":\"0x{x}\"}}]", .{ gh, z, z, &@as(P.Hash, @splat(0xaa)), &@as(P.Address, @splat(0xfe)), &@as(P.Address, @splat(0x55)), &@as(P.Hash, @splat(0xbb)) });
    const r1 = try S.call(ar, h, "engine_forkchoiceUpdatedV3", fcu);
    try testing.expectEqualStrings("VALID", r1.object.get("payloadStatus").?.object.get("status").?.string);
    const id = r1.object.get("payloadId").?.string;
    try testing.expectEqual(@as(usize, 18), id.len);
    const r2 = try S.call(ar, h, "engine_forkchoiceUpdatedV3", fcu); // same attributes → same id, same job
    try testing.expectEqualStrings(id, r2.object.get("payloadId").?.string);
    try testing.expectEqual(@as(usize, 1), n.stats.built);

    const idp = try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id});
    try testing.expectEqual(@as(i64, -38005), try S.code(ar, h, "engine_getPayloadV4", idp)); // Osaka payload
    try testing.expectEqual(@as(i64, -38001), try S.code(ar, h, "engine_getPayloadV5", "[\"0x0102030405060708\"]"));
    try testing.expectEqual(@as(i64, -32602), try S.code(ar, h, "engine_getPayloadV5", "[\"0x01\"]"));
    const gp = try S.call(ar, h, "engine_getPayloadV5", idp);
    const ep = gp.object.get("executionPayload").?;
    try testing.expectEqual(@as(usize, 1), ep.object.get("transactions").?.array.items.len);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{21000 * 2 * gwei}), gp.object.get("blockValue").?.string);
    try testing.expect(gp.object.get("shouldOverrideBuilder").?.bool == false);
    try testing.expectEqual(@as(usize, 0), gp.object.get("blobsBundle").?.object.get("commitments").?.array.items.len);
    try testing.expectEqual(@as(usize, 0), gp.object.get("executionRequests").?.array.items.len);
    try testing.expectEqualStrings(gh, ep.object.get("parentHash").?.string);
    try testing.expectEqualStrings("0x1", ep.object.get("blockNumber").?.string);

    // A second tx after the build: getPayload rebuilds and returns the richer block.
    const raw2 = try pool_mod.signDynamicFee(ar, &sk, 1, 1, 3 * gwei, 10 * gwei, 21000, to, 5, "");
    _ = try S.call(ar, h, "eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{raw2}));
    const gp2 = try S.call(ar, h, "engine_getPayloadV5", idp);
    const ep2 = gp2.object.get("executionPayload").?;
    try testing.expectEqual(@as(usize, 2), ep2.object.get("transactions").?.array.items.len);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{21000 * 5 * gwei}), gp2.object.get("blockValue").?.string);
    try testing.expectEqual(@as(usize, 1), n.stats.rebuilt);

    // The CL sends it back. As V3 (Cancun's version) it is the wrong version for Osaka.
    const np3 = try std.fmt.allocPrint(ar, "[{f},[],\"0x{x}\"]", .{ std.json.fmt(ep2, .{}), &@as(P.Hash, @splat(0xbb)) });
    try testing.expectEqual(@as(i64, -38005), try S.code(ar, h, "engine_newPayloadV3", np3));
    const np = try std.fmt.allocPrint(ar, "[{f},[],\"0x{x}\",{f}]", .{ std.json.fmt(ep2, .{}), &@as(P.Hash, @splat(0xbb)), std.json.fmt(gp2.object.get("executionRequests").?, .{}) });
    const st1 = try S.call(ar, h, "engine_newPayloadV4", np);
    try testing.expectEqualStrings("VALID", st1.object.get("status").?.string);
    try testing.expectEqual(@as(usize, 0), n.pool.count); // included → dropped
    const bh = ep2.object.get("blockHash").?.string;
    const r3 = try S.call(ar, h, "engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ bh, z, z }));
    try testing.expect(r3.object.get("payloadId").? == .null);
    try testing.expectEqualStrings("0x1", (try S.call(ar, h, "eth_blockNumber", "[]")).string);
    // A stale tx (nonce 0 again, now below the account nonce) is refused.
    try testing.expectEqual(@as(i64, -32000), try S.code(ar, h, "eth_sendRawTransaction", try std.fmt.allocPrint(ar, "[\"0x{x}\"]", .{try pool_mod.signDynamicFee(ar, &sk, 1, 0, 3 * gwei, 10 * gwei, 21000, to, 5, "")})));
}

test "engine: Shanghai (fcU V2 → getPayloadV2 → newPayloadV2) and Cancun (V3) building, version checks" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const S = struct {
        fn raw(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !json.ObjectMap {
            const body = try std.fmt.allocPrint(a, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
            return (try json.parseFromSliceLeaky(json.Value, a, (try rpc.handle(a, body, hd)).?, .{})).object;
        }
        fn call(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !json.Value {
            const o = try raw(a, hd, method, params);
            return o.get("result") orelse {
                std.debug.print("{s} → {f}\n", .{ method, std.json.fmt(o.get("error").?, .{}) });
                return error.RpcError;
            };
        }
        fn code(a: Allocator, hd: rpc.Handler, method: []const u8, params: []const u8) !i64 {
            const e = (try raw(a, hd, method, params)).get("error") orelse return 0;
            return e.object.get("code").?.integer;
        }
    };
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    for ([_]Fork{ .shanghai, .cancun }) |fork| {
        var c: builder.Chain = undefined;
        try builder.testChain(&c, ar, &.{});
        defer c.st.deinit();
        const acts = [_]spec_mod.Activation{if (fork == .shanghai)
            .{ .name = "Shanghai", .time = 0, .rules = .shanghai, .blobs = .{ .target = 0, .max = 0, .update_fraction = 0 } }
        else
            .{ .name = "Cancun", .time = 0, .rules = .cancun, .blobs = .{ .target = 3, .max = 6, .update_fraction = 3_338_477 } }};
        const n = try Node.create(gpa, testing.io, .{ .chain_id = 1, .forks = &acts }, &c.st, c.genesis);
        defer n.destroy();
        const h = n.handler();
        const gh = try std.fmt.allocPrint(ar, "0x{x}", .{&c.genesis.hash});
        const fcs = try std.fmt.allocPrint(ar, "{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}}", .{ gh, z, z });
        const a2 = "{\"timestamp\":\"0x3f4\",\"prevRandao\":\"" ++ z ++ "\",\"suggestedFeeRecipient\":\"0x00000000000000000000000000000000000000fe\",\"withdrawals\":[]}";
        const a3 = "{\"timestamp\":\"0x3f4\",\"prevRandao\":\"" ++ z ++ "\",\"suggestedFeeRecipient\":\"0x00000000000000000000000000000000000000fe\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"" ++ z ++ "\"}";
        const good_v: []const u8 = if (fork == .shanghai) "engine_forkchoiceUpdatedV2" else "engine_forkchoiceUpdatedV3";
        const bad_v: []const u8 = if (fork == .shanghai) "engine_forkchoiceUpdatedV3" else "engine_forkchoiceUpdatedV2";
        const good_a: []const u8 = if (fork == .shanghai) a2 else a3;
        // The other version with its own structure: wrong fork; with the other structure: -38003.
        try testing.expectEqual(@as(i64, -38005), try S.code(ar, h, bad_v, try std.fmt.allocPrint(ar, "[{s},{s}]", .{ fcs, if (fork == .shanghai) a3 else a2 })));
        try testing.expectEqual(@as(i64, -38003), try S.code(ar, h, good_v, try std.fmt.allocPrint(ar, "[{s},{s}]", .{ fcs, if (fork == .shanghai) a3 else a2 })));
        if (fork == .shanghai) {
            // V2 with `"parentBeaconBlockRoot": null` (hive's CL mocker) is the V2 structure.
            const a2null = "{\"timestamp\":\"0x3f5\",\"prevRandao\":\"" ++ z ++ "\",\"suggestedFeeRecipient\":\"0x00000000000000000000000000000000000000fe\",\"withdrawals\":[],\"parentBeaconBlockRoot\":null}";
            const rn = try S.call(ar, h, good_v, try std.fmt.allocPrint(ar, "[{s},{s}]", .{ fcs, a2null }));
            try testing.expect(rn.object.get("payloadId").? == .string);
        }
        const r = try S.call(ar, h, good_v, try std.fmt.allocPrint(ar, "[{s},{s}]", .{ fcs, good_a }));
        const idp = try std.fmt.allocPrint(ar, "[\"{s}\"]", .{r.object.get("payloadId").?.string});
        const gp_v: []const u8 = if (fork == .shanghai) "engine_getPayloadV2" else "engine_getPayloadV3";
        try testing.expectEqual(@as(i64, -38005), try S.code(ar, h, "engine_getPayloadV4", idp));
        try testing.expectEqual(@as(i64, -38005), try S.code(ar, h, if (fork == .shanghai) "engine_getPayloadV3" else "engine_getPayloadV2", idp));
        const gp = try S.call(ar, h, gp_v, idp);
        const ep = gp.object.get("executionPayload").?;
        try testing.expectEqual(fork == .cancun, ep.object.get("blobGasUsed") != null);
        try testing.expectEqual(fork == .cancun, gp.object.get("blobsBundle") != null);
        try testing.expect(gp.object.get("executionRequests") == null);
        // Sent back through the fork's newPayload version: VALID, then the head.
        const np = if (fork == .shanghai)
            try std.fmt.allocPrint(ar, "[{f}]", .{std.json.fmt(ep, .{})})
        else
            try std.fmt.allocPrint(ar, "[{f},[],\"{s}\"]", .{ std.json.fmt(ep, .{}), z });
        const st = try S.call(ar, h, if (fork == .shanghai) "engine_newPayloadV2" else "engine_newPayloadV3", np);
        try testing.expectEqualStrings("VALID", st.object.get("status").?.string);
        const bh = ep.object.get("blockHash").?.string;
        _ = try S.call(ar, h, good_v, try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ bh, z, z }));
        try testing.expectEqualStrings("0x1", (try S.call(ar, h, "eth_blockNumber", "[]")).string);
    }
}

test "engine: getPayload JSON carries the built blobsBundle (V3 / V4 / V5), none in V2" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const kzg = @import("../crypto/kzg.zig");
    var hdr = std.mem.zeroes(blk.Header);
    hdr.extra_data = "";
    const blob = try ar.create(kzg.Blob);
    blob.* = @splat(0xe3);
    const built: builder.Built = .{
        .block = .{ .header = hdr, .txs = &.{}, .withdrawals = &.{}, .withdrawals_raw = &.{} },
        .rlp_len = 0,
        .requests = &.{},
        .block_value = 0,
        .skipped = 0,
        .blobs = .{ .version = 1, .commitments = &.{@as(kzg.Bytes48, @splat(0xc1))}, .proofs = &.{@as(kzg.Bytes48, @splat(0xd2))}, .blobs = @as(*const [1]kzg.Blob, @ptrCast(blob)) },
    };
    for ([_]u8{ 2, 3, 4, 5 }) |v| {
        var out: std.Io.Writer.Allocating = .init(ar);
        try Node.writePayloadV(&out.writer, &built, v);
        const o = (try json.parseFromSliceLeaky(json.Value, ar, out.written(), .{})).object;
        try testing.expectEqual(v >= 4, o.get("executionRequests") != null);
        const bb = o.get("blobsBundle") orelse {
            try testing.expectEqual(@as(u8, 2), v);
            continue;
        };
        try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&@as(kzg.Bytes48, @splat(0xc1))}), bb.object.get("commitments").?.array.items[0].string);
        try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&@as(kzg.Bytes48, @splat(0xd2))}), bb.object.get("proofs").?.array.items[0].string);
        const b0 = bb.object.get("blobs").?.array.items[0].string;
        try testing.expectEqual(@as(usize, 2 + 2 * kzg.bytes_per_blob), b0.len);
        try testing.expectEqualStrings("0xe3e3", b0[0..6]);
    }
}

test "engine: importBlockRlp (zest import) — a built block imported as the head, known, rejected" {
    const gpa = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const rlp = @import("../rlp.zig");
    const sk: [32]u8 = @splat(0x11);
    const sender = try pool_mod.testAddress(&sk);
    const osaka_only = [_]spec_mod.Activation{.{ .name = "Osaka", .time = 0, .rules = .osaka, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
    const spec: spec_mod.ChainSpec = .{ .chain_id = 1, .forks = &osaka_only };
    // Node A builds block 1 (one transfer, one withdrawal).
    var ca: builder.Chain = undefined;
    try builder.testChain(&ca, ar, &.{sender});
    defer ca.st.deinit();
    const a = try Node.create(gpa, testing.io, spec, &ca.st, ca.genesis);
    defer a.destroy();
    const gwei: u256 = 1_000_000_000;
    const raw_tx = try pool_mod.signDynamicFee(ar, &sk, 1, 0, 2 * gwei, 10 * gwei, 21000, @splat(0x77), 5, "");
    _ = try a.sendRawTransaction(ar, &.{.{ .string = try std.fmt.allocPrint(ar, "0x{x}", .{raw_tx}) }});
    const attrs: builder.Attributes = .{ .timestamp = ca.genesis.timestamp + 12, .prev_randao = @splat(0xaa), .fee_recipient = @splat(0xfe), .parent_beacon_block_root = @splat(0xbb), .withdrawals = &.{.{ .index = 0, .validator_index = 1, .address = @splat(0x55), .amount_gwei = 32 }} };
    try a.startJob(payloadId(ca.genesis.hash, &attrs), ca.genesis.hash, &attrs);
    const built = &a.jobs.items[0].built.block;
    try testing.expectEqual(@as(usize, 1), built.txs.len);

    // Its consensus RLP: [header, [txs], [], [withdrawals]] (`hdr` swaps the header).
    const enc = struct {
        fn f(al: Allocator, bl: *const blk.Block, hdr: *const blk.Header) ![]const u8 {
            var out: std.ArrayList(u8) = .empty;
            const top = try rlp.beginList(&out, al);
            try out.appendSlice(al, try blk.encodeHeader(al, hdr));
            const tl = try rlp.beginList(&out, al);
            for (bl.txs) |t| try rlp.appendBytes(&out, al, t.encoding);
            rlp.endList(&out, tl);
            rlp.endList(&out, try rlp.beginList(&out, al));
            const wl = try rlp.beginList(&out, al);
            for (bl.withdrawals_raw) |w| try out.appendSlice(al, w);
            rlp.endList(&out, wl);
            rlp.endList(&out, top);
            return out.items;
        }
    }.f;
    const raw = try enc(ar, built, &built.header);
    // Gas used off by one: the header no longer matches the execution.
    var bad_hdr = built.header;
    bad_hdr.gas_used += 1;
    const bad = try enc(ar, built, &bad_hdr);

    // Node B (same genesis) imports it.
    var cb: builder.Chain = undefined;
    try builder.testChain(&cb, ar, &.{sender});
    defer cb.st.deinit();
    const b = try Node.create(gpa, testing.io, spec, &cb.st, cb.genesis);
    defer b.destroy();
    try testing.expect((try b.importBlockRlp("\xc0")) == .rejected);
    try testing.expect((try b.importBlockRlp(bad)) == .rejected);
    try testing.expectEqualSlices(u8, &cb.genesis.hash, &b.tree.head);
    try testing.expectEqualSlices(u8, &cb.genesis.state_root, &(try cb.st.stateRoot(gpa)));

    const r = try b.importBlockRlp(raw);
    try testing.expectEqual(@as(u64, 1), r.imported);
    try testing.expectEqualSlices(u8, &built.header.hash, &b.tree.head);
    try testing.expectEqualSlices(u8, &built.header.state_root, &(try cb.st.stateRoot(gpa)));
    try testing.expect((try b.importBlockRlp(raw)) == .known);
    // Receipts are served like after a newPayload import.
    try testing.expectEqual(@as(usize, 1), (try b.chain.receipts(ar, built.header.hash)).?.len);
    try testing.expectEqual(@as(usize, 1), (try b.chain.txLocations(ar, P.keccak(raw_tx))).len);

    // The same payload on a chain with another chain id: its hash is right, its tx does not
    // recover (WrongChainId) → INVALID with latestValidHash = the parent (it is known), not null.
    var cc: builder.Chain = undefined;
    try builder.testChain(&cc, ar, &.{sender});
    defer cc.st.deinit();
    const nc = try Node.create(gpa, testing.io, .{ .chain_id = 2, .forks = &osaka_only }, &cc.st, cc.genesis);
    defer nc.destroy();
    var pj: std.Io.Writer.Allocating = .init(ar);
    try Node.writePayloadV(&pj.writer, &a.jobs.items[0].built, 4);
    const ep = (try json.parseFromSliceLeaky(json.Value, ar, pj.written(), .{})).object.get("executionPayload").?;
    const body = try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_newPayloadV4\",\"params\":[{f},[],\"0x{x}\",[]]}}", .{ std.json.fmt(ep, .{}), &attrs.parent_beacon_block_root });
    const resp = (try json.parseFromSliceLeaky(json.Value, ar, (try rpc.handle(ar, body, nc.handler())).?, .{})).object.get("result").?.object;
    try testing.expectEqualStrings("INVALID", resp.get("status").?.string);
    try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&cc.genesis.hash}), resp.get("latestValidHash").?.string);
    try testing.expectEqualStrings("WrongChainId", resp.get("validationError").?.string);
}
/// Test helper: JSON-RPC over a real HTTP connection (optional JWT).
const HttpRpc = struct {
    cl: *server.Client,
    io: std.Io,
    secret: ?*const @import("jwt.zig").Secret,
    ar: Allocator,

    fn raw(h: *HttpRpc, method: []const u8, params: []const u8) !json.Value {
        var auth: ?[]const u8 = null;
        if (h.secret) |s| {
            var buf: [256]u8 = undefined;
            const now: i64 = @intCast(@divFloor(std.Io.Clock.real.now(h.io).nanoseconds, std.time.ns_per_s));
            auth = try std.fmt.allocPrint(h.ar, "Bearer {s}", .{try @import("jwt.zig").sign(&buf, s, now)});
        }
        const body = try std.fmt.allocPrint(h.ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params });
        const r = try h.cl.post(h.ar, auth, body);
        if (r.status != 200) return error.HttpStatus;
        return json.parseFromSliceLeaky(json.Value, h.ar, r.body, .{});
    }

    fn call(h: *HttpRpc, method: []const u8, params: []const u8) !json.Value {
        const v = try h.raw(method, params);
        return v.object.get("result") orelse {
            std.debug.print("{s} → {f}\n", .{ method, std.json.fmt(v, .{}) });
            return error.RpcError;
        };
    }

    fn code(h: *HttpRpc, method: []const u8, params: []const u8) !i64 {
        const v = try h.raw(method, params);
        const e = v.object.get("error") orelse return 0;
        return e.object.get("code").?.integer;
    }
};

test "engine: blob txs end to end over HTTP (network form v0/v1 per fork → payload bundle → getBlobs → newPayload VALID → head / reorg / finality)" {
    const gpa = testing.allocator;
    const blobtx = @import("../chain/blobtx.zig");
    const jwt = @import("jwt.zig");
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    var sks: [3][32]u8 = undefined;
    var addrs: [3]P.Address = undefined;
    for (&sks, &addrs, 0..) |*k, *a, i| {
        k.* = @splat(@intCast(0x91 + i));
        a.* = try pool_mod.testAddress(k);
    }
    const gwei: u256 = 1_000_000_000;
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const secret: jwt.Secret = @splat(0x5a);
    for ([_]bool{ true, false }) |osaka| {
        var c: builder.Chain = undefined;
        try builder.testChain(&c, ar, &addrs);
        defer c.st.deinit();
        const acts = [_]spec_mod.Activation{.{ .name = if (osaka) "Osaka" else "Prague", .time = 0, .rules = if (osaka) .osaka else .prague, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } }};
        const n = try Node.create(gpa, testing.io, .{ .chain_id = 1, .forks = &acts }, &c.st, c.genesis);
        defer n.destroy();
        // Both listeners on ephemeral loopback ports (port 0, the bound port read back).
        const esrv = try server.Server.start(gpa, testing.io, .{ .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) }, .secret = secret }, n.handler());
        defer esrv.stop();
        const usrv = try server.Server.start(gpa, testing.io, .{ .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(0) }, .secret = null, .max_body = eth.user_max_body, .limits = eth.user_limits }, eth.handler(n));
        defer usrv.stop();
        const ecl = try server.Client.connect(gpa, testing.io, .{ .ip4 = std.Io.net.Ip4Address.loopback(esrv.port) });
        defer ecl.close();
        const ucl = try server.Client.connect(gpa, testing.io, .{ .ip4 = std.Io.net.Ip4Address.loopback(usrv.port) });
        defer ucl.close();
        var e: HttpRpc = .{ .cl = ecl, .io = testing.io, .secret = &secret, .ar = ar };
        var u: HttpRpc = .{ .cl = ucl, .io = testing.io, .secret = null, .ar = ar };

        // Txs in both wrapper versions: the fork's own is kept, Osaka converts v0, Prague refuses v1.
        const own: u8 = if (osaka) 1 else 0;
        const other: u8 = 1 - own;
        const t0 = try blobtx.makeNetworkTx(ar, &sks[0], 1, 0, 5 * gwei, 100 * gwei, 1000, 2, 11, own);
        const t1 = try blobtx.makeNetworkTx(ar, &sks[1], 1, 0, 3 * gwei, 100 * gwei, 1000, 1, 12, other);
        const t2 = try blobtx.makeNetworkTx(ar, &sks[2], 1, 0, 2 * gwei, 100 * gwei, 1000, 1, 13, own);
        const send = struct {
            fn f(h: *HttpRpc, raw: []const u8) !json.Value {
                return h.raw("eth_sendRawTransaction", try std.fmt.allocPrint(h.ar, "[\"0x{x}\"]", .{raw}));
            }
        }.f;
        try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{&P.keccak(t0.envelope)}), (try send(&u, t0.raw)).object.get("result").?.string);
        const r1 = try send(&u, t1.raw);
        if (osaka) {
            try testing.expect(r1.object.get("result") != null); // v0 accepted, converted
        } else {
            try testing.expectEqual(@as(i64, -32000), r1.object.get("error").?.object.get("code").?.integer); // v1 before Osaka
        }
        _ = try send(&u, t2.raw);
        // The canonical form (no sidecar) is refused.
        try testing.expectEqual(@as(i64, -32000), (try send(&u, (try blobtx.makeNetworkTx(ar, &sks[2], 1, 1, gwei, 100 * gwei, 1000, 1, 14, own)).envelope)).object.get("error").?.object.get("code").?.integer);

        // Expected block order: tip 5 (t0), tip 3 (t1, Osaka only), tip 2 (t2).
        var want_blobs: std.ArrayList(*const @import("../crypto/kzg.zig").Blob) = .empty;
        var want_hashes: std.ArrayList(Hash) = .empty;
        const included = if (osaka) &[_]@TypeOf(t0){ t0, t1, t2 } else &[_]@TypeOf(t0){ t0, t2 };
        for (included) |x| for (x.sidecar.blobs, x.sidecar.commitments) |*b, *cm| {
            try want_blobs.append(ar, b);
            try want_hashes.append(ar, blobtx.versionedHash(cm));
        };
        const hashes_json = blk2: {
            var s: std.ArrayList(u8) = .empty;
            try s.append(ar, '[');
            for (want_hashes.items, 0..) |hh, i| try s.print(ar, "{s}\"0x{x}\"", .{ if (i == 0) "" else ",", &hh });
            try s.append(ar, ']');
            break :blk2 s.items;
        };
        const blobs_req = try std.fmt.allocPrint(ar, "[{s}]", .{hashes_json});

        // getBlobs from the pool before inclusion.
        if (osaka) {
            const g2 = try e.call("engine_getBlobsV2", blobs_req);
            try testing.expectEqual(want_blobs.items.len, g2.array.items.len);
            for (g2.array.items, want_blobs.items) |x, wb| {
                try testing.expectEqualSlices(u8, wb, try pl.data(ar, x.object.get("blob").?));
                try testing.expectEqual(@as(usize, 128), x.object.get("proofs").?.array.items.len);
            }
            try testing.expectEqual(@as(i64, -38005), try e.code("engine_getBlobsV1", blobs_req));
            // One unknown hash: V2 → null, V3 → null at that position only.
            const mixed = try std.fmt.allocPrint(ar, "[[\"0x{x}\",\"{s}\"]]", .{ &want_hashes.items[0], z });
            try testing.expect((try e.call("engine_getBlobsV2", mixed)) == .null);
            const g3 = try e.call("engine_getBlobsV3", mixed);
            try testing.expect(g3.array.items[0] == .object and g3.array.items[1] == .null);
        } else {
            const g1 = try e.call("engine_getBlobsV1", blobs_req);
            for (g1.array.items, want_blobs.items) |x, wb| {
                try testing.expectEqualSlices(u8, wb, try pl.data(ar, x.object.get("blob").?));
                try testing.expectEqual(@as(usize, 48), (try pl.data(ar, x.object.get("proof").?)).len);
            }
            try testing.expect((try e.call("engine_getBlobsV2", blobs_req)) == .null); // v0 sidecars only
        }
        try testing.expectEqual(@as(i64, -38004), try e.code("engine_getBlobsV2", try std.fmt.allocPrint(ar, "[[{s}]]", .{blk2: {
            var s: std.ArrayList(u8) = .empty;
            for (0..129) |i| try s.print(ar, "{s}\"{s}\"", .{ if (i == 0) "" else ",", z });
            break :blk2 s.items;
        }})));

        // fcU with attributes → getPayload: the bundle in block order, KZG-valid.
        const gh = try std.fmt.allocPrint(ar, "0x{x}", .{&c.genesis.hash});
        const attrs = "{{\"timestamp\":\"0x{x}\",\"prevRandao\":\"" ++ z ++ "\",\"suggestedFeeRecipient\":\"0x00000000000000000000000000000000000000fe\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"" ++ z ++ "\"}}";
        const fcu_a = try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]", .{ gh, 1012 });
        const id = (try e.call("engine_forkchoiceUpdatedV3", fcu_a)).object.get("payloadId").?.string;
        const idp = try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id});
        try testing.expectEqual(@as(i64, -38005), try e.code(if (osaka) "engine_getPayloadV4" else "engine_getPayloadV5", idp));
        const gp = try e.call(if (osaka) "engine_getPayloadV5" else "engine_getPayloadV4", idp);
        const bundle = gp.object.get("blobsBundle").?.object;
        const nb = want_blobs.items.len;
        const cms = bundle.get("commitments").?.array.items;
        const prs = bundle.get("proofs").?.array.items;
        const bls = bundle.get("blobs").?.array.items;
        try testing.expectEqual(nb, cms.len);
        try testing.expectEqual(nb, bls.len);
        try testing.expectEqual(if (osaka) nb * 128 else nb, prs.len);
        const sc_blobs = try ar.alloc(@import("../crypto/kzg.zig").Blob, nb);
        const sc_cms = try ar.alloc([48]u8, nb);
        const sc_prs = try ar.alloc([48]u8, prs.len);
        for (bls, sc_blobs, want_blobs.items) |x, *d, wb| {
            d.* = try pl.fixedData(131072, x);
            try testing.expectEqualSlices(u8, wb, d);
        }
        for (cms, sc_cms, want_hashes.items) |x, *d, wh| {
            d.* = try pl.fixedData(48, x);
            try testing.expectEqualSlices(u8, &wh, &blobtx.versionedHash(d));
        }
        for (prs, sc_prs) |x, *d| d.* = try pl.fixedData(48, x);
        const sc: blobtx.Sidecar = .{ .version = own, .blobs = sc_blobs, .commitments = sc_cms, .proofs = sc_prs };
        try blobtx.verify(gpa, &sc, want_hashes.items);
        const ep = gp.object.get("executionPayload").?;
        try testing.expectEqual(@as(usize, included.len), ep.object.get("transactions").?.array.items.len);
        try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "0x{x}", .{nb * 131072}), ep.object.get("blobGasUsed").?.string);

        // getBlobs with the bundle's hashes = the bundle (served from the pool).
        if (osaka) {
            const g2 = try e.call("engine_getBlobsV2", blobs_req);
            for (g2.array.items, 0..) |x, i| {
                try testing.expectEqualStrings(bls[i].string, x.object.get("blob").?.string);
                for (x.object.get("proofs").?.array.items, prs[i * 128 ..][0..128]) |p1, p2| try testing.expectEqualStrings(p2.string, p1.string);
            }
        } else {
            const g1 = try e.call("engine_getBlobsV1", blobs_req);
            for (g1.array.items, 0..) |x, i| try testing.expectEqualStrings(prs[i].string, x.object.get("proof").?.string);
        }

        // newPayloadV4 with those versioned hashes: VALID (one flipped → INVALID first).
        const reqs = try std.fmt.allocPrint(ar, "{f}", .{std.json.fmt(gp.object.get("executionRequests").?, .{})});
        var bad = try ar.dupe(u8, hashes_json);
        bad[bad.len - 3] = if (bad[bad.len - 3] == '0') '1' else '0';
        const np_bad = try std.fmt.allocPrint(ar, "[{f},{s},\"{s}\",{s}]", .{ std.json.fmt(ep, .{}), bad, z, reqs });
        try testing.expectEqualStrings("INVALID", (try e.call("engine_newPayloadV4", np_bad)).object.get("status").?.string);
        const np = try std.fmt.allocPrint(ar, "[{f},{s},\"{s}\",{s}]", .{ std.json.fmt(ep, .{}), hashes_json, z, reqs });
        try testing.expectEqualStrings("VALID", (try e.call("engine_newPayloadV4", np)).object.get("status").?.string);
        // Included → limbo: no longer pending, sidecars still served.
        try testing.expectEqual(@as(usize, 0), n.pool.blobs.count);
        try testing.expectEqual(included.len, n.pool.blobs.limbo.items.len);
        const bh = ep.object.get("blockHash").?.string;
        const fcu = "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]";
        try testing.expectEqualStrings("VALID", (try e.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, fcu, .{ bh, z, z }))).object.get("payloadStatus").?.object.get("status").?.string);
        try testing.expectEqualStrings("0x1", (try u.call("eth_blockNumber", "[]")).string);
        try testing.expectEqual(included.len, n.pool.blobs.limbo.items.len); // onNewHead: still included
        if (osaka) {
            try testing.expect((try e.call("engine_getBlobsV2", blobs_req)) != .null);
            // Finality frees the limbo: the sidecars are gone.
            _ = try e.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, fcu, .{ bh, bh, bh }));
            try testing.expectEqual(@as(usize, 0), n.pool.blobs.limbo.items.len);
            try testing.expect((try e.call("engine_getBlobsV2", blobs_req)) == .null);
            const g3 = try e.call("engine_getBlobsV3", blobs_req);
            for (g3.array.items) |x| try testing.expect(x == .null);
        } else {
            // Reorg back to the genesis: the block's blob txs return to the pool, the next build includes them again.
            _ = try e.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, fcu, .{ gh, z, z }));
            try testing.expectEqual(included.len, n.pool.blobs.count);
            try testing.expectEqual(@as(usize, 0), n.pool.blobs.limbo.items.len);
            const id2 = (try e.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"" ++ z ++ "\",\"finalizedBlockHash\":\"" ++ z ++ "\"}}," ++ attrs ++ "]", .{ gh, 1013 }))).object.get("payloadId").?.string;
            const gp2 = try e.call("engine_getPayloadV4", try std.fmt.allocPrint(ar, "[\"{s}\"]", .{id2}));
            try testing.expectEqual(nb, gp2.object.get("blobsBundle").?.object.get("blobs").?.array.items.len);
            try testing.expect((try e.call("engine_getBlobsV1", blobs_req)).array.items[0] != .null);
        }
    }
}
