//! Blob transaction pool (EIP-4844 / EIP-7594): the type-3 half of `pool.Pool`,
//! modelled on geth's `core/txpool/blobpool` (in memory here; geth keeps the
//! sidecars in an on-disk store).
//!
//! Entries are `pool.Entry` with `sidecar` set (blobs + commitments + proofs,
//! verified on admission; `blobtx`). `pool.Pool.add` decodes the network form
//! and runs the checks shared with plain txs (signature, chain id, nonce ≥
//! account, EOA, intrinsic gas, gas caps, tip ≤ fee cap), then `add` here:
//!   * ≥ 1 blob, ≤ the fork's per-block max, ≤ 6 per tx under Osaka (EIP-7594),
//!     every versioned hash version 0x01;
//!   * sidecar version = the fork's: 0 (blob proofs) before Osaka, 1 (cell
//!     proofs) from Osaka. A version-0 sidecar under Osaka is converted
//!     (`Options.convert_legacy`, default on: 128 cell proofs computed per blob);
//!     a version-1 sidecar before Osaka is rejected;
//!   * KZG: versioned hashes = sha256(commitment) with version 0x01, counts, and
//!     every blob / cell proof (`blobtx.verify`);
//!   * **gapless nonces** (geth: no nonce gaps in the blob pool): nonce ∈
//!     [account nonce, account nonce + pooled count]; nonce < that range end =
//!     replacement;
//!   * replacement: fee cap, tip *and* blob fee cap each ≥ +`price_bump_percent`
//!     (100 %, geth's blobpool bump) over the pooled tx;
//!   * **cumulative** balance: Σ (gas·feeCap + value + blobGas·blobFeeCap) over the
//!     account's pooled blob txs (the replaced one excluded) ≤ balance;
//!   * caps: `max_per_account` (16 = geth `maxTxsPerAccount`) and `max_bytes` of
//!     sidecars in the pool (default 2 GiB). Over the byte cap, the lowest-priority
//!     account loses its highest-nonce tx (its tail: no gap is created) until the
//!     pool fits; if the newcomer itself is the victim it is rejected (`Underpriced`).
//!     Priority (geth `evictionPriority`): fee-jump distance (log₁.₁₂₅) of the fee
//!     cap from the next base fee and of the blob fee cap from the next blob base
//!     fee, each bucketed by ⌈log₂⌉, the worse of the two; then the tip. An
//!     account ranks by the minimum over its txs (a tx cannot be mined before its
//!     predecessors).
//! A sender cannot have plain and blob txs pooled at the same time (geth's
//! address reservation): `error.AccountReserved` on either side.
//!
//! Chain events:
//!   * `removeIncluded(block)`: included blob txs move to the **limbo** (their
//!     sidecars stay available, tagged with the block number); per sender, every
//!     pooled blob tx with nonce ≤ the included one leaves the pool.
//!   * `onNewHead(st, cfg, head)` (head moved: new block or reorg): limbo txs whose
//!     nonce is ≥ the account nonce at the new head were not included on this chain
//!     → back into the pool (a reorg; no KZG re-check); then every account is
//!     re-validated against the head: stale nonces dropped, a gap drops the rest,
//!     the cumulative balance check drops from the first unaffordable tx on;
//!     version-0 sidecars are converted once Osaka is active; fees for eviction
//!     follow the head; the byte cap is re-applied.
//!   * `finalize(st, number)`: limbo entries of blocks ≤ `number` are freed (or
//!     returned to the pool if their nonce is still ≥ the account nonce).
//! Lookups (`getBlobsV1/V2`, pool and limbo): by versioned hash.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const blk = @import("block.zig");
const blobtx = @import("blobtx.zig");
const kzg = @import("../crypto/kzg.zig");
const pool_mod = @import("pool.zig");
const state_mod = @import("../evm/state.zig");
const evm_tx = @import("../evm/transaction.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;
const Entry = pool_mod.Entry;

pub const Options = struct {
    /// Sidecar bytes (blobs + commitments + proofs) held in the pool (limbo not counted).
    max_bytes: usize = 2 << 30,
    max_per_account: usize = 16,
    price_bump_percent: u64 = 100,
    /// Under Osaka, accept a version-0 sidecar by computing its cell proofs.
    convert_legacy: bool = true,
};

pub const AddError = Allocator.Error || error{
    BlobTxNoBlobs,
    TooManyBlobs,
    InvalidVersionedHash,
    SidecarVersionNotActive,
    SidecarCountMismatch,
    VersionedHashMismatch,
    InvalidBlobProof,
    TrustedSetupLoadFailed,
    NonceTooLow,
    NonceGap,
    ReplacementUnderpriced,
    InsufficientFunds,
    SenderLimit,
    Underpriced,
};

/// engine_getBlobsV1 item (Cancun/Prague sidecars).
pub const BlobAndProofV1 = struct { blob: *const kzg.Blob, proof: *const kzg.Bytes48 };
/// engine_getBlobsV2 item (Osaka sidecars): the blob and its 128 cell proofs.
pub const BlobAndProofV2 = struct { blob: *const kzg.Blob, proofs: *const [blobtx.cells_per_blob]kzg.Bytes48 };

const Limbo = struct { e: *Entry, number: u64 };

/// Eviction rank: lower = evicted first.
const Rank = struct {
    prio: i64,
    tip: u256,
    fn lessThan(a: Rank, b: Rank) bool {
        return a.prio < b.prio or (a.prio == b.prio and a.tip < b.tip);
    }
    fn min(a: Rank, b: Rank) Rank {
        return .{ .prio = @min(a.prio, b.prio), .tip = @min(a.tip, b.tip) };
    }
};

fn feeJumps(x: u256) f64 {
    const v: f64 = @floatFromInt(@max(x, 1));
    return @log(v) / @log(1.125);
}

/// geth `evictionPriority1D`.
fn priority1D(base_jumps: f64, tx_jumps: f64) i64 {
    const j = tx_jumps - base_jumps;
    if (@as(i64, @intFromFloat(j)) == 0) return 0;
    if (j < 0) return -@as(i64, std.math.log2_int(u64, @intFromFloat(@max(1, -@floor(j)))));
    return std.math.log2_int(u64, @intFromFloat(@max(1, @ceil(j))));
}

pub const BlobPool = struct {
    gpa: Allocator,
    opts: Options,
    /// Per sender, sorted by nonce, contiguous.
    accounts: std.AutoArrayHashMapUnmanaged(Address, std.ArrayList(*Entry)) = .empty,
    by_hash: std.AutoHashMapUnmanaged(Hash, *Entry) = .empty,
    /// Versioned hash → entries carrying that blob (pool and limbo).
    by_vhash: std.AutoHashMapUnmanaged(Hash, std.ArrayList(*Entry)) = .empty,
    limbo: std.ArrayList(Limbo) = .empty,
    count: usize = 0,
    bytes: usize = 0,
    limbo_bytes: usize = 0,
    /// Fees of the next block (eviction ranking), from the latest head seen.
    base_fee: u256 = 0,
    blob_base_fee: u256 = 1,
    /// Fork of the latest head seen (sidecar version rules).
    osaka: bool = false,

    pub fn init(gpa: Allocator, opts: Options) BlobPool {
        return .{ .gpa = gpa, .opts = opts };
    }

    pub fn deinit(p: *BlobPool) void {
        for (p.accounts.values()) |*list| {
            for (list.items) |e| freeEntry(p.gpa, e);
            list.deinit(p.gpa);
        }
        for (p.limbo.items) |l| freeEntry(p.gpa, l.e);
        p.limbo.deinit(p.gpa);
        p.accounts.deinit(p.gpa);
        p.by_hash.deinit(p.gpa);
        var it = p.by_vhash.valueIterator();
        while (it.next()) |l| l.deinit(p.gpa);
        p.by_vhash.deinit(p.gpa);
    }

    fn freeEntry(gpa: Allocator, e: *Entry) void {
        e.arena.deinit();
        gpa.destroy(e);
    }

    pub fn get(p: *const BlobPool, hash: Hash) ?*const Entry {
        return p.by_hash.get(hash);
    }

    pub fn hasAccount(p: *const BlobPool, a: Address) bool {
        return p.accounts.contains(a);
    }

    pub fn pending(p: *const BlobPool, a: Address) []const *Entry {
        return if (p.accounts.get(a)) |l| l.items else &.{};
    }

    fn cost(e: *const Entry) u512 {
        const tx = &e.d.tx;
        const blob_gas: u64 = evm_tx.blob_gas_per_blob * tx.blob_hashes.?.len;
        return @as(u512, tx.gas_limit) * e.feeCap() + tx.value + @as(u512, blob_gas) * tx.max_fee_per_blob_gas;
    }

    fn rank(p: *const BlobPool, e: *const Entry) Rank {
        const exec = priority1D(feeJumps(p.base_fee), feeJumps(e.feeCap()));
        const blob = priority1D(feeJumps(p.blob_base_fee), feeJumps(e.d.tx.max_fee_per_blob_gas));
        return .{ .prio = @min(exec, blob), .tip = e.tipCap() };
    }

    /// Next-block fees from `head` under `cfg` (the head's fork).
    pub fn setFees(p: *BlobPool, cfg: *const blk.Config, head: *const blk.Header) void {
        p.base_fee = blk.baseFee(head);
        p.blob_base_fee = if (cfg.fork.atLeast(.cancun)) evm_tx.blobBaseFee(blk.excessBlobGas(cfg, head), cfg.blobs.update_fraction) else 1;
        p.osaka = cfg.fork.atLeast(.osaka);
    }

    fn indexVhashes(p: *BlobPool, e: *Entry) Allocator.Error!void {
        for (e.d.tx.blob_hashes.?) |h| {
            const gop = try p.by_vhash.getOrPut(p.gpa, h);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(p.gpa, e);
        }
    }

    fn unindexVhashes(p: *BlobPool, e: *Entry) void {
        for (e.d.tx.blob_hashes.?) |h| {
            const l = p.by_vhash.getPtr(h) orelse continue;
            for (l.items, 0..) |x, i| if (x == e) {
                _ = l.swapRemove(i);
                break;
            };
            if (l.items.len == 0) {
                l.deinit(p.gpa);
                _ = p.by_vhash.remove(h);
            }
        }
    }

    /// Unlink from the account/hash indexes (not the vhash index, not freed).
    fn unlink(p: *BlobPool, e: *Entry) void {
        _ = p.by_hash.remove(e.d.hash);
        p.count -= 1;
        p.bytes -= e.blobBytes();
    }

    fn drop(p: *BlobPool, e: *Entry) void {
        p.unlink(e);
        p.unindexVhashes(e);
        freeEntry(p.gpa, e);
    }

    /// Remove `list[from..]` of `sender` (freed), and the account if it empties.
    fn truncateAccount(p: *BlobPool, sender: Address, from: usize) usize {
        const list = p.accounts.getPtr(sender).?;
        const n = list.items.len - from;
        for (list.items[from..]) |e| p.drop(e);
        list.shrinkRetainingCapacity(from);
        if (list.items.len == 0) {
            list.deinit(p.gpa);
            _ = p.accounts.swapRemove(sender);
        }
        return n;
    }

    /// Admit `e` (decoded, sidecar set, common checks done; owned by the pool from
    /// here on, freed on error). `verified`: the sidecar was checked before (limbo).
    pub fn add(p: *BlobPool, st: *State, cfg: *const blk.Config, head: *const blk.Header, e: *Entry, verified: bool) AddError!void {
        var keep = false;
        defer if (!keep) freeEntry(p.gpa, e);
        p.setFees(cfg, head);
        const tx = &e.d.tx;
        const hs = tx.blob_hashes.?;
        if (hs.len == 0) return error.BlobTxNoBlobs;
        if (hs.len > cfg.blobs.max) return error.TooManyBlobs;
        if (cfg.fork.atLeast(.osaka) and hs.len > evm_tx.max_blobs_per_tx_osaka) return error.TooManyBlobs;
        for (hs) |h| if (h[0] != blobtx.versioned_hash_version_kzg) return error.InvalidVersionedHash;

        const sc = &e.sidecar.?;
        const osaka = cfg.fork.atLeast(.osaka);
        if (!verified) {
            if (sc.version == 1 and !osaka) return error.SidecarVersionNotActive;
            if (sc.version == 0 and osaka and !p.opts.convert_legacy) return error.SidecarVersionNotActive;
            blobtx.verify(p.gpa, sc, hs) catch |x| return switch (x) {
                error.SidecarCountMismatch, error.VersionedHashMismatch, error.InvalidBlobProof, error.TrustedSetupLoadFailed, error.OutOfMemory => |y| y,
                else => error.InvalidBlobProof,
            };
        }
        if (sc.version == 0 and osaka) sc.* = blobtx.toCellProofs(e.arena.allocator(), sc) catch |x| return switch (x) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidBlobProof,
        };

        const sender = tx.sender;
        const acct_nonce = st.nonce(sender);
        if (tx.nonce < acct_nonce) return error.NonceTooLow;
        // Stale entries (already mined, head not yet re-validated) go first.
        if (p.accounts.getPtr(sender)) |list| {
            var stale: usize = 0;
            while (stale < list.items.len and list.items[stale].d.tx.nonce < acct_nonce) stale += 1;
            if (stale > 0) {
                for (list.items[0..stale]) |x| p.drop(x);
                list.replaceRangeAssumeCapacity(0, stale, &.{});
                if (list.items.len == 0) {
                    list.deinit(p.gpa);
                    _ = p.accounts.swapRemove(sender);
                }
            }
        }
        const pooled = p.pending(sender);
        if (pooled.len > 0 and pooled[0].d.tx.nonce != acct_nonce) {
            // A gap at the front (e.g. a reorg moved the account nonce back): drop all.
            _ = p.truncateAccount(sender, 0);
        }
        const list_now = p.pending(sender);
        const idx = tx.nonce - acct_nonce;
        if (idx > list_now.len) return error.NonceGap;
        const replacing: ?*Entry = if (idx < list_now.len) list_now[@intCast(idx)] else null;
        if (replacing) |old| {
            const pct = p.opts.price_bump_percent;
            if (!bumped(e.feeCap(), old.feeCap(), pct) or !bumped(e.tipCap(), old.tipCap(), pct) or
                !bumped(tx.max_fee_per_blob_gas, old.d.tx.max_fee_per_blob_gas, pct)) return error.ReplacementUnderpriced;
        } else if (list_now.len >= p.opts.max_per_account) return error.SenderLimit;
        var spent: u512 = cost(e);
        for (list_now) |x| if (x != replacing) {
            spent += cost(x);
        };
        if (spent > st.balance(sender)) return error.InsufficientFunds;

        // Capacity: would the newcomer be evicted right away?
        const need = e.blobBytes();
        if (need > p.opts.max_bytes) return error.Underpriced;
        var mine = p.rank(e);
        for (list_now[0..@min(@as(usize, @intCast(idx)), list_now.len)]) |x| mine = mine.min(p.rank(x));
        {
            var free = (p.opts.max_bytes -| p.bytes) + (if (replacing) |old| old.blobBytes() else 0);
            if (free < need) {
                // Sum what the accounts ranked below the newcomer could give up.
                var avail: usize = 0;
                for (p.accounts.keys(), p.accounts.values()) |a, l| {
                    if (std.mem.eql(u8, &a, &sender)) continue;
                    if (p.accountRank(l.items).lessThan(mine)) {
                        for (l.items) |x| avail += x.blobBytes();
                    }
                }
                if (free + avail < need) return error.Underpriced;
            }
            // Evict (other accounts only, lowest rank first) until it fits.
            while (free < need) {
                const victim = p.worstAccount(sender) orelse return error.Underpriced;
                const l = p.accounts.getPtr(victim).?;
                if (!p.accountRank(l.items).lessThan(mine)) return error.Underpriced;
                const tail = l.items[l.items.len - 1];
                free += tail.blobBytes();
                _ = p.truncateAccount(victim, l.items.len - 1);
            }
        }

        // Insert.
        try p.by_hash.ensureUnusedCapacity(p.gpa, 1);
        try p.indexVhashes(e);
        const gop = try p.accounts.getOrPut(p.gpa, sender);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        if (replacing) |old| {
            gop.value_ptr.items[@intCast(idx)] = e;
            p.drop(old);
        } else {
            gop.value_ptr.append(p.gpa, e) catch |x| {
                p.unindexVhashes(e);
                if (gop.value_ptr.items.len == 0) {
                    gop.value_ptr.deinit(p.gpa);
                    _ = p.accounts.swapRemove(sender);
                }
                return x;
            };
        }
        p.by_hash.putAssumeCapacity(e.d.hash, e);
        p.count += 1;
        p.bytes += need;
        keep = true;
    }

    fn bumped(new: u256, old: u256, pct: u64) bool {
        return @as(u512, new) * 100 >= @as(u512, old) * (100 + pct);
    }

    fn accountRank(p: *const BlobPool, txs: []const *Entry) Rank {
        var r = p.rank(txs[0]);
        for (txs[1..]) |x| r = r.min(p.rank(x));
        return r;
    }

    /// The account ranked lowest (ties: the most recent arrival), `except` excluded.
    fn worstAccount(p: *const BlobPool, except: ?Address) ?Address {
        var best: ?Address = null;
        var best_rank: Rank = undefined;
        var best_seq: u64 = 0;
        for (p.accounts.keys(), p.accounts.values()) |a, l| {
            if (except) |x| if (std.mem.eql(u8, &a, &x)) continue;
            const r = p.accountRank(l.items);
            const seq = l.items[l.items.len - 1].seq;
            if (best == null or r.lessThan(best_rank) or (!best_rank.lessThan(r) and seq > best_seq)) {
                best = a;
                best_rank = r;
                best_seq = seq;
            }
        }
        return best;
    }

    /// Evict tails until the pool fits `max_bytes`. Returns the number evicted.
    fn enforceCap(p: *BlobPool) usize {
        var n: usize = 0;
        while (p.bytes > p.opts.max_bytes) {
            const victim = p.worstAccount(null) orelse break;
            const l = p.accounts.getPtr(victim).?;
            n += p.truncateAccount(victim, l.items.len - 1);
        }
        return n;
    }

    /// Block `block` was imported: included blob txs → limbo, per sender of any
    /// included tx every pooled blob tx with nonce ≤ the included one leaves.
    /// Returns true if the pool changed.
    pub fn removeIncluded(p: *BlobPool, block: *const blk.Block) bool {
        var changed = false;
        for (block.txs) |*d| {
            if (d.tx.blob_hashes != null) {
                if (p.by_hash.get(d.hash)) |e| {
                    // Unlink from its account (it is ≤ the nonce removed below).
                    p.unlink(e);
                    const list = p.accounts.getPtr(e.d.tx.sender).?;
                    for (list.items, 0..) |x, i| if (x == e) {
                        _ = list.orderedRemove(i);
                        break;
                    };
                    if (list.items.len == 0) {
                        list.deinit(p.gpa);
                        _ = p.accounts.swapRemove(e.d.tx.sender);
                    }
                    if (p.limbo.append(p.gpa, .{ .e = e, .number = block.header.number })) {
                        p.limbo_bytes += e.blobBytes();
                    } else |_| {
                        p.unindexVhashes(e);
                        freeEntry(p.gpa, e);
                    }
                    changed = true;
                }
            }
            changed = p.removeUpTo(d.tx.sender, d.tx.nonce) or changed;
        }
        return changed;
    }

    /// Drop the sender's pooled blob txs with nonce ≤ `nonce`.
    pub fn removeUpTo(p: *BlobPool, sender: Address, nonce: u64) bool {
        const list = p.accounts.getPtr(sender) orelse return false;
        var n: usize = 0;
        while (n < list.items.len and list.items[n].d.tx.nonce <= nonce) n += 1;
        if (n == 0) return false;
        for (list.items[0..n]) |e| p.drop(e);
        list.replaceRangeAssumeCapacity(0, n, &.{});
        if (list.items.len == 0) {
            list.deinit(p.gpa);
            _ = p.accounts.swapRemove(sender);
        }
        return true;
    }

    /// Put a limbo entry back into its account (sorted, gapless check left to revalidation).
    fn reinject(p: *BlobPool, e: *Entry) Allocator.Error!bool {
        const sender = e.d.tx.sender;
        if (p.by_hash.contains(e.d.hash)) return false;
        const gop = try p.accounts.getOrPut(p.gpa, sender);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        const list = gop.value_ptr;
        var i: usize = 0;
        while (i < list.items.len and list.items[i].d.tx.nonce < e.d.tx.nonce) i += 1;
        if (i < list.items.len and list.items[i].d.tx.nonce == e.d.tx.nonce) {
            // Another tx took that nonce meanwhile: it stays, this one is dropped.
            return false;
        }
        try p.by_hash.ensureUnusedCapacity(p.gpa, 1);
        try list.insert(p.gpa, i, e);
        p.by_hash.putAssumeCapacity(e.d.hash, e);
        p.count += 1;
        p.bytes += e.blobBytes();
        return true;
    }

    /// Limbo entries whose nonce is ≥ the account nonce in `st` (not on this chain)
    /// go back into the pool; entries of blocks ≤ `finalized` that are on the chain
    /// are freed. Returns whether the pool changed.
    fn sweepLimbo(p: *BlobPool, st: *State, finalized: ?u64) Allocator.Error!bool {
        var changed = false;
        var i: usize = 0;
        while (i < p.limbo.items.len) {
            const l = p.limbo.items[i];
            const not_on_chain = l.e.d.tx.nonce >= st.nonce(l.e.d.tx.sender);
            const final = if (finalized) |f| l.number <= f else false;
            if (!not_on_chain and !final) {
                i += 1;
                continue;
            }
            _ = p.limbo.swapRemove(i);
            p.limbo_bytes -= l.e.blobBytes();
            if (not_on_chain and try p.reinject(l.e)) {
                changed = true;
            } else {
                p.unindexVhashes(l.e);
                freeEntry(p.gpa, l.e);
            }
        }
        return changed;
    }

    /// The head moved to `head` (state `st`, fork `cfg`): see the file comment.
    /// Returns the number of txs dropped (and whether anything changed).
    pub fn onNewHead(p: *BlobPool, st: *State, cfg: *const blk.Config, head: *const blk.Header) Allocator.Error!struct { dropped: usize, changed: bool } {
        p.setFees(cfg, head);
        var changed = try p.sweepLimbo(st, null);
        var dropped: usize = 0;
        const osaka = cfg.fork.atLeast(.osaka);
        var k: usize = 0;
        while (k < p.accounts.count()) {
            const sender = p.accounts.keys()[k];
            const list = p.accounts.values()[k].items;
            const n0 = st.nonce(sender);
            const balance = st.balance(sender);
            var spent: u512 = 0;
            var cut: usize = list.len;
            var stale: usize = 0;
            var expect = n0;
            for (list, 0..) |e, i| {
                if (e.d.tx.nonce < n0) {
                    stale = i + 1;
                    continue;
                }
                if (e.d.tx.nonce != expect) {
                    cut = i;
                    break;
                }
                spent += cost(e);
                if (spent > balance) {
                    cut = i;
                    break;
                }
                if (osaka and e.sidecar.?.version == 0) {
                    e.sidecar.? = blobtx.toCellProofs(e.arena.allocator(), &e.sidecar.?) catch |x| switch (x) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => {
                            cut = i;
                            break;
                        },
                    };
                    changed = true;
                }
                expect += 1;
            }
            const before = list.len;
            if (cut < list.len) dropped += p.truncateAccount(sender, cut);
            if (stale > 0 and p.accounts.getPtr(sender) != null) {
                const l = p.accounts.getPtr(sender).?;
                for (l.items[0..stale]) |x| p.drop(x);
                l.replaceRangeAssumeCapacity(0, stale, &.{});
                dropped += stale;
                if (l.items.len == 0) {
                    l.deinit(p.gpa);
                    _ = p.accounts.swapRemove(sender);
                }
            }
            if (p.accounts.getPtr(sender) == null) {
                changed = true; // swapRemove moved another account to k
                continue;
            }
            if (p.accounts.values()[k].items.len != before) changed = true;
            k += 1;
        }
        const ev = p.enforceCap();
        dropped += ev;
        return .{ .dropped = dropped, .changed = changed or dropped > 0 };
    }

    /// Finality reached block `number`: free limbo entries at or below it (or
    /// return them to the pool when their nonce shows they are not on the chain).
    pub fn finalize(p: *BlobPool, st: *State, number: u64) Allocator.Error!bool {
        return p.sweepLimbo(st, number);
    }

    fn find(p: *const BlobPool, vh: *const Hash, version: u8) ?struct { e: *const Entry, i: usize } {
        const l = p.by_vhash.get(vh.*) orelse return null;
        for (l.items) |e| {
            const sc = &e.sidecar.?;
            if (sc.version != version) continue;
            for (e.d.tx.blob_hashes.?, 0..) |h, i| if (std.mem.eql(u8, &h, vh)) return .{ .e = e, .i = i };
        }
        return null;
    }

    /// engine_getBlobsV1: per hash, the blob and its proof from a version-0 sidecar
    /// (pool or limbo), else null. The pointers stay valid until the pool changes.
    pub fn getBlobsV1(p: *const BlobPool, ar: Allocator, hashes: []const Hash) Allocator.Error![]?BlobAndProofV1 {
        const out = try ar.alloc(?BlobAndProofV1, hashes.len);
        for (out, hashes) |*o, *h| o.* = if (p.find(h, 0)) |f|
            .{ .blob = &f.e.sidecar.?.blobs[f.i], .proof = &f.e.sidecar.?.proofs[f.i] }
        else
            null;
        return out;
    }

    /// engine_getBlobsV2: the blob and 128 cell proofs for every hash, from version-1
    /// sidecars, or null if any one is missing (Osaka engine API). Pointers as V1.
    pub fn getBlobsV2(p: *const BlobPool, ar: Allocator, hashes: []const Hash) Allocator.Error!?[]BlobAndProofV2 {
        const out = try p.getBlobsV2Partial(ar, hashes);
        const res = try ar.alloc(BlobAndProofV2, hashes.len);
        for (res, out) |*r, o| r.* = o orelse return null;
        return res;
    }

    /// Like `getBlobsV2`, but per hash (null where missing).
    pub fn getBlobsV2Partial(p: *const BlobPool, ar: Allocator, hashes: []const Hash) Allocator.Error![]?BlobAndProofV2 {
        const out = try ar.alloc(?BlobAndProofV2, hashes.len);
        for (out, hashes) |*o, *h| o.* = if (p.find(h, 1)) |f|
            .{ .blob = &f.e.sidecar.?.blobs[f.i], .proofs = f.e.sidecar.?.proofs[f.i * blobtx.cells_per_blob ..][0..blobtx.cells_per_blob] }
        else
            null;
        return out;
    }
};


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const Verdict = kzg.Verdict;

const TestEnv = struct {
    st: State,
    head: blk.Header,
    cfg: blk.Config,

    fn init(env: *TestEnv, fork: @FieldType(blk.Config, "fork"), funded: []const Address) !void {
        env.st = State.init(testing.allocator);
        for (funded) |a| (try env.st.getOrCreate(a)).balance = 1 << 80;
        env.st.endTx();
        env.head = std.mem.zeroes(blk.Header);
        env.head.gas_limit = 30_000_000;
        env.head.gas_used = 15_000_000;
        env.head.base_fee = 1000; // next base fee 1000; excess blob gas 0 → blob base fee 1
        env.cfg = .{ .fork = fork, .chain_id = 1, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } };
    }

    fn setNonce(env: *TestEnv, a: Address, n: u64) !void {
        (try env.st.getOrCreate(a)).nonce = n;
        env.st.endTx();
    }
};

const Tx = struct {
    nonce: u64 = 0,
    tip: u256 = 1,
    cap: u256 = 2000,
    blob_cap: u256 = 10,
    blobs: usize = 1,
    seed: u64 = 1,
    version: u8 = 0,
};

fn mk(ar: Allocator, sk: *const [32]u8, t: Tx) ![]u8 {
    return (try blobtx.makeNetworkTx(ar, sk, 1, t.nonce, t.tip, t.cap, t.blob_cap, t.blobs, t.seed, t.version)).raw;
}

fn key(i: u8) [32]u8 {
    return @splat(0x50 + i);
}

fn addTo(p: *pool_mod.Pool, e: *TestEnv, raw: []const u8) pool_mod.AddError!Hash {
    return p.add(&e.st, &e.cfg, &e.head, raw);
}

test "blobpool: admission, sidecar version per fork, replacement +100 %, gapless nonces, caps, cumulative balance, reservation" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk = key(0);
    const a = try pool_mod.testAddress(&sk);
    var env: TestEnv = undefined;
    try env.init(.prague, &.{a});
    defer env.st.deinit();
    var p = pool_mod.Pool.init(testing.allocator, .{ .blob = .{ .max_per_account = 3 } });
    defer p.deinit();

    // Prague: a version-1 (cell proof) sidecar is not valid yet.
    try testing.expectError(error.SidecarVersionNotActive, addTo(&p, &env, try mk(ar, &sk, .{ .version = 1 })));
    // Gap: nonce 1 with nothing at 0.
    try testing.expectError(error.NonceGap, addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 1 })));
    const h0 = try addTo(&p, &env, try mk(ar, &sk, .{}));
    try testing.expectError(error.AlreadyKnown, addTo(&p, &env, try mk(ar, &sk, .{})));
    try testing.expectEqual(@as(usize, 1), p.blobs.count);
    try testing.expectEqual(@as(usize, 0), p.count);
    try testing.expect(p.get(h0) != null);
    // Fee cap below the base fee is accepted (ranked low), unlike plain txs.
    _ = try addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 1, .cap = 500, .tip = 1 }));
    // Replacement: +100 % on fee cap, tip and blob fee cap, each.
    try testing.expectError(error.ReplacementUnderpriced, addTo(&p, &env, try mk(ar, &sk, .{ .tip = 2, .cap = 4000, .blob_cap = 19, .seed = 2 })));
    try testing.expectError(error.ReplacementUnderpriced, addTo(&p, &env, try mk(ar, &sk, .{ .tip = 1, .cap = 4000, .blob_cap = 20, .seed = 2 })));
    try testing.expectError(error.ReplacementUnderpriced, addTo(&p, &env, try mk(ar, &sk, .{ .tip = 2, .cap = 3999, .blob_cap = 20, .seed = 2 })));
    const h0b = try addTo(&p, &env, try mk(ar, &sk, .{ .tip = 2, .cap = 4000, .blob_cap = 20, .seed = 2 }));
    try testing.expect(p.get(h0) == null and p.get(h0b) != null);
    try testing.expectEqual(@as(usize, 2), p.blobs.count);
    // Per-account cap (3 here; 16 by default).
    _ = try addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 2 }));
    try testing.expectError(error.SenderLimit, addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 3 })));
    // Address reservation: a plain tx from a blob sender is refused.
    try testing.expectError(error.AccountReserved, addTo(&p, &env, try pool_mod.signDynamicFee(ar, &sk, 1, 3, 1, 2000, 21000, @as(Address, @splat(1)), 0, "")));
    // Blob counts: 0 blobs, more than the fork's max per block.
    try testing.expectError(error.BlobTxNoBlobs, addTo(&p, &env, try mk(ar, &key(1), .{ .blobs = 0 })));
    env.cfg.blobs.max = 2;
    try testing.expectError(error.TooManyBlobs, addTo(&p, &env, try mk(ar, &key(1), .{ .blobs = 3 })));
    env.cfg.blobs.max = 9;
    try testing.expectEqual(@as(usize, 3 * (kzg.bytes_per_blob + 96)), p.blobs.bytes);

    // Cumulative balance: b can pay exactly two txs (cost = 21000·2000 + 131072·10).
    const skb = key(2);
    const b = try pool_mod.testAddress(&skb);
    (try env.st.getOrCreate(b)).balance = 2 * (21000 * 2000 + 131072 * 10);
    env.st.endTx();
    _ = try addTo(&p, &env, try mk(ar, &skb, .{}));
    _ = try addTo(&p, &env, try mk(ar, &skb, .{ .nonce = 1 }));
    try testing.expectError(error.InsufficientFunds, addTo(&p, &env, try mk(ar, &skb, .{ .nonce = 2 })));
    // A plain sender cannot add blob txs either.
    const skc = key(3);
    const c = try pool_mod.testAddress(&skc);
    (try env.st.getOrCreate(c)).balance = 1 << 80;
    env.st.endTx();
    _ = try addTo(&p, &env, try pool_mod.signDynamicFee(ar, &skc, 1, 0, 1, 2000, 21000, @as(Address, @splat(1)), 0, ""));
    try testing.expectError(error.AccountReserved, addTo(&p, &env, try mk(ar, &skc, .{ .nonce = 1 })));

    // Osaka: a version-0 sidecar is converted to cell proofs; version 1 accepted as is.
    env.cfg.fork = .osaka;
    const skd = key(4);
    const d = try pool_mod.testAddress(&skd);
    (try env.st.getOrCreate(d)).balance = 1 << 80;
    env.st.endTx();
    const hd0 = try addTo(&p, &env, try mk(ar, &skd, .{ .seed = 40 }));
    try testing.expectEqual(@as(u8, 1), p.get(hd0).?.sidecar.?.version);
    try testing.expectEqual(@as(usize, 128), p.get(hd0).?.sidecar.?.proofs.len);
    _ = try addTo(&p, &env, try mk(ar, &skd, .{ .nonce = 1, .seed = 41, .version = 1 }));
    // Osaka per-tx cap of 6 blobs (EIP-7594).
    try testing.expectError(error.TooManyBlobs, addTo(&p, &env, try mk(ar, &key(5), .{ .blobs = 7, .seed = 50, .version = 1 })));
    p.blobs.opts.convert_legacy = false;
    try testing.expectError(error.SidecarVersionNotActive, addTo(&p, &env, try mk(ar, &skd, .{ .nonce = 2, .seed = 42 })));
}

test "blobpool: mutated sidecars are rejected (wrong commitment, wrong cell proof, version byte 0x02)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk = key(0);
    const a = try pool_mod.testAddress(&sk);
    var env: TestEnv = undefined;
    try env.init(.osaka, &.{a});
    defer env.st.deinit();
    var p = pool_mod.Pool.init(testing.allocator, .{});
    defer p.deinit();
    const t = try blobtx.makeNetworkTx(ar, &sk, 1, 0, 1, 2000, 10, 2, 77, 1);

    // Wrong commitment (blob 1's commitment replaced by another blob's; the tx still
    // carries the original versioned hash → mismatch).
    var sc = try t.sidecar.clone(ar);
    var other: kzg.Blob = undefined;
    blobtx.testBlob(&other, 4242);
    @constCast(sc.commitments)[1] = try kzg.blobToCommitment(&other);
    try testing.expectError(error.VersionedHashMismatch, addTo(&p, &env, try blobtx.encode(ar, t.envelope, &sc)));
    // Wrong commitment that matches a re-signed tx's hash: the cell proofs fail.
    {
        var hs: [2]Hash = undefined;
        for (&hs, sc.commitments) |*h, *c| h.* = blobtx.versionedHash(c);
        const env2 = try blobtx.signBlobTx(ar, &sk, 1, 0, 1, 2000, 21000, @splat(0x77), 0, 10, &hs);
        try testing.expectError(error.InvalidBlobProof, addTo(&p, &env, try blobtx.encode(ar, env2, &sc)));
    }
    // Wrong cell proof.
    sc = try t.sidecar.clone(ar);
    @constCast(sc.proofs)[200] = sc.proofs[201];
    try testing.expectError(error.InvalidBlobProof, addTo(&p, &env, try blobtx.encode(ar, t.envelope, &sc)));
    // Wrapper version byte 0x02.
    sc = t.sidecar;
    sc.version = 2;
    try testing.expectError(error.UnsupportedWrapperVersion, addTo(&p, &env, try blobtx.encode(ar, t.envelope, &sc)));
    // Versioned hash version byte 0x02 (signed into the tx).
    {
        var hs: [2]Hash = undefined;
        for (&hs, t.sidecar.commitments) |*h, *c| h.* = blobtx.versionedHash(c);
        hs[0][0] = 0x02;
        const env2 = try blobtx.signBlobTx(ar, &sk, 1, 0, 1, 2000, 21000, @splat(0x77), 0, 10, &hs);
        try testing.expectError(error.InvalidVersionedHash, addTo(&p, &env, try blobtx.encode(ar, env2, &t.sidecar)));
    }
    try testing.expectEqual(@as(usize, 0), p.blobs.count);
    // The unmutated tx is fine.
    _ = try addTo(&p, &env, t.raw);
    try testing.expectEqual(@as(usize, 1), p.blobs.count);
}

test "blobpool: byte cap evicts by blob fee (vs blob base fee), then tip" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var keys: [6][32]u8 = undefined;
    var addrs: [6]Address = undefined;
    for (&keys, &addrs, 0..) |*k, *ad, i| {
        k.* = key(@intCast(10 + i));
        ad.* = try pool_mod.testAddress(k);
    }
    var env: TestEnv = undefined;
    try env.init(.prague, &addrs);
    defer env.st.deinit();
    const one = kzg.bytes_per_blob + 96;
    var p = pool_mod.Pool.init(testing.allocator, .{ .blob = .{ .max_bytes = 3 * one } });
    defer p.deinit();
    const cap: u256 = 1_000_000; // exec fee far above the base fee: the blob fee decides
    const A = try addTo(&p, &env, try mk(ar, &keys[0], .{ .cap = cap, .blob_cap = 100, .seed = 1 }));
    const B = try addTo(&p, &env, try mk(ar, &keys[1], .{ .cap = cap, .blob_cap = 1, .seed = 2 }));
    const C = try addTo(&p, &env, try mk(ar, &keys[2], .{ .cap = cap, .blob_cap = 4, .seed = 3 }));
    try testing.expectEqual(@as(usize, 3 * one), p.blobs.bytes);
    const b_vh = [_]Hash{p.get(B).?.d.tx.blob_hashes.?[0]};
    // D (blob fee cap 100) evicts B (blob fee cap = the blob base fee: lowest).
    const D = try addTo(&p, &env, try mk(ar, &keys[3], .{ .cap = cap, .blob_cap = 100, .seed = 4 }));
    try testing.expect(p.get(B) == null and p.get(A) != null and p.get(C) != null and p.get(D) != null);
    try testing.expect((try p.blobs.getBlobsV1(ar, &b_vh))[0] == null); // index followed
    // E ranks below everyone: rejected, nothing evicted.
    try testing.expectError(error.Underpriced, addTo(&p, &env, try mk(ar, &keys[4], .{ .cap = cap, .blob_cap = 1, .seed = 5 })));
    try testing.expectEqual(@as(usize, 3), p.blobs.count);
    // F: same blob fee bucket as C, higher tip → C goes.
    const F = try addTo(&p, &env, try mk(ar, &keys[5], .{ .cap = cap, .tip = 50, .blob_cap = 4, .seed = 6 }));
    try testing.expect(p.get(C) == null and p.get(F) != null);
    try testing.expectEqual(@as(usize, 3 * one), p.blobs.bytes);
    const f_vh = [_]Hash{p.get(F).?.d.tx.blob_hashes.?[0]};
    try testing.expect((try p.blobs.getBlobsV1(ar, &f_vh))[0] != null);
}

test "blobpool: inclusion → limbo, getBlobs, reorg re-injects, new head re-validates, finality frees" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk = key(0);
    const a = try pool_mod.testAddress(&sk);
    var env: TestEnv = undefined;
    try env.init(.osaka, &.{a});
    defer env.st.deinit();
    var p = pool_mod.Pool.init(testing.allocator, .{});
    defer p.deinit();
    const h0 = try addTo(&p, &env, try mk(ar, &sk, .{ .blobs = 2, .seed = 1, .version = 1 }));
    const h1 = try addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 1, .seed = 2, .version = 1 }));
    const h2 = try addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 2, .seed = 3, .version = 1 }));
    const tx0 = p.get(h0).?.d;
    const vhs = try ar.dupe(Hash, tx0.tx.blob_hashes.?);
    // getBlobsV2: all present → blobs + 128 cell proofs; V1 finds nothing (Osaka sidecars).
    {
        const r = (try p.blobs.getBlobsV2(ar, vhs)).?;
        const sc0 = &p.get(h0).?.sidecar.?;
        try testing.expectEqualSlices(u8, &sc0.blobs[1], r[1].blob);
        const cells = try ar.create([128]kzg.Cell);
        try kzg.computeCells(r[1].blob, cells);
        try testing.expectEqual(Verdict.valid, try kzg.verifyCellProofBatch(&.{sc0.commitments[1]}, &.{5}, &.{cells[5]}, &.{r[1].proofs[5]}));
        try testing.expect((try p.blobs.getBlobsV1(ar, vhs))[0] == null);
        const missing = [_]Hash{ vhs[0], @splat(0x01) };
        try testing.expect((try p.blobs.getBlobsV2(ar, &missing)) == null);
        const partial = try p.blobs.getBlobsV2Partial(ar, &missing);
        try testing.expect(partial[0] != null and partial[1] == null);
    }

    // Block 1 includes tx 0 → limbo; the head's nonce is 1.
    var b1 = std.mem.zeroes(blk.Block);
    b1.header.number = 1;
    b1.txs = &.{tx0};
    const v0 = p.version;
    p.removeIncluded(&b1);
    try testing.expect(p.version != v0);
    try testing.expect(p.get(h0) == null and p.get(h1) != null);
    try testing.expectEqual(@as(usize, 2), p.blobs.count);
    try testing.expectEqual(@as(usize, 1), p.blobs.limbo.items.len);
    try testing.expect((try p.blobs.getBlobsV2(ar, vhs)) != null); // served from the limbo
    try env.setNonce(a, 1);
    try p.onNewHead(&env.st, &env.cfg, &env.head);
    try testing.expectEqual(@as(usize, 1), p.blobs.limbo.items.len);
    try testing.expectEqual(@as(usize, 2), p.blobs.count);

    // Reorg: the new head does not contain block 1 (nonce back to 0) → tx 0 re-injected.
    try env.setNonce(a, 0);
    try p.onNewHead(&env.st, &env.cfg, &env.head);
    try testing.expectEqual(@as(usize, 0), p.blobs.limbo.items.len);
    try testing.expectEqual(@as(usize, 3), p.blobs.count);
    try testing.expectEqual(@as(u64, 0), p.blobs.pending(a)[0].d.tx.nonce);

    // A head where the account nonce jumped to 2 (txs 0, 1 mined elsewhere): stale ones dropped.
    try env.setNonce(a, 2);
    try p.onNewHead(&env.st, &env.cfg, &env.head);
    try testing.expectEqual(@as(usize, 1), p.blobs.count);
    try testing.expect(p.get(h2) != null);
    // Balance drop: tx 2 no longer affordable → dropped on the next head.
    (try env.st.getOrCreate(a)).balance = 100;
    env.st.endTx();
    try p.onNewHead(&env.st, &env.cfg, &env.head);
    try testing.expectEqual(@as(usize, 0), p.blobs.count);
    try testing.expectEqual(@as(usize, 0), p.blobs.bytes);
    try testing.expectEqual(@as(usize, 0), p.blobs.by_vhash.count());

    // Finality: limbo entries at or below it are freed.
    (try env.st.getOrCreate(a)).balance = 1 << 80;
    env.st.endTx();
    const h3 = try addTo(&p, &env, try mk(ar, &sk, .{ .nonce = 2, .seed = 9, .version = 1 }));
    var b2 = std.mem.zeroes(blk.Block);
    b2.header.number = 2;
    b2.txs = &.{p.get(h3).?.d};
    p.removeIncluded(&b2);
    try env.setNonce(a, 3);
    try p.onNewHead(&env.st, &env.cfg, &env.head);
    try testing.expectEqual(@as(usize, 1), p.blobs.limbo.items.len);
    try p.finalize(&env.st, 1);
    try testing.expectEqual(@as(usize, 1), p.blobs.limbo.items.len);
    try p.finalize(&env.st, 2);
    try testing.expectEqual(@as(usize, 0), p.blobs.limbo.items.len);
    try testing.expectEqual(@as(usize, 0), p.blobs.limbo_bytes);
    try testing.expectEqual(@as(usize, 0), p.blobs.by_vhash.count());
}

test "blobpool: version-0 sidecars are converted when the head reaches Osaka" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk = key(0);
    const a = try pool_mod.testAddress(&sk);
    var env: TestEnv = undefined;
    try env.init(.prague, &.{a});
    defer env.st.deinit();
    var p = pool_mod.Pool.init(testing.allocator, .{});
    defer p.deinit();
    const h = try addTo(&p, &env, try mk(ar, &sk, .{ .seed = 5 }));
    const vh = [_]Hash{p.get(h).?.d.tx.blob_hashes.?[0]};
    try testing.expect((try p.blobs.getBlobsV1(ar, &vh))[0] != null);
    try testing.expect((try p.blobs.getBlobsV2(ar, &vh)) == null);
    env.cfg.fork = .osaka;
    try p.onNewHead(&env.st, &env.cfg, &env.head);
    const sc = p.get(h).?.sidecar.?;
    try testing.expectEqual(@as(u8, 1), sc.version);
    try blobtx.verify(testing.allocator, &sc, p.get(h).?.d.tx.blob_hashes.?);
    try testing.expect((try p.blobs.getBlobsV2(ar, &vh)) != null);
    try testing.expect((try p.blobs.getBlobsV1(ar, &vh))[0] == null);
}
