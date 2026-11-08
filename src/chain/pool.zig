//! Transaction pool (minimal, in memory) for block building.
//!
//! `add` decodes a raw transaction (the `eth_sendRawTransaction` form: a legacy
//! RLP list or `type ‖ rlp(fields)`), recovers the sender and checks it against
//! the head state:
//!   * chain id (decoder), signature (decoder);
//!   * nonce ≥ the account nonce (a gap is allowed: such a tx waits, unminable,
//!     until the gap is filled), nonce < 2^64-1;
//!   * sender is an EOA (no code, or an EIP-7702 delegation);
//!   * gas limit ≥ intrinsic gas and ≥ the EIP-7623 floor, ≤ the head's gas
//!     limit, ≤ 2^24 under Osaka (EIP-7825); initcode size (EIP-3860);
//!   * fee cap (`maxFeePerGas`, or `gasPrice`) ≥ the next block's base fee, tip ≤ fee cap;
//!   * balance ≥ gas·feeCap + value (+ blob gas · maxFeePerBlobGas), per tx;
//!   * same sender + nonce as a pooled tx: a replacement must raise both the fee
//!     cap and the tip by ≥ `price_bump_percent` (10 %, as geth), else rejected;
//!   * at most `max_per_sender` txs per sender and `max_total` overall (no
//!     eviction: a full pool rejects).
//!   * **Blob transactions (type 3)** are accepted only in their network form
//!     (`blobtx`: EIP-4844 blobs + commitments + proofs, or the Osaka EIP-7594
//!     form with 128 cell proofs per blob) and go to the blob pool
//!     (`blobpool.BlobPool`, `Pool.blobs`: KZG-verified sidecars, gapless nonces,
//!     +100 % replacement bump, cumulative balance, 16 per account, byte cap with
//!     fee-ranked eviction, limbo for included txs; see that file). The shared
//!     checks above run first, except the fee cap >= base fee rule (the blob pool
//!     ranks underpriced txs instead, as geth). A canonical type-3 tx without a
//!     sidecar is rejected (`error.BlobSidecarMissing`): a proposer must hand the
//!     CL the blobs of every blob tx it includes (`blobsBundle`).
//!     `Options.accept_blobs_without_sidecar` is a test switch for the builder
//!     harness only (fixture blob txs, which have no blobs: they go to the plain
//!     pool); a node never sets it. A sender has either plain or blob txs pooled,
//!     never both (`error.AccountReserved`, geth's address reservation).
//!
//! Ordering for the builder (`Iterator`): per sender strictly by nonce, the
//! candidate being the tx whose nonce equals the account nonce in the block
//! being built (contiguous only; re-read after every tx, so EIP-7702 nonce
//! bumps inside the block are followed);
//! across senders the highest effective tip first (`min(tip, feeCap − baseFee)`),
//! ties by arrival order. A sender whose next tx fails is dropped for the rest
//! of the block (`pop`, as geth's `commitTransactions`).
//!
//! Inclusion: `removeIncluded(block)` drops, per sender of each included tx,
//! every pooled tx with a nonce ≤ the included one (blob txs: into the blob
//! pool's limbo). `onNewHead(st, cfg, head)` re-validates against a new head
//! (plain txs: stale nonces dropped; blob txs: see `blobpool`, incl. limbo
//! re-injection after a reorg). Plain txs of dropped blocks are not re-injected.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const blk = @import("block.zig");
const txdec = @import("tx.zig");
const state_mod = @import("../evm/state.zig");
const evm_tx = @import("../evm/transaction.zig");
const interp = @import("../evm/interpreter.zig");
const blobtx = @import("blobtx.zig");
pub const blobpool = @import("blobpool.zig");
const State = state_mod.State;
const Address = P.Address;
const Hash = P.Hash;

pub const Options = struct {
    max_per_sender: usize = 64,
    max_total: usize = 4096,
    price_bump_percent: u64 = 10,
    /// Test only (see the file comment).
    accept_blobs_without_sidecar: bool = false,
    blob: blobpool.Options = .{},
};

pub const AddError = txdec.Error || blobpool.AddError || error{
    BlobSidecarMissing,
    NotNetworkForm,
    UnsupportedWrapperVersion,
    InvalidSidecarItem,
    MalformedBlob,
    AccountReserved,
    AlreadyKnown,
    NonceTooLow,
    NonceMax,
    SenderNotEoa,
    IntrinsicGasTooLow,
    GasLimitTooHigh,
    InitcodeTooLarge,
    TipAboveFeeCap,
    FeeCapBelowBaseFee,
    InsufficientFunds,
    ReplacementUnderpriced,
    SenderLimit,
    PoolFull,
};

/// Human-readable reason for an `eth_sendRawTransaction` error.
pub fn reason(e: AddError) []const u8 {
    return switch (e) {
        error.BlobSidecarMissing => "blob transaction without sidecar (send the network form)",
        error.NotNetworkForm, error.InvalidSidecarItem => "invalid blob transaction sidecar encoding",
        error.UnsupportedWrapperVersion => "unsupported blob sidecar wrapper version",
        error.AccountReserved => "address already reserved (plain and blob txs cannot be mixed)",
        error.BlobTxNoBlobs => "blobless blob transaction",
        error.TooManyBlobs => "too many blobs in transaction",
        error.InvalidVersionedHash => "invalid blob versioned hash version",
        error.SidecarVersionNotActive => "blob sidecar version not valid at this fork",
        error.SidecarCountMismatch => "blob sidecar counts do not match the versioned hashes",
        error.VersionedHashMismatch => "blob versioned hash does not match its commitment",
        error.InvalidBlobProof, error.MalformedBlob => "invalid blob proof",
        error.TrustedSetupLoadFailed => "kzg trusted setup unavailable",
        error.NonceGap => "nonce too high (blob transactions must be gapless)",
        error.Underpriced => "blob pool full: transaction underpriced",
        error.AlreadyKnown => "already known",
        error.NonceTooLow => "nonce too low",
        error.NonceMax => "nonce has max value",
        error.SenderNotEoa => "sender not an eoa",
        error.IntrinsicGasTooLow => "intrinsic gas too low",
        error.GasLimitTooHigh => "exceeds block gas limit",
        error.InitcodeTooLarge => "max initcode size exceeded",
        error.TipAboveFeeCap => "max priority fee per gas higher than max fee per gas",
        error.FeeCapBelowBaseFee => "max fee per gas less than block base fee",
        error.InsufficientFunds => "insufficient funds for gas * price + value",
        error.ReplacementUnderpriced => "replacement transaction underpriced",
        error.SenderLimit => "too many pooled transactions from this sender",
        error.PoolFull => "txpool is full",
        error.WrongChainId => "invalid chain id",
        error.InvalidSignature => "invalid transaction signature",
        error.OutOfMemory => "out of memory",
        else => "invalid transaction encoding",
    };
}

pub const Entry = struct {
    arena: std.heap.ArenaAllocator,
    d: txdec.Decoded,
    /// Arrival order (tie-break between equal tips).
    seq: u64,
    /// Blob txs (blob pool entries only): the verified sidecar, in `arena`.
    sidecar: ?blobtx.Sidecar = null,

    pub fn blobBytes(e: *const Entry) usize {
        return if (e.sidecar) |*s| s.byteSize() else 0;
    }

    pub fn feeCap(e: *const Entry) u256 {
        return e.d.tx.gas_price orelse e.d.tx.max_fee;
    }
    pub fn tipCap(e: *const Entry) u256 {
        return e.d.tx.gas_price orelse e.d.tx.max_priority_fee;
    }
    /// Effective miner tip per gas at `base_fee`; null if the fee cap is below it.
    pub fn effectiveTip(e: *const Entry, base_fee: u256) ?u256 {
        const cap = e.feeCap();
        if (cap < base_fee) return null;
        return @min(e.tipCap(), cap - base_fee);
    }
};

/// Decode a raw transaction (legacy list or typed envelope) with the strictness of a block body.
pub fn decodeRaw(ar: Allocator, raw: []const u8, chain_id: u256) txdec.Error!txdec.Decoded {
    if (raw.len == 0) return error.InvalidTxType;
    const item: rlp.Item = if (raw[0] >= 0xc0) try rlp.validate(raw) else b: {
        if (raw[0] >= 0x7f) return error.InvalidTxType;
        _ = try rlp.validate(raw[1..]);
        break :b .{ .kind = .bytes, .payload = raw, .raw = raw };
    };
    return txdec.decode(ar, item, chain_id);
}

pub const Pool = struct {
    gpa: Allocator,
    opts: Options,
    /// Per sender, sorted by nonce (no duplicates).
    senders: std.AutoArrayHashMapUnmanaged(Address, std.ArrayList(*Entry)) = .empty,
    by_hash: std.AutoHashMapUnmanaged(Hash, *Entry) = .empty,
    count: usize = 0,
    next_seq: u64 = 0,
    /// Bumped on every change (the builder rebuilds when it moved).
    version: u64 = 0,
    /// Blob txs (type 3 with sidecars). `count` above is the plain txs only.
    blobs: blobpool.BlobPool,

    pub fn init(gpa: Allocator, opts: Options) Pool {
        return .{ .gpa = gpa, .opts = opts, .blobs = .init(gpa, opts.blob) };
    }

    pub fn deinit(p: *Pool) void {
        for (p.senders.values()) |*list| {
            for (list.items) |e| p.freeEntry(e);
            list.deinit(p.gpa);
        }
        p.senders.deinit(p.gpa);
        p.by_hash.deinit(p.gpa);
        p.blobs.deinit();
    }

    fn freeEntry(p: *Pool, e: *Entry) void {
        e.arena.deinit();
        p.gpa.destroy(e);
    }

    pub fn get(p: *const Pool, hash: Hash) ?*const Entry {
        return p.by_hash.get(hash) orelse p.blobs.get(hash);
    }

    /// Validate `raw` against `st` (the head state; read only), whose block is
    /// `head`, under `cfg` (the fork of the next block), and pool it. Returns
    /// the tx hash.
    pub fn add(p: *Pool, st: *State, cfg: *const blk.Config, head: *const blk.Header, raw: []const u8) AddError!Hash {
        if (blobtx.isNetworkForm(raw)) return p.addBlob(st, cfg, head, raw);
        const e = try p.gpa.create(Entry);
        e.* = .{ .arena = .init(p.gpa), .d = undefined, .seq = 0 };
        var keep = false;
        defer if (!keep) p.freeEntry(e);
        const ar = e.arena.allocator();
        e.d = try decodeRaw(ar, try ar.dupe(u8, raw), cfg.chain_id);
        const tx = &e.d.tx;

        if (tx.blob_hashes != null and !p.opts.accept_blobs_without_sidecar) return error.BlobSidecarMissing;
        try p.sharedChecks(e, st, cfg, head);
        if (p.blobs.hasAccount(tx.sender)) return error.AccountReserved;
        if (e.feeCap() < blk.baseFee(head)) return error.FeeCapBelowBaseFee;
        const blob_gas: u64 = if (tx.blob_hashes) |hs| evm_tx.blob_gas_per_blob * hs.len else 0;
        const cost: u512 = @as(u512, tx.gas_limit) * e.feeCap() + tx.value + @as(u512, blob_gas) * tx.max_fee_per_blob_gas;
        if (cost > st.balance(tx.sender)) return error.InsufficientFunds;

        const gop = try p.senders.getOrPut(p.gpa, tx.sender);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        const list = gop.value_ptr;
        errdefer if (list.items.len == 0) {
            list.deinit(p.gpa);
            _ = p.senders.swapRemove(tx.sender);
        };
        // Position by nonce; a same-nonce entry is a replacement.
        var i: usize = 0;
        while (i < list.items.len and list.items[i].d.tx.nonce < tx.nonce) i += 1;
        if (i < list.items.len and list.items[i].d.tx.nonce == tx.nonce) {
            const old = list.items[i];
            if (!bumped(e.feeCap(), old.feeCap(), p.opts.price_bump_percent) or
                !bumped(e.tipCap(), old.tipCap(), p.opts.price_bump_percent)) return error.ReplacementUnderpriced;
            try p.by_hash.put(p.gpa, e.d.hash, e);
            _ = p.by_hash.remove(old.d.hash);
            list.items[i] = e;
            p.freeEntry(old);
        } else {
            if (list.items.len >= p.opts.max_per_sender) return error.SenderLimit;
            if (p.count >= p.opts.max_total) return error.PoolFull;
            try p.by_hash.ensureUnusedCapacity(p.gpa, 1);
            try list.insert(p.gpa, i, e);
            p.by_hash.putAssumeCapacity(e.d.hash, e);
            p.count += 1;
        }
        e.seq = p.next_seq;
        p.next_seq += 1;
        p.version += 1;
        keep = true;
        return e.d.hash;
    }

    /// Checks common to plain and blob txs (see the file comment).
    fn sharedChecks(p: *const Pool, e: *const Entry, st: *State, cfg: *const blk.Config, head: *const blk.Header) AddError!void {
        const tx = &e.d.tx;
        if (p.by_hash.contains(e.d.hash) or p.blobs.by_hash.contains(e.d.hash)) return error.AlreadyKnown;
        if (tx.nonce == std.math.maxInt(u64)) return error.NonceMax;
        if (tx.nonce < st.nonce(tx.sender)) return error.NonceTooLow;
        const code = st.code(tx.sender);
        if (code.len != 0 and state_mod.delegationTarget(code) == null) return error.SenderNotEoa;
        const ig = evm_tx.intrinsicGas(tx);
        if (tx.gas_limit < ig.gas or tx.gas_limit < ig.floor) return error.IntrinsicGasTooLow;
        if (tx.gas_limit > head.gas_limit) return error.GasLimitTooHigh;
        if (cfg.fork.atLeast(.osaka) and tx.gas_limit > evm_tx.max_tx_gas_osaka) return error.GasLimitTooHigh;
        if (tx.to == null and tx.data.len > interp.max_initcode_size) return error.InitcodeTooLarge;
        if (tx.gas_price == null and tx.max_priority_fee > tx.max_fee) return error.TipAboveFeeCap;
    }

    /// A network-form blob tx (`blobtx`) -> the blob pool.
    fn addBlob(p: *Pool, st: *State, cfg: *const blk.Config, head: *const blk.Header, raw: []const u8) AddError!Hash {
        const e = try p.gpa.create(Entry);
        e.* = .{ .arena = .init(p.gpa), .d = undefined, .seq = 0 };
        var handed = false;
        defer if (!handed) p.freeEntry(e);
        const net = blobtx.decode(e.arena.allocator(), raw, cfg.chain_id) catch |x| return switch (x) {
            error.SidecarCountMismatch, error.VersionedHashMismatch, error.InvalidBlobProof, error.TrustedSetupLoadFailed => error.InvalidSidecarItem,
            else => |y| y,
        };
        e.d = net.d;
        e.sidecar = net.sidecar;
        try p.sharedChecks(e, st, cfg, head);
        if (p.senders.contains(e.d.tx.sender)) return error.AccountReserved;
        e.seq = p.next_seq;
        handed = true; // the blob pool owns (and frees) it from here
        try p.blobs.add(st, cfg, head, e, false);
        p.next_seq += 1;
        p.version += 1;
        return e.d.hash;
    }

    fn bumped(new: u256, old: u256, pct: u64) bool {
        return @as(u512, new) * 100 >= @as(u512, old) * (100 + pct);
    }

    /// Drop every pooled tx made stale by `block`: per sender of an included
    /// tx, all nonces ≤ the included nonce.
    pub fn removeIncluded(p: *Pool, block: *const blk.Block) void {
        for (block.txs) |*d| p.removeUpTo(d.tx.sender, d.tx.nonce);
        if (p.blobs.removeIncluded(block)) p.version += 1;
    }

    /// The head moved (new block or reorg) to `head`, state `st`, fork `cfg`:
    /// plain txs with a nonce below the account nonce are dropped; the blob pool
    /// re-validates (and re-injects limbo txs a reorg dropped from the chain).
    pub fn onNewHead(p: *Pool, st: *State, cfg: *const blk.Config, head: *const blk.Header) Allocator.Error!void {
        var k: usize = 0;
        while (k < p.senders.count()) {
            const sender = p.senders.keys()[k];
            const n0 = st.nonce(sender);
            const had = p.senders.count();
            if (n0 > 0) p.removeUpTo(sender, n0 - 1);
            if (p.senders.count() == had) k += 1;
        }
        const r = try p.blobs.onNewHead(st, cfg, head);
        if (r.changed) p.version += 1;
    }

    /// Finality reached block `number` (call after `onNewHead`): the blob pool's
    /// limbo entries at or below it are released.
    pub fn finalize(p: *Pool, st: *State, number: u64) Allocator.Error!void {
        if (try p.blobs.finalize(st, number)) p.version += 1;
    }

    /// Drop the sender's pooled txs with nonce ≤ `nonce`.
    pub fn removeUpTo(p: *Pool, sender: Address, nonce: u64) void {
        const list = p.senders.getPtr(sender) orelse return;
        var n: usize = 0;
        while (n < list.items.len and list.items[n].d.tx.nonce <= nonce) n += 1;
        if (n == 0) return;
        for (list.items[0..n]) |e| {
            _ = p.by_hash.remove(e.d.hash);
            p.freeEntry(e);
        }
        list.replaceRangeAssumeCapacity(0, n, &.{});
        p.count -= n;
        p.version += 1;
        if (list.items.len == 0) {
            list.deinit(p.gpa);
            _ = p.senders.swapRemove(sender);
        }
    }

    /// Builder view: best executable tx first, over the state `st` the block
    /// is being built on (which must outlive the iterator; account nonces are
    /// read from it at every `peek`). Memory from `ar`. The pool must not
    /// change while the iterator is in use.
    pub fn iterator(p: *const Pool, ar: Allocator, st: *State, base_fee: u256) Allocator.Error!Iterator {
        const n = p.senders.count();
        const heads = try ar.alloc(Iterator.Head, n + p.blobs.accounts.count());
        for (heads[0..n], p.senders.keys(), p.senders.values()) |*h, sender, list| h.* = .{ .sender = sender, .txs = list.items };
        for (heads[n..], p.blobs.accounts.keys(), p.blobs.accounts.values()) |*h, sender, list| h.* = .{ .sender = sender, .txs = list.items };
        return .{ .heads = heads, .st = st, .base_fee = base_fee };
    }
};

/// The tx source the builder consumes: `peek` the best candidate, then either
/// `shift` (included) or `pop` (failed: drop the sender for this block).
/// A sender's candidate is its pooled tx whose nonce equals the account nonce
/// *now* (read at every `peek`), so a nonce raised inside the block by an
/// EIP-7702 authorization (self-sponsored, or a later tx of an authority)
/// still lines up; a sender without such a tx waits.
pub const Iterator = struct {
    const Head = struct { sender: Address, txs: []const *Entry, i: usize = 0, done: bool = false };
    heads: []Head,
    st: *State,
    base_fee: u256,
    cur: ?usize = null,

    pub fn peek(it: *Iterator) ?*const txdec.Decoded {
        var best: ?usize = null;
        var best_tip: u256 = 0;
        var best_seq: u64 = 0;
        for (it.heads, 0..) |*h, k| {
            if (h.done) continue;
            const want = it.st.nonce(h.sender);
            while (h.i < h.txs.len and h.txs[h.i].d.tx.nonce < want) h.i += 1;
            if (h.i == h.txs.len) {
                h.done = true;
                continue;
            }
            const e = h.txs[h.i];
            if (e.d.tx.nonce != want) continue; // gap: not executable (yet)
            const tip = e.effectiveTip(it.base_fee) orelse {
                h.done = true; // fee cap below the base fee: nothing from this sender fits
                continue;
            };
            if (best == null or tip > best_tip or (tip == best_tip and e.seq < best_seq)) {
                best = k;
                best_tip = tip;
                best_seq = e.seq;
            }
        }
        it.cur = best;
        const k = best orelse return null;
        return &it.heads[k].txs[it.heads[k].i].d;
    }

    /// The sidecar of the candidate `peek` returned (null for plain txs and for
    /// blob txs admitted without one through the test switch).
    pub fn sidecar(it: *const Iterator) ?*const blobtx.Sidecar {
        const k = it.cur orelse return null;
        const e = it.heads[k].txs[it.heads[k].i];
        return if (e.sidecar) |*s| s else null;
    }

    pub fn shift(it: *Iterator) void {
        it.heads[it.cur.?].i += 1;
    }

    pub fn pop(it: *Iterator) void {
        it.heads[it.cur.?].done = true;
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;
const secp = @import("../p2p/secp.zig");

/// Test helper: a signed EIP-1559 tx (`0x02 ‖ rlp(...)`) in `ar`.
pub fn signDynamicFee(ar: Allocator, sk: *const [32]u8, chain_id: u256, nonce: u64, tip: u256, fee_cap: u256, gas: u64, to: ?Address, value: u256, data: []const u8) ![]const u8 {
    var fields: std.ArrayList(u8) = .empty;
    try rlp.appendUint(&fields, ar, chain_id);
    try rlp.appendUint(&fields, ar, nonce);
    try rlp.appendUint(&fields, ar, tip);
    try rlp.appendUint(&fields, ar, fee_cap);
    try rlp.appendUint(&fields, ar, gas);
    try rlp.appendBytes(&fields, ar, if (to) |*t| t else "");
    try rlp.appendUint(&fields, ar, value);
    try rlp.appendBytes(&fields, ar, data);
    try rlp.appendListHeader(&fields, ar, 0); // empty access list
    var unsigned: std.ArrayList(u8) = .empty;
    try unsigned.append(ar, 2);
    try rlp.appendListHeader(&unsigned, ar, fields.items.len);
    try unsigned.appendSlice(ar, fields.items);
    const msg = P.keccak(unsigned.items);
    const sig = try secp.sign(sk, &msg);
    try rlp.appendUint(&fields, ar, sig[64]);
    try rlp.appendUint(&fields, ar, P.u256FromSlice(sig[0..32]));
    try rlp.appendUint(&fields, ar, P.u256FromSlice(sig[32..64]));
    var out: std.ArrayList(u8) = .empty;
    try out.append(ar, 2);
    try rlp.appendListHeader(&out, ar, fields.items.len);
    try out.appendSlice(ar, fields.items);
    return out.items;
}

pub fn testAddress(sk: *const [32]u8) !Address {
    const pk = try secp.publicKey(sk);
    return P.keccak(&pk)[12..32].*;
}

const TestEnv = struct {
    st: State,
    head: blk.Header,
    cfg: blk.Config,
};

fn testEnv(env: *TestEnv, funded: []const Address) !void {
    env.st = State.init(testing.allocator);
    for (funded) |a| (try env.st.getOrCreate(a)).balance = 1 << 80;
    env.st.endTx();
    env.head = std.mem.zeroes(blk.Header);
    env.head.gas_limit = 30_000_000;
    env.head.gas_used = 15_000_000;
    env.head.base_fee = 1000; // next base fee: 1000 (at target)
    env.cfg = .{ .fork = .osaka, .chain_id = 1, .blobs = .{ .target = 6, .max = 9, .update_fraction = 5_007_716 } };
}

test "pool: validity checks, replacement, caps" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk_a: [32]u8 = @splat(0x11);
    const sk_b: [32]u8 = @splat(0x22);
    const a = try testAddress(&sk_a);
    var env: TestEnv = undefined;
    try testEnv(&env, &.{a});
    defer env.st.deinit();
    (try env.st.getOrCreate(a)).nonce = 5;
    env.st.endTx();
    const to: Address = @splat(0x77);
    var pool = Pool.init(testing.allocator, .{ .max_per_sender = 3, .max_total = 4 });
    defer pool.deinit();
    const S = struct {
        fn tx(ar_: Allocator, sk: *const [32]u8, nonce: u64, tip: u256, cap: u256, gas: u64) ![]const u8 {
            return signDynamicFee(ar_, sk, 1, nonce, tip, cap, gas, @as(Address, @splat(0x77)), 1, "");
        }
    };
    _ = to;
    const ad = struct {
        fn f(p: *Pool, e: *TestEnv, raw: []const u8) AddError!Hash {
            return p.add(&e.st, &e.cfg, &e.head, raw);
        }
    }.f;

    try testing.expectError(error.NonceTooLow, ad(&pool, &env, try S.tx(ar, &sk_a, 4, 1, 2000, 21000)));
    try testing.expectError(error.IntrinsicGasTooLow, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 1, 2000, 20999)));
    try testing.expectError(error.FeeCapBelowBaseFee, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 1, 999, 21000)));
    try testing.expectError(error.TipAboveFeeCap, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 3000, 2000, 21000)));
    try testing.expectError(error.GasLimitTooHigh, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 1, 2000, (1 << 24) + 1)));
    try testing.expectError(error.InsufficientFunds, ad(&pool, &env, try S.tx(ar, &sk_b, 0, 1, 2000, 21000))); // b unfunded
    try testing.expectError(error.WrongChainId, ad(&pool, &env, try signDynamicFee(ar, &sk_a, 2, 5, 1, 2000, 21000, @as(Address, @splat(1)), 0, "")));
    try testing.expectError(error.Truncated, ad(&pool, &env, "\x02\xc1"));
    try testing.expectEqual(@as(usize, 0), pool.count);

    // A nonce gap is accepted (queued) but not executable.
    _ = try ad(&pool, &env, try S.tx(ar, &sk_a, 7, 5, 2000, 21000));
    {
        var it = try pool.iterator(ar, &env.st, 1000);
        try testing.expect(it.peek() == null);
    }
    const h5 = try ad(&pool, &env, try S.tx(ar, &sk_a, 5, 5, 2000, 21000));
    try testing.expectError(error.AlreadyKnown, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 5, 2000, 21000)));
    // Replacement: +10 % on both caps required.
    try testing.expectError(error.ReplacementUnderpriced, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 5, 2199, 21000)));
    try testing.expectError(error.ReplacementUnderpriced, ad(&pool, &env, try S.tx(ar, &sk_a, 5, 4, 2200, 21000)));
    const h5b = try ad(&pool, &env, try S.tx(ar, &sk_a, 5, 6, 2200, 21000));
    try testing.expect(pool.get(h5) == null and pool.get(h5b) != null);
    try testing.expectEqual(@as(usize, 2), pool.count);
    {
        // 5 executable, 7 still behind the gap (6 missing).
        // (The builder executes each tx; here the nonce bump stands in for it.)
        const cp = env.st.checkpoint();
        defer env.st.revert(cp);
        var it = try pool.iterator(ar, &env.st, 1000);
        try testing.expectEqual(@as(u64, 5), it.peek().?.tx.nonce);
        it.shift();
        try env.st.setNonce(a, 6);
        try testing.expect(it.peek() == null);
        // An in-block nonce jump (EIP-7702 self-sponsored authorization) reaches 7.
        try env.st.setNonce(a, 7);
        try testing.expectEqual(@as(u64, 7), it.peek().?.tx.nonce);
    }
    _ = try ad(&pool, &env, try S.tx(ar, &sk_a, 6, 5, 2000, 21000));
    try testing.expectError(error.SenderLimit, ad(&pool, &env, try S.tx(ar, &sk_a, 8, 5, 2000, 21000)));
    {
        const cp = env.st.checkpoint();
        defer env.st.revert(cp);
        var it = try pool.iterator(ar, &env.st, 1000);
        var n: u64 = 5;
        while (it.peek()) |d| : (n += 1) {
            try testing.expectEqual(n, d.tx.nonce);
            it.shift();
            try env.st.setNonce(a, n + 1);
        }
        try testing.expectEqual(@as(u64, 8), n);
    }
    // Inclusion of nonce 6 drops 5 and 6.
    pool.removeUpTo(a, 6);
    try testing.expectEqual(@as(usize, 1), pool.count);
    try testing.expect(pool.get(h5b) == null);
}

test "pool: order by effective tip across senders, nonce within a sender" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var sks: [3][32]u8 = undefined;
    var addrs: [3]Address = undefined;
    for (&sks, &addrs, 0..) |*sk, *ad, i| {
        sk.* = @splat(@intCast(0x31 + i));
        ad.* = try testAddress(sk);
    }
    var env: TestEnv = undefined;
    try testEnv(&env, &addrs);
    defer env.st.deinit();
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    const to: Address = @splat(0x77);
    // sender 0: tip 1 (nonce 0) then tip 100 (nonce 1); sender 1: tip 50; sender 2: fee cap 1500 → effective tip 500 at base fee 1000, capped by tip 900.
    _ = try pool.add(&env.st, &env.cfg, &env.head, try signDynamicFee(ar, &sks[0], 1, 1, 100, 5000, 21000, to, 0, ""));
    _ = try pool.add(&env.st, &env.cfg, &env.head, try signDynamicFee(ar, &sks[0], 1, 0, 1, 5000, 21000, to, 0, ""));
    _ = try pool.add(&env.st, &env.cfg, &env.head, try signDynamicFee(ar, &sks[1], 1, 0, 50, 5000, 21000, to, 0, ""));
    _ = try pool.add(&env.st, &env.cfg, &env.head, try signDynamicFee(ar, &sks[2], 1, 0, 900, 1500, 21000, to, 0, ""));
    const cp = env.st.checkpoint();
    var it = try pool.iterator(ar, &env.st, 1000);
    const want = [_]struct { s: usize, n: u64 }{ .{ .s = 2, .n = 0 }, .{ .s = 1, .n = 0 }, .{ .s = 0, .n = 0 }, .{ .s = 0, .n = 1 } };
    for (want) |w| {
        const d = it.peek().?;
        try testing.expectEqualSlices(u8, &addrs[w.s], &d.tx.sender);
        try testing.expectEqual(w.n, d.tx.nonce);
        it.shift();
        try env.st.setNonce(d.tx.sender, d.tx.nonce + 1);
    }
    try testing.expect(it.peek() == null);
    env.st.revert(cp);
    // At base fee 1600 sender 2's fee cap no longer covers it; `pop` drops a sender's later nonces.
    var it2 = try pool.iterator(ar, &env.st, 1600);
    try testing.expectEqualSlices(u8, &addrs[1], &it2.peek().?.tx.sender);
    it2.shift();
    try env.st.setNonce(addrs[1], 1);
    try testing.expectEqualSlices(u8, &addrs[0], &it2.peek().?.tx.sender);
    it2.pop();
    try testing.expect(it2.peek() == null);
}

test "pool: canonical-form blob transactions are rejected unless the test switch is on" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    // EEST blob tx (chain id 1, 7 blobs) from the payload.zig sample.
    const hex = "03f9014c0180010a82520894dc089266ae515ab0942c503ca1b4fad631f8ca9e0180c001f8e7a00100000000000000000000000000000000000000000000000000000000000000a00100000000000000000000000000000000000000000000000000000000000001a00100000000000000000000000000000000000000000000000000000000000002a00100000000000000000000000000000000000000000000000000000000000003a00100000000000000000000000000000000000000000000000000000000000004a00100000000000000000000000000000000000000000000000000000000000005a0010000000000000000000000000000000000000000000000000000000000000680a0b6f0b6347bd07d35f1850992c4eee6e7b3229607a47d6b9d31d28513a3b2287ea02a2e181bf062b1fa7e71abe7c6b8c6deb4d2af35b32d302efe527710191284d3";
    const raw = try ar.alloc(u8, hex.len / 2);
    _ = try std.fmt.hexToBytes(raw, hex);
    const sender = (try decodeRaw(ar, raw, 1)).tx.sender;
    var env: TestEnv = undefined;
    try testEnv(&env, &.{sender});
    defer env.st.deinit();
    env.head.base_fee = 7;
    env.head.gas_used = env.head.gas_limit / 2;
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    try testing.expectError(error.BlobSidecarMissing, pool.add(&env.st, &env.cfg, &env.head, raw));
    pool.opts.accept_blobs_without_sidecar = true;
    _ = try pool.add(&env.st, &env.cfg, &env.head, raw);
}
