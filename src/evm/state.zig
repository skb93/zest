//! World state with journaling.
//!
//! This is the in-memory state used by the EVM. Every mutation is recorded
//! in a journal so a failed call frame can be rolled back to a checkpoint in
//! O(changes). The EVM only ever talks to `State`.
//!
//! Two modes:
//!  * in-memory (no backend): `accounts` is the whole state; used by state
//!    tests and as the reference.
//!  * disk-backed (`attach`): `accounts` is a cache over a `statedb.Db`.
//!    Misses load from the database; a block's changes are written in one
//!    LMDB transaction by `commitRoot` and committed by `finalizeBlock` or
//!    discarded by `rollbackBlock`.
//!  * witness (`enableWitnessTracking`): `accounts` is a cache over an
//!    execution witness. Misses are resolved by a proof lookup in the witness
//!    nodes (accounts against the pre-state root, slots against the account's
//!    storage root); a read the witness cannot prove (missing node, malformed
//!    node, bytecode needed but not supplied) is recorded in `read_error` and
//!    `blk.execute` turns the block into `error.StateStore`. Never read as zero.
//!    Disk mode does the same for an account whose bytecode is not in the
//!    store (a snap-synced store missing a code body: `error.CodeMissing`,
//!    the hash in `ReadError.node`); the node fetches it from peers and retries.

const std = @import("std");
const must = P.must;
const mustPtr = P.mustPtr;
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
const mpt = @import("../mpt.zig");
const statedb = @import("../db/statedb.zig");
const Address = P.Address;
const Hash = P.Hash;

pub const Storage = std.AutoHashMapUnmanaged(u256, u256);

pub const Account = struct {
    nonce: u64 = 0,
    balance: u256 = 0,
    code: []const u8 = "",
    code_hash: Hash = P.empty_code_hash,
    /// Only non-zero values are stored.
    storage: Storage = .empty,
    /// Disk mode: no storage behind this account in the database (created in
    /// memory), so uncached slots are zero. Loaded accounts have it false.
    fresh: bool = true,
    /// Disk mode: storage root in the database when loaded.
    storage_root: Hash = trie.empty_root,
    /// Witness mode: the bytecode behind `code_hash` was not supplied (witnesses
    /// omit code that execution never loads); disk mode: the store has no body
    /// for `code_hash`. `code` is empty; reading it through `State.code`/`codeOf`
    /// is a failed read (`read_error`).
    code_missing: bool = false,

    /// EIP-161 emptiness. Uses the code *hash*: a witness-loaded account may
    /// carry its hash without its bytecode (witnesses omit code never loaded).
    pub fn isEmpty(a: *const Account) bool {
        return a.nonce == 0 and a.balance == 0 and std.mem.eql(u8, &a.code_hash, &P.empty_code_hash);
    }
};

pub const SlotKey = struct { addr: Address, key: u256 };

/// Witness bytecode by code hash.
pub const CodeMap = std.AutoHashMapUnmanaged(Hash, []const u8);

/// A state read the witness could not answer (first one of the block).
pub const ReadError = struct {
    what: enum { account, slot, code },
    addr: Address,
    key: u256 = 0,
    err: anyerror,
    /// `error.MissingTrieNode`: the node the proof needed; `.code`: the code hash.
    node: Hash = P.zero_hash,

    pub fn format(e: ReadError, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (e.what) {
            .account => try w.print("unprovable read of account {x}", .{&e.addr}),
            .slot => try w.print("unprovable read of slot {x} of {x}", .{ e.key, &e.addr }),
            .code => try w.print("bytecode {x} of {x} needed but not available", .{ &e.node, &e.addr }),
        }
        try w.print(" ({t}", .{e.err});
        if (e.err == error.MissingTrieNode) try w.print(" {x}", .{&e.node});
        try w.writeAll(")");
    }
};

pub const Log = struct {
    address: Address,
    topics: []const Hash,
    data: []const u8,
};

const Entry = union(enum) {
    created: Address,
    balance: struct { addr: Address, prev: u256 },
    nonce: struct { addr: Address, prev: u64 },
    code: struct { addr: Address, prev: []const u8, prev_hash: Hash, prev_missing: bool },
    storage: struct { addr: Address, key: u256, prev: u256 },
    transient: struct { slot: SlotKey, prev: u256 },
    warm_addr: Address,
    warm_slot: SlotKey,
    touched: Address,
    created_in_tx: Address,
    destructed: Address,
    refund: i64,
};

pub const Checkpoint = struct { journal: usize, logs: usize };

/// Block-start image of an account, recorded on its first modification in a block.
const AccountPre = struct {
    existed: bool,
    nonce: u64 = 0,
    balance: u256 = 0,
    code: []const u8 = "",
    code_hash: Hash = P.empty_code_hash,
    code_missing: bool = false,
    /// Disk/witness modes: block-start storage root and `fresh` flag.
    storage_root: Hash = trie.empty_root,
    fresh: bool = true,
    /// Witness mode, after `rollbackBlock`: the storage trie and cache were reset
    /// to the block-start image, so this block's slot entries are no-ops.
    storage_reset: bool = false,
    /// Block-start storage of an account deleted during the block (owned here
    /// until the block is finalised or rolled back).
    moved_storage: ?Storage = null,
    deleted_in_block: bool = false,
    /// `syncTries` changed this account's storage trie in this block.
    storage_changed: bool = false,
};

/// EIP-7702 delegation designator prefix.
pub const delegation_prefix = [_]u8{ 0xef, 0x01, 0x00 };

pub fn delegationTarget(code: []const u8) ?Address {
    if (code.len != 23 or !std.mem.eql(u8, code[0..3], &delegation_prefix)) return null;
    return code[3..23].*;
}

pub const State = struct {
    gpa: Allocator,
    /// Owns code bytes; freed with the state.
    arena: std.heap.ArenaAllocator,
    /// Owns log payloads (topics, data). They stay valid until the block is
    /// finalised or rolled back (`clearUndo`), or until `deinit`.
    log_arena: std.heap.ArenaAllocator,
    accounts: std.AutoHashMapUnmanaged(Address, Account) = .empty,
    journal: std.ArrayList(Entry) = .empty,

    // --- per-transaction substate (cleared by `endTx`) ---
    warm_addrs: std.AutoHashMapUnmanaged(Address, void) = .empty,
    warm_slots: std.AutoHashMapUnmanaged(SlotKey, void) = .empty,
    transient: std.AutoHashMapUnmanaged(SlotKey, u256) = .empty,
    /// Value of each slot at the start of the tx, recorded on first write.
    original: std.AutoHashMapUnmanaged(SlotKey, u256) = .empty,
    touched: std.AutoHashMapUnmanaged(Address, void) = .empty,
    created_in_tx: std.AutoHashMapUnmanaged(Address, void) = .empty,
    destructed: std.AutoHashMapUnmanaged(Address, void) = .empty,
    logs: std.ArrayList(Log) = .empty,
    refund: i64 = 0,

    // --- per-block undo log + incremental tries (enabled by `enableTracking`) ---
    tracking: bool = false,
    block_accounts: std.AutoArrayHashMapUnmanaged(Address, AccountPre) = .empty,
    block_slots: std.AutoArrayHashMapUnmanaged(SlotKey, u256) = .empty,
    account_trie: ?mpt.Trie = null,
    storage_tries: std.AutoHashMapUnmanaged(Address, mpt.Trie) = .empty,
    /// Witness mode: the tries are partial (`mpt.Trie.fromRoot`) and expand from these nodes.
    witness_nodes: ?*const mpt.NodeMap = null,
    /// Witness mode: root the account reads are proven against (the pre-state root).
    witness_root: Hash = trie.empty_root,
    /// Witness mode: bytecode by hash (null: none supplied).
    witness_codes: ?*const CodeMap = null,
    /// Witness mode: first read the witness could not prove. Sticky: once set,
    /// every block executed on this state fails with `error.StateStore`. Disk
    /// mode: a bytecode missing from the store (cleared by `blk.execute` at the
    /// start of every block).
    read_error: ?ReadError = null,
    /// Witness mode: proof lookups done (cache misses), for diagnostics.
    witness_reads: struct { accounts: usize = 0, slots: usize = 0 } = .{},
    /// `syncTries` ran since the last `clearUndo`: the tries may hold this block's values.
    tries_synced: bool = false,
    /// Disk mode: this block's changes went through `Db.apply`, whose `applied_roots`
    /// give the committed storage roots (`finalizeWith`).
    applied: bool = false,
    /// Receipts (consensus encoding) of the last block `chain.block.execute`
    /// accepted on this state, in its execution arena (for the chain store).
    last_receipts: []const []const u8 = &.{},

    // Disk mode.
    backend: ?*statedb.Db = null,
    absent: std.AutoHashMapUnmanaged(Address, void) = .empty,
    code_cache: std.AutoHashMapUnmanaged(Hash, []const u8) = .empty,
    /// Drop the account cache after a block once it holds this many accounts.
    cache_limit: usize = 200_000,
    /// … or this many storage slots, or this many bytes of bytecode (accounts hold slices into
    /// the code arena, so both go together). High on purpose: a mainnet block adds ~0.5 MB of
    /// code while warming up, and dropping the cache costs cold database reads.
    slot_limit: usize = 2_000_000,
    code_limit: usize = 256 << 20,
    /// Disk mode: slots put into account storage since the last drop (upper bound).
    cached_slots: usize = 0,
    /// Bytes of bytecode duplicated into `arena` since the last drop.
    code_bytes: usize = 0,

    pub fn init(gpa: Allocator) State {
        return .{ .gpa = gpa, .arena = .init(gpa), .log_arena = .init(gpa) };
    }

    /// Deep copy (accounts, storage, code). Used to execute a block
    /// speculatively and discard it wholesale if the block is invalid.
    pub fn clone(s: *State) !State {
        var n = State.init(s.gpa);
        errdefer n.deinit();
        try n.accounts.ensureTotalCapacity(s.gpa, s.accounts.count());
        const ar = n.arena.allocator();
        var it = s.accounts.iterator();
        while (it.next()) |kv| {
            var a = kv.value_ptr.*;
            a.storage = try kv.value_ptr.storage.clone(s.gpa);
            a.code = try ar.dupe(u8, a.code);
            n.accounts.putAssumeCapacity(kv.key_ptr.*, a);
        }
        return n;
    }

    pub fn deinit(s: *State) void {
        var it = s.accounts.valueIterator();
        while (it.next()) |a| a.storage.deinit(s.gpa);
        s.accounts.deinit(s.gpa);
        s.journal.deinit(s.gpa);
        s.warm_addrs.deinit(s.gpa);
        s.warm_slots.deinit(s.gpa);
        s.transient.deinit(s.gpa);
        s.original.deinit(s.gpa);
        s.touched.deinit(s.gpa);
        s.created_in_tx.deinit(s.gpa);
        s.destructed.deinit(s.gpa);
        s.logs.deinit(s.gpa);
        s.clearUndo();
        s.block_accounts.deinit(s.gpa);
        s.block_slots.deinit(s.gpa);
        if (s.account_trie) |*t| t.deinit();
        var sit = s.storage_tries.valueIterator();
        while (sit.next()) |t| t.deinit();
        s.storage_tries.deinit(s.gpa);
        s.absent.deinit(s.gpa);
        s.code_cache.deinit(s.gpa);
        s.arena.deinit();
        s.log_arena.deinit();
    }

    /// Use `db` as the backing store (disk mode). The state must be empty.
    pub fn attach(s: *State, db: *statedb.Db) void {
        std.debug.assert(s.accounts.count() == 0);
        s.backend = db;
    }

    fn orderHash(key: *const Hash, item: Hash) std.math.Order {
        return std.mem.order(u8, key, &item);
    }

    fn dropCache(s: *State) void {
        var it = s.accounts.valueIterator();
        while (it.next()) |a| a.storage.deinit(s.gpa);
        s.accounts.clearRetainingCapacity();
        s.absent.clearRetainingCapacity();
        s.cached_slots = 0;
        if (s.backend != null) {
            // Bytecode copies (`loadCode`, `setCode`) live in `arena`. With the accounts gone
            // nothing points at them (undo entries are cleared right after by every caller; the
            // jumpdest cache owns its copies): free them. Also bounds eth_call / simulate code
            // overrides (security review S3), which end in `rollbackBlock`.
            s.code_cache.clearRetainingCapacity();
            s.code_bytes = 0;
            _ = s.arena.reset(.{ .retain_with_limit = 16 << 20 });
        }
    }

    fn fatal(e: anyerror) noreturn {
        std.debug.panic("state database read failed: {t}", .{e});
    }

    fn load(s: *State, db: *statedb.Db, addr: Address) ?*Account {
        if (s.tracking and s.block_accounts.contains(addr)) return null; // deleted / never existed this block
        if (s.absent.contains(addr)) return null;
        const da = (db.getAccount(&P.keccak(&addr)) catch |e| fatal(e)) orelse {
            s.absent.put(s.gpa, addr, {}) catch |e| fatal(e);
            return null;
        };
        const gop = s.accounts.getOrPut(s.gpa, addr) catch |e| fatal(e);
        const body = s.loadCode(db, &da.code_hash);
        gop.value_ptr.* = .{
            .nonce = da.nonce,
            .balance = da.balance,
            .code_hash = da.code_hash,
            .code = body orelse "",
            .code_missing = body == null,
            .fresh = false,
            .storage_root = da.storage_root,
        };
        return gop.value_ptr;
    }

    /// null: the store has no body for `h` (snap-synced stores can lack one; reading
    /// it is then a failed read, not a crash — live mainnet 11-09 panicked here).
    fn loadCode(s: *State, db: *statedb.Db, h: *const Hash) ?[]const u8 {
        if (std.mem.eql(u8, h, &P.empty_code_hash)) return "";
        if (s.code_cache.get(h.*)) |c| return c;
        const raw = (db.getCode(h) catch |e| fatal(e)) orelse return null;
        const c = s.arena.allocator().dupe(u8, raw) catch |e| fatal(e);
        s.code_cache.put(s.gpa, h.*, c) catch |e| fatal(e);
        s.code_bytes += c.len;
        return c;
    }

    fn failRead(s: *State, e: ReadError) void {
        if (s.read_error != null) return;
        var r = e;
        if (r.err == error.MissingTrieNode) r.node = mpt.last_missing.node;
        s.read_error = r;
    }

    /// Witness mode, account cache miss: prove it against the pre-state root.
    /// The proof walks the partial account trie (expanding its nodes, which
    /// the block's root update then reuses); once this block's changes are in
    /// the trie (`tries_synced`), against `witness_root` in the witness nodes.
    /// Proven-absent accounts are cached in `absent`. An unprovable account
    /// reads as absent after recording `read_error` (the block then fails).
    fn loadWitness(s: *State, nodes: *const mpt.NodeMap, addr: Address) ?*Account {
        if (s.tracking and s.block_accounts.contains(addr)) return null; // deleted / never existed this block
        if (s.absent.contains(addr)) return null;
        s.witness_reads.accounts += 1;
        const key = P.keccak(&addr);
        const found = if (s.tries_synced) mpt.lookup(nodes, s.witness_root, &key) else mustPtr(&s.account_trie, "account trie built (enableTracking)").get(&key);
        const leaf = (found catch |e| return s.failAccount(addr, e)) orelse {
            s.absent.put(s.gpa, addr, {}) catch |e| return s.failAccount(addr, e);
            return null;
        };
        var a = decodeAccountLeaf(leaf) catch |e| return s.failAccount(addr, e);
        if (!std.mem.eql(u8, &a.code_hash, &P.empty_code_hash)) {
            if (s.witness_codes) |cm| if (cm.get(a.code_hash)) |c| {
                a.code = c;
            };
            a.code_missing = a.code.len == 0;
        }
        const gop = s.accounts.getOrPut(s.gpa, addr) catch |e| return s.failAccount(addr, e);
        gop.value_ptr.* = a;
        return gop.value_ptr;
    }

    fn failAccount(s: *State, addr: Address, e: anyerror) ?*Account {
        s.failRead(.{ .what = .account, .addr = addr, .err = e });
        return null;
    }

    /// Witness mode, slot cache miss of a non-fresh account: prove it against
    /// its block-start storage root, through the account's partial storage
    /// trie (created here at `a.storage_root` if needed; `syncTries` reuses it)
    /// or, once this block is synced, in the witness nodes. Null (after
    /// recording `read_error`) if unprovable.
    fn witnessSlot(s: *State, nodes: *const mpt.NodeMap, addr: Address, a: *const Account, key: u256) ?u256 {
        s.witness_reads.slots += 1;
        const hk = P.keccak(&P.u256ToBytes(key));
        const found = if (s.tries_synced) mpt.lookup(nodes, a.storage_root, &hk) else blk: {
            const gop = s.storage_tries.getOrPut(s.gpa, addr) catch |e| break :blk e;
            if (!gop.found_existing) gop.value_ptr.* = mpt.Trie.fromRoot(s.gpa, a.storage_root, nodes) catch |e| {
                s.storage_tries.removeByPtr(gop.key_ptr);
                break :blk e;
            };
            break :blk gop.value_ptr.get(&hk);
        };
        const leaf = (found catch |e| {
            s.failRead(.{ .what = .slot, .addr = addr, .key = key, .err = e });
            return null;
        }) orelse return 0;
        return decodeSlotLeaf(leaf) catch |e| {
            s.failRead(.{ .what = .slot, .addr = addr, .key = key, .err = e });
            return null;
        };
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    /// The returned pointer is invalidated by any later call that may add an
    /// account (including `get` of another address in disk mode).
    pub fn get(s: *State, addr: Address) ?*Account {
        if (s.accounts.getPtr(addr)) |a| return a;
        if (s.backend) |db| return s.load(db, addr);
        if (s.witness_nodes) |wn| return s.loadWitness(wn, addr);
        return null;
    }

    pub fn exists(s: *State, addr: Address) bool {
        return s.get(addr) != null;
    }

    /// EIP-7610: does the account have any non-zero storage?
    pub fn hasStorage(s: *State, addr: Address) bool {
        const a = s.get(addr) orelse return false;
        var it = a.storage.valueIterator();
        while (it.next()) |v| if (v.* != 0) return true;
        // In memory without a witness, `storage` is complete; disk and witness
        // modes hold only cached slots, so the stored root decides (EIP-7610).
        if ((s.backend == null and s.witness_nodes == null) or a.fresh) return false;
        return !std.mem.eql(u8, &a.storage_root, &trie.empty_root);
    }

    /// EIP-161 "dead": absent or empty.
    pub fn isDead(s: *State, addr: Address) bool {
        const a = s.get(addr) orelse return true;
        return a.isEmpty();
    }

    pub fn balance(s: *State, addr: Address) u256 {
        return if (s.get(addr)) |a| a.balance else 0;
    }

    pub fn nonce(s: *State, addr: Address) u64 {
        return if (s.get(addr)) |a| a.nonce else 0;
    }

    /// The bytecode of `addr`. Witness mode: bytecode the witness did not
    /// supply is an unprovable read (`read_error`), not empty code.
    pub fn code(s: *State, addr: Address) []const u8 {
        const a = s.get(addr) orelse return "";
        return s.codeOf(addr, a);
    }

    /// `a.code` for the account `a` of `addr` (checked like `code`).
    pub inline fn codeOf(s: *State, addr: Address, a: *const Account) []const u8 {
        if (a.code_missing) s.failRead(.{ .what = .code, .addr = addr, .err = if (s.backend != null) error.CodeMissing else error.CodeNotInWitness, .node = a.code_hash });
        return a.code;
    }

    /// Disk mode: the bytecode hash the last block needed but the store lacks
    /// (`read_error` of kind `.code`), else null.
    pub fn missingCode(s: *const State) ?Hash {
        const e = s.read_error orelse return null;
        if (e.what != .code or e.err != error.CodeMissing) return null;
        return e.node;
    }

    /// Disk mode, between blocks: forget the cached accounts and bytecodes
    /// (tests: the store was edited under the state).
    pub fn dropCaches(s: *State) void {
        s.dropCache();
    }

    /// EXTCODEHASH semantics: 0 for dead accounts.
    pub fn codeHash(s: *State, addr: Address) Hash {
        const a = s.get(addr) orelse return P.zero_hash;
        if (a.isEmpty()) return P.zero_hash;
        return a.code_hash;
    }

    pub fn sload(s: *State, addr: Address, key: u256) u256 {
        const a = s.get(addr) orelse return 0;
        if (a.storage.get(key)) |v| return v;
        if (a.fresh) return 0;
        if (s.backend) |db| {
            const v = db.getStorage(&P.keccak(&addr), &P.keccak(&P.u256ToBytes(key))) catch |e| fatal(e);
            a.storage.put(s.gpa, key, v) catch |e| fatal(e); // cache, zeros included
            s.cached_slots += 1;
            return v;
        }
        const wn = s.witness_nodes orelse return 0;
        const v = s.witnessSlot(wn, addr, a, key) orelse return 0;
        a.storage.put(s.gpa, key, v) catch |e| { // cache, zeros included
            s.failRead(.{ .what = .slot, .addr = addr, .key = key, .err = e });
        };
        return v;
    }

    pub fn originalValue(s: *State, addr: Address, key: u256) u256 {
        return s.original.get(.{ .addr = addr, .key = key }) orelse s.sload(addr, key);
    }

    pub fn tload(s: *State, addr: Address, key: u256) u256 {
        return s.transient.get(.{ .addr = addr, .key = key }) orelse 0;
    }

    // ------------------------------------------------------------------
    // Journaled writes
    // ------------------------------------------------------------------

    fn record(s: *State, e: Entry) !void {
        try s.journal.append(s.gpa, e);
    }

    /// Fetch an account, creating an empty one if absent.
    pub fn getOrCreate(s: *State, addr: Address) !*Account {
        _ = s.get(addr); // disk mode: load before recording the block pre-image
        try s.recordAccount(addr);
        const gop = try s.accounts.getOrPut(s.gpa, addr);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
            _ = s.absent.remove(addr);
            try s.record(.{ .created = addr });
        }
        return gop.value_ptr;
    }

    pub fn touch(s: *State, addr: Address) !void {
        const gop = try s.touched.getOrPut(s.gpa, addr);
        if (!gop.found_existing) try s.record(.{ .touched = addr });
    }

    pub fn addBalance(s: *State, addr: Address, amount: u256) !void {
        const a = try s.getOrCreate(addr);
        try s.record(.{ .balance = .{ .addr = addr, .prev = a.balance } });
        a.balance += amount;
        try s.touch(addr);
    }

    pub fn subBalance(s: *State, addr: Address, amount: u256) !void {
        const a = try s.getOrCreate(addr);
        try s.record(.{ .balance = .{ .addr = addr, .prev = a.balance } });
        a.balance -= amount;
        try s.touch(addr);
    }

    pub fn setNonce(s: *State, addr: Address, v: u64) !void {
        const a = try s.getOrCreate(addr);
        try s.record(.{ .nonce = .{ .addr = addr, .prev = a.nonce } });
        a.nonce = v;
    }

    pub fn setCode(s: *State, addr: Address, new_code: []const u8) !void {
        const a = try s.getOrCreate(addr);
        try s.record(.{ .code = .{ .addr = addr, .prev = a.code, .prev_hash = a.code_hash, .prev_missing = a.code_missing } });
        a.code = try s.arena.allocator().dupe(u8, new_code);
        s.code_bytes += new_code.len;
        a.code_hash = P.keccak(new_code);
        a.code_missing = false;
    }

    pub fn sstore(s: *State, addr: Address, key: u256, value: u256) !void {
        const a = try s.getOrCreate(addr);
        try s.recordSlot(addr, key);
        const prev = a.storage.get(key) orelse 0;
        const slot: SlotKey = .{ .addr = addr, .key = key };
        const og = try s.original.getOrPut(s.gpa, slot);
        if (!og.found_existing) og.value_ptr.* = prev;
        try s.record(.{ .storage = .{ .addr = addr, .key = key, .prev = prev } });
        try s.putSlot(&a.storage, key, value);
    }

    /// In-memory mode stores only non-zero slots; disk and witness modes cache
    /// zeros too (an absent entry means "look in the database / witness").
    fn putSlot(s: *State, st: *Storage, key: u256, value: u256) !void {
        if (value == 0 and s.backend == null and s.witness_nodes == null) {
            _ = st.remove(key);
        } else {
            const g = try st.getOrPut(s.gpa, key);
            if (!g.found_existing) s.cached_slots += 1;
            g.value_ptr.* = value;
        }
    }

    pub fn tstore(s: *State, addr: Address, key: u256, value: u256) !void {
        const slot: SlotKey = .{ .addr = addr, .key = key };
        const gop = try s.transient.getOrPut(s.gpa, slot);
        const prev = if (gop.found_existing) gop.value_ptr.* else 0;
        gop.value_ptr.* = value;
        try s.record(.{ .transient = .{ .slot = slot, .prev = prev } });
    }

    /// Returns true if the address was already warm.
    pub fn warmAddress(s: *State, addr: Address) !bool {
        const gop = try s.warm_addrs.getOrPut(s.gpa, addr);
        if (gop.found_existing) return true;
        try s.record(.{ .warm_addr = addr });
        return false;
    }

    /// Returns true if the slot was already warm.
    pub fn warmSlot(s: *State, addr: Address, key: u256) !bool {
        const slot: SlotKey = .{ .addr = addr, .key = key };
        const gop = try s.warm_slots.getOrPut(s.gpa, slot);
        if (gop.found_existing) return true;
        try s.record(.{ .warm_slot = slot });
        return false;
    }

    pub fn markCreated(s: *State, addr: Address) !void {
        const gop = try s.created_in_tx.getOrPut(s.gpa, addr);
        if (!gop.found_existing) try s.record(.{ .created_in_tx = addr });
    }

    pub fn createdInTx(s: *State, addr: Address) bool {
        return s.created_in_tx.contains(addr);
    }

    pub fn markDestructed(s: *State, addr: Address) !void {
        const gop = try s.destructed.getOrPut(s.gpa, addr);
        if (!gop.found_existing) try s.record(.{ .destructed = addr });
    }

    pub fn addRefund(s: *State, delta: i64) !void {
        try s.record(.{ .refund = s.refund });
        s.refund += delta;
    }

    pub fn addLog(s: *State, addr: Address, topics: []const Hash, data: []const u8) !void {
        const ar = s.log_arena.allocator();
        try s.logs.append(s.gpa, .{
            .address = addr,
            .topics = try ar.dupe(Hash, topics),
            .data = try ar.dupe(u8, data),
        });
    }

    // ------------------------------------------------------------------
    // Checkpoints
    // ------------------------------------------------------------------

    pub fn checkpoint(s: *State) Checkpoint {
        return .{ .journal = s.journal.items.len, .logs = s.logs.items.len };
    }

    pub fn revert(s: *State, cp: Checkpoint) void {
        while (s.journal.items.len > cp.journal) {
            const e = must(s.journal.pop(), "journal entry above the checkpoint");
            switch (e) {
                .created => |addr| {
                    if (s.accounts.fetchRemove(addr)) |kv| {
                        var st = kv.value.storage;
                        st.deinit(s.gpa);
                    }
                },
                .balance => |x| must(s.accounts.getPtr(x.addr), "journaled account still in the state").balance = x.prev,
                .nonce => |x| must(s.accounts.getPtr(x.addr), "journaled account still in the state").nonce = x.prev,
                .code => |x| {
                    const a = must(s.accounts.getPtr(x.addr), "journaled account still in the state");
                    a.code = x.prev;
                    a.code_hash = x.prev_hash;
                    a.code_missing = x.prev_missing;
                },
                .storage => |x| {
                    const a = must(s.accounts.getPtr(x.addr), "journaled account still in the state");
                    // Restoring a previously-present value cannot need new capacity
                    // beyond what the map already had, but handle OOM conservatively.
                    s.putSlot(&a.storage, x.key, x.prev) catch @panic("OOM during revert");
                },
                .transient => |x| {
                    // A later entry of the same slot with `prev == 0` (unwound
                    // first) may have removed it: re-insert, never `getPtr(..).?`
                    // (mainnet 26375986 tx 0: TSTORE A→0→B→0 in a reverted frame;
                    // the null unwrap wrote A into another slot in ReleaseFast).
                    if (x.prev == 0) {
                        _ = s.transient.remove(x.slot);
                    } else s.transient.put(s.gpa, x.slot, x.prev) catch @panic("OOM during revert");
                },
                .warm_addr => |addr| _ = s.warm_addrs.remove(addr),
                .warm_slot => |slot| _ = s.warm_slots.remove(slot),
                .touched => |addr| _ = s.touched.remove(addr),
                .created_in_tx => |addr| _ = s.created_in_tx.remove(addr),
                .destructed => |addr| _ = s.destructed.remove(addr),
                .refund => |prev| s.refund = prev,
            }
        }
        s.logs.shrinkRetainingCapacity(cp.logs);
    }

    /// Finalise a transaction: delete self-destructed and touched-empty
    /// accounts (EIP-161/6780), and drop all per-tx substate.
    pub fn endTx(s: *State) void {
        var dit = s.destructed.keyIterator();
        while (dit.next()) |addr| s.deleteAccount(addr.*);
        var tit = s.touched.keyIterator();
        while (tit.next()) |addr| {
            if (s.get(addr.*)) |a| if (a.isEmpty()) s.deleteAccount(addr.*);
        }
        s.journal.clearRetainingCapacity();
        s.endTxSubstate();
    }

    fn endTxSubstate(s: *State) void {
        s.warm_addrs.clearRetainingCapacity();
        s.warm_slots.clearRetainingCapacity();
        s.transient.clearRetainingCapacity();
        s.original.clearRetainingCapacity();
        s.touched.clearRetainingCapacity();
        s.created_in_tx.clearRetainingCapacity();
        s.destructed.clearRetainingCapacity();
        s.logs.clearRetainingCapacity();
        s.refund = 0;
    }

    fn deleteAccount(s: *State, addr: Address) void {
        const kv = s.accounts.fetchRemove(addr) orelse return;
        var st = kv.value.storage;
        if (s.tracking) {
            // Every deleted account was modified (touched) earlier in the block.
            const pre = s.block_accounts.getPtr(addr) orelse @panic("deleted account missing from block undo log");
            pre.deleted_in_block = true;
            if (pre.existed and pre.moved_storage == null) {
                pre.moved_storage = st; // keep block-start storage for rollback
                return;
            }
        }
        st.deinit(s.gpa);
    }

    // ------------------------------------------------------------------
    // Block undo log and incremental state root
    // ------------------------------------------------------------------

    fn recordAccount(s: *State, addr: Address) !void {
        if (!s.tracking) return;
        const gop = try s.block_accounts.getOrPut(s.gpa, addr);
        if (gop.found_existing) return;
        gop.value_ptr.* = if (s.accounts.getPtr(addr)) |a| .{
            .existed = true,
            .nonce = a.nonce,
            .balance = a.balance,
            .code = a.code,
            .code_hash = a.code_hash,
            .code_missing = a.code_missing,
            .storage_root = a.storage_root,
            .fresh = a.fresh,
        } else .{ .existed = false };
    }

    /// Call after `recordAccount(addr)` and before the slot is modified.
    fn recordSlot(s: *State, addr: Address, key: u256) !void {
        if (!s.tracking) return;
        const gop = try s.block_slots.getOrPut(s.gpa, .{ .addr = addr, .key = key });
        if (gop.found_existing) return;
        const pre = must(s.block_accounts.getPtr(addr), "account recorded in the block undo log before its slot");
        // After a deletion in this block the moved-aside storage is only a cache in disk /
        // witness mode, so `orelse 0` may not be the block-start value there. Such entries
        // are never used: the account is `deleted_in_block` (skipped by `syncTries`), disk
        // mode rolls back by aborting the transaction, and witness rollback drops the cache
        // (`storage_reset`). In memory mode the moved storage is complete and 0 is exact.
        gop.value_ptr.* = if (!pre.existed)
            0
        else if (pre.moved_storage) |*ms|
            ms.get(key) orelse 0
        else
            s.sload(addr, key);
    }

    fn clearUndo(s: *State) void {
        for (s.block_accounts.values()) |*pre| if (pre.moved_storage) |*ms| ms.deinit(s.gpa);
        s.block_accounts.clearRetainingCapacity();
        s.block_slots.clearRetainingCapacity();
        s.tries_synced = false;
        _ = s.log_arena.reset(.{ .retain_with_limit = 1 << 20 });
    }

    fn accountLeaf(buf: *std.ArrayList(u8), gpa: Allocator, a: *const Account, sroot: *const Hash) !void {
        buf.clearRetainingCapacity();
        const m = try rlp.beginList(buf, gpa);
        try rlp.appendUint(buf, gpa, a.nonce);
        try rlp.appendUint(buf, gpa, a.balance);
        try rlp.appendBytes(buf, gpa, sroot);
        try rlp.appendBytes(buf, gpa, &a.code_hash);
        rlp.endList(buf, m);
    }

    fn slotValue(buf: *std.ArrayList(u8), gpa: Allocator, v: u256) !void {
        buf.clearRetainingCapacity();
        try rlp.appendUint(buf, gpa, v);
    }

    fn rebuildStorageTrie(s: *State, addr: Address, a: *const Account, buf: *std.ArrayList(u8)) !void {
        if (s.storage_tries.fetchRemove(addr)) |kv| {
            var t = kv.value;
            t.deinit();
        }
        // Witness mode keeps an explicit (possibly empty) trie: without one,
        // `storageRootFor` would fall back to the account's pre-block root.
        if (a.storage.count() == 0 and s.witness_nodes == null) return;
        var t = mpt.Trie.init(s.gpa);
        errdefer t.deinit();
        var it = a.storage.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.* == 0) continue; // witness mode caches zeros
            try slotValue(buf, s.gpa, kv.value_ptr.*);
            try t.put(&P.keccak(&P.u256ToBytes(kv.key_ptr.*)), buf.items);
        }
        try s.storage_tries.put(s.gpa, addr, t);
    }

    fn storageRootFor(s: *State, addr: Address) !Hash {
        const t = s.storage_tries.getPtr(addr) orelse {
            // Witness mode: storage untouched this block keeps its pre-block root.
            if (s.witness_nodes != null) if (s.accounts.getPtr(addr)) |a| return a.storage_root;
            return trie.empty_root;
        };
        return t.rootHash();
    }

    /// Build the tries from the current state and start recording undo
    /// information. Call once, after loading genesis / pre-state.
    pub fn enableTracking(s: *State) !void {
        if (s.backend != null) {
            s.tracking = true;
            return;
        }
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(s.gpa);
        s.account_trie = mpt.Trie.init(s.gpa);
        var it = s.accounts.iterator();
        while (it.next()) |kv| {
            try s.rebuildStorageTrie(kv.key_ptr.*, kv.value_ptr, &buf);
            const sroot = try s.storageRootFor(kv.key_ptr.*);
            try accountLeaf(&buf, s.gpa, kv.value_ptr, &sroot);
            try mustPtr(&s.account_trie, "account trie built (enableTracking)").put(&P.keccak(kv.key_ptr), buf.items);
        }
        s.tracking = true;
    }

    /// Stateless execution from an execution witness: the tries start as
    /// partial tries at `state_root` that expand from `nodes` on the paths a
    /// block reads or changes. The state may be empty: every account/slot
    /// cache miss is then proven from `nodes` (`loadWitness`, `witnessSlot`),
    /// bytecode comes from `codes` by hash. A caller may still preload accounts
    /// (`fresh = false`, with their `storage_root`) and slots it has proven
    /// itself. `nodes` and `codes` must outlive the state.
    pub fn enableWitnessTracking(s: *State, state_root: Hash, nodes: *const mpt.NodeMap, codes: ?*const CodeMap) !void {
        std.debug.assert(s.backend == null and !s.tracking);
        s.account_trie = try mpt.Trie.fromRoot(s.gpa, state_root, nodes);
        s.witness_nodes = nodes;
        s.witness_root = state_root;
        s.witness_codes = codes;
        s.tracking = true;
    }

    /// Push every key changed in this block into the tries.
    fn syncTries(s: *State) !void {
        // Before the first sync of a block the tries hold the block-start state, so
        // a slot or account back at its block-start value needs no trie update
        // (in a partial trie that also avoids expanding its path). Once synced,
        // every key is pushed (`rollbackBlock` after `commitRoot`).
        const skip_unchanged = !s.tries_synced;
        s.tries_synced = true;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(s.gpa);
        for (s.block_slots.keys(), s.block_slots.values()) |slot, v0| {
            const a = s.accounts.getPtr(slot.addr) orelse continue;
            const pre = must(s.block_accounts.getPtr(slot.addr), "slot's account in the block undo log");
            if (!pre.existed or pre.deleted_in_block) continue; // rebuilt in full below
            if (pre.storage_reset) continue; // trie already at the block-start root
            const v = a.storage.get(slot.key) orelse 0;
            if (skip_unchanged and v == v0) continue;
            pre.storage_changed = true;
            const gop = try s.storage_tries.getOrPut(s.gpa, slot.addr);
            if (!gop.found_existing) gop.value_ptr.* = if (s.witness_nodes) |wn|
                try mpt.Trie.fromRoot(s.gpa, a.storage_root, wn)
            else
                mpt.Trie.init(s.gpa);
            const k = P.keccak(&P.u256ToBytes(slot.key));
            if (v == 0) {
                try gop.value_ptr.delete(&k);
            } else {
                try slotValue(&buf, s.gpa, v);
                try gop.value_ptr.put(&k, buf.items);
            }
        }
        // All changed storage roots in one pass (their nodes share 4-way Keccak
        // groups); `storageRootFor` below then hits the cache.
        {
            var changed: std.ArrayList(*mpt.Trie) = .empty;
            defer changed.deinit(s.gpa);
            for (s.block_accounts.keys(), s.block_accounts.values()) |addr, pre| {
                if (pre.storage_changed) if (s.storage_tries.getPtr(addr)) |t| try changed.append(s.gpa, t);
            }
            try mpt.Trie.hashRoots(changed.items);
        }
        for (s.block_accounts.keys(), s.block_accounts.values()) |addr, pre| {
            const key = P.keccak(&addr);
            if (s.accounts.getPtr(addr)) |a| {
                if (skip_unchanged and pre.existed and !pre.deleted_in_block and !pre.storage_changed and
                    a.nonce == pre.nonce and a.balance == pre.balance and std.mem.eql(u8, &a.code_hash, &pre.code_hash)) continue;
                if (!pre.existed or pre.deleted_in_block) try s.rebuildStorageTrie(addr, a, &buf);
                const sroot = try s.storageRootFor(addr);
                try accountLeaf(&buf, s.gpa, a, &sroot);
                try mustPtr(&s.account_trie, "account trie built (enableTracking)").put(&key, buf.items);
            } else {
                // Absent before and after (e.g. SYSTEM_ADDRESS after a system call):
                // nothing to delete, and a partial trie may hold no proof for it.
                // Only on the block's first sync: after one (e.g. rollbackBlock
                // following commitRoot) an account created in the block may have
                // been inserted and must be removed again.
                if (!pre.existed and skip_unchanged) continue;
                try mustPtr(&s.account_trie, "account trie built (enableTracking)").delete(&key);
                if (s.storage_tries.fetchRemove(addr)) |kv| {
                    var t = kv.value;
                    t.deinit();
                }
            }
        }
    }

    /// State root after this block's changes (incremental). Does not commit:
    /// follow with `finalizeBlock` or `rollbackBlock`.
    pub fn commitRoot(s: *State) !Hash {
        std.debug.assert(s.tracking);
        if (s.backend) |db| return s.applyToDb(db);
        try s.syncTries();
        return mustPtr(&s.account_trie, "account trie built (enableTracking)").rootHash();
    }

    /// Disk mode: write this block's changes into the open transaction and
    /// return the new state root.
    fn applyToDb(s: *State, db: *statedb.Db) !Hash {
        var arena_state = std.heap.ArenaAllocator.init(s.gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();

        // Changed slots grouped by account.
        var slots_of: std.AutoHashMapUnmanaged(Address, std.ArrayList(statedb.SlotChange)) = .empty;
        for (s.block_slots.keys()) |slot| {
            const a = s.accounts.getPtr(slot.addr) orelse continue;
            if (a.fresh) continue; // sent in full below
            const gop = try slots_of.getOrPut(ar, slot.addr);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(ar, .{ .key = P.keccak(&P.u256ToBytes(slot.key)), .value = a.storage.get(slot.key) orelse 0 });
        }

        var changes: std.ArrayList(statedb.AccountChange) = .empty;
        for (s.block_accounts.keys(), s.block_accounts.values()) |addr, pre| {
            const key = P.keccak(&addr);
            const a = s.accounts.getPtr(addr) orelse {
                if (pre.existed) try changes.append(ar, .{ .key = key, .account = null });
                continue;
            };
            var slots: []statedb.SlotChange = &.{};
            if (a.fresh) {
                var list: std.ArrayList(statedb.SlotChange) = .empty;
                var it = a.storage.iterator();
                while (it.next()) |kv| if (kv.value_ptr.* != 0)
                    try list.append(ar, .{ .key = P.keccak(&P.u256ToBytes(kv.key_ptr.*)), .value = kv.value_ptr.* });
                slots = list.items;
            } else if (slots_of.get(addr)) |list| slots = list.items;
            const unchanged = pre.existed and !a.fresh and slots.len == 0 and pre.nonce == a.nonce and
                pre.balance == a.balance and std.mem.eql(u8, &pre.code_hash, &a.code_hash);
            if (unchanged) continue;
            std.sort.pdq(statedb.SlotChange, slots, {}, struct {
                fn f(_: void, x: statedb.SlotChange, y: statedb.SlotChange) bool {
                    return std.mem.order(u8, &x.key, &y.key) == .lt;
                }
            }.f);
            try changes.append(ar, .{
                .key = key,
                .account = .{ .nonce = a.nonce, .balance = a.balance, .code_hash = a.code_hash },
                .wipe_storage = pre.existed and a.fresh,
                .slots = slots,
                .code = if (a.code.len > 0 and (a.fresh or !std.mem.eql(u8, &pre.code_hash, &a.code_hash))) a.code else null,
            });
        }
        std.sort.pdq(statedb.AccountChange, changes.items, {}, struct {
            fn f(_: void, x: statedb.AccountChange, y: statedb.AccountChange) bool {
                return std.mem.order(u8, &x.key, &y.key) == .lt;
            }
        }.f);
        const root = try db.apply(changes.items);
        s.applied = true;
        return root;
    }

    /// Accept the block: forget its undo information (disk mode: commit, the
    /// store numbers the block itself — head + 1, zero hash; use
    /// `finalizeBlockAs` when the block is known, so its changeset is keyed
    /// by the real block).
    pub fn finalizeBlock(s: *State) !void {
        return s.finalizeWith(.next);
    }

    /// `finalizeBlock` for block `number` (`hash`). Disk mode:
    /// `statedb.Db.commitBlock` (`number` must follow the store head).
    pub fn finalizeBlockAs(s: *State, number: u64, hash: Hash) !void {
        return s.finalizeWith(.{ .block = .{ .number = number, .hash = hash } });
    }

    /// `finalizeBlock` for a base state (genesis, an imported state) that is
    /// block `number` (`hash`). Disk mode: `statedb.Db.commitBase` (no
    /// changeset; nothing below it can be unwound to).
    pub fn finalizeBase(s: *State, number: u64, hash: Hash) !void {
        return s.finalizeWith(.{ .base = .{ .number = number, .hash = hash } });
    }

    const Commit = union(enum) {
        next,
        block: struct { number: u64, hash: Hash },
        base: struct { number: u64, hash: Hash },
    };

    fn finalizeWith(s: *State, how: Commit) !void {
        if (s.backend) |db| {
            switch (how) {
                .next => try db.commit(),
                .block => |b| try db.commitBlock(b.number, b.hash),
                .base => |b| try db.commitBase(b.number, b.hash),
            }
            if (s.accounts.count() >= s.cache_limit or s.cached_slots >= s.slot_limit or s.code_bytes >= s.code_limit) {
                s.dropCache();
            } else {
                // Cached accounts now match the database. Storage roots: from the
                // block's `apply` (an account not in it is unchanged: its cached root
                // stands), else read back.
                const keys = if (s.applied) db.applied_keys else &.{};
                for (s.block_accounts.keys()) |addr| {
                    const a = s.accounts.getPtr(addr) orelse continue;
                    a.fresh = false;
                    const key = P.keccak(&addr);
                    if (s.applied) {
                        if (std.sort.binarySearch(Hash, keys, &key, orderHash)) |i| a.storage_root = db.applied_roots[i];
                    } else {
                        a.storage_root = if (try db.getAccount(&key)) |da| da.storage_root else trie.empty_root;
                    }
                }
            }
            s.applied = false;
        } else if (s.witness_nodes != null) {
            // A miss after a sync is proven against the original pre-state root
            // (`witness_root`): an account deleted in this block must not be
            // read back from it.
            for (s.block_accounts.keys()) |addr| {
                if (!s.accounts.contains(addr)) try s.absent.put(s.gpa, addr, {});
            }
        }
        s.clearUndo();
    }

    /// Disk mode: undo committed blocks until block `to` is the head
    /// (`statedb.Db.unwind`, e.g. for a reorg) and drop the cache, which may
    /// hold their values. Call between blocks.
    pub fn unwind(s: *State, to: u64) !void {
        const db = s.backend orelse return error.NoBackend;
        try db.unwind(to);
        s.applied = false;
        s.dropCache();
        s.clearUndo();
    }

    /// Reject the block: restore every account and slot to its block-start
    /// value (including any half-executed transaction) and resync the tries.
    pub fn rollbackBlock(s: *State) !void {
        if (s.backend) |db| {
            // The transaction holds every write of this block: discard it and
            // the cache (which may hold this block's values).
            db.abort();
            s.applied = false;
            s.journal.clearRetainingCapacity();
            s.endTxSubstate();
            s.dropCache();
            s.clearUndo();
            return;
        }
        s.revert(.{ .journal = 0, .logs = 0 });
        s.journal.clearRetainingCapacity();
        s.warm_addrs.clearRetainingCapacity();
        s.warm_slots.clearRetainingCapacity();
        s.transient.clearRetainingCapacity();
        s.original.clearRetainingCapacity();
        s.touched.clearRetainingCapacity();
        s.created_in_tx.clearRetainingCapacity();
        s.destructed.clearRetainingCapacity();
        s.logs.clearRetainingCapacity();
        s.refund = 0;

        for (s.block_accounts.keys(), s.block_accounts.values()) |addr, *pre| {
            if (!pre.existed) {
                if (s.accounts.fetchRemove(addr)) |kv| {
                    var st = kv.value.storage;
                    st.deinit(s.gpa);
                }
                continue;
            }
            const gop = try s.accounts.getOrPut(s.gpa, addr);
            if (!gop.found_existing) gop.value_ptr.* = .{};
            const a = gop.value_ptr;
            a.nonce = pre.nonce;
            a.balance = pre.balance;
            a.code = pre.code;
            a.code_hash = pre.code_hash;
            a.code_missing = pre.code_missing;
            a.storage_root = pre.storage_root;
            a.fresh = pre.fresh;
            if (pre.moved_storage) |ms| {
                a.storage.deinit(s.gpa);
                a.storage = ms;
                pre.moved_storage = null;
            }
            // Witness mode: a deleted account's storage is only partly known, so
            // `syncTries` must not rebuild it from `storage`; return its trie to
            // the block-start root instead, and DROP its cache: the storage moved
            // aside at the deletion holds this block's writes made before it, not
            // block-start values (Gemini review 2026-11-12 #3: SSTORE then delete then
            // a rejected block left the written value cached). Later reads go back to
            // the witness. Its slot entries (whose recorded value may be unknown:
            // recorded after the deletion) are skipped below and by `syncTries`.
            if (pre.deleted_in_block) if (s.witness_nodes) |wn| {
                a.storage.clearRetainingCapacity();
                if (s.storage_tries.fetchRemove(addr)) |kv| {
                    var t = kv.value;
                    t.deinit();
                }
                try s.storage_tries.put(s.gpa, addr, try mpt.Trie.fromRoot(s.gpa, pre.storage_root, wn));
                pre.deleted_in_block = false;
                pre.storage_reset = true;
            };
        }
        for (s.block_slots.keys(), s.block_slots.values()) |slot, v| {
            const pre = must(s.block_accounts.get(slot.addr), "slot's account in the block undo log");
            if (!pre.existed or pre.storage_reset) continue;
            try s.putSlot(&must(s.accounts.getPtr(slot.addr), "account restored before its slots").storage, slot.key, v);
        }
        try s.syncTries();
        s.clearUndo();
    }

    // ------------------------------------------------------------------
    // Commitments
    // ------------------------------------------------------------------

    /// Full state root, computed from scratch (reference implementation).
    pub fn stateRoot(s: *State, gpa: Allocator) !Hash {
        if (s.backend) |db| return db.referenceRoot(gpa);
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        const ar = arena_state.allocator();

        const entries = try ar.alloc(trie.Entry, s.accounts.count());
        var it = s.accounts.iterator();
        var i: usize = 0;
        while (it.next()) |kv| : (i += 1) {
            const a = kv.value_ptr;
            const sroot = try storageTrieRoot(ar, &a.storage);
            var enc: std.ArrayList(u8) = .empty;
            const m = try rlp.beginList(&enc, ar);
            try rlp.appendUint(&enc, ar, a.nonce);
            try rlp.appendUint(&enc, ar, a.balance);
            try rlp.appendBytes(&enc, ar, &sroot);
            try rlp.appendBytes(&enc, ar, &a.code_hash);
            rlp.endList(&enc, m);
            const key = try ar.create(Hash);
            key.* = P.keccak(kv.key_ptr);
            entries[i] = .{ .key = key, .value = enc.items };
        }
        return trie.root(gpa, entries);
    }
};

/// Account trie leaf value `[nonce, balance, storage_root, code_hash]` → account
/// (code not attached, `fresh` false). Strict: exactly four canonical fields.
pub fn decodeAccountLeaf(leaf: []const u8) !Account {
    var it = try (try rlp.decode(leaf)).list();
    var a: Account = .{ .fresh = false };
    a.nonce = try ((try it.next()) orelse return error.BadAccountLeaf).uint(u64);
    a.balance = try ((try it.next()) orelse return error.BadAccountLeaf).uint(u256);
    const sr = try ((try it.next()) orelse return error.BadAccountLeaf).bytes();
    const ch = try ((try it.next()) orelse return error.BadAccountLeaf).bytes();
    if (sr.len != 32 or ch.len != 32 or it.rest.len != 0) return error.BadAccountLeaf;
    a.storage_root = sr[0..32].*;
    a.code_hash = ch[0..32].*;
    return a;
}

/// Storage trie leaf value (RLP of a non-zero integer) → slot value.
pub fn decodeSlotLeaf(leaf: []const u8) !u256 {
    const v = try (try rlp.decode(leaf)).uint(u256);
    if (v == 0) return error.BadSlotLeaf; // zero slots are absent from the trie
    return v;
}

pub fn storageTrieRoot(ar: Allocator, st: *const Storage) !Hash {
    if (st.count() == 0) return trie.empty_root;
    const entries = try ar.alloc(trie.Entry, st.count());
    var it = st.iterator();
    var i: usize = 0;
    while (it.next()) |kv| {
        if (kv.value_ptr.* == 0) continue; // cached zero (disk / witness modes)
        defer i += 1;
        const kb = P.u256ToBytes(kv.key_ptr.*);
        const key = try ar.create(Hash);
        key.* = P.keccak(&kb);
        var enc: std.ArrayList(u8) = .empty;
        try rlp.appendUint(&enc, ar, kv.value_ptr.*);
        entries[i] = .{ .key = key, .value = enc.items };
    }
    return trie.root(ar, entries[0..i]);
}

/// keccak256(rlp(logs)) as used by state tests.
pub fn logsHash(gpa: Allocator, logs: []const Log) !Hash {
    var enc: std.ArrayList(u8) = .empty;
    defer enc.deinit(gpa);
    const m = try rlp.beginList(&enc, gpa);
    for (logs) |l| {
        const lm = try rlp.beginList(&enc, gpa);
        try rlp.appendBytes(&enc, gpa, &l.address);
        const tm = try rlp.beginList(&enc, gpa);
        for (l.topics) |t| try rlp.appendBytes(&enc, gpa, &t);
        rlp.endList(&enc, tm);
        try rlp.appendBytes(&enc, gpa, l.data);
        rlp.endList(&enc, lm);
    }
    rlp.endList(&enc, m);
    return P.keccak(enc.items);
}

test "revert: a transient slot set to 0, re-set, set to 0 again in a reverted frame gets its value back" {
    // Mainnet 26375986 tx 0 (0x Settler re-entrancy slots): the parent holds
    // k = A and k2 = V; a reverted child writes k = 0, k = B, k = 0. Unwinding
    // `k: B → 0` restores B, `k: 0 → B` removes k, then `k: A → 0` must put A
    // back (it used to unwrap a null `getPtr`; in ReleaseFast A landed in k2).
    const gpa = std.testing.allocator;
    var s = State.init(gpa);
    defer s.deinit();
    const a: Address = @splat(0xad);
    const k: u256 = 0xcdccd5c65a7d4860ce3abbe9;
    const k2: u256 = 0xcd1e9517bb0cb8d0d5cde893;
    try s.tstore(a, k2, 0x729e2a47);
    try s.tstore(a, k, 0xa04c36b2);
    const cp = s.checkpoint();
    try s.tstore(a, k, 0);
    try s.tstore(a, k, 0xfa461e33);
    try s.tstore(a, k, 0);
    try std.testing.expectEqual(@as(u256, 0), s.tload(a, k));
    s.revert(cp);
    try std.testing.expectEqual(@as(u256, 0xa04c36b2), s.tload(a, k));
    try std.testing.expectEqual(@as(u256, 0x729e2a47), s.tload(a, k2));
    // The same through two nested checkpoints (the child's own re-entrant callee).
    const cp1 = s.checkpoint();
    try s.tstore(a, k, 0);
    const cp2 = s.checkpoint();
    try s.tstore(a, k, 7);
    try s.tstore(a, k, 0);
    s.revert(cp2);
    try std.testing.expectEqual(@as(u256, 0), s.tload(a, k));
    s.revert(cp1);
    try std.testing.expectEqual(@as(u256, 0xa04c36b2), s.tload(a, k));
    try std.testing.expectEqual(@as(u256, 0x729e2a47), s.tload(a, k2));
}

test "syncTries: unchanged keys skipped, rollback after commitRoot restores the root" {
    const gpa = std.testing.allocator;
    var s = State.init(gpa);
    defer s.deinit();
    const a1: Address = @splat(0x11);
    const a2: Address = @splat(0x22);
    (try s.getOrCreate(a1)).balance = 5;
    try s.sstore(a1, 1, 7);
    (try s.getOrCreate(a2)).nonce = 1;
    s.endTx();
    try s.enableTracking();
    const r0 = try s.stateRoot(gpa);
    try std.testing.expectEqual(r0, try s.commitRoot());
    try s.finalizeBlock();

    // A block whose writes all end at their block-start values.
    try s.sstore(a1, 1, 9);
    try s.sstore(a1, 1, 7);
    try s.addBalance(a2, 0);
    s.endTx();
    try std.testing.expectEqual(r0, try s.commitRoot());
    try s.finalizeBlock();

    // A block rejected after its root was computed (e.g. wrong header state root):
    // the rollback must push the block-start values back into the tries.
    try s.sstore(a1, 1, 8);
    try s.sstore(a1, 2, 3);
    try s.addBalance(a1, 1);
    try s.addBalance(a2, 0);
    try s.addBalance(@splat(0x33), 4); // created in the rejected block: must leave the trie again
    s.endTx();
    const r1 = try s.commitRoot();
    try std.testing.expectEqual(try s.stateRoot(gpa), r1);
    try std.testing.expect(!std.mem.eql(u8, &r0, &r1));
    try s.rollbackBlock();
    try std.testing.expectEqual(r0, try s.stateRoot(gpa));
    try std.testing.expectEqual(r0, try s.commitRoot());
}

test "witness: an account known only by its code hash is not empty" {
    const gpa = std.testing.allocator;
    var s = State.init(gpa);
    defer s.deinit();
    const addr: Address = @splat(0x44);
    const a = try s.getOrCreate(addr);
    a.code_hash = P.keccak("\x60\x00"); // bytecode omitted by the witness
    a.fresh = false;
    s.endTx();
    try std.testing.expect(!s.isDead(addr));
    try std.testing.expectEqual(P.keccak("\x60\x00"), s.codeHash(addr));
    try s.addBalance(addr, 0); // a zero-value touch must not delete it (EIP-161)
    s.endTx();
    try std.testing.expect(s.exists(addr));
}

/// Full in-memory state → (root, witness nodes): one account with `n` slots.
fn witnessFixture(gpa: Allocator, ar: Allocator, addr: Address, n: u256, nodes: *mpt.NodeMap) !struct { root: Hash, sroot: Hash } {
    var full = State.init(gpa);
    defer full.deinit();
    _ = try full.getOrCreate(addr); // empty account (EIP-161) that still has storage
    for (1..@intCast(n + 1)) |k| try full.sstore(addr, k, k * 10);
    full.endTx();
    try full.enableTracking();
    try full.account_trie.?.exportNodes(nodes, ar);
    try full.storage_tries.getPtr(addr).?.exportNodes(nodes, ar);
    return .{ .root = try full.account_trie.?.rootHash(), .sroot = try full.storage_tries.getPtr(addr).?.rootHash() };
}

test "witness: hasStorage sees storage known only by its root (EIP-7610)" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const addr: Address = @splat(0x55);
    var nodes: mpt.NodeMap = .empty;
    const fx = try witnessFixture(gpa, arena.allocator(), addr, 3, &nodes);
    var w = State.init(gpa);
    defer w.deinit();
    const a = try w.getOrCreate(addr);
    a.storage_root = fx.sroot;
    a.fresh = false;
    w.endTx();
    try w.enableWitnessTracking(fx.root, &nodes, null);
    try std.testing.expect(w.hasStorage(addr));
}

test "witness: rollback of a deleted account restores its storage trie" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const addr: Address = @splat(0x66);
    var nodes: mpt.NodeMap = .empty;
    const fx = try witnessFixture(gpa, arena.allocator(), addr, 5, &nodes);
    var w = State.init(gpa);
    defer w.deinit();
    const a = try w.getOrCreate(addr);
    a.storage_root = fx.sroot;
    a.fresh = false;
    try a.storage.put(gpa, 1, 10); // the witness proved only one of its 5 slots
    w.endTx();
    try w.enableWitnessTracking(fx.root, &nodes, null);
    try w.addBalance(addr, 0); // touch → empty account deleted at end of tx
    w.endTx();
    try std.testing.expect(!w.exists(addr));
    const deleted_root = try w.commitRoot();
    try std.testing.expect(!std.mem.eql(u8, &deleted_root, &fx.root));
    try w.rollbackBlock(); // e.g. the header's state root did not match
    try std.testing.expectEqual(fx.root, try w.commitRoot());
}

test "witness: rollback after SSTORE then deletion restores block-start slot values (review 2026-11-12 #3)" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const addr: Address = @splat(0x67);
    var nodes: mpt.NodeMap = .empty;
    const fx = try witnessFixture(gpa, arena.allocator(), addr, 5, &nodes);
    var w = State.init(gpa);
    defer w.deinit();
    const a = try w.getOrCreate(addr);
    a.storage_root = fx.sroot;
    a.fresh = false;
    try a.storage.put(gpa, 1, 10);
    w.endTx();
    try w.enableWitnessTracking(fx.root, &nodes, null);
    try w.sstore(addr, 1, 99); // written in the block…
    try w.sstore(addr, 2, 77);
    w.endTx();
    try w.addBalance(addr, 0); // …then the (empty) account is deleted
    w.endTx();
    try w.rollbackBlock();
    // Block-start values, not the in-block writes (the bug left 99 / 77 cached).
    try std.testing.expectEqual(@as(u256, 10), w.sload(addr, 1));
    try std.testing.expectEqual(@as(u256, 20), w.sload(addr, 2));
    try std.testing.expectEqual(fx.root, try w.commitRoot());
}

// --- lazy, proof-checked witness reads -------------------------------------

const lazy_eoa: Address = @splat(0x10);
const lazy_contract: Address = @splat(0x20);
const lazy_absent: Address = @splat(0x30);
const lazy_code = "\x60\x01\x60\x00\x55\x00"; // PUSH1 1 PUSH1 0 SSTORE STOP

/// The full pre-state of the lazy-read tests (an EOA and a contract with 20
/// slots), with tracking enabled; `nodes` gets every trie node of it.
fn lazyFixture(gpa: Allocator, ar: Allocator, nodes: *mpt.NodeMap) !State {
    var full = State.init(gpa);
    errdefer full.deinit();
    try full.setNonce(lazy_eoa, 3);
    try full.addBalance(lazy_eoa, 1000);
    try full.setCode(lazy_contract, lazy_code);
    for (1..21) |k| try full.sstore(lazy_contract, k, k * 7);
    full.endTx();
    try full.enableTracking();
    try full.account_trie.?.exportNodes(nodes, ar);
    try full.storage_tries.getPtr(lazy_contract).?.exportNodes(nodes, ar);
    return full;
}

/// Remove from `nodes` a node (other than `root`) that the proof of `key` needs.
fn dropNodeOnPath(ar: Allocator, nodes: *mpt.NodeMap, root: Hash, key: *const Hash) !Hash {
    var hs: std.ArrayList(Hash) = .empty;
    var it = nodes.keyIterator();
    while (it.next()) |h| try hs.append(ar, h.*);
    for (hs.items) |h| {
        if (std.mem.eql(u8, &h, &root)) continue;
        const v = nodes.get(h).?;
        _ = nodes.remove(h);
        if (mpt.lookup(nodes, root, key)) |_| {} else |e| if (e == error.MissingTrieNode) return h;
        try nodes.put(ar, h, v);
    }
    return error.NoSuchNode;
}

test "witness lazy: accounts, slots and code are proven on first read; root matches" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var nodes: mpt.NodeMap = .empty;
    var full = try lazyFixture(gpa, arena.allocator(), &nodes);
    defer full.deinit();
    const root = try full.commitRoot();
    try full.finalizeBlock();
    var codes: CodeMap = .empty;
    try codes.put(arena.allocator(), P.keccak(lazy_code), lazy_code);

    var w = State.init(gpa); // nothing preloaded
    defer w.deinit();
    try w.enableWitnessTracking(root, &nodes, &codes);
    try std.testing.expectEqual(@as(u64, 3), w.nonce(lazy_eoa));
    try std.testing.expectEqual(@as(u256, 1000), w.balance(lazy_eoa));
    try std.testing.expectEqualStrings(lazy_code, w.code(lazy_contract));
    try std.testing.expectEqual(@as(u256, 35), w.sload(lazy_contract, 5));
    try std.testing.expectEqual(@as(u256, 0), w.sload(lazy_contract, 999)); // proven zero
    try std.testing.expect(!w.exists(lazy_absent)); // proven absent
    try std.testing.expect(w.hasStorage(lazy_contract));
    try std.testing.expectEqual(@as(?ReadError, null), w.read_error);
    _ = w.sload(lazy_contract, 5);
    _ = w.sload(lazy_contract, 999);
    _ = w.exists(lazy_absent);
    try std.testing.expectEqual(@as(usize, 2), w.witness_reads.slots); // cached, zeros included
    try std.testing.expectEqual(@as(usize, 3), w.witness_reads.accounts); // absent cached too

    // The same block on both: clear a slot (the cached zero must not fall back
    // to the witness), write an unread slot, credit both accounts, create one.
    for ([_]*State{ &full, &w }) |s| {
        try s.sstore(lazy_contract, 5, 0);
        try s.sstore(lazy_contract, 7, 1);
        try s.addBalance(lazy_eoa, 1);
        try s.addBalance(lazy_absent, 2);
        s.endTx();
    }
    try std.testing.expectEqual(@as(u256, 0), w.sload(lazy_contract, 5));
    try std.testing.expectEqual(@as(u256, 1), w.sload(lazy_contract, 7));
    try std.testing.expectEqual(@as(u256, 14), w.sload(lazy_contract, 2)); // untouched, still proven
    const want = try full.commitRoot();
    try std.testing.expectEqual(want, try w.commitRoot());
    try std.testing.expectEqual(want, try full.stateRoot(gpa));
    // Rejected after its root (e.g. bad header root): back to the pre-state.
    try w.rollbackBlock();
    try std.testing.expectEqual(root, try w.commitRoot());
    try std.testing.expectEqual(@as(u256, 35), w.sload(lazy_contract, 5));
    try std.testing.expect(!w.exists(lazy_absent));
    try std.testing.expectEqual(@as(?ReadError, null), w.read_error);
}

test "witness lazy: an unprovable account read is a hard error, not absent" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var nodes: mpt.NodeMap = .empty;
    var full = try lazyFixture(gpa, arena.allocator(), &nodes);
    defer full.deinit();
    const root = try full.commitRoot();
    const dropped = try dropNodeOnPath(arena.allocator(), &nodes, root, &P.keccak(&lazy_eoa));

    var w = State.init(gpa);
    defer w.deinit();
    try w.enableWitnessTracking(root, &nodes, null);
    try std.testing.expectEqual(@as(u256, 0), w.balance(lazy_eoa)); // a placeholder...
    const re = w.read_error orelse return error.TestExpectedReadError; // ...and recorded
    try std.testing.expectEqual(.account, re.what);
    try std.testing.expectEqual(lazy_eoa, re.addr);
    try std.testing.expectEqual(error.MissingTrieNode, re.err);
    try std.testing.expectEqual(dropped, re.node);
    try std.testing.expect(!w.absent.contains(lazy_eoa)); // not cached as proven-absent
}

test "witness lazy: an unprovable slot read is a hard error, not zero" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var nodes: mpt.NodeMap = .empty;
    var full = try lazyFixture(gpa, arena.allocator(), &nodes);
    defer full.deinit();
    const root = try full.commitRoot();
    const sroot = try full.storage_tries.getPtr(lazy_contract).?.rootHash();
    _ = try dropNodeOnPath(arena.allocator(), &nodes, sroot, &P.keccak(&P.u256ToBytes(9)));

    var w = State.init(gpa);
    defer w.deinit();
    try w.enableWitnessTracking(root, &nodes, null);
    try std.testing.expectEqual(@as(u256, 7), w.sload(lazy_contract, 1)); // still provable
    try std.testing.expectEqual(@as(?ReadError, null), w.read_error);
    _ = w.sload(lazy_contract, 9);
    const re = w.read_error orelse return error.TestExpectedReadError;
    try std.testing.expectEqual(.slot, re.what);
    try std.testing.expectEqual(lazy_contract, re.addr);
    try std.testing.expectEqual(@as(u256, 9), re.key);
    try std.testing.expectEqual(error.MissingTrieNode, re.err);
    try std.testing.expect(w.get(lazy_contract).?.storage.get(9) == null); // not cached as zero
    // Writing the slot needs its block-start value too (undo log): same error.
    var w2 = State.init(gpa);
    defer w2.deinit();
    try w2.enableWitnessTracking(root, &nodes, null);
    try w2.sstore(lazy_contract, 9, 1);
    try std.testing.expectEqual(.slot, (w2.read_error orelse return error.TestExpectedReadError).what);
}

test "witness lazy: bytecode needed but not in the witness is a hard error" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var nodes: mpt.NodeMap = .empty;
    var full = try lazyFixture(gpa, arena.allocator(), &nodes);
    defer full.deinit();
    const root = try full.commitRoot();

    var w = State.init(gpa);
    defer w.deinit();
    try w.enableWitnessTracking(root, &nodes, null); // no bytecode supplied
    // Hash-only uses need no bytes: emptiness, EXTCODEHASH, balance.
    try std.testing.expect(!w.isDead(lazy_contract));
    try std.testing.expectEqual(P.keccak(lazy_code), w.codeHash(lazy_contract));
    try std.testing.expect(w.get(lazy_contract).?.code_missing);
    try std.testing.expectEqual(@as(?ReadError, null), w.read_error);
    try std.testing.expectEqualStrings("", w.code(lazy_contract)); // a placeholder...
    const re = w.read_error orelse return error.TestExpectedReadError; // ...and recorded
    try std.testing.expectEqual(.code, re.what);
    try std.testing.expectEqual(lazy_contract, re.addr);

    // Replacing the code (CREATE / EIP-7702) makes it known; a revert restores "missing".
    var w2 = State.init(gpa);
    defer w2.deinit();
    try w2.enableWitnessTracking(root, &nodes, null);
    const cp = w2.checkpoint();
    try w2.setCode(lazy_contract, "\x00");
    try std.testing.expectEqualStrings("\x00", w2.code(lazy_contract));
    w2.revert(cp);
    try std.testing.expect(w2.get(lazy_contract).?.code_missing);
    try std.testing.expectEqual(@as(?ReadError, null), w2.read_error);
}
