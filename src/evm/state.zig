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

const std = @import("std");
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

    /// EIP-161 emptiness. Uses the code *hash*: a witness-loaded account may
    /// carry its hash without its bytecode (witnesses omit code never loaded).
    pub fn isEmpty(a: *const Account) bool {
        return a.nonce == 0 and a.balance == 0 and std.mem.eql(u8, &a.code_hash, &P.empty_code_hash);
    }
};

pub const SlotKey = struct { addr: Address, key: u256 };

pub const Log = struct {
    address: Address,
    topics: []const Hash,
    data: []const u8,
};

const Entry = union(enum) {
    created: Address,
    balance: struct { addr: Address, prev: u256 },
    nonce: struct { addr: Address, prev: u64 },
    code: struct { addr: Address, prev: []const u8, prev_hash: Hash },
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
    /// Disk/witness modes: block-start storage root and `fresh` flag.
    storage_root: Hash = trie.empty_root,
    fresh: bool = true,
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
    /// `syncTries` ran since the last `clearUndo`: the tries may hold this block's values.
    tries_synced: bool = false,

    // Disk mode.
    backend: ?*statedb.Db = null,
    absent: std.AutoHashMapUnmanaged(Address, void) = .empty,
    code_cache: std.AutoHashMapUnmanaged(Hash, []const u8) = .empty,
    /// Drop the account cache after a block once it holds this many accounts.
    cache_limit: usize = 200_000,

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

    fn dropCache(s: *State) void {
        var it = s.accounts.valueIterator();
        while (it.next()) |a| a.storage.deinit(s.gpa);
        s.accounts.clearRetainingCapacity();
        s.absent.clearRetainingCapacity();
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
        gop.value_ptr.* = .{
            .nonce = da.nonce,
            .balance = da.balance,
            .code_hash = da.code_hash,
            .code = s.loadCode(db, &da.code_hash),
            .fresh = false,
            .storage_root = da.storage_root,
        };
        return gop.value_ptr;
    }

    fn loadCode(s: *State, db: *statedb.Db, h: *const Hash) []const u8 {
        if (std.mem.eql(u8, h, &P.empty_code_hash)) return "";
        if (s.code_cache.get(h.*)) |c| return c;
        const raw = (db.getCode(h) catch |e| fatal(e)) orelse std.debug.panic("missing code for hash {x}", .{h});
        const c = s.arena.allocator().dupe(u8, raw) catch |e| fatal(e);
        s.code_cache.put(s.gpa, h.*, c) catch |e| fatal(e);
        return c;
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    /// The returned pointer is invalidated by any later call that may add an
    /// account (including `get` of another address in disk mode).
    pub fn get(s: *State, addr: Address) ?*Account {
        if (s.accounts.getPtr(addr)) |a| return a;
        const db = s.backend orelse return null;
        return s.load(db, addr);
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

    pub fn code(s: *State, addr: Address) []const u8 {
        return if (s.get(addr)) |a| a.code else "";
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
        const db = s.backend orelse return 0;
        if (a.fresh) return 0;
        const v = db.getStorage(&P.keccak(&addr), &P.keccak(&P.u256ToBytes(key))) catch |e| fatal(e);
        a.storage.put(s.gpa, key, v) catch |e| fatal(e); // cache, zeros included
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
        try s.record(.{ .code = .{ .addr = addr, .prev = a.code, .prev_hash = a.code_hash } });
        a.code = try s.arena.allocator().dupe(u8, new_code);
        a.code_hash = P.keccak(new_code);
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

    /// In-memory mode stores only non-zero slots; disk mode caches zeros too
    /// (an absent entry means "look in the database").
    fn putSlot(s: *State, st: *Storage, key: u256, value: u256) !void {
        if (value == 0 and s.backend == null) {
            _ = st.remove(key);
        } else try st.put(s.gpa, key, value);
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
            const e = s.journal.pop().?;
            switch (e) {
                .created => |addr| {
                    if (s.accounts.fetchRemove(addr)) |kv| {
                        var st = kv.value.storage;
                        st.deinit(s.gpa);
                    }
                },
                .balance => |x| s.accounts.getPtr(x.addr).?.balance = x.prev,
                .nonce => |x| s.accounts.getPtr(x.addr).?.nonce = x.prev,
                .code => |x| {
                    const a = s.accounts.getPtr(x.addr).?;
                    a.code = x.prev;
                    a.code_hash = x.prev_hash;
                },
                .storage => |x| {
                    const a = s.accounts.getPtr(x.addr).?;
                    // Restoring a previously-present value cannot need new capacity
                    // beyond what the map already had, but handle OOM conservatively.
                    s.putSlot(&a.storage, x.key, x.prev) catch @panic("OOM during revert");
                },
                .transient => |x| {
                    if (x.prev == 0) {
                        _ = s.transient.remove(x.slot);
                    } else s.transient.getPtr(x.slot).?.* = x.prev;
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
            .storage_root = a.storage_root,
            .fresh = a.fresh,
        } else .{ .existed = false };
    }

    /// Call after `recordAccount(addr)` and before the slot is modified.
    fn recordSlot(s: *State, addr: Address, key: u256) !void {
        if (!s.tracking) return;
        const gop = try s.block_slots.getOrPut(s.gpa, .{ .addr = addr, .key = key });
        if (gop.found_existing) return;
        const pre = s.block_accounts.getPtr(addr).?;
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
            try s.account_trie.?.put(&P.keccak(kv.key_ptr), buf.items);
        }
        s.tracking = true;
    }

    /// Stateless execution: the pre-state holds only what an execution witness
    /// proves (loaded by the caller, each account with its `storage_root`), and
    /// the tries start as partial tries at `state_root` that expand from `nodes`
    /// on the paths a block changes. `nodes` must outlive the state.
    pub fn enableWitnessTracking(s: *State, state_root: Hash, nodes: *const mpt.NodeMap) !void {
        std.debug.assert(s.backend == null and !s.tracking);
        s.account_trie = try mpt.Trie.fromRoot(s.gpa, state_root, nodes);
        s.witness_nodes = nodes;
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
            const pre = s.block_accounts.getPtr(slot.addr).?;
            if (!pre.existed or pre.deleted_in_block) continue; // rebuilt in full below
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
        for (s.block_accounts.keys(), s.block_accounts.values()) |addr, pre| {
            const key = P.keccak(&addr);
            if (s.accounts.getPtr(addr)) |a| {
                if (skip_unchanged and pre.existed and !pre.deleted_in_block and !pre.storage_changed and
                    a.nonce == pre.nonce and a.balance == pre.balance and std.mem.eql(u8, &a.code_hash, &pre.code_hash)) continue;
                if (!pre.existed or pre.deleted_in_block) try s.rebuildStorageTrie(addr, a, &buf);
                const sroot = try s.storageRootFor(addr);
                try accountLeaf(&buf, s.gpa, a, &sroot);
                try s.account_trie.?.put(&key, buf.items);
            } else {
                // Absent before and after (e.g. SYSTEM_ADDRESS after a system call):
                // nothing to delete, and a partial trie may hold no proof for it.
                // Only on the block's first sync: after one (e.g. rollbackBlock
                // following commitRoot) an account created in the block may have
                // been inserted and must be removed again.
                if (!pre.existed and skip_unchanged) continue;
                try s.account_trie.?.delete(&key);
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
        return s.account_trie.?.rootHash();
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
        return db.apply(changes.items);
    }

    /// Accept the block: forget its undo information (disk mode: commit).
    pub fn finalizeBlock(s: *State) !void {
        if (s.backend) |db| {
            try db.commit();
            if (s.accounts.count() >= s.cache_limit) {
                s.dropCache();
            } else {
                // Cached accounts now match the database.
                for (s.block_accounts.keys()) |addr| {
                    const a = s.accounts.getPtr(addr) orelse continue;
                    a.fresh = false;
                    a.storage_root = if (try db.getAccount(&P.keccak(&addr))) |da| da.storage_root else trie.empty_root;
                }
            }
        }
        s.clearUndo();
    }

    /// Reject the block: restore every account and slot to its block-start
    /// value (including any half-executed transaction) and resync the tries.
    pub fn rollbackBlock(s: *State) !void {
        if (s.backend) |db| {
            // The transaction holds every write of this block: discard it and
            // the cache (which may hold this block's values).
            db.abort();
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
            a.storage_root = pre.storage_root;
            a.fresh = pre.fresh;
            if (pre.moved_storage) |ms| {
                a.storage.deinit(s.gpa);
                a.storage = ms;
                pre.moved_storage = null;
            }
            // Witness mode: a deleted account's storage is only partly known, so
            // `syncTries` must not rebuild it from `storage`; return its trie to
            // the block-start root instead (the slot replay below is then a no-op).
            if (pre.deleted_in_block) if (s.witness_nodes) |wn| {
                if (s.storage_tries.fetchRemove(addr)) |kv| {
                    var t = kv.value;
                    t.deinit();
                }
                try s.storage_tries.put(s.gpa, addr, try mpt.Trie.fromRoot(s.gpa, pre.storage_root, wn));
                pre.deleted_in_block = false;
            };
        }
        for (s.block_slots.keys(), s.block_slots.values()) |slot, v| {
            const pre = s.block_accounts.get(slot.addr).?;
            if (!pre.existed) continue;
            try s.putSlot(&s.accounts.getPtr(slot.addr).?.storage, slot.key, v);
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

pub fn storageTrieRoot(ar: Allocator, st: *const Storage) !Hash {
    if (st.count() == 0) return trie.empty_root;
    const entries = try ar.alloc(trie.Entry, st.count());
    var it = st.iterator();
    var i: usize = 0;
    while (it.next()) |kv| : (i += 1) {
        const kb = P.u256ToBytes(kv.key_ptr.*);
        const key = try ar.create(Hash);
        key.* = P.keccak(&kb);
        var enc: std.ArrayList(u8) = .empty;
        try rlp.appendUint(&enc, ar, kv.value_ptr.*);
        entries[i] = .{ .key = key, .value = enc.items };
    }
    return trie.root(ar, entries);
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
    try w.enableWitnessTracking(fx.root, &nodes);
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
    try w.enableWitnessTracking(fx.root, &nodes);
    try w.addBalance(addr, 0); // touch → empty account deleted at end of tx
    w.endTx();
    try std.testing.expect(!w.exists(addr));
    const deleted_root = try w.commitRoot();
    try std.testing.expect(!std.mem.eql(u8, &deleted_root, &fx.root));
    try w.rollbackBlock(); // e.g. the header's state root did not match
    try std.testing.expectEqual(fx.root, try w.commitRoot());
}
