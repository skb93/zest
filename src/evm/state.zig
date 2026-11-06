//! World state with journaling.
//!
//! This is the in-memory state used by the EVM. Every mutation is recorded
//! in a journal so a failed call frame can be rolled back to a checkpoint in
//! O(changes). Persistence (the flat on-disk store) sits behind this layer
//! later; the EVM only ever talks to `State`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const rlp = @import("../rlp.zig");
const trie = @import("../trie.zig");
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

    pub fn isEmpty(a: *const Account) bool {
        return a.nonce == 0 and a.balance == 0 and a.code.len == 0;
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

/// EIP-7702 delegation designator prefix.
pub const delegation_prefix = [_]u8{ 0xef, 0x01, 0x00 };

pub fn delegationTarget(code: []const u8) ?Address {
    if (code.len != 23 or !std.mem.eql(u8, code[0..3], &delegation_prefix)) return null;
    return code[3..23].*;
}

pub const State = struct {
    gpa: Allocator,
    /// Owns code bytes and log payloads; freed with the state.
    arena: std.heap.ArenaAllocator,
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

    pub fn init(gpa: Allocator) State {
        return .{ .gpa = gpa, .arena = .init(gpa) };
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
        s.arena.deinit();
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    pub fn get(s: *State, addr: Address) ?*Account {
        return s.accounts.getPtr(addr);
    }

    pub fn exists(s: *State, addr: Address) bool {
        return s.accounts.contains(addr);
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
        return a.storage.get(key) orelse 0;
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
        const gop = try s.accounts.getOrPut(s.gpa, addr);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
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
        const prev = a.storage.get(key) orelse 0;
        const slot: SlotKey = .{ .addr = addr, .key = key };
        const og = try s.original.getOrPut(s.gpa, slot);
        if (!og.found_existing) og.value_ptr.* = prev;
        try s.record(.{ .storage = .{ .addr = addr, .key = key, .prev = prev } });
        try putSlot(s.gpa, &a.storage, key, value);
    }

    fn putSlot(gpa: Allocator, st: *Storage, key: u256, value: u256) !void {
        if (value == 0) {
            _ = st.remove(key);
        } else try st.put(gpa, key, value);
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
        const ar = s.arena.allocator();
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
                    putSlot(s.gpa, &a.storage, x.key, x.prev) catch @panic("OOM during revert");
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
        if (s.accounts.fetchRemove(addr)) |kv| {
            var st = kv.value.storage;
            st.deinit(s.gpa);
        }
    }

    // ------------------------------------------------------------------
    // Commitments
    // ------------------------------------------------------------------

    /// Full state root, computed from scratch (reference implementation).
    pub fn stateRoot(s: *State, gpa: Allocator) !Hash {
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
