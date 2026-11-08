//! Where the downloader puts verified blocks: a small interface (`Store`). The node's store
//! is the chain DB behind the execution pipeline (`pipeline.zig`: blocks are queued, executed
//! and committed with their state); the stand-ins here keep raw blocks.
//!
//! `FileStore` (a directory):
//!   blocks.rlp  — block RLPs `[header, txs, ommers, withdrawals]` back to back, block 0 first
//!                 (the `geth export` / `geth import` layout), append-only;
//!   blocks.idx  — one 48-byte record per block: offset u64 LE ‖ length u32 LE ‖ 4 zero bytes ‖
//!                 block hash (32).
//! Data is written before its index record, so after a crash `open` keeps the longest prefix
//! of index records whose bytes are on disk, re-hashes the last block's header against its
//! record, and truncates both files to that prefix. `MemStore` keeps blocks in memory (tests).

const std = @import("std");
const rlp = @import("../rlp.zig");
const keccak = @import("../keccak.zig").hash;
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Head = struct { number: u64, hash: [32]u8 };

pub const Store = struct {
    ptr: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        /// Append block `number` (= head + 1, or 0 for an empty store).
        put: *const fn (*anyopaque, number: u64, hash: [32]u8, block: []const u8) anyerror!void,
        head: *const fn (*anyopaque) ?Head,
        /// The block RLP (caller frees), null if absent.
        get: *const fn (*anyopaque, gpa: Allocator, number: u64) anyerror!?[]u8,
        flush: *const fn (*anyopaque) anyerror!void,
        /// How many more blocks `put` takes right now (backpressure: the downloader stops
        /// committing at 0 and resumes later). Null = unbounded.
        room: ?*const fn (*anyopaque) usize = null,
    };

    pub fn put(self: Store, number: u64, hash: [32]u8, block: []const u8) !void {
        return self.vt.put(self.ptr, number, hash, block);
    }
    pub fn head(self: Store) ?Head {
        return self.vt.head(self.ptr);
    }
    pub fn get(self: Store, gpa: Allocator, number: u64) !?[]u8 {
        return self.vt.get(self.ptr, gpa, number);
    }
    pub fn flush(self: Store) !void {
        return self.vt.flush(self.ptr);
    }
    pub fn room(self: Store) usize {
        return if (self.vt.room) |f| f(self.ptr) else std.math.maxInt(usize);
    }
};

/// Hash of the header inside a block RLP.
pub fn blockHash(block: []const u8) ![32]u8 {
    const b = try rlp.decode(block);
    var it = try b.list();
    const h = (try it.next()) orelse return error.BadBlock;
    return keccak(h.raw);
}

pub const MemStore = struct {
    gpa: Allocator,
    blocks: std.ArrayList([]u8) = .empty,
    hashes: std.ArrayList([32]u8) = .empty,

    pub fn init(gpa: Allocator) MemStore {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *MemStore) void {
        for (self.blocks.items) |b| self.gpa.free(b);
        self.blocks.deinit(self.gpa);
        self.hashes.deinit(self.gpa);
    }

    pub fn store(self: *MemStore) Store {
        return .{ .ptr = self, .vt = &.{ .put = put, .head = head, .get = get, .flush = flush } };
    }

    fn put(p: *anyopaque, number: u64, hash: [32]u8, block: []const u8) anyerror!void {
        const self: *MemStore = @ptrCast(@alignCast(p));
        if (number != self.blocks.items.len) return error.OutOfOrder;
        const copy = try self.gpa.dupe(u8, block);
        errdefer self.gpa.free(copy);
        try self.hashes.append(self.gpa, hash);
        try self.blocks.append(self.gpa, copy);
    }
    fn head(p: *anyopaque) ?Head {
        const self: *MemStore = @ptrCast(@alignCast(p));
        const n = self.blocks.items.len;
        if (n == 0) return null;
        return .{ .number = n - 1, .hash = self.hashes.items[n - 1] };
    }
    fn get(p: *anyopaque, gpa: Allocator, number: u64) anyerror!?[]u8 {
        const self: *MemStore = @ptrCast(@alignCast(p));
        if (number >= self.blocks.items.len) return null;
        return try gpa.dupe(u8, self.blocks.items[number]);
    }
    fn flush(_: *anyopaque) anyerror!void {}
};

pub const FileStore = struct {
    io: Io,
    dir: Io.Dir,
    data: Io.File,
    idx: Io.File,
    count: u64 = 0,
    data_len: u64 = 0,
    last_hash: [32]u8 = @splat(0),
    /// Records not yet written to blocks.idx (written by `flush` or every 256 blocks).
    pending: std.ArrayList(u8) = .empty,
    gpa: Allocator,

    pub const rec_len = 48;

    pub fn open(gpa: Allocator, io: Io, path: []const u8) !FileStore {
        var dir = try Io.Dir.cwd().createDirPathOpen(io, path, .{});
        errdefer dir.close(io);
        const data = try dir.createFile(io, "blocks.rlp", .{ .read = true, .truncate = false });
        errdefer data.close(io);
        const idx = try dir.createFile(io, "blocks.idx", .{ .read = true, .truncate = false });
        errdefer idx.close(io);
        var self: FileStore = .{ .io = io, .dir = dir, .data = data, .idx = idx, .gpa = gpa };
        try self.recover();
        return self;
    }

    fn readRec(self: *FileStore, i: u64) !struct { off: u64, len: u32, hash: [32]u8 } {
        var r: [rec_len]u8 = undefined;
        if (try self.idx.readPositionalAll(self.io, &r, i * rec_len) != rec_len) return error.ShortIndex;
        return .{ .off = std.mem.readInt(u64, r[0..8], .little), .len = std.mem.readInt(u32, r[8..12], .little), .hash = r[16..48].* };
    }

    fn recover(self: *FileStore) !void {
        const dlen = try self.data.length(self.io);
        var n = (try self.idx.length(self.io)) / rec_len;
        // Longest prefix of records whose bytes are on disk and contiguous.
        var end: u64 = 0;
        var i: u64 = 0;
        while (i < n) : (i += 1) {
            const r = try self.readRec(i);
            if (r.off != end or r.off + r.len > dlen) break;
            end = r.off + r.len;
        }
        n = i;
        // The last kept block must hash to its record (else drop it and look again).
        while (n > 0) {
            const r = try self.readRec(n - 1);
            const buf = try self.gpa.alloc(u8, r.len);
            defer self.gpa.free(buf);
            const got = try self.data.readPositionalAll(self.io, buf, r.off);
            const h: ?[32]u8 = if (got == r.len) blockHash(buf) catch null else null;
            if (h != null and std.mem.eql(u8, &h.?, &r.hash)) {
                self.last_hash = h.?;
                end = r.off + r.len;
                break;
            }
            n -= 1;
            end = r.off;
        }
        if (n == 0) end = 0;
        try self.idx.setLength(self.io, n * rec_len);
        try self.data.setLength(self.io, end);
        self.count = n;
        self.data_len = end;
    }

    pub fn close(self: *FileStore) void {
        self.flushIdx() catch {};
        self.pending.deinit(self.gpa);
        self.data.close(self.io);
        self.idx.close(self.io);
        self.dir.close(self.io);
    }

    pub fn store(self: *FileStore) Store {
        return .{ .ptr = self, .vt = &.{ .put = put, .head = head, .get = get, .flush = flush } };
    }

    fn flushIdx(self: *FileStore) !void {
        if (self.pending.items.len == 0) return;
        try self.data.sync(self.io);
        const at = self.count * rec_len - self.pending.items.len;
        try self.idx.writePositionalAll(self.io, self.pending.items, at);
        try self.idx.sync(self.io);
        self.pending.clearRetainingCapacity();
    }

    fn put(p: *anyopaque, number: u64, hash: [32]u8, block: []const u8) anyerror!void {
        const self: *FileStore = @ptrCast(@alignCast(p));
        if (number != self.count) return error.OutOfOrder;
        if (block.len > std.math.maxInt(u32)) return error.TooLarge;
        try self.data.writePositionalAll(self.io, block, self.data_len);
        var r: [rec_len]u8 = @splat(0);
        std.mem.writeInt(u64, r[0..8], self.data_len, .little);
        std.mem.writeInt(u32, r[8..12], @intCast(block.len), .little);
        r[16..48].* = hash;
        try self.pending.appendSlice(self.gpa, &r);
        self.data_len += block.len;
        self.count += 1;
        self.last_hash = hash;
        if (self.pending.items.len >= 256 * rec_len) try self.flushIdx();
    }
    fn head(p: *anyopaque) ?Head {
        const self: *FileStore = @ptrCast(@alignCast(p));
        if (self.count == 0) return null;
        return .{ .number = self.count - 1, .hash = self.last_hash };
    }
    fn get(p: *anyopaque, gpa: Allocator, number: u64) anyerror!?[]u8 {
        const self: *FileStore = @ptrCast(@alignCast(p));
        if (number >= self.count) return null;
        try self.flushIdx();
        const r = try self.readRec(number);
        const buf = try gpa.alloc(u8, r.len);
        errdefer gpa.free(buf);
        if (try self.data.readPositionalAll(self.io, buf, r.off) != r.len) return error.ShortRead;
        return buf;
    }
    fn flush(p: *anyopaque) anyerror!void {
        const self: *FileStore = @ptrCast(@alignCast(p));
        try self.flushIdx();
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "FileStore: append, reopen, crash recovery (torn data, torn index, bad last block)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [512]u8 = undefined;
    const plen = try tmp.dir.realPath(io, &pbuf);
    const path = pbuf[0..plen];
    // Blocks: [header=[i], [], [], []].
    var blocks: [5][]u8 = undefined;
    var hashes: [5][32]u8 = undefined;
    for (&blocks, &hashes, 0..) |*b, *h, i| {
        var out: std.ArrayList(u8) = .empty;
        const m = try rlp.beginList(&out, gpa);
        const hm = try rlp.beginList(&out, gpa);
        try rlp.appendUint(&out, gpa, @as(u64, i + 1));
        rlp.endList(&out, hm);
        for (0..3) |_| try rlp.appendListHeader(&out, gpa, 0);
        rlp.endList(&out, m);
        b.* = try out.toOwnedSlice(gpa);
        h.* = try blockHash(b.*);
    }
    defer for (blocks) |b| gpa.free(b);
    {
        var fs = try FileStore.open(gpa, io, path);
        defer fs.close();
        const s = fs.store();
        try testing.expect(s.head() == null);
        for (blocks[0..4], hashes[0..4], 0..) |b, h, i| try s.put(i, h, b);
        try testing.expectError(error.OutOfOrder, s.put(7, hashes[4], blocks[4]));
        try s.flush();
    }
    {
        var fs = try FileStore.open(gpa, io, path);
        defer fs.close();
        const s = fs.store();
        try testing.expectEqual(@as(u64, 3), s.head().?.number);
        try testing.expectEqualSlices(u8, &hashes[3], &s.head().?.hash);
        const b2 = (try s.get(gpa, 2)).?;
        defer gpa.free(b2);
        try testing.expectEqualSlices(u8, blocks[2], b2);
        // A torn append: data written, index record not.
        try fs.data.writePositionalAll(io, blocks[4][0..3], fs.data_len);
    }
    {
        var fs = try FileStore.open(gpa, io, path);
        defer fs.close();
        try testing.expectEqual(@as(u64, 4), fs.count);
        try testing.expectEqual(fs.data_len, try fs.data.length(io));
        // Corrupt the last block's bytes: it no longer matches its hash → dropped.
        try fs.data.writePositionalAll(io, &[_]u8{0xc2}, fs.data_len - 4);
        // And a torn index record.
        try fs.idx.writePositionalAll(io, &[_]u8{ 1, 2, 3 }, fs.count * FileStore.rec_len);
    }
    {
        var fs = try FileStore.open(gpa, io, path);
        defer fs.close();
        try testing.expectEqual(@as(u64, 3), fs.count);
        try testing.expectEqualSlices(u8, &hashes[2], &fs.store().head().?.hash);
        try fs.store().put(3, hashes[3], blocks[3]);
    }
}
