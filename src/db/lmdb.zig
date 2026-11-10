//! Minimal LMDB binding (LMDB 0.9.33, compiled from source in build.zig).
//!
//! Only what zest's state store needs: one environment, named databases,
//! a single write transaction at a time, cursors. Values returned by `get`
//! and cursor reads point into the memory map and are valid only until the
//! next write in the same transaction or the end of the transaction.

const std = @import("std");

pub const Val = extern struct {
    size: usize,
    data: ?[*]u8,

    pub fn of(s: []const u8) Val {
        return .{ .size = s.len, .data = @constCast(s.ptr) };
    }
    pub fn slice(v: Val) []const u8 {
        return if (v.size == 0) &.{} else v.data.?[0..v.size];
    }
};

pub const Stat = extern struct {
    psize: c_uint,
    depth: c_uint,
    branch_pages: usize,
    leaf_pages: usize,
    overflow_pages: usize,
    entries: usize,
};

pub const EnvInfo = extern struct {
    mapaddr: ?*anyopaque,
    mapsize: usize,
    last_pgno: usize,
    last_txnid: usize,
    maxreaders: c_uint,
    numreaders: c_uint,
};

const MDB_env = opaque {};
const MDB_txn = opaque {};
const MDB_cursor = opaque {};
pub const Dbi = c_uint;

extern fn mdb_env_create(env: *?*MDB_env) c_int;
extern fn mdb_env_open(env: *MDB_env, path: [*:0]const u8, flags: c_uint, mode: c_uint) c_int;
extern fn mdb_env_close(env: *MDB_env) void;
extern fn mdb_env_set_mapsize(env: *MDB_env, size: usize) c_int;
extern fn mdb_env_set_maxdbs(env: *MDB_env, dbs: Dbi) c_int;
extern fn mdb_env_info(env: *MDB_env, stat: *EnvInfo) c_int;
extern fn mdb_env_copy2(env: *MDB_env, path: [*:0]const u8, flags: c_uint) c_int;
extern fn mdb_env_sync(env: *MDB_env, force: c_int) c_int;
extern fn mdb_txn_begin(env: *MDB_env, parent: ?*MDB_txn, flags: c_uint, txn: *?*MDB_txn) c_int;
extern fn mdb_txn_commit(txn: *MDB_txn) c_int;
extern fn mdb_txn_abort(txn: *MDB_txn) void;
extern fn mdb_dbi_open(txn: *MDB_txn, name: ?[*:0]const u8, flags: c_uint, dbi: *Dbi) c_int;
extern fn mdb_stat(txn: *MDB_txn, dbi: Dbi, stat: *Stat) c_int;
extern fn mdb_drop(txn: *MDB_txn, dbi: Dbi, del: c_int) c_int;
extern fn mdb_get(txn: *MDB_txn, dbi: Dbi, key: *Val, data: *Val) c_int;
extern fn mdb_put(txn: *MDB_txn, dbi: Dbi, key: *Val, data: *Val, flags: c_uint) c_int;
extern fn mdb_del(txn: *MDB_txn, dbi: Dbi, key: *Val, data: ?*Val) c_int;
extern fn mdb_cursor_open(txn: *MDB_txn, dbi: Dbi, cursor: *?*MDB_cursor) c_int;
extern fn mdb_cursor_close(cursor: *MDB_cursor) void;
extern fn mdb_cursor_get(cursor: *MDB_cursor, key: *Val, data: *Val, op: c_int) c_int;
extern fn mdb_cursor_put(cursor: *MDB_cursor, key: *Val, data: *Val, flags: c_uint) c_int;
extern fn mdb_cursor_del(cursor: *MDB_cursor, flags: c_uint) c_int;
extern fn mdb_cursor_count(cursor: *MDB_cursor, countp: *usize) c_int;
extern fn mdb_strerror(err: c_int) [*:0]const u8;

pub const flags = struct {
    pub const nosubdir: c_uint = 0x4000;
    pub const nosync: c_uint = 0x10000;
    pub const rdonly: c_uint = 0x20000;
    pub const nometasync: c_uint = 0x40000;
    pub const writemap: c_uint = 0x80000;
    pub const notls: c_uint = 0x200000;
    pub const nordahead: c_uint = 0x800000;
    pub const dupsort: c_uint = 0x04;
    pub const create: c_uint = 0x40000;
    pub const nooverwrite: c_uint = 0x10;
    pub const nodupdata: c_uint = 0x20;
    pub const append: c_uint = 0x20000;
    pub const appenddup: c_uint = 0x40000;
};

pub const Op = enum(c_int) {
    first = 0,
    first_dup = 1,
    get_both = 2,
    get_both_range = 3,
    get_current = 4,
    last = 6,
    last_dup = 7,
    next = 8,
    next_dup = 9,
    next_nodup = 11,
    prev = 12,
    set = 15,
    set_key = 16,
    set_range = 17,
};

pub const Error = error{ LmdbMapFull, LmdbKeyExist, Lmdb };

const MDB_NOTFOUND: c_int = -30798;
const MDB_KEYEXIST: c_int = -30799;
const MDB_MAP_FULL: c_int = -30792;

fn check(rc: c_int) Error!void {
    if (rc == 0) return;
    if (rc == MDB_MAP_FULL) return error.LmdbMapFull;
    if (rc == MDB_KEYEXIST) return error.LmdbKeyExist;
    std.log.err("lmdb: {s} ({d})", .{ mdb_strerror(rc), rc });
    return error.Lmdb;
}

/// NOTFOUND → false.
fn found(rc: c_int) Error!bool {
    if (rc == MDB_NOTFOUND) return false;
    try check(rc);
    return true;
}

pub const Env = struct {
    env: *MDB_env,

    pub const Options = struct {
        map_size: usize = 1 << 40, // sparse; only used pages hit the disk
        max_dbs: Dbi = 16,
        /// Skip fsync on commit (durability of the last commits is traded for
        /// speed; the database stays consistent). For tests and benchmarks.
        no_sync: bool = false,
        /// Write directly into the memory map (no per-page copies in write
        /// transactions). Faster commits; a stray write through a returned
        /// pointer could corrupt the file, so values are treated read-only.
        write_map: bool = true,
    };

    pub fn open(path: [:0]const u8, opts: Options) Error!Env {
        var e: ?*MDB_env = null;
        try check(mdb_env_create(&e));
        errdefer mdb_env_close(e.?);
        try check(mdb_env_set_mapsize(e.?, opts.map_size));
        try check(mdb_env_set_maxdbs(e.?, opts.max_dbs));
        var f: c_uint = flags.nordahead | flags.notls;
        if (opts.no_sync) f |= flags.nosync;
        if (opts.write_map) f |= flags.writemap;
        try check(mdb_env_open(e.?, path.ptr, f, 0o644));
        return .{ .env = e.? };
    }

    pub fn close(e: Env) void {
        mdb_env_close(e.env);
    }

    pub fn begin(e: Env, read_only: bool) Error!Txn {
        var t: ?*MDB_txn = null;
        try check(mdb_txn_begin(e.env, null, if (read_only) flags.rdonly else 0, &t));
        return .{ .txn = t.? };
    }

    pub fn info(e: Env) EnvInfo {
        var i: EnvInfo = undefined;
        _ = mdb_env_info(e.env, &i);
        return i;
    }

    pub fn copyCompact(e: Env, path: [:0]const u8) Error!void {
        try check(mdb_env_copy2(e.env, path.ptr, 0x01)); // MDB_CP_COMPACT
    }

    pub fn sync(e: Env) Error!void {
        try check(mdb_env_sync(e.env, 1));
    }
};

pub const Txn = struct {
    txn: *MDB_txn,

    pub fn commit(t: Txn) Error!void {
        try check(mdb_txn_commit(t.txn));
    }
    pub fn abort(t: Txn) void {
        mdb_txn_abort(t.txn);
    }

    pub fn openDb(t: Txn, name: [:0]const u8, f: c_uint) Error!Dbi {
        var d: Dbi = 0;
        try check(mdb_dbi_open(t.txn, name.ptr, f, &d));
        return d;
    }

    pub fn stat(t: Txn, d: Dbi) Error!Stat {
        var s: Stat = undefined;
        try check(mdb_stat(t.txn, d, &s));
        return s;
    }

    pub fn get(t: Txn, d: Dbi, key: []const u8) Error!?[]const u8 {
        var k = Val.of(key);
        var v: Val = undefined;
        if (!try found(mdb_get(t.txn, d, &k, &v))) return null;
        return v.slice();
    }

    pub fn put(t: Txn, d: Dbi, key: []const u8, value: []const u8, f: c_uint) Error!void {
        var k = Val.of(key);
        var v = Val.of(value);
        try check(mdb_put(t.txn, d, &k, &v, f));
    }

    /// Delete `key` (all duplicates when `value` is null). Returns false if absent.
    pub fn del(t: Txn, d: Dbi, key: []const u8, value: ?[]const u8) Error!bool {
        var k = Val.of(key);
        if (value) |vv| {
            var v = Val.of(vv);
            return found(mdb_del(t.txn, d, &k, &v));
        }
        return found(mdb_del(t.txn, d, &k, null));
    }

    /// Delete every entry of `d` (the database itself stays).
    pub fn drop(t: Txn, d: Dbi) Error!void {
        try check(mdb_drop(t.txn, d, 0));
    }

    pub fn cursor(t: Txn, d: Dbi) Error!Cursor {
        var c: ?*MDB_cursor = null;
        try check(mdb_cursor_open(t.txn, d, &c));
        return .{ .cur = c.? };
    }
};

pub const KV = struct { key: []const u8, val: []const u8 };

pub const Cursor = struct {
    cur: *MDB_cursor,

    pub fn close(c: Cursor) void {
        mdb_cursor_close(c.cur);
    }

    /// Generic cursor op. `key`/`val` are inputs for the positioning ops.
    pub fn get(c: Cursor, op: Op, key: ?[]const u8, val: ?[]const u8) Error!?KV {
        var k: Val = if (key) |x| Val.of(x) else .{ .size = 0, .data = null };
        var v: Val = if (val) |x| Val.of(x) else .{ .size = 0, .data = null };
        if (!try found(mdb_cursor_get(c.cur, &k, &v, @intFromEnum(op)))) return null;
        return .{ .key = k.slice(), .val = v.slice() };
    }

    pub fn put(c: Cursor, key: []const u8, value: []const u8, f: c_uint) Error!void {
        var k = Val.of(key);
        var v = Val.of(value);
        try check(mdb_cursor_put(c.cur, &k, &v, f));
    }

    /// Delete the current item (`all_dups`: every duplicate of its key).
    pub fn del(c: Cursor, all_dups: bool) Error!void {
        try check(mdb_cursor_del(c.cur, if (all_dups) flags.nodupdata else 0));
    }

    /// Number of duplicates of the current key (DUPSORT; O(1)).
    pub fn count(c: Cursor) Error!usize {
        var n: usize = 0;
        try check(mdb_cursor_count(c.cur, &n));
        return n;
    }
};

// ---------------------------------------------------------------------------
// Overlapped sync support (see statedb.zig, "Overlapped commit")
// ---------------------------------------------------------------------------

/// Layout of an LMDB 0.9 meta page (mdb.c: the MDB_page header, then
/// MDB_meta), for 64-bit targets (8-byte pointers, size_t and txnid_t).
/// Checked against a live environment by the test below.
const meta_hdr = 16; // PAGEHDRSZ
const meta_len = 136; // sizeof(MDB_meta)
const off_flags = 10; // MDB_page.mp_flags
const off_magic = meta_hdr + 0; // mm_magic
const off_psize = meta_hdr + 24; // mm_dbs[FREE_DBI].md_pad = page size
const off_txnid = meta_hdr + 128; // mm_txnid
const p_meta: u16 = 0x08;
const mdb_magic: u32 = 0xBEEFC0DE;

pub const MetaError = error{ MetaIo, MetaCorrupt };

const Meta = [meta_hdr + meta_len]u8;

fn preadAll(fd: c_int, buf: []u8, off: u64) MetaError!void {
    if (std.c.pread(fd, buf.ptr, buf.len, @intCast(off)) != @as(isize, @intCast(buf.len))) return error.MetaIo;
}

fn readMetas(fd: c_int, m: *[2]Meta) MetaError!u32 {
    try preadAll(fd, &m[0], 0);
    if (std.mem.readInt(u32, m[0][off_magic..][0..4], .little) != mdb_magic) return error.MetaCorrupt;
    const psize = std.mem.readInt(u32, m[0][off_psize..][0..4], .little);
    if (psize < 512 or psize > 65536 or psize & (psize - 1) != 0) return error.MetaCorrupt;
    try preadAll(fd, &m[1], psize);
    for (m) |*pg| {
        if (std.mem.readInt(u16, pg[off_flags..][0..2], .little) & p_meta == 0) return error.MetaCorrupt;
        if (std.mem.readInt(u32, pg[off_magic..][0..4], .little) != mdb_magic) return error.MetaCorrupt;
    }
    return psize;
}

fn txnIdOf(m: *const Meta) u64 {
    return std.mem.readInt(u64, m[off_txnid..][0..8], .little);
}

fn dataPath(buf: []u8, dir: []const u8, name: []const u8) MetaError![:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "{s}/{s}", .{ dir, name }, 0) catch error.MetaIo;
}

/// Transaction ids of the two meta pages of `dir/data.mdb` (null: no file).
pub fn metaTxnIds(dir: []const u8) MetaError!?[2]u64 {
    var pbuf: [4096]u8 = undefined;
    const fd = std.c.open(try dataPath(&pbuf, dir, "data.mdb"), .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
    if (fd < 0) return null;
    defer _ = std.c.close(fd);
    var m: [2]Meta = undefined;
    _ = try readMetas(fd, &m);
    return .{ txnIdOf(&m[0]), txnIdOf(&m[1]) };
}

/// Make LMDB open `dir/data.mdb` at its *previous* snapshot: the newer of
/// the two meta pages is overwritten with the older one (both then name the
/// same tree) and the file is synced. LMDB 0.9.33 has no MDB_PREVSNAPSHOT;
/// this does what that flag does in later versions. Only while no process
/// has the environment open. Returns the transaction id now current, or
/// null if there is no data file or both metas already agree.
pub fn rollbackToPreviousSnapshot(dir: []const u8) MetaError!?u64 {
    var pbuf: [4096]u8 = undefined;
    const fd = std.c.open(try dataPath(&pbuf, dir, "data.mdb"), .{ .ACCMODE = .RDWR, .CLOEXEC = true });
    if (fd < 0) return null;
    defer _ = std.c.close(fd);
    var m: [2]Meta = undefined;
    const psize = try readMetas(fd, &m);
    const t0 = txnIdOf(&m[0]);
    const t1 = txnIdOf(&m[1]);
    if (t0 == t1) return null;
    const newer: usize = if (t0 > t1) 0 else 1;
    const src = m[1 - newer][meta_hdr..];
    const off: u64 = @as(u64, if (newer == 0) 0 else psize) + meta_hdr;
    if (std.c.pwrite(fd, src.ptr, meta_len, @intCast(off)) != meta_len) return error.MetaIo;
    if (std.c.fsync(fd) != 0) return error.MetaIo;
    return @min(t0, t1);
}

/// An environment whose creation was interrupted (process killed inside
/// the first `mdb_env_open`: LMDB creates `data.mdb`, with MDB_WRITEMAP
/// extends it to the map size, and only then writes the two meta pages) is
/// a data file shorter than two meta pages, or one whose first two pages
/// are still all zero. It never held a commit; LMDB refuses to open it
/// (MDB_INVALID). Remove it (and the lock file) so the store starts fresh.
/// Returns whether it did. Found by the crash test (zest-crashtest).
pub fn removeUnfinishedCreate(dir: []const u8) MetaError!bool {
    var pbuf: [4096]u8 = undefined;
    const path = try dataPath(&pbuf, dir, "data.mdb");
    const fd = std.c.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
    if (fd < 0) return false;
    var buf: [2 * 4096]u8 = undefined;
    const n = std.c.pread(fd, &buf, buf.len, 0);
    _ = std.c.close(fd);
    if (n < 0) return error.MetaIo;
    const got: usize = @intCast(n);
    // Both meta pages are written by one pwrite, which a SIGKILL can cut
    // short (the kernel stops between pages): page 0 alone, page 1 missing.
    const page0_zero = std.mem.allEqual(u8, buf[0..@min(got, 4096)], 0);
    const psize: usize = if (got >= meta_hdr + meta_len and std.mem.readInt(u32, buf[off_magic..][0..4], .little) == mdb_magic)
        std.mem.readInt(u32, buf[off_psize..][0..4], .little)
    else
        4096;
    const unfinished = page0_zero or (psize == 4096 and (got < 2 * 4096 or std.mem.allEqual(u8, buf[4096..8192], 0)));
    if (!unfinished) return false;
    if (std.c.unlink(path) != 0) return error.MetaIo;
    removeFile(dir, "lock.mdb");
    try syncDir(dir);
    return true;
}

/// Create `dir/name` if missing and make its existence durable.
pub fn createDurable(dir: []const u8, name: []const u8) MetaError!void {
    var pbuf: [4096]u8 = undefined;
    const fd = std.c.open(try dataPath(&pbuf, dir, name), .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, @as(c_uint, 0o644));
    if (fd < 0) return error.MetaIo;
    defer _ = std.c.close(fd);
    if (std.c.fsync(fd) != 0) return error.MetaIo;
    try syncDir(dir);
}

pub fn syncDir(dir: []const u8) MetaError!void {
    var pbuf: [4096]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&pbuf, "{s}", .{dir}, 0) catch return error.MetaIo;
    const fd = std.c.open(p, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true });
    if (fd < 0) return error.MetaIo;
    defer _ = std.c.close(fd);
    if (std.c.fsync(fd) != 0) return error.MetaIo;
}

pub fn fileExists(dir: []const u8, name: []const u8) bool {
    var pbuf: [4096]u8 = undefined;
    return std.c.access(dataPath(&pbuf, dir, name) catch return false, 0) == 0;
}

pub fn removeFile(dir: []const u8, name: []const u8) void {
    var pbuf: [4096]u8 = undefined;
    _ = std.c.unlink(dataPath(&pbuf, dir, name) catch return);
}

/// `mdb_env_sync(env, 1)` returning the raw code (for a background thread).
pub fn syncRaw(e: Env) c_int {
    return mdb_env_sync(e.env, 1);
}

pub fn checkCode(rc: c_int) Error!void {
    return check(rc);
}

test "lmdb: meta layout and previous-snapshot rollback" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const dir = std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
    for (0..2) |write_map| {
        {
            const env = try Env.open(dir, .{ .map_size = 1 << 24, .no_sync = true, .write_map = write_map == 1 });
            defer env.close();
            for (0..3) |i| {
                const t = try env.begin(false);
                const d = try t.openDb("x", flags.create);
                var v: [8]u8 = undefined;
                std.mem.writeInt(u64, &v, i, .big);
                try t.put(d, "k", &v, 0);
                try t.commit();
            }
            try env.sync();
            const ids = (try metaTxnIds(dir)).?;
            try std.testing.expectEqual(env.info().last_txnid, @max(ids[0], ids[1]));
            try std.testing.expectEqual(env.info().last_txnid - 1, @min(ids[0], ids[1]));
        }
        try std.testing.expect((try rollbackToPreviousSnapshot(dir)) != null);
        try std.testing.expect((try rollbackToPreviousSnapshot(dir)) == null); // idempotent
        const env = try Env.open(dir, .{ .map_size = 1 << 24, .no_sync = true, .write_map = write_map == 1 });
        defer env.close();
        const t = try env.begin(false);
        const d = try t.openDb("x", 0);
        const v = (try t.get(d, "k")).?;
        try std.testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, v[0..8], .big)); // the previous commit
        // Writable again: the next commit lands on top of the restored snapshot.
        var nv: [8]u8 = undefined;
        std.mem.writeInt(u64, &nv, 2, .big);
        try t.put(d, "k", &nv, 0);
        try t.commit();
    }
}

test "lmdb: an interrupted environment creation is removed, a real one never" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [128]u8 = undefined;
    const dir = std.fmt.bufPrintSentinel(&pbuf, ".zig-cache/tmp/{s}", .{tmp.sub_path}, 0) catch unreachable;
    var fbuf: [256]u8 = undefined;
    const data = std.fmt.bufPrintSentinel(&fbuf, "{s}/data.mdb", .{dir}, 0) catch unreachable;
    // Killed after create (empty file) and after the map-size extension (zeros).
    for ([_]usize{ 0, 1 << 20 }) |len| {
        const fd = std.c.open(data, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, @as(c_uint, 0o644));
        try std.testing.expect(fd >= 0);
        try std.testing.expectEqual(@as(c_int, 0), std.c.ftruncate(fd, @intCast(len)));
        _ = std.c.close(fd);
        try std.testing.expect(try removeUnfinishedCreate(dir));
        try std.testing.expect(!fileExists(dir, "data.mdb"));
    }
    // The meta pwrite cut short after page 0.
    {
        const env = try Env.open(dir, .{ .map_size = 1 << 24, .no_sync = true, .write_map = false });
        env.close();
        const fd = std.c.open(data, .{ .ACCMODE = .WRONLY, .CLOEXEC = true });
        try std.testing.expectEqual(@as(c_int, 0), std.c.ftruncate(fd, 4096));
        _ = std.c.close(fd);
        try std.testing.expect(try removeUnfinishedCreate(dir));
    }
    const env = try Env.open(dir, .{ .map_size = 1 << 24, .no_sync = true });
    env.close();
    try std.testing.expect(!try removeUnfinishedCreate(dir)); // freshly created, metas written
}
