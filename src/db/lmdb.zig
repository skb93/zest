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
};
