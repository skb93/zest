//! zest-import: execute real mainnet blocks statelessly from execution witnesses
//! (milestone 5a). Input: files written by `tools/fetch-witness.py` from a local
//! reth (read-only), plus that directory's `config.json` (`eth_config`).
//! Each block's rules come from the built-in `chain.spec.mainnet` by its
//! timestamp; `config.json` is only a cross-check of that spec (`checkEthConfig`).
//!
//!   zest-import [--verbose] [--repeat N] [--check-preload] [--tx-gas]
//!               [--trace-tx <index> call|struct <out.json>] <dir-or-file.json>...
//!
//! `--repeat N` executes each block N times, each on a fresh state, and reports
//! the fastest run (for profiling execution alone). `--check-preload` also
//! loads every listed key eagerly (the pre-lazy loader) and requires the lazy
//! reads to agree with it on every key (see `checkPreload`).
//! `--chain-db <empty dir>` also stores every executed block (header, body,
//! receipts: `chaindb.putBlock`, one committed transaction per block, fsync
//! on) in a fresh store there and reports the write time and the bytes per
//! block of each chain table (the per-block overhead of the chain store).
//!
//! `--tx-gas` / `--trace-tx` first replay the block's transactions on a separate
//! fresh state (per-tx gas to stderr; one transaction's callTracer or struct
//! log to a file) for diffing against a reference client's receipts / traces.
//!
//! For each block: index the witness nodes and bytecode by hash, start a state
//! whose tries are partial tries at the parent's state root, then run the
//! normal block pipeline: header validation against the parent, all
//! transactions, and every header commitment, including the exact post-state
//! root. Nothing is preloaded: `State` proves each account (against the parent
//! state root) and each slot (against the account's storage root) on its first
//! read. Anything the witness does not cover is a hard error — an unprovable
//! account or slot read, bytecode that execution needs but the witness lacks,
//! or a missing trie node during the root update — or a root mismatch, never
//! silently accepted (an unproven read is never taken as absent or zero).

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const mpt = zest.mpt;
const blk = zest.chain.block;
const rlp = zest.rlp;
const json = std.json;
const Allocator = std.mem.Allocator;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var verbose = false;
    var repeat: usize = 1;
    var files: std.ArrayList([]const u8) = .empty;
    var config_path: ?[]const u8 = null;
    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        const a = args[ai];
        if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
        } else if (std.mem.eql(u8, a, "--repeat")) {
            ai += 1;
            repeat = try std.fmt.parseInt(usize, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--check-preload")) {
            check_preload = true;
        } else if (std.mem.eql(u8, a, "--tx-gas")) {
            tx_gas = true;
        } else if (std.mem.eql(u8, a, "--trace-tx")) {
            ai += 1;
            trace_tx = try std.fmt.parseInt(usize, args[ai], 10);
            ai += 1;
            trace_struct = std.mem.eql(u8, args[ai], "struct");
            if (!trace_struct and !std.mem.eql(u8, args[ai], "call")) return error.BadTracer;
            ai += 1;
            trace_out = args[ai];
        } else if (std.mem.eql(u8, a, "--chain-db")) {
            ai += 1;
            const db = try arena.create(zest.db.statedb.Db);
            db.* = try .open(std.heap.smp_allocator, try arena.dupeSentinel(u8, args[ai], 0), .{ .threads = 1 });
            chain_db = db;
        } else if (std.mem.endsWith(u8, a, ".json")) {
            try files.append(arena, a);
            if (config_path == null) config_path = try std.fs.path.join(arena, &.{ std.fs.path.dirname(a) orelse ".", "config.json" });
        } else {
            config_path = try std.fs.path.join(arena, &.{ a, "config.json" });
            var dir = try std.Io.Dir.cwd().openDir(init.io, a, .{ .iterate = true });
            defer dir.close(init.io);
            var it = dir.iterate();
            while (try it.next(init.io)) |e| {
                if ((e.kind != .file and e.kind != .sym_link) or !std.mem.endsWith(u8, e.name, ".json") or std.mem.eql(u8, e.name, "config.json")) continue;
                try files.append(arena, try std.fs.path.join(arena, &.{ a, e.name }));
            }
        }
    }
    std.sort.pdq([]const u8, files.items, {}, struct {
        fn f(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, std.fs.path.basename(x), std.fs.path.basename(y)) == .lt;
        }
    }.f);
    // The fork of each block comes from the built-in mainnet spec (by timestamp);
    // the directory's eth_config result only cross-checks it.
    const spec = &zest.chain.spec.mainnet;
    try checkEthConfig(init.io, arena, config_path orelse return error.NoInput, spec);

    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), init.io, &buf);
    const out = &w.interface;
    var ok: usize = 0;
    var fail: usize = 0;
    var gas_total: u64 = 0;
    var exec_ns_total: u64 = 0;
    var phase: [4]u64 = @splat(0); // parse, decode, index, check-preload
    // One arena for all blocks, reset (keeping its pages) after each: the file
    // buffer and decode scratch are ~15 MB per block, and fresh pages for them
    // every block cost page faults + zeroing.
    var case_arena = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
    defer case_arena.deinit();
    for (files.items) |path| {
        defer _ = case_arena.reset(.retain_capacity);
        const r = runBlock(init.io, case_arena.allocator(), spec, path, repeat) catch |e| Result{ .number = 0, .err = @errorName(e) };
        if (r.err) |e| {
            fail += 1;
            try out.print("{s:<14} FAIL  {s}\n", .{ std.fs.path.basename(path), e });
        } else {
            ok += 1;
            gas_total += r.gas;
            exec_ns_total += r.exec_ns;
            phase[0] += r.parse_ns;
            phase[1] += r.decode_ns;
            phase[2] += r.preload_ns;
            phase[3] += r.check_ns;
            try out.print("{d:<10} ok  {d:>4} txs {d:>6.2} Mgas  index {d:>6.1} ms  exec+root {d:>6.1} ms  ({d:.0} Mgas/s)\n", .{
                r.number, r.txs, @as(f64, @floatFromInt(r.gas)) / 1e6, ms(r.preload_ns), ms(r.exec_ns),
                @as(f64, @floatFromInt(r.gas)) / 1e6 / (ms(r.exec_ns) / 1e3),
            });
        }
        if (verbose) try out.print("    nodes {d} codes {d}  proven reads: accounts {d} slots {d}  read+parse {d:.1} ms  decode+senders {d:.1} ms\n", .{ r.nodes, r.codes, r.accounts, r.slots, ms(r.parse_ns), ms(r.decode_ns) });
        if (verbose and check_preload) if (r.check) |c| try out.print("    check-preload: accounts {d} (code not in witness {d}) absent {d} unprovable {d}  slots {d}  pairs {d} (unprovable {d})  lazy reads agree  {d:.1} ms\n", .{ c.accounts, c.codeless, c.absent, c.unprovable, c.slots, c.pairs, c.unprovable_pairs, ms(r.check_ns) });
        try out.flush();
    }
    try out.print("TOTAL: ok {d}  fail {d}", .{ ok, fail });
    if (ok > 0) try out.print("  —  {d:.1} Mgas in {d:.1} ms exec+root ({d:.0} Mgas/s)", .{ @as(f64, @floatFromInt(gas_total)) / 1e6, ms(exec_ns_total), @as(f64, @floatFromInt(gas_total)) / 1e6 / (ms(exec_ns_total) / 1e3) });
    try out.print("\n", .{});
    if (chain_db) |db| {
        const s = try db.sizes();
        const names = [_][]const u8{ "hdr", "body", "rcpt", "blocks", "canon", "txidx" };
        try out.print("CHAIN-DB: {d} blocks, {d} txs, write+commit (fsync) {d:.2} ms/block (puts {d:.2} ms/block); B-tree bytes/block:", .{ chain_blocks, chain_txs, ms(chain_commit_ns) / @as(f64, @floatFromInt(@max(1, chain_blocks))), ms(chain_put_ns) / @as(f64, @floatFromInt(@max(1, chain_blocks))) });
        var total: usize = 0;
        for (names, s.chain_bytes) |nm, b| {
            total += b;
            try out.print(" {s} {d}", .{ nm, b / @max(1, chain_blocks) });
        }
        try out.print("  total {d} B/block; encoded (no page overhead): header {d}, body {d}, receipts {d} (with blooms, format v3: {d}) B/block\n", .{ total / @max(1, chain_blocks), chain_enc[0] / @max(1, chain_blocks), chain_enc[1] / @max(1, chain_blocks), chain_enc[2] / @max(1, chain_blocks), chain_enc[3] / @max(1, chain_blocks) });
        db.close();
    }
    if (verbose) try out.print("PHASES: read+parse {d:.1} ms  decode+senders {d:.1} ms  index {d:.1} ms  exec+root (incl. proof reads) {d:.1} ms  check-preload {d:.1} ms\n", .{ ms(phase[0]), ms(phase[1]), ms(phase[2]), ms(exec_ns_total), ms(phase[3]) });
    try out.flush();
    if (fail > 0) std.process.exit(1);
}

fn ms(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / 1e6;
}

/// Cross-check the built-in mainnet spec against reth's `eth_config` (EIP-7910)
/// saved by fetch-witness.py: every fork it reports (`current`, `next`, `last`)
/// must be in the spec with the same activation time, chain id, blob schedule
/// and fork id, and its rules must match the precompile set (P256VERIFY, EIP-7951,
/// exists from Osaka).
fn checkEthConfig(io: std.Io, ar: Allocator, path: []const u8, spec: *const zest.chain.spec.ChainSpec) !void {
    const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 24));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});
    for ([_][]const u8{ "current", "next", "last" }) |which| {
        const v = root.object.get(which) orelse continue;
        if (v != .object) continue; // null: no such fork
        const c = v.object;
        const time: u64 = @intCast(c.get("activationTime").?.integer);
        const a = spec.activationAt(time) orelse return mismatch(which, "fork not in the chain spec");
        if (a.time != time) return mismatch(which, "activation time");
        const cfg = spec.configAt(time) orelse return mismatch(which, "fork not implemented by zest");
        if (cfg.chain_id != try std.fmt.parseInt(u256, c.get("chainId").?.string[2..], 16)) return mismatch(which, "chain id");
        const bs = c.get("blobSchedule").?.object;
        if (cfg.blobs.target != bs.get("target").?.integer or cfg.blobs.max != bs.get("max").?.integer or
            cfg.blobs.update_fraction != bs.get("baseFeeUpdateFraction").?.integer) return mismatch(which, "blob schedule");
        const has_p256 = c.get("precompiles").?.object.get("P256VERIFY") != null;
        if (has_p256 != cfg.fork.atLeast(.osaka)) return mismatch(which, "rules (P256VERIFY precompile)");
        if (c.get("forkId")) |fid| {
            const want = try std.fmt.parseInt(u32, fid.string[2..], 16);
            // The fork id at the fork's own activation (block number only matters pre-merge).
            const id = try spec.forkId(std.math.maxInt(u64), time);
            if (std.mem.readInt(u32, &id.hash, .big) != want) return mismatch(which, "fork id");
        }
    }
}

fn mismatch(which: []const u8, what: []const u8) error{ChainSpecMismatch} {
    std.debug.print("config.json `{s}` disagrees with the built-in mainnet spec: {s}\n", .{ which, what });
    return error.ChainSpecMismatch;
}

const Result = struct {
    number: u64,
    err: ?[]const u8 = null,
    txs: usize = 0,
    gas: u64 = 0,
    /// Witness index: hashing nodes + codes, ancestor headers.
    preload_ns: u64 = 0,
    check_ns: u64 = 0,
    check: ?CheckStats = null,
    parse_ns: u64 = 0,
    decode_ns: u64 = 0,
    exec_ns: u64 = 0,
    nodes: usize = 0,
    codes: usize = 0,
    /// Proof lookups done by the checked run (account / slot cache misses).
    accounts: usize = 0,
    slots: usize = 0,
};

/// Decode the hex digits starting at `buf[start]` (after an optional 0x) up to
/// the closing '"', in place: the bytes are written from `buf[start]` on, so
/// output byte j lands at start + j while its digits sit at h0 + 2j ≥ start + 2j;
/// a 16-byte store happens only after its whole 32-digit block was read, so the
/// forward pass never clobbers unread input. One pass finds the string
/// end, validates and decodes. Returns the bytes and the index of the quote.
/// Anything other than hex digits (escapes included) is an error.
fn hexToQuote(buf: []u8, start: usize) !struct { bytes: []u8, quote: usize } {
    const h0 = if (buf.len - start >= 2 and buf[start] == '0' and buf[start + 1] == 'x') start + 2 else start;
    var j: usize = 0;
    const V = @Vector(32, u8);
    while (h0 + 2 * j + 32 <= buf.len) : (j += 16) {
        const v: V = buf[h0 + 2 * j ..][0..32].*;
        const d = v -% @as(V, @splat('0'));
        const a = (v | @as(V, @splat(0x20))) -% @as(V, @splat('a'));
        const val = @select(u8, d < @as(V, @splat(10)), d, @select(u8, a < @as(V, @splat(6)), a +% @as(V, @splat(10)), @as(V, @splat(0xff))));
        if (@reduce(.Max, val) > 15) break; // the string ends in this block (or is malformed)
        const hi: @Vector(16, u8) = @shuffle(u8, val, undefined, even_idx);
        const lo: @Vector(16, u8) = @shuffle(u8, val, undefined, odd_idx);
        buf[start + j ..][0..16].* = (hi << @splat(4)) | lo;
    }
    while (true) : (j += 1) {
        const i = h0 + 2 * j;
        if (i >= buf.len) return error.BadJson;
        if (buf[i] == '"') return .{ .bytes = buf[start..][0..j], .quote = i };
        if (i + 1 >= buf.len) return error.BadJson;
        buf[start + j] = (try hexDigit(buf[i])) << 4 | try hexDigit(buf[i + 1]);
    }
}

const even_idx: @Vector(16, i32) = idx: {
    var v: [16]i32 = undefined;
    for (&v, 0..) |*x, i| x.* = 2 * i;
    break :idx v;
};
const odd_idx: @Vector(16, i32) = idx: {
    var v: [16]i32 = undefined;
    for (&v, 0..) |*x, i| x.* = 2 * i + 1;
    break :idx v;
};

fn hexDigit(c: u8) !u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => error.InvalidCharacter,
    };
}

/// The parts of a witness file `zest-import` uses; every slice aliases the
/// (in-place hex-decoded) file buffer.
const WitnessFile = struct {
    block: []const u8 = "",
    state: std.ArrayList([]const u8) = .empty,
    codes: std.ArrayList([]const u8) = .empty,
    keys: std.ArrayList([]const u8) = .empty,
    headers: std.ArrayList([]const u8) = .empty,
};

/// Minimal JSON reader for the fixed shape `fetch-witness.py` writes
/// (`{"number", "block", "witness": {"state", "codes", "keys", "headers"}}`),
/// decoding hex strings in place. Strict: strings with escapes are rejected
/// (hex never needs them); unknown members are skipped structurally.
const Json = struct {
    buf: []u8,
    pos: usize = 0,

    fn ws(p: *Json) void {
        while (p.pos < p.buf.len) : (p.pos += 1) switch (p.buf[p.pos]) {
            ' ', '\t', '\n', '\r' => {},
            else => return,
        };
    }
    fn peek(p: *Json) !u8 {
        p.ws();
        if (p.pos >= p.buf.len) return error.BadJson;
        return p.buf[p.pos];
    }
    fn expect(p: *Json, c: u8) !void {
        if (try p.peek() != c) return error.BadJson;
        p.pos += 1;
    }
    /// Raw string contents (escapes rejected).
    fn string(p: *Json) ![]u8 {
        try p.expect('"');
        const start = p.pos;
        const end = std.mem.findScalarPos(u8, p.buf, start, '"') orelse return error.BadJson;
        const s = p.buf[start..end];
        if (std.mem.findScalar(u8, s, '\\') != null) return error.BadJson;
        p.pos = end + 1;
        return s;
    }
    /// A hex string value, decoded in place.
    fn hexString(p: *Json) ![]u8 {
        try p.expect('"');
        const r = try hexToQuote(p.buf, p.pos);
        p.pos = r.quote + 1;
        return r.bytes;
    }
    /// Next member key of an object, or null after its closing '}'.
    fn nextKey(p: *Json, first: *bool) !?[]const u8 {
        if (try p.peek() == '}') {
            p.pos += 1;
            return null;
        }
        if (!first.*) try p.expect(',');
        first.* = false;
        const k = try p.string();
        try p.expect(':');
        return k;
    }
    fn hexArray(p: *Json, ar: Allocator, out: *std.ArrayList([]const u8)) !void {
        try p.expect('[');
        if (try p.peek() == ']') {
            p.pos += 1;
            return;
        }
        while (true) {
            try out.append(ar, try p.hexString());
            switch (try p.peek()) {
                ',' => p.pos += 1,
                ']' => {
                    p.pos += 1;
                    return;
                },
                else => return error.BadJson,
            }
        }
    }
    fn skipValue(p: *Json) !void {
        switch (try p.peek()) {
            '"' => _ = try p.string(),
            '{', '[' => |open| {
                const close: u8 = if (open == '{') '}' else ']';
                p.pos += 1;
                if (try p.peek() == close) {
                    p.pos += 1;
                    return;
                }
                while (true) {
                    if (open == '{') {
                        _ = try p.string();
                        try p.expect(':');
                    }
                    try p.skipValue();
                    const c = try p.peek();
                    p.pos += 1;
                    if (c == close) return;
                    if (c != ',') return error.BadJson;
                }
            },
            else => {
                const start = p.pos;
                while (p.pos < p.buf.len) : (p.pos += 1) switch (p.buf[p.pos]) {
                    ',', '}', ']', ' ', '\t', '\n', '\r' => break,
                    '"', '{', '[', ':' => return error.BadJson,
                    else => {},
                };
                if (p.pos == start) return error.BadJson;
            },
        }
    }
};

fn parseWitnessFile(ar: Allocator, buf: []u8) !WitnessFile {
    var p: Json = .{ .buf = buf };
    var f: WitnessFile = .{};
    var have_block = false;
    var have_witness = false;
    try p.expect('{');
    var first = true;
    while (try p.nextKey(&first)) |k| {
        if (std.mem.eql(u8, k, "block")) {
            f.block = try p.hexString();
            have_block = true;
        } else if (std.mem.eql(u8, k, "witness")) {
            try p.expect('{');
            var wfirst = true;
            while (try p.nextKey(&wfirst)) |wk| {
                if (std.mem.eql(u8, wk, "state")) {
                    try p.hexArray(ar, &f.state);
                } else if (std.mem.eql(u8, wk, "codes")) {
                    try p.hexArray(ar, &f.codes);
                } else if (std.mem.eql(u8, wk, "keys")) {
                    try p.hexArray(ar, &f.keys);
                } else if (std.mem.eql(u8, wk, "headers")) {
                    try p.hexArray(ar, &f.headers);
                } else try p.skipValue();
            }
            have_witness = true;
        } else try p.skipValue();
    }
    p.ws();
    if (p.pos != buf.len or !have_block or !have_witness) return error.BadJson;
    return f;
}

/// Eager storage preload (`--check-preload` only): walk one storage trie through the witness nodes, following
/// only paths that lead to witness slot keys (all keys at once, sorted by hashed
/// key, so a node shared by several key paths is decoded once). Loads exactly
/// what `mpt.lookup` per (account, slot) pair would: the same nodes are visited
/// along each key's path, a node the witness lacks ends that path silently
/// (lookup's MissingTrieNode), and malformed nodes on a path are hard errors.
const SlotWalk = struct {
    nodes: *const mpt.NodeMap,
    /// Distinct witness slot keys, sorted by hashed key.
    keys: []const SlotKey,
    acct: *zest.evm.state.Account,
    gpa: Allocator,
    loaded: usize = 0,

    const SlotKey = struct { hk: P.Hash, key: u256 };

    fn lessThan(_: void, a: SlotKey, b: SlotKey) bool {
        return std.mem.order(u8, &a.hk, &b.hk) == .lt;
    }

    inline fn nib(h: *const P.Hash, d: usize) u8 {
        const b = h[d >> 1];
        return if (d & 1 == 0) b >> 4 else b & 0x0f;
    }

    /// Visit `item` at `depth` for the keys `w.keys[lo..hi]` (non-empty; all
    /// share the node's path prefix).
    fn node(w: *SlotWalk, item: rlp.Item, depth: usize, lo: usize, hi: usize) !void {
        var it = try item.list();
        const first = (try it.next()) orelse return error.BadTrieNode;
        const second = (try it.next()) orelse return error.BadTrieNode;
        if (it.rest.len != 0) { // branch: exactly 17 children
            if (depth >= 64) return error.BadTrieNode;
            var children: [16]rlp.Item = undefined;
            children[0] = first;
            children[1] = second;
            for (children[2..]) |*c| c.* = (try it.next()) orelse return error.BadTrieNode;
            if (!try it.skip() or it.rest.len != 0) return error.BadTrieNode;
            var cur = lo;
            while (cur < hi) {
                const i = nib(&w.keys[cur].hk, depth);
                const start = cur;
                while (cur < hi and nib(&w.keys[cur].hk, depth) == i) cur += 1;
                if (try w.resolve(children[i])) |c| try w.node(c, depth + 1, start, cur);
            }
            return;
        }
        const hp = try first.bytes();
        if (hp.len == 0 or hp[0] >> 4 > 3) return error.BadTrieNode;
        var seg: [64]u8 = undefined;
        var n: usize = 0;
        if (hp[0] & 0x10 != 0) {
            seg[0] = hp[0] & 0x0f;
            n = 1;
        }
        for (hp[1..]) |b| {
            if (n + 2 > 64) return error.BadTrieNode;
            seg[n] = b >> 4;
            seg[n + 1] = b & 0x0f;
            n += 2;
        }
        const leaf = hp[0] >> 4 >= 2;
        if (depth + n > 64 or (leaf and depth + n != 64)) return; // no key path continues here
        // Keys whose path continues with `seg` (a contiguous run of the sorted range).
        var mlo = hi;
        var mhi = hi;
        for (lo..hi) |k| {
            const match = for (seg[0..n], depth..) |s, d| {
                if (nib(&w.keys[k].hk, d) != s) break false;
            } else true;
            if (match) {
                if (mlo == hi) mlo = k;
                mhi = k + 1;
            } else if (mlo != hi) break;
        }
        if (mlo == hi) return;
        if (leaf) { // depth + n == 64: exactly one distinct key matches
            const v = try (try rlp.decode(try second.bytes())).uint(u256);
            if (v != 0) {
                try w.acct.storage.put(w.gpa, w.keys[mlo].key, v);
                w.loaded += 1;
            }
            return;
        }
        const c = (try w.resolve(second)) orelse return error.BadTrieNode;
        try w.node(c, depth + n, mlo, mhi);
    }

    /// Child reference → node; null for an empty child or a node the witness lacks.
    fn resolve(w: *SlotWalk, ref: rlp.Item) !?rlp.Item {
        if (ref.kind == .list) return ref; // embedded node
        const b = try ref.bytes();
        if (b.len == 0) return null;
        if (b.len != 32) return error.BadTrieNode;
        return try rlp.decode(w.nodes.get(b[0..32].*) orelse return null);
    }
};

/// `--check-preload`: cross-check the lazy, proof-checked reads `State` does in
/// witness mode against the old eager preload, on every key the witness lists.
/// The preload proves each listed address against the pre-state root and loads
/// each listed slot by one guided walk per storage trie (`SlotWalk`), itself
/// cross-checked against one `mpt.lookup` per (account, slot) pair. Then a
/// fresh witness-mode `State` must answer every listed address and every
/// (account with storage, slot) pair identically: same account fields and
/// code, proven-absent accounts and zero slots without error, and a hard read
/// error exactly where the preload found the key unprovable.
var check_preload = false;
/// `--tx-gas`: print every transaction's gas used, cumulative gas, status and log count.
var tx_gas = false;
/// `--trace-tx <index> call|struct <out.json>`: write that transaction's callTracer / struct log.
var trace_tx: ?usize = null;
var trace_struct = false;
var trace_out: []const u8 = "";

/// The debug run of `--tx-gas` / `--trace-tx` on its own fresh witness-mode state.
fn debugTxs(io: std.Io, ar: Allocator, cfg: *const blk.Config, nodes: *const mpt.NodeMap, codes: *const zest.evm.state.CodeMap, root: P.Hash, block: *const blk.Block, hashes: []const P.Hash, lowest: u64) !void {
    const gpa = std.heap.smp_allocator;
    var st = State.init(gpa);
    defer st.deinit();
    try st.enableWitnessTracking(root, nodes, codes);
    const env = try zest.chain.trace.blockStart(gpa, ar, cfg, &st, block, hashes, lowest);
    var cum: u64 = 0;
    for (block.txs, 0..) |*d, i| {
        if (trace_tx == i) {
            var out: std.Io.Writer.Allocating = .init(ar);
            var sl: zest.evm.tracer.StructLogger = .{ .ar = ar };
            var ct: zest.evm.tracer.CallTracer = .{ .ar = ar, .cfg = .{ .with_log = true } };
            const t = if (trace_struct) sl.tracer() else ct.tracer();
            const o = try zest.evm.transaction.applyTraced(gpa, &st, env, &d.tx, &t);
            if (trace_struct) try sl.writeJson(&out.writer) else try ct.writeJson(&out.writer);
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = trace_out, .data = out.written() });
            switch (o) {
                .ok => |r| {
                    cum += r.gas_used;
                    if (tx_gas) std.debug.print("tx {d} gas {d} cum {d} status {} (traced)\n", .{ i, r.gas_used, cum, r.status });
                },
                .invalid => |e| std.debug.print("tx {d} invalid {any}\n", .{ i, e }),
            }
            if (!tx_gas) break;
            continue;
        }
        var logs: std.ArrayList(zest.evm.state.Log) = .empty;
        switch (try zest.evm.transaction.applyWithLogs(gpa, &st, env, &d.tx, &logs, ar)) {
            .ok => |r| {
                cum += r.gas_used;
                if (tx_gas) std.debug.print("tx {d} gas {d} cum {d} status {} logs {d}\n", .{ i, r.gas_used, cum, r.status, logs.items.len });
            },
            .invalid => |e| {
                std.debug.print("tx {d} invalid {any}\n", .{ i, e });
                break;
            },
        }
    }
    if (st.read_error) |re| std.debug.print("read_error: {f}\n", .{re});
}
var chain_db: ?*zest.db.statedb.Db = null;
var chain_blocks: usize = 0;
var chain_txs: usize = 0;
var chain_put_ns: u64 = 0;
var chain_commit_ns: u64 = 0;
var chain_enc: [4]usize = @splat(0); // header, body, receipts (stored, compact), receipts (consensus = format v3)

/// `--chain-db`: store the executed block (its own committed transaction).
fn storeBlock(io: std.Io, ar: Allocator, db: *zest.db.statedb.Db, block: *const blk.Block, raw_len: usize, receipts: []const []const u8) !void {
    const cdb = zest.db.chaindb;
    const t0 = std.Io.Clock.awake.now(io);
    try cdb.putBlock(db, ar, block, raw_len, receipts);
    const t1 = std.Io.Clock.awake.now(io);
    try db.commitWrites();
    const t2 = std.Io.Clock.awake.now(io);
    chain_put_ns += @intCast(t0.durationTo(t1).toNanoseconds());
    chain_commit_ns += @intCast(t0.durationTo(t2).toNanoseconds());
    chain_blocks += 1;
    chain_txs += block.txs.len;
    chain_enc[0] += (try blk.encodeHeader(ar, &block.header)).len;
    chain_enc[1] += (try cdb.encodeBody(ar, block)).len;
    chain_enc[2] += (try cdb.encodeReceiptsCompact(ar, receipts)).len;
    chain_enc[3] += (try cdb.encodeReceipts(ar, receipts)).len;
}

const CheckStats = struct { accounts: usize = 0, absent: usize = 0, unprovable: usize = 0, codeless: usize = 0, slots: usize = 0, pairs: usize = 0, unprovable_pairs: usize = 0 };

fn checkPreload(ar: Allocator, nodes: *const mpt.NodeMap, codes: *const zest.evm.state.CodeMap, keys: []const []const u8, pre_root: P.Hash) !CheckStats {
    const gpa = std.heap.smp_allocator;
    var cs: CheckStats = .{};
    // 1. The old eager preload.
    var full = State.init(gpa);
    defer full.deinit();
    var slot_keys: std.ArrayList(u256) = .empty;
    var walk_keys: std.ArrayList(SlotWalk.SlotKey) = .empty;
    var with_storage: std.ArrayList(P.Address) = .empty;
    var absent: std.ArrayList(P.Address) = .empty;
    var unprovable: std.ArrayList(P.Address) = .empty;
    for (keys) |k| {
        if (k.len == 32) {
            const key = P.u256FromSlice(k);
            try slot_keys.append(ar, key);
            try walk_keys.append(ar, .{ .hk = P.keccak(k), .key = key });
            continue;
        }
        if (k.len != 20) return error.BadWitnessKey;
        const addr: P.Address = k[0..20].*;
        if (full.accounts.contains(addr)) continue;
        const leaf = mpt.lookup(nodes, pre_root, &P.keccak(&addr)) catch |e| switch (e) {
            error.MissingTrieNode => {
                try unprovable.append(ar, addr);
                continue;
            },
            else => return e,
        } orelse {
            try absent.append(ar, addr);
            continue;
        };
        const a = try full.getOrCreate(addr);
        a.* = try zest.evm.state.decodeAccountLeaf(leaf);
        if (!std.mem.eql(u8, &a.code_hash, &P.empty_code_hash)) {
            if (codes.get(a.code_hash)) |c| a.code = c else cs.codeless += 1;
        }
        if (!std.mem.eql(u8, &a.storage_root, &zest.trie.empty_root)) try with_storage.append(ar, addr);
        cs.accounts += 1;
    }
    std.sort.pdq(SlotWalk.SlotKey, walk_keys.items, {}, SlotWalk.lessThan);
    var distinct: usize = 0;
    for (walk_keys.items) |k| {
        if (distinct > 0 and std.mem.eql(u8, &walk_keys.items[distinct - 1].hk, &k.hk)) continue;
        walk_keys.items[distinct] = k;
        distinct += 1;
    }
    if (distinct > 0) for (with_storage.items) |addr| {
        const a = full.accounts.getPtr(addr).?;
        const top = nodes.get(a.storage_root) orelse continue; // storage not in the witness
        var w: SlotWalk = .{ .nodes = nodes, .keys = walk_keys.items[0..distinct], .acct = a, .gpa = gpa };
        try w.node(try rlp.decode(top), 0, 0, distinct);
        cs.slots += w.loaded;
    };
    full.endTx();

    // 2. The guided walk against one lookup per (account, slot) pair.
    for (with_storage.items) |addr| {
        const a = full.accounts.getPtr(addr).?;
        var seen: std.AutoHashMapUnmanaged(u256, void) = .empty;
        defer seen.deinit(gpa);
        for (slot_keys.items) |key| {
            const hk = P.keccak(&P.u256ToBytes(key));
            const leaf = mpt.lookup(nodes, a.storage_root, &hk) catch |e| switch (e) {
                error.MissingTrieNode => continue,
                else => return e,
            } orelse continue;
            const v = try (try rlp.decode(leaf)).uint(u256);
            if (v == 0) continue;
            if (a.storage.get(key) != v) return error.PreloadMismatch;
            try seen.put(gpa, key, {});
        }
        if (seen.count() != a.storage.count()) return error.PreloadMismatch;
    }

    // 3. Lazy reads of a fresh witness-mode state agree with the preload.
    var lz = State.init(gpa);
    defer lz.deinit();
    try lz.enableWitnessTracking(pre_root, nodes, codes);
    var fit = full.accounts.iterator();
    while (fit.next()) |kv| {
        const f = kv.value_ptr;
        const l = lz.get(kv.key_ptr.*) orelse return error.LazyMismatch;
        if (l.nonce != f.nonce or l.balance != f.balance or !std.mem.eql(u8, &l.code_hash, &f.code_hash) or
            !std.mem.eql(u8, &l.storage_root, &f.storage_root) or !std.mem.eql(u8, l.code, f.code) or l.fresh or
            l.code_missing != (f.code.len == 0 and !std.mem.eql(u8, &f.code_hash, &P.empty_code_hash)))
            return error.LazyMismatch;
    }
    for (absent.items) |addr| if (lz.get(addr) != null) return error.LazyMismatch;
    cs.absent = absent.items.len;
    if (lz.read_error != null) return error.LazyMismatch;
    for (unprovable.items) |addr| {
        if (lz.get(addr) != null or lz.read_error == null) return error.LazyMismatch;
        lz.read_error = null;
    }
    cs.unprovable = unprovable.items.len;
    for (with_storage.items) |addr| {
        const f = full.accounts.getPtr(addr).?;
        for (slot_keys.items) |key| {
            const v = lz.sload(addr, key);
            cs.pairs += 1;
            if (lz.read_error != null) {
                // Unprovable for the lazy reader: the preload must not have it either,
                // and the reference lookup must agree it is missing.
                if (f.storage.get(key) != null) return error.LazyMismatch;
                _ = mpt.lookup(nodes, f.storage_root, &P.keccak(&P.u256ToBytes(key))) catch |e| switch (e) {
                    error.MissingTrieNode => {
                        lz.read_error = null;
                        cs.unprovable_pairs += 1;
                        continue;
                    },
                    else => return e,
                };
                return error.LazyMismatch;
            }
            if (v != (f.storage.get(key) orelse 0)) return error.LazyMismatch;
        }
    }
    return cs;
}

fn runBlock(io: std.Io, ar: Allocator, spec: *const zest.chain.spec.ChainSpec, path: []const u8, repeat: usize) !Result {
    const gpa = std.heap.smp_allocator;
    const t_parse = std.Io.Clock.awake.now(io);
    const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 31));
    const wf = try parseWitnessFile(ar, src);
    const raw = wf.block;
    const t_dec = std.Io.Clock.awake.now(io);
    const block = try blk.decodeBlock(ar, raw, spec.chain_id);
    const cfg_v = spec.configAt(block.header.timestamp) orelse return error.UnsupportedFork;
    const cfg = &cfg_v;
    var r: Result = .{ .number = block.header.number, .txs = block.txs.len, .gas = block.header.gas_used };
    r.parse_ns = @intCast(t_parse.durationTo(t_dec).toNanoseconds());
    r.decode_ns = @intCast(t_dec.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());

    // Witness index: nodes and bytecode by hash. Nothing is preloaded: `State`
    // proves each account and slot from the nodes on its first read.
    const t_pre = std.Io.Clock.awake.now(io);
    var nodes: mpt.NodeMap = .empty;
    try nodes.ensureTotalCapacity(ar, @intCast(wf.state.items.len));
    for (wf.state.items) |b| nodes.putAssumeCapacity(P.keccak(b), b);
    var codes: zest.evm.state.CodeMap = .empty;
    for (wf.codes.items) |b| try codes.put(ar, P.keccak(b), b);
    r.nodes = nodes.count();
    r.codes = codes.count();

    // Ancestors: the parent (header validation, state root) and BLOCKHASH targets.
    var parent: ?blk.Header = null;
    var by_number: std.AutoHashMapUnmanaged(u64, P.Hash) = .empty;
    var lowest = block.header.number;
    for (wf.headers.items) |b| {
        const h = try blk.decodeHeader(try rlp.decode(b));
        try by_number.put(ar, h.number, h.hash);
        lowest = @min(lowest, h.number);
        if (std.mem.eql(u8, &h.hash, &block.header.parent_hash)) parent = h;
    }
    const par = parent orelse return error.ParentNotInWitness;
    const hashes = try ar.alloc(P.Hash, block.header.number - lowest);
    for (hashes, 0..) |*h, i| h.* = by_number.get(lowest + i) orelse @splat(0);
    r.preload_ns = @intCast(t_pre.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());

    if (check_preload) {
        const t_chk = std.Io.Clock.awake.now(io);
        r.check = checkPreload(ar, &nodes, &codes, wf.keys.items, par.state_root) catch |e| {
            r.err = try std.fmt.allocPrint(ar, "--check-preload: {t}", .{e});
            return r;
        };
        r.check_ns = @intCast(t_chk.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
    }

    blk.validateHeader(cfg, &block.header, &par) catch |e| {
        r.err = @errorName(e);
        return r;
    };
    if (tx_gas or trace_tx != null) try debugTxs(io, ar, cfg, &nodes, &codes, par.state_root, &block, hashes, lowest);
    // Extra timed runs, each on a fresh state (cold caches: every read is
    // proven again); the last run is the checked one.
    var best: u64 = std.math.maxInt(u64);
    for (1..repeat) |_| {
        var copy = State.init(gpa);
        defer copy.deinit();
        var run_arena = std.heap.ArenaAllocator.init(gpa);
        defer run_arena.deinit();
        try copy.enableWitnessTracking(par.state_root, &nodes, &codes);
        const t0 = std.Io.Clock.awake.now(io);
        try blk.execute(gpa, run_arena.allocator(), cfg, &copy, &block, hashes, lowest, raw.len);
        best = @min(best, @as(u64, @intCast(t0.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds())));
    }
    var st = State.init(gpa);
    defer st.deinit();
    try st.enableWitnessTracking(par.state_root, &nodes, &codes);
    const t_exec = std.Io.Clock.awake.now(io);
    blk.execute(gpa, ar, cfg, &st, &block, hashes, lowest, raw.len) catch |e| {
        r.err = @errorName(e);
        if (e == error.StateStore) {
            if (st.read_error) |re| {
                r.err = try std.fmt.allocPrint(ar, "{f}", .{re});
                return r;
            }
            // Name the key whose update needed an unknown node.
            const lm = mpt.last_missing;
            var who: []const u8 = "unknown key";
            for (st.block_accounts.keys(), st.block_accounts.values()) |addr, pre| if (std.mem.eql(u8, &P.keccak(&addr), &lm.key)) {
                who = try std.fmt.allocPrint(ar, "account {x} (existed before: {}, exists after: {})", .{ &addr, pre.existed, st.accounts.contains(addr) });
            };
            for (st.block_slots.keys()) |sk| if (std.mem.eql(u8, &P.keccak(&P.u256ToBytes(sk.key)), &lm.key)) {
                who = try std.fmt.allocPrint(ar, "slot {x} of {x}", .{ sk.key, &sk.addr });
            };
            r.err = try std.fmt.allocPrint(ar, "missing trie node {x} during {s} of {s}", .{ &lm.node, if (lm.delete) "delete" else "put", who });
        }
        return r;
    };
    r.exec_ns = @min(best, @as(u64, @intCast(t_exec.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds())));
    if (chain_db) |db| try storeBlock(io, ar, db, &block, raw.len, st.last_receipts);
    r.accounts = st.witness_reads.accounts;
    r.slots = st.witness_reads.slots;
    return r;
}
