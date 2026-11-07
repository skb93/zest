//! zest-import: execute real mainnet blocks statelessly from execution witnesses
//! (milestone 5a). Input: files written by `tools/fetch-witness.py` from a local
//! reth (read-only), plus that directory's `config.json` (`eth_config`).
//!
//!   zest-import [--verbose] [--repeat N] <dir-or-file.json>...
//!
//! `--repeat N` executes each block N times on fresh copies of the preloaded
//! pre-state and reports the fastest run (for profiling execution alone).
//!
//! For each block: build the pre-state from what the witness proves (every
//! listed address and slot, each account with its storage root), start the
//! state/storage tries as partial tries at the parent's state root, then run
//! the normal block pipeline: header validation against the parent, all
//! transactions, and every header commitment, including the exact post-state
//! root, which only matches if every touched account, slot and trie node was
//! handled exactly as on mainnet. Anything the witness does not cover is a hard
//! error (missing trie node) or a root mismatch, never silently accepted.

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
    const cfg = try loadConfig(init.io, arena, config_path orelse return error.NoInput);

    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), init.io, &buf);
    const out = &w.interface;
    var ok: usize = 0;
    var fail: usize = 0;
    var gas_total: u64 = 0;
    var exec_ns_total: u64 = 0;
    var phase: [6]u64 = @splat(0); // parse, decode, preload, (hash, accounts, storage)
    // One arena for all blocks, reset (keeping its pages) after each: the file
    // buffer and decode scratch are ~15 MB per block, and fresh pages for them
    // every block cost page faults + zeroing.
    var case_arena = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
    defer case_arena.deinit();
    for (files.items) |path| {
        defer _ = case_arena.reset(.retain_capacity);
        const r = runBlock(init.io, case_arena.allocator(), &cfg, path, repeat) catch |e| Result{ .number = 0, .err = @errorName(e) };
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
            phase[3] += r.hash_ns;
            phase[4] += r.accounts_ns;
            phase[5] += r.storage_ns;
            try out.print("{d:<10} ok  {d:>4} txs {d:>6.2} Mgas  preload {d:>6.1} ms  exec+root {d:>6.1} ms  ({d:.0} Mgas/s)\n", .{
                r.number, r.txs, @as(f64, @floatFromInt(r.gas)) / 1e6, ms(r.preload_ns), ms(r.exec_ns),
                @as(f64, @floatFromInt(r.gas)) / 1e6 / (ms(r.exec_ns) / 1e3),
            });
        }
        if (verbose) try out.print("    nodes {d} codes {d} accounts {d} (code not in witness {d}) slots {d} unprovable {d}  read+parse {d:.1} ms  decode+senders {d:.1} ms\n", .{ r.nodes, r.codes, r.accounts, r.codeless, r.slots, r.unprovable, ms(r.parse_ns), ms(r.decode_ns) });
        try out.flush();
    }
    try out.print("TOTAL: ok {d}  fail {d}", .{ ok, fail });
    if (ok > 0) try out.print("  —  {d:.1} Mgas in {d:.1} ms exec+root ({d:.0} Mgas/s)", .{ @as(f64, @floatFromInt(gas_total)) / 1e6, ms(exec_ns_total), @as(f64, @floatFromInt(gas_total)) / 1e6 / (ms(exec_ns_total) / 1e3) });
    try out.print("\n", .{});
    if (verbose) try out.print("PHASES: read+parse {d:.1} ms  decode+senders {d:.1} ms  preload {d:.1} ms (hash {d:.1} accounts {d:.1} storage {d:.1})  exec+root {d:.1} ms\n", .{ ms(phase[0]), ms(phase[1]), ms(phase[2]), ms(phase[3]), ms(phase[4]), ms(phase[5]), ms(exec_ns_total) });
    try out.flush();
    if (fail > 0) std.process.exit(1);
}

fn ms(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / 1e6;
}

/// Current fork from `eth_config`: zest implements Osaka (+ BPO blob schedules) only.
fn loadConfig(io: std.Io, ar: Allocator, path: []const u8) !blk.Config {
    const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 24));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});
    const cur = root.object.get("current").?.object;
    // Osaka marker: the P256VERIFY precompile (EIP-7951) exists only from Osaka.
    if (cur.get("precompiles").?.object.get("P256VERIFY") == null) return error.UnsupportedFork;
    const bs = cur.get("blobSchedule").?.object;
    return .{
        .fork = .osaka,
        .chain_id = try std.fmt.parseInt(u256, cur.get("chainId").?.string[2..], 16),
        .blobs = .{
            .target = @intCast(bs.get("target").?.integer),
            .max = @intCast(bs.get("max").?.integer),
            .update_fraction = @intCast(bs.get("baseFeeUpdateFraction").?.integer),
        },
    };
}

const Result = struct {
    number: u64,
    err: ?[]const u8 = null,
    txs: usize = 0,
    gas: u64 = 0,
    preload_ns: u64 = 0,
    /// Parts of preload: hashing witness nodes + codes, account proofs, storage walks.
    hash_ns: u64 = 0,
    accounts_ns: u64 = 0,
    storage_ns: u64 = 0,
    parse_ns: u64 = 0,
    decode_ns: u64 = 0,
    exec_ns: u64 = 0,
    nodes: usize = 0,
    codes: usize = 0,
    accounts: usize = 0,
    slots: usize = 0,
    unprovable: usize = 0,
    codeless: usize = 0,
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

/// Storage preload: walk one storage trie through the witness nodes, following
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

/// `--check-preload`: cross-check the storage walk against the reference
/// (one `mpt.lookup` per account × slot key) and fail on any difference.
var check_preload = false;

fn checkPreload(st: *State, nodes: *const mpt.NodeMap, slot_keys: []const u256, with_storage: []const P.Address) !void {
    const gpa = std.heap.smp_allocator;
    for (with_storage) |addr| {
        const a = st.accounts.getPtr(addr).?;
        var seen: std.AutoHashMapUnmanaged(u256, void) = .empty;
        defer seen.deinit(gpa);
        for (slot_keys) |key| {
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
}

fn runBlock(io: std.Io, ar: Allocator, cfg: *const blk.Config, path: []const u8, repeat: usize) !Result {
    const gpa = std.heap.smp_allocator;
    const t_parse = std.Io.Clock.awake.now(io);
    const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 31));
    const wf = try parseWitnessFile(ar, src);
    const raw = wf.block;
    const t_dec = std.Io.Clock.awake.now(io);
    const block = try blk.decodeBlock(ar, raw, cfg.chain_id);
    var r: Result = .{ .number = block.header.number, .txs = block.txs.len, .gas = block.header.gas_used };
    r.parse_ns = @intCast(t_parse.durationTo(t_dec).toNanoseconds());
    r.decode_ns = @intCast(t_dec.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());

    const t_pre = std.Io.Clock.awake.now(io);
    var nodes: mpt.NodeMap = .empty;
    try nodes.ensureTotalCapacity(ar, @intCast(wf.state.items.len));
    for (wf.state.items) |b| nodes.putAssumeCapacity(P.keccak(b), b);
    var codes: std.AutoHashMapUnmanaged(P.Hash, []const u8) = .empty;
    for (wf.codes.items) |b| try codes.put(ar, P.keccak(b), b);
    r.nodes = nodes.count();
    r.hash_ns = @intCast(t_pre.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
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

    // Pre-state: every listed address (20-byte keys) and slot (32-byte keys) the nodes prove.
    var st = State.init(gpa);
    defer st.deinit();
    var slot_keys: std.ArrayList(u256) = .empty;
    var walk_keys: std.ArrayList(SlotWalk.SlotKey) = .empty;
    var with_storage: std.ArrayList(P.Address) = .empty;
    for (wf.keys.items) |k| {
        if (k.len == 32) {
            const key = P.u256FromSlice(k);
            try slot_keys.append(ar, key);
            try walk_keys.append(ar, .{ .hk = P.keccak(k), .key = key });
            continue;
        }
        if (k.len != 20) return error.BadWitnessKey;
        const addr: P.Address = k[0..20].*;
        if (st.accounts.contains(addr)) continue;
        const leaf = mpt.lookup(&nodes, par.state_root, &P.keccak(&addr)) catch |e| switch (e) {
            error.MissingTrieNode => {
                r.unprovable += 1;
                continue;
            },
            else => return e,
        } orelse continue; // proven absent
        var it = try (try rlp.decode(leaf)).list();
        const a = try st.getOrCreate(addr);
        a.nonce = try (try it.next()).?.uint(u64);
        a.balance = try (try it.next()).?.uint(u256);
        a.storage_root = (try (try it.next()).?.bytes())[0..32].*;
        a.code_hash = (try (try it.next()).?.bytes())[0..32].*;
        a.fresh = false;
        // Witnesses carry only bytecode that execution loads; an account whose
        // balance alone is read comes without code. Keep its hash (EXTCODEHASH)
        // and leave the body empty: if execution did need it, the root fails.
        if (!std.mem.eql(u8, &a.code_hash, &P.empty_code_hash)) {
            if (codes.get(a.code_hash)) |c| a.code = c else r.codeless += 1;
        }
        if (!std.mem.eql(u8, &a.storage_root, &zest.trie.empty_root)) try with_storage.append(ar, addr);
        r.accounts += 1;
    }
    const t_storage = std.Io.Clock.awake.now(io);
    r.accounts_ns = @as(u64, @intCast(t_pre.durationTo(t_storage).toNanoseconds())) - r.hash_ns;
    // Slot keys sorted by hashed key, duplicates dropped (the witness lists a
    // slot once per account that touched it, unattributed).
    std.sort.pdq(SlotWalk.SlotKey, walk_keys.items, {}, SlotWalk.lessThan);
    var distinct: usize = 0;
    for (walk_keys.items) |k| {
        if (distinct > 0 and std.mem.eql(u8, &walk_keys.items[distinct - 1].hk, &k.hk)) continue;
        walk_keys.items[distinct] = k;
        distinct += 1;
    }
    if (distinct > 0) for (with_storage.items) |addr| {
        const a = st.accounts.getPtr(addr).?;
        const top = nodes.get(a.storage_root) orelse continue; // storage not in the witness
        var w: SlotWalk = .{ .nodes = &nodes, .keys = walk_keys.items[0..distinct], .acct = a, .gpa = gpa };
        try w.node(try rlp.decode(top), 0, 0, distinct);
        r.slots += w.loaded;
    };
    r.storage_ns = @intCast(t_storage.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
    if (check_preload) try checkPreload(&st, &nodes, slot_keys.items, with_storage.items);
    st.endTx();
    r.preload_ns = @intCast(t_pre.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());

    blk.validateHeader(cfg, &block.header, &par) catch |e| {
        r.err = @errorName(e);
        return r;
    };
    // Extra timed runs on copies of the pre-state (profiling); the last run is the checked one.
    var best: u64 = std.math.maxInt(u64);
    for (1..repeat) |_| {
        var copy = try st.clone();
        defer copy.deinit();
        var run_arena = std.heap.ArenaAllocator.init(gpa);
        defer run_arena.deinit();
        try copy.enableWitnessTracking(par.state_root, &nodes);
        const t0 = std.Io.Clock.awake.now(io);
        try blk.execute(gpa, run_arena.allocator(), cfg, &copy, &block, hashes, lowest, raw.len);
        best = @min(best, @as(u64, @intCast(t0.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds())));
    }
    try st.enableWitnessTracking(par.state_root, &nodes);
    const t_exec = std.Io.Clock.awake.now(io);
    blk.execute(gpa, ar, cfg, &st, &block, hashes, lowest, raw.len) catch |e| {
        r.err = @errorName(e);
        if (e == error.StateStore) {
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
    return r;
}
