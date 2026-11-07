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
        } else if (std.mem.endsWith(u8, a, ".json")) {
            try files.append(arena, a);
            if (config_path == null) config_path = try std.fs.path.join(arena, &.{ std.fs.path.dirname(a) orelse ".", "config.json" });
        } else {
            config_path = try std.fs.path.join(arena, &.{ a, "config.json" });
            var dir = try std.Io.Dir.cwd().openDir(init.io, a, .{ .iterate = true });
            defer dir.close(init.io);
            var it = dir.iterate();
            while (try it.next(init.io)) |e| {
                if (e.kind != .file or !std.mem.endsWith(u8, e.name, ".json") or std.mem.eql(u8, e.name, "config.json")) continue;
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
    for (files.items) |path| {
        var case_arena = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
        defer case_arena.deinit();
        const r = runBlock(init.io, case_arena.allocator(), &cfg, path, repeat) catch |e| Result{ .number = 0, .err = @errorName(e) };
        if (r.err) |e| {
            fail += 1;
            try out.print("{s:<14} FAIL  {s}\n", .{ std.fs.path.basename(path), e });
        } else {
            ok += 1;
            gas_total += r.gas;
            exec_ns_total += r.exec_ns;
            try out.print("{d:<10} ok  {d:>4} txs {d:>6.2} Mgas  preload {d:>6.1} ms  exec+root {d:>6.1} ms  ({d:.0} Mgas/s)\n", .{
                r.number, r.txs, @as(f64, @floatFromInt(r.gas)) / 1e6, ms(r.preload_ns), ms(r.exec_ns),
                @as(f64, @floatFromInt(r.gas)) / 1e6 / (ms(r.exec_ns) / 1e3),
            });
        }
        if (verbose) try out.print("    nodes {d} codes {d} accounts {d} (code not in witness {d}) slots {d} unprovable {d}\n", .{ r.nodes, r.codes, r.accounts, r.codeless, r.slots, r.unprovable });
        try out.flush();
    }
    try out.print("TOTAL: ok {d}  fail {d}", .{ ok, fail });
    if (ok > 0) try out.print("  —  {d:.1} Mgas in {d:.1} ms exec+root ({d:.0} Mgas/s)", .{ @as(f64, @floatFromInt(gas_total)) / 1e6, ms(exec_ns_total), @as(f64, @floatFromInt(gas_total)) / 1e6 / (ms(exec_ns_total) / 1e3) });
    try out.print("\n", .{});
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
    exec_ns: u64 = 0,
    nodes: usize = 0,
    codes: usize = 0,
    accounts: usize = 0,
    slots: usize = 0,
    unprovable: usize = 0,
    codeless: usize = 0,
};

fn hex(ar: Allocator, s: []const u8) ![]u8 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    const out = try ar.alloc(u8, h.len / 2);
    return std.fmt.hexToBytes(out, h);
}

fn runBlock(io: std.Io, ar: Allocator, cfg: *const blk.Config, path: []const u8, repeat: usize) !Result {
    const gpa = std.heap.smp_allocator;
    const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 31));
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{});
    const wit = root.object.get("witness").?.object;
    const raw = try hex(ar, root.object.get("block").?.string);
    const block = try blk.decodeBlock(ar, raw, cfg.chain_id);
    var r: Result = .{ .number = block.header.number, .txs = block.txs.len, .gas = block.header.gas_used };

    const t_pre = std.Io.Clock.awake.now(io);
    var nodes: mpt.NodeMap = .empty;
    for (wit.get("state").?.array.items) |v| {
        const b = try hex(ar, v.string);
        try nodes.put(ar, P.keccak(b), b);
    }
    var codes: std.AutoHashMapUnmanaged(P.Hash, []const u8) = .empty;
    for (wit.get("codes").?.array.items) |v| {
        const b = try hex(ar, v.string);
        try codes.put(ar, P.keccak(b), b);
    }
    r.nodes = nodes.count();
    r.codes = codes.count();

    // Ancestors: the parent (header validation, state root) and BLOCKHASH targets.
    var parent: ?blk.Header = null;
    var by_number: std.AutoHashMapUnmanaged(u64, P.Hash) = .empty;
    var lowest = block.header.number;
    for (wit.get("headers").?.array.items) |v| {
        const h = try blk.decodeHeader(try rlp.decode(try hex(ar, v.string)));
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
    var with_storage: std.ArrayList(P.Address) = .empty;
    for (wit.get("keys").?.array.items) |v| {
        const k = try hex(ar, v.string);
        if (k.len == 32) {
            try slot_keys.append(ar, P.u256FromSlice(k));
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
    for (slot_keys.items) |key| {
        const hk = P.keccak(&P.u256ToBytes(key));
        for (with_storage.items) |addr| {
            const a = st.accounts.getPtr(addr).?;
            const leaf = mpt.lookup(&nodes, a.storage_root, &hk) catch |e| switch (e) {
                error.MissingTrieNode => continue, // not this account's slot (or not needed)
                else => return e,
            } orelse continue;
            const v = try (try rlp.decode(leaf)).uint(u256);
            if (v != 0) {
                try a.storage.put(gpa, key, v);
                r.slots += 1;
            }
        }
    }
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
            for (slot_keys.items) |k| if (std.mem.eql(u8, &P.keccak(&P.u256ToBytes(k)), &lm.key)) {
                who = try std.fmt.allocPrint(ar, "slot {x}", .{k});
            };
            r.err = try std.fmt.allocPrint(ar, "missing trie node {x} during {s} of {s}", .{ &lm.node, if (lm.delete) "delete" else "put", who });
        }
        return r;
    };
    r.exec_ns = @min(best, @as(u64, @intCast(t_exec.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds())));
    return r;
}
