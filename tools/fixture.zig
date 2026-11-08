//! Shared pieces of the EEST fixture runners (`zest-blocktest`, `zest-enginetest`):
//! fixture-file collection, per-directory totals, hex helpers for the fixture
//! JSON, pre-state loading, and the per-block fork choice of transition networks.

const std = @import("std");
const zest = @import("zest");
const P = zest.primitives;
const State = zest.evm.State;
const blk = zest.chain.block;
const json = std.json;
const Allocator = std.mem.Allocator;
const Fork = zest.evm.interpreter.Fork;

pub const Stats = struct {
    pass: usize = 0,
    fail: usize = 0,
    unsupported: usize = 0,
    pub fn add(a: *Stats, b: Stats) void {
        a.pass += b.pass;
        a.fail += b.fail;
        a.unsupported += b.unsupported;
    }
};

pub fn parseFork(name: []const u8) !Fork {
    if (std.mem.eql(u8, name, "Osaka")) return .osaka;
    if (std.mem.eql(u8, name, "Prague")) return .prague;
    if (std.mem.eql(u8, name, "Cancun")) return .cancun;
    if (std.mem.eql(u8, name, "Shanghai")) return .shanghai;
    return error.UnsupportedFork;
}

/// Every `.json` file under each path (or the path itself), sorted. Files under a
/// dot-directory are skipped: release tarballs carry `.meta/index.json`, which is
/// not a fixture.
pub fn collect(io: std.Io, arena: Allocator, path: []const u8, out: *std.ArrayList([]const u8)) !void {
    if (std.mem.endsWith(u8, path, ".json")) return out.append(arena, path);
    var dir = try std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true });
    defer dir.close(io);
    var walker = try dir.walk(arena);
    while (try walker.next(io)) |e| {
        if (e.kind == .file and std.mem.endsWith(u8, e.path, ".json") and !hidden(e.path))
            try out.append(arena, try std.fs.path.join(arena, &.{ path, e.path }));
    }
}

/// Some component of `rel` (a path below the walked directory) starts with '.'.
pub fn hidden(rel: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, rel, '/');
    while (it.next()) |c| if (c[0] == '.') return true;
    return false;
}

pub fn sortPaths(files: [][]const u8) void {
    std.sort.pdq([]const u8, files, {}, struct {
        fn f(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.f);
}

/// `<fork>/<eip dir>` part of a fixture path, after `marker` (e.g. "blockchain_tests/").
fn dirKey(path: []const u8, marker: []const u8) []const u8 {
    const start = if (std.mem.indexOf(u8, path, marker)) |p| p + marker.len else 0;
    var slashes: usize = 0;
    var j = start;
    while (j < path.len) : (j += 1) if (path[j] == '/') {
        slashes += 1;
        if (slashes == 2) return path[start..j];
    };
    return path[start..];
}

/// Print per-directory lines (only failing ones unless `verbose`) and the
/// TOTAL line; exit non-zero on any failure or when nothing ran.
pub fn report(io: std.Io, arena: Allocator, files: []const []const u8, per_file: []const Stats, marker: []const u8, fork: []const u8, verbose: bool) !void {
    var dirs: std.array_hash_map.String(Stats) = .empty;
    var total: Stats = .{};
    for (files, per_file) |f, s| {
        total.add(s);
        const gop = try dirs.getOrPut(arena, dirKey(f, marker));
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.add(s);
    }
    var buf: [4096]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), io, &buf);
    const out = &w.interface;
    for (dirs.keys(), dirs.values()) |k, s| {
        if (s.fail == 0 and !verbose) continue;
        try out.print("{s:<60} pass {d:>6}  fail {d:>5}  unsupported {d:>5}\n", .{ k, s.pass, s.fail, s.unsupported });
    }
    try out.print("TOTAL ({s}): pass {d}  fail {d}  unsupported {d}\n", .{ fork, total.pass, total.fail, total.unsupported });
    try out.flush();
    // Non-zero exit on any failure (or nothing run), so `a && b` verification chains stop.
    if (total.fail > 0 or total.pass == 0) std.process.exit(1);
}

// --- fixture JSON (lenient hex: "0x00" style quantities appear in fixtures) ---

pub fn hexU256(s: []const u8) !u256 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}
pub fn hexU64(s: []const u8) !u64 {
    return std.math.cast(u64, try hexU256(s)) orelse error.Overflow;
}
pub fn hexBytes(ar: Allocator, s: []const u8) ![]u8 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    const out = try ar.alloc(u8, h.len / 2);
    return std.fmt.hexToBytes(out, h);
}
pub fn hexFixed(comptime n: usize, s: []const u8) ![n]u8 {
    if (s.len != 2 + 2 * n) return error.InvalidLength;
    var a: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&a, s[2..]);
    return a;
}
pub fn hexAddr(s: []const u8) !P.Address {
    return hexFixed(20, s);
}
pub fn hexHash(s: []const u8) !P.Hash {
    return hexFixed(32, s);
}

/// Load a fixture `pre` / `postState` allocation into `st` (then `endTx`).
pub fn loadAlloc(gpa: Allocator, ar: Allocator, st: *State, alloc: json.ObjectMap) !void {
    var pit = alloc.iterator();
    while (pit.next()) |kv| {
        const a = kv.value_ptr.object;
        const acct = try st.getOrCreate(try hexAddr(kv.key_ptr.*));
        acct.nonce = try hexU64(a.get("nonce").?.string);
        acct.balance = try hexU256(a.get("balance").?.string);
        const code = try hexBytes(ar, a.get("code").?.string);
        if (code.len > 0) {
            acct.code = code;
            acct.code_hash = P.keccak(code);
        }
        var sit = a.get("storage").?.object.iterator();
        while (sit.next()) |s| {
            const v = try hexU256(s.value_ptr.string);
            if (v != 0) try acct.storage.put(gpa, try hexU256(s.key_ptr.*), v);
        }
    }
    st.endTx();
}

/// The genesis header of an engine fixture (`genesisBlockHeader`); its RLP
/// hash must equal the fixture's `hash`.
pub fn genesisHeader(ar: Allocator, g: json.ObjectMap) !blk.Header {
    const s = struct {
        fn f(o: json.ObjectMap, name: []const u8) ![]const u8 {
            return (o.get(name) orelse return error.MissingGenesisField).string;
        }
    }.f;
    const shanghai = g.get("parentBeaconBlockRoot") == null and g.get("blobGasUsed") == null and g.get("excessBlobGas") == null;
    var h: blk.Header = .{
        .parent_hash = try hexHash(try s(g, "parentHash")),
        .ommers_hash = try hexHash(try s(g, "uncleHash")),
        .coinbase = try hexAddr(try s(g, "coinbase")),
        .state_root = try hexHash(try s(g, "stateRoot")),
        .transactions_root = try hexHash(try s(g, "transactionsTrie")),
        .receipts_root = try hexHash(try s(g, "receiptTrie")),
        .logs_bloom = try hexFixed(256, try s(g, "bloom")),
        .difficulty = try hexU256(try s(g, "difficulty")),
        .number = try hexU64(try s(g, "number")),
        .gas_limit = try hexU64(try s(g, "gasLimit")),
        .gas_used = try hexU64(try s(g, "gasUsed")),
        .timestamp = try hexU64(try s(g, "timestamp")),
        .extra_data = try hexBytes(ar, try s(g, "extraData")),
        .prev_randao = try hexHash(try s(g, "mixHash")),
        .nonce = try hexFixed(8, try s(g, "nonce")),
        .base_fee = try hexU256(try s(g, "baseFeePerGas")),
        .withdrawals_root = try hexHash(try s(g, "withdrawalsRoot")),
        // Shanghai genesis headers have no blob fields / beacon root (17 fields).
        .blob_gas_used = if (shanghai) 0 else try hexU64(try s(g, "blobGasUsed")),
        .excess_blob_gas = if (shanghai) 0 else try hexU64(try s(g, "excessBlobGas")),
        .parent_beacon_block_root = if (shanghai) @splat(0) else try hexHash(try s(g, "parentBeaconBlockRoot")),
        // Cancun genesis headers have no requestsHash (20 fields).
        .requests_hash = if (g.get("requestsHash")) |v| try hexHash(v.string) else @splat(0),
        .hash = undefined,
        .no_requests_hash = g.get("requestsHash") == null,
        .no_blob_fields = shanghai,
    };
    h.hash = P.keccak(try blk.encodeHeader(ar, &h));
    if (!std.mem.eql(u8, &h.hash, &(try hexHash(try s(g, "hash"))))) return error.GenesisHashMismatch;
    return h;
}

/// Set up an engine fixture case for a node: its pre-state into `st` (with
/// code slices in `ar`, which must outlive `st`) and its genesis header, whose
/// state root `st` must reproduce.
pub fn loadEngineCase(gpa: Allocator, ar: Allocator, t: json.ObjectMap, st: *State) !blk.Header {
    try loadAlloc(gpa, ar, st, (t.get("pre") orelse return error.MissingPre).object);
    const g = try genesisHeader(ar, (t.get("genesisBlockHeader") orelse return error.MissingGenesis).object);
    if (!std.mem.eql(u8, &(try st.stateRoot(gpa)), &g.state_root)) return error.GenesisStateRootMismatch;
    return g;
}

// --- networks and fork choice ---

pub const ChainSpec = zest.chain.spec.ChainSpec;

pub const CaseSpec = union(enum) {
    /// Every fork of the network is implemented; the case runs under `--fork` of its last fork
    /// (a transition `<A>To<B>AtTime15k` runs under B).
    run: ChainSpec,
    /// Some fork is not implemented (e.g. CancunToPragueAtTime15k): counted as unsupported
    /// when the network names the selected fork.
    unsupported,
    /// A network of another fork: not counted.
    other,
};

/// The fork schedule of a fixture case (`network` + `config`): the same
/// `chain.spec` code path the importer uses for mainnet.
pub fn caseSpec(ar: Allocator, t: json.ObjectMap, fork: []const u8, fork_id: Fork) !CaseSpec {
    const network = t.get("network").?.string;
    const spec = try zest.chain.spec.fromFixture(ar, network, t.get("config").?.object);
    if (!spec.supportsAll()) return if (std.mem.indexOf(u8, network, fork) != null) .unsupported else .other;
    if (spec.finalRules().? != fork_id) return .other;
    return .{ .run = spec };
}

/// Disk mode, end of a case: the chain store agrees with the tree. The
/// store's invariants (`chaindb.verify`: state head stored, canonical index =
/// the head's branch, tx index = its transactions), and through the read
/// APIs the JSON-RPC will use: every canonical block by number and by hash
/// (decoded again, = the tree's header and body), its receipts (their trie
/// root = the header's receipts root, blooms recomputed from the compact
/// store; the eth/69 form = the consensus receipts minus blooms), every
/// transaction's receipt by tx hash. History expiry: the canonical blocks
/// below the tail answer `error.HistoryExpired` (body / receipts), keep
/// their headers + canonical hashes, and `historyRange` starts at the tail.
/// Returns a failure reason or null.
pub fn checkChainStore(ar: Allocator, db: *zest.db.statedb.Db, tree: *const zest.chain.tree.Tree, chain_id: u256) !?[]const u8 {
    const cdb = zest.db.chaindb;
    _ = cdb.verify(db, ar, tree.chain_opts) catch |e| return try std.fmt.allocPrint(ar, "chain store: {t}", .{e});
    const r = try cdb.Reader.of(db);
    const fc = (try r.forkChoice()).?;
    if (!std.mem.eql(u8, &fc.head, &tree.head)) return "chain store: fork-choice head != tree head";
    var cur = tree.head;
    while (true) {
        const node = tree.get(cur) orelse break;
        const n = node.header.number;
        const h = (try r.canonicalHash(n)) orelse return try std.fmt.allocPrint(ar, "chain store: no canonical hash at {d}", .{n});
        if (!std.mem.eql(u8, &h, &cur)) return try std.fmt.allocPrint(ar, "chain store: canonical hash at {d} != the head's branch", .{n});
        const hdr = (try r.header(ar, &cur)).?;
        if (hdr.number != n or !std.mem.eql(u8, &hdr.state_root, &node.header.state_root)) return "chain store: header differs";
        const b = node.block orelse break; // the base: header only
        const sb = (try r.blockByNumber(ar, n, chain_id)) orelse return "chain store: block by number missing";
        if (!std.mem.eql(u8, &sb.block.header.hash, &cur) or sb.raw_len != node.raw_len) return "chain store: block by number differs";
        if (sb.block.txs.len != b.txs.len or sb.block.withdrawals.len != b.withdrawals.len) return "chain store: body differs";
        const rs = (try r.receipts(ar, &cur)) orelse return "chain store: receipts missing";
        if (rs.len != b.txs.len) return "chain store: receipt count";
        if (!std.mem.eql(u8, &(try zest.trie.orderedRoot(ar, rs)), &hdr.receipts_root)) return try std.fmt.allocPrint(ar, "chain store: block {d}: stored receipts do not hash to the receipts root", .{n});
        if (!std.mem.eql(u8, (try r.receipts69(ar, &cur)).?, try cdb.encodeReceipts69(ar, rs))) return try std.fmt.allocPrint(ar, "chain store: block {d}: eth/69 receipts differ", .{n});
        for (b.txs, sb.block.txs, 0..) |*tx, *stx, i| {
            if (!std.mem.eql(u8, &tx.hash, &stx.hash) or !std.mem.eql(u8, &tx.tx.sender, &stx.tx.sender)) return "chain store: tx differs";
            const tr = (try r.receiptByTxHash(ar, &tx.hash)) orelse return "chain store: receipt by tx hash missing";
            // The same tx may occur in several canonical blocks only if it is
            // invalid in all but one, so the index points at this block.
            if (!std.mem.eql(u8, &tr.block_hash, &cur) or tr.index != i or tr.number != n or !std.mem.eql(u8, tr.receipt, rs[i]))
                return try std.fmt.allocPrint(ar, "chain store: receipt by tx hash (block {d} tx {d})", .{ n, i });
        }
        cur = node.header.parent_hash;
    }
    // Expired history (below the tail; the tree's root is at or above it).
    const base = (try r.base()).?;
    const tail = try r.historyTail();
    const range = try r.historyRange();
    if (range.earliest != (if (tail > base.number + 1) tail else base.number)) return "chain store: history range";
    var n = base.number + 1;
    while (n < tail) : (n += 1) {
        const h = (try r.canonicalHash(n)) orelse return try std.fmt.allocPrint(ar, "chain store: expired block {d}: no canonical hash", .{n});
        const hdr = (try r.header(ar, &h)) orelse return try std.fmt.allocPrint(ar, "chain store: expired block {d}: no header", .{n});
        if (hdr.number != n) return "chain store: expired header differs";
        if (r.receipts(ar, &h)) |_| return try std.fmt.allocPrint(ar, "chain store: expired block {d}: receipts still readable", .{n}) else |e| if (e != error.HistoryExpired) return e;
        const empty = std.mem.eql(u8, &hdr.transactions_root, &zest.trie.empty_root) and std.mem.eql(u8, &hdr.withdrawals_root, &zest.trie.empty_root);
        if (r.blockByNumber(ar, n, chain_id)) |sb| {
            if (!empty or sb == null) return try std.fmt.allocPrint(ar, "chain store: expired block {d}: body still readable", .{n});
        } else |e| if (e != error.HistoryExpired or empty) return e;
    }
    return null;
}

