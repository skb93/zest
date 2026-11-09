//! zest-p2p-sync: download + verify Hoodi blocks 0..N over devp2p.
//!
//!   zest-p2p-sync --db DBDIR [--last N] [--serve 1] [--sync overlap|none|full] [--enrs FILE]
//!                 [--max-secs S] [--max-dials N] … [--check-root 0] [--verify-db 0]
//!                                              # pipelined full sync: download → verify →
//!                                              # execute → commit into the chain DB (one
//!                                              # process, resumes at the stored head), serving
//!                                              # headers/bodies/receipts while it runs
//!   zest-p2p-sync --db DBDIR --follow 1 [--lag-csv FILE] [--max-secs S] …
//!                                              # the same, with no target: on a snap-synced
//!                                              # store (`zest-snap-sync`: state at the pivot,
//!                                              # no chain data) first the hand-off
//!                                              # (`sync/handoff.zig`: pivot header + 256
//!                                              # ancestors + its body/receipts, root check,
//!                                              # chain base = pivot), then pivot + 1 → the
//!                                              # network head, then follow the head (polled:
//!                                              # `download.zig` "Following") until --max-secs;
//!                                              # per-block lag = commit time − block timestamp
//!   zest-p2p-sync --db DBDIR --source DIR [--last N]
//!                                              # the same pipeline fed offline from a block
//!                                              # store (`--out` / `--export` layout)
//!   zest-p2p-sync --export DIR --db DBDIR [--last N]
//!                                              # canonical blocks of a chain DB → block store
//!   zest-p2p-sync --out DIR [--last 20000] [--max-secs 900] [--max-dials 300] [--max-peers 10]
//!                 [--max-dialing 8] [--max-nodes 3000] [--confirm 1] [--verbose 0] [--enrs FILE]
//!   zest-p2p-sync --verify DIR [--last N]      # re-check the block store offline
//!   zest-p2p-sync --execute DIR --db DBDIR [--genesis genesis.json] [--last N]
//!                                              # execute the stored blocks from genesis (offline)
//!
//! `--enrs FILE` adds the `enr:` records of FILE (one per line; `tools/enrtree-fetch.py` writes
//! the EIP-1459 DNS list) as candidates first: each record's signature is verified and only
//! records whose `eth` fork id is a Hoodi fork hash are used.
//! A discovery thread (discv4 from the Hoodi bootnodes: lookups with random targets, ENR
//! requests) feeds the peer manager with nodes whose ENR `eth` fork id is a Hoodi fork hash;
//! the manager dials (≤ 8 at once, ≤ 10 sessions, ≤ 300 dials per run, outbound only, public
//! IPv4 only, never our own external address); the downloader fetches headers in batches of
//! 192 and bodies from all sessions in parallel, verifies everything from the Hoodi genesis
//! hash and appends blocks to DIR/blocks.rlp (+ blocks.idx). A rerun resumes at the store head.
//! No listening TCP port is opened; the UDP socket is ephemeral (replies only).

const std = @import("std");
const zest = @import("zest");
const p2p = zest.p2p;
const chains = p2p.chains;
/// The network (`--chain hoodi|mainnet`, default Hoodi); set once in `main` before any thread starts.
var chain: *const chains.Chain = &chains.hoodi_chain;
const forkid = p2p.forkid;
const disc = p2p.disc;
const eth = p2p.eth;
const peers = p2p.peers;
const proto = p2p.proto;
const sync = zest.sync;
const rlp = zest.rlp;
const keccak = zest.keccak.hash;
const Io = std.Io;

const client_id = "zest/v0.0.1-sync";

const Opts = struct {
    fn attempts(o: *const Opts) u32 {
        return @max(o.max_attempts, o.max_dials);
    }

    out: ?[]const u8 = null,
    /// `enr:` records, one per line (e.g. `tools/enrtree-fetch.py` output): extra candidates.
    enrs: ?[]const u8 = null,
    verify: ?[]const u8 = null,
    execute: ?[]const u8 = null,
    db: ?[]const u8 = null,
    source: ?[]const u8 = null,
    export_dir: ?[]const u8 = null,
    serve: bool = true,
    sync_mode: enum { overlap, none, full } = .overlap,
    check_root: bool = false,
    verify_db: bool = false,
    genesis: []const u8 = "/home/eth/zest-vectors/hoodi/genesis.json",
    last: u64 = 20_000,
    max_secs: i64 = 900,
    max_dials: u32 = 300,
    max_peers: u32 = 10,
    max_dialing: u32 = 8,
    max_nodes: usize = 3000,
    confirm: bool = true,
    verbose: bool = false,
    /// Pipelined mode: no target; hand-off on a snapped store, then catch up and follow the head.
    follow: bool = false,
    /// Follow mode: per-block lag CSV (number, timestamp, commit time, lag ms).
    lag_csv: ?[]const u8 = null,
    /// Dial budget of the hand-off's own peer manager (taken from --max-dials).
    handoff_dials: u32 = 60,
    /// Pipelined mode: TCP connects incl. redials of nodes already tried (0 = --max-dials);
    /// --max-dials is then the budget of distinct nodes. Redial backoff after too_many_peers.
    max_attempts: u32 = 0,
    redial_ms: i64 = 120_000,
    max_backoff_ms: i64 = 32 * 60_000,
};

fn usage() noreturn {
    std.debug.print("usage: zest-p2p-sync --out DIR [--last N] [--max-secs S] [--max-dials N] [--max-peers N] [--max-dialing N] [--max-nodes N] [--confirm 0|1] [--verbose 0|1]\n       zest-p2p-sync --verify DIR [--last N]\n", .{});
    std.process.exit(2);
}

/// SIGINT / SIGTERM: the pipelined run leaves its loop at the next turn (download stops,
/// the queue drains, the summary is printed); a second signal exits at once.
var stop_signal: std.atomic.Value(u32) = .init(0);

fn onSignal(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    if (stop_signal.fetchAdd(1, .acq_rel) >= 1) std.os.linux.exit_group(130);
}

fn installSignals() void {
    const act: std.posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.INT, &act, null);
    std.posix.sigaction(.TERM, &act, null);
    const ign: std.posix.Sigaction = .{ .handler = .{ .handler = std.posix.SIG.IGN }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.PIPE, &ign, null);
}

fn nowMs(io: Io) i64 {
    return @intCast(@divFloor(Io.Clock.awake.now(io).nanoseconds, std.time.ns_per_ms));
}

// --- discovery thread --------------------------------------------------------------------

const DiscStats = struct {
    nodes: usize = 0,
    bonded: usize = 0,
    enrs: usize = 0,
    hoodi: usize = 0,
    fed: usize = 0,
    lookups: usize = 0,
    udp_in: u64 = 0,
    udp_out: u64 = 0,
    boot_bonded: usize = 0,
    external: ?p2p.discv4.Ip = null,
    err: ?anyerror = null,
};

const Discovery = struct {
    gpa: std.mem.Allocator,
    io: Io,
    sk: p2p.secp.SecretKey,
    mgr: *peers.Manager,
    max_nodes: usize,
    stop: std.atomic.Value(bool) = .init(false),
    mu: Io.Mutex = .init,
    st: DiscStats = .{},

    fn run(self: *Discovery) void {
        self.loop() catch |e| {
            self.mu.lockUncancelable(self.io);
            self.st.err = e;
            self.mu.unlock(self.io);
        };
    }

    fn stats(self: *Discovery) DiscStats {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.st;
    }

    fn feed(self: *Discovery, svc: *disc.Service, id: [32]u8) bool {
        const p = svc.peers.getPtr(id) orelse return false;
        const r = p.enr orelse return false;
        const e = r.eth orelse return false;
        if (!chain.matches(e.hash)) return false;
        var n = p.node;
        if (r.ip4) |ip| n.ip = .v4(ip);
        if (r.tcp) |t| n.tcp = t;
        if (n.tcp == 0) return false;
        return self.mgr.addCandidate(n, r.seq);
    }

    fn loop(self: *Discovery) !void {
        const gpa = self.gpa;
        const bind: Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
        var svc = try disc.Service.init(gpa, self.io, self.sk, bind, .{ .max_nodes = self.max_nodes });
        defer svc.deinit();
        var boot_ids: std.ArrayList([32]u8) = .empty;
        defer boot_ids.deinit(gpa);
        for (chain.bootnodes) |b| {
            const pk = try p2p.hex.parseFixed(64, b.pubkey);
            try boot_ids.append(gpa, (try svc.addNode(.{ .ip = .v4(b.ip), .udp = b.udp, .tcp = b.tcp, .id = pk }, true)).?);
        }
        const nb = try svc.bond(boot_ids.items, 3000);
        try svc.requestEnrs(boot_ids.items, 2000);
        var asked: std.AutoHashMapUnmanaged([32]u8, void) = .empty;
        defer asked.deinit(gpa);
        var fed: usize = 0;
        for (boot_ids.items) |id| {
            try asked.put(gpa, id, {});
            if (self.feed(&svc, id)) fed += 1;
        }
        var blocked = false;
        var lookups: usize = 0;
        var batch: std.ArrayList([32]u8) = .empty;
        defer batch.deinit(gpa);
        while (!self.stop.load(.acquire)) {
            if (!blocked) if (svc.external_ip) |ip| {
                self.mgr.setBlockedIp(ip);
                blocked = true;
            };
            const c = self.mgr.counts();
            const want_more = c.fresh < 40;
            if (want_more and svc.peers.count() < self.max_nodes) {
                var target = svc.pubkey;
                if (lookups > 0) {
                    const rk = try p2p.secp.generateSecretKey(self.io);
                    target = try p2p.secp.publicKey(&rk);
                }
                _ = try svc.lookup(&target, svc.nowMs() + 5000);
                lookups += 1;
            }
            // ENRs of nodes not asked yet.
            batch.clearRetainingCapacity();
            for (svc.peers.keys()) |id| {
                if (batch.items.len == 48) break;
                if (asked.contains(id)) continue;
                const p = svc.peers.getPtr(id).?;
                if (!svc.contactable(&p.node)) continue;
                try asked.put(gpa, id, {});
                try batch.append(gpa, id);
            }
            if (batch.items.len > 0) {
                _ = try svc.bond(batch.items, 1200);
                try svc.requestEnrs(batch.items, 1200);
                for (batch.items) |id| if (self.feed(&svc, id)) {
                    fed += 1;
                };
            } else if (!want_more or svc.peers.count() >= self.max_nodes) {
                try svc.pollUntil(svc.nowMs() + 1000); // answer pings, nothing else to do
            }
            var st: DiscStats = .{ .nodes = svc.peers.count(), .fed = fed, .lookups = lookups, .udp_in = svc.stats.bytes_in, .udp_out = svc.stats.bytes_out, .boot_bonded = nb, .external = svc.external_ip };
            for (svc.peers.values()) |*p| {
                if (p.bonded()) st.bonded += 1;
                const r = p.enr orelse continue;
                st.enrs += 1;
                if (r.eth) |e| if (chain.matches(e.hash)) {
                    st.hoodi += 1;
                };
            }
            self.mu.lockUncancelable(self.io);
            self.st = st;
            self.mu.unlock(self.io);
        }
    }
};

// --- reporting ---------------------------------------------------------------------------

fn reasonName(code: usize) []const u8 {
    inline for (@typeInfo(proto.DisconnectReason).@"enum".field_names, @typeInfo(proto.DisconnectReason).@"enum".field_values) |n, v| {
        if (v == code) return n;
    }
    return "?";
}

fn printReasons(out: *Io.Writer, label: []const u8, arr: *const [256]u32) !void {
    var any = false;
    for (arr, 0..) |n, i| if (n > 0) {
        if (!any) try out.print("          {s}:", .{label});
        any = true;
        try out.print(" {s}(0x{x:0>2})={d}", .{ reasonName(i), i, n });
    };
    if (any) try out.print("\n", .{});
}

fn progress(out: *Io.Writer, t0: i64, io: Io, m: *peers.Manager, dl: *const sync.download.Downloader, d: *Discovery, start_block: u64) !void {
    const c = m.counts();
    const ds = d.stats();
    const secs = @as(f64, @floatFromInt(nowMs(io) - t0)) / 1000.0;
    const got = dl.committed - start_block;
    try out.print("[{d:>6.1}s] peers {d} dialing {d} dials {d}/{d} cands {d} (fresh {d}, waiting {d}, banned {d}) | headers {d} confirmed {d} blocks {d} ({d:.1}/s) | disc nodes {d} enr {d} chain {d} fed {d}\n", .{
        secs, c.established, c.dialing, m.stats.attempts, m.cfg.max_dial_attempts, c.candidates, c.fresh, c.waiting, c.banned, dl.linkedEnd(), dl.confirmed_end, dl.committed, @as(f64, @floatFromInt(got)) / @max(secs, 0.001), ds.nodes, ds.enrs, ds.hoodi, ds.fed,
    });
    for (0..m.slots.len) |i| {
        const s = m.slotCopy(i);
        if (!s.used) continue;
        try out.print("            {f}:{d} \"{s}\" eth/{d} head {d} score {d} served {d} empty {d} timeouts {d} rtt {d} ms\n", .{ s.node.ip, s.node.tcp, s.client(), s.eth_version, s.latest, s.score, s.served, s.empty, s.timeouts, s.latency_ms });
    }
    try out.flush();
}

// --- offline verification ----------------------------------------------------------------

fn verifyStore(gpa: std.mem.Allocator, io: Io, dir: []const u8, last: ?u64, out: *Io.Writer) !void {
    var fs = try sync.store.FileStore.open(gpa, io, dir);
    defer fs.close();
    const s = fs.store();
    const head = s.head() orelse {
        try out.print("verify    {s}: empty\n", .{dir});
        return;
    };
    const n = if (last) |l| @min(l, head.number) else head.number;
    var parent: [32]u8 = undefined;
    var txs: u64 = 0;
    var ws: u64 = 0;
    var bytes: u64 = 0;
    var i: u64 = 0;
    while (i <= n) : (i += 1) {
        const b = (try s.get(gpa, i)).?;
        defer gpa.free(b);
        bytes += b.len;
        const top = try rlp.validate(b);
        var it = try top.list();
        const h = try eth.parseHeader((try it.next()).?);
        if (h.number != i) return error.WrongNumber;
        if (i == 0) {
            if (!std.mem.eql(u8, &h.hash, &chain.genesis_hash)) return error.WrongGenesis;
        } else if (!std.mem.eql(u8, &h.parent_hash, &parent)) return error.BrokenChain;
        // The rest of the block is the body's fields: rebuild `[txs, ommers, withdrawals]`.
        const rest = b[@intFromPtr(h.raw.ptr) - @intFromPtr(b.ptr) + h.raw.len ..];
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        try rlp.appendListHeader(&body, gpa, rest.len);
        try body.appendSlice(gpa, rest);
        const info = try eth.verifyBody(gpa, &h, try rlp.decode(body.items));
        txs += info.txs;
        ws += info.withdrawals;
        parent = h.hash;
    }
    try out.print("verify    {s}: blocks 0..{d} OK — genesis 0x{x}, every parent link, every tx/ommers/withdrawals root; {d} txs, {d} withdrawals, {d} bytes; tip 0x{x}\n", .{ dir, n, &chain.genesis_hash, txs, ws, bytes, &parent });
}

// --- offline execution -------------------------------------------------------------------

/// genesis.json → alloc state in a fresh disk store (`db_dir`, deleted first) + genesis header
/// (must hash to block 0 of the store and to the built-in Hoodi hash), then for every stored
/// block: decode (senders recovered), `validateHeader` against its parent, `execute` (state
/// root, receipts root, bloom, gas, withdrawals … all checked). The same path as
/// `zest-sync-rpc`, fed by the p2p block store instead of JSON-RPC.
fn executeStore(io: Io, arena: std.mem.Allocator, dir: []const u8, genesis_path: []const u8, db_dir: []const u8, last: ?u64, out: *Io.Writer) !void {
    const gpa = std.heap.smp_allocator;
    const blk = zest.chain.block;
    const genesis_mod = zest.chain.genesis;
    var fs = try sync.store.FileStore.open(gpa, io, dir);
    defer fs.close();
    const s = fs.store();
    const head = s.head() orelse return error.EmptyStore;
    const to = if (last) |l| @min(l, head.number) else head.number;

    const cwd = Io.Dir.cwd();
    const g = try genesis_mod.parse(arena, try cwd.readFileAlloc(io, genesis_path, arena, .limited(256 << 20)));
    const spec = g.spec;
    const db_path = try std.fmt.allocPrintSentinel(arena, "{s}", .{db_dir}, 0);
    cwd.deleteTree(io, db_path) catch {};
    try cwd.createDirPath(io, db_path);
    var db = try statedb.Db.open(gpa, db_path, .{ .lmdb = .{ .no_sync = true, .map_size = 1 << 36 } });
    defer db.close();
    var st = zest.evm.State.init(gpa);
    defer st.deinit();
    st.attach(&db);
    try st.enableTracking();
    try genesis_mod.loadAlloc(gpa, arena, &st, g.alloc);
    const root = try st.commitRoot();
    try st.finalizeBlock();
    const genesis = try genesis_mod.header(arena, &g, root);
    const b0 = (try s.get(gpa, 0)).?;
    defer gpa.free(b0);
    const h0 = try sync.store.blockHash(b0);
    try out.print("execute   genesis.json: chain id {d}, {d} accounts, state root 0x{x}, hash 0x{x} — {s} block 0 of the p2p store\n", .{ spec.chain_id, g.alloc.count(), &root, &genesis.hash, if (std.mem.eql(u8, &h0, &genesis.hash)) "equals" else "DIFFERS FROM" });
    try out.flush();
    if (!std.mem.eql(u8, &h0, &genesis.hash) or !std.mem.eql(u8, &genesis.hash, &chain.genesis_hash)) return error.GenesisMismatch;

    var hashes: std.ArrayList([32]u8) = .empty;
    defer hashes.deinit(gpa);
    try hashes.append(gpa, genesis.hash);
    var parent = genesis;
    var block_arena = std.heap.ArenaAllocator.init(gpa);
    defer block_arena.deinit();
    var keep = std.heap.ArenaAllocator.init(gpa);
    defer keep.deinit();
    var gas: u64 = 0;
    var txs: u64 = 0;
    var exec_ns: u64 = 0;
    const t_start = Io.Clock.awake.now(io);
    var n: u64 = 1;
    while (n <= to) : (n += 1) {
        _ = block_arena.reset(.retain_capacity);
        const ar = block_arena.allocator();
        const raw = (try s.get(ar, n)).?;
        const block = blk.decodeBlock(ar, raw, spec.chain_id) catch |e| {
            try out.print("FAIL block {d}: decode: {t}\n", .{ n, e });
            return e;
        };
        const cfg = spec.configAt(block.header.timestamp) orelse return error.NoFork;
        blk.validateHeader(&cfg, &block.header, &parent) catch |e| {
            try out.print("FAIL block {d}: header rejected: {t}\n", .{ n, e });
            return e;
        };
        const t0 = Io.Clock.awake.now(io);
        blk.execute(gpa, ar, &cfg, &st, &block, hashes.items, 0, raw.len) catch |e| {
            try out.print("FAIL block {d} (0x{x}, {d} txs): execution rejected: {t}\n", .{ n, &block.header.hash, block.txs.len, e });
            return e;
        };
        try st.finalizeBlock();
        exec_ns += @intCast(t0.durationTo(Io.Clock.awake.now(io)).nanoseconds);
        gas += block.header.gas_used;
        txs += block.txs.len;
        try hashes.append(gpa, block.header.hash);
        parent = block.header;
        parent.extra_data = try keep.allocator().dupe(u8, block.header.extra_data);
        if (n % 5000 == 0) {
            try out.print("          block {d}: ok, state root 0x{x}\n", .{ n, &block.header.state_root });
            try out.flush();
        }
    }
    const wall = @as(f64, @floatFromInt(t_start.durationTo(Io.Clock.awake.now(io)).nanoseconds)) / 1e9;
    const ex = @as(f64, @floatFromInt(exec_ns)) / 1e9;
    try out.print("TOTAL: {d} blocks executed (1..{d}) from the p2p store, every state root exact; {d} txs, {d} gas ({d:.1} Mgas/s exec+roots, {d:.2} s), wall {d:.1} s; head 0x{x}\n", .{ to, to, txs, gas, if (ex > 0) @as(f64, @floatFromInt(gas)) / 1e6 / ex else 0, ex, wall, &parent.hash });
}

// --- main --------------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var o: Opts = .{};
    var last_set = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (i + 1 >= args.len) usage();
        i += 1;
        const v = args[i];
        if (std.mem.eql(u8, a, "--chain")) {
            chain = chains.byName(v) orelse usage();
        } else if (std.mem.eql(u8, a, "--source")) o.source = v else if (std.mem.eql(u8, a, "--export")) o.export_dir = v else if (std.mem.eql(u8, a, "--serve")) {
            o.serve = !std.mem.eql(u8, v, "0");
        } else if (std.mem.eql(u8, a, "--check-root")) {
            o.check_root = std.mem.eql(u8, v, "1");
        } else if (std.mem.eql(u8, a, "--verify-db")) {
            o.verify_db = std.mem.eql(u8, v, "1");
        } else if (std.mem.eql(u8, a, "--sync")) {
            o.sync_mode = std.meta.stringToEnum(@TypeOf(o.sync_mode), v) orelse usage();
        } else if (std.mem.eql(u8, a, "--out")) o.out = v else if (std.mem.eql(u8, a, "--enrs")) o.enrs = v else if (std.mem.eql(u8, a, "--verify")) o.verify = v else if (std.mem.eql(u8, a, "--execute")) o.execute = v else if (std.mem.eql(u8, a, "--db")) o.db = v else if (std.mem.eql(u8, a, "--genesis")) o.genesis = v else if (std.mem.eql(u8, a, "--last")) {
            o.last = try std.fmt.parseInt(u64, v, 10);
            last_set = true;
        } else if (std.mem.eql(u8, a, "--max-secs")) {
            o.max_secs = @min(try std.fmt.parseInt(i64, v, 10), 36000);
        } else if (std.mem.eql(u8, a, "--max-dials")) {
            o.max_dials = @min(try std.fmt.parseInt(u32, v, 10), 1500);
        } else if (std.mem.eql(u8, a, "--max-peers")) {
            o.max_peers = @max(1, @min(try std.fmt.parseInt(u32, v, 10), 10));
        } else if (std.mem.eql(u8, a, "--max-dialing")) {
            o.max_dialing = @max(1, @min(try std.fmt.parseInt(u32, v, 10), 8));
        } else if (std.mem.eql(u8, a, "--max-nodes")) {
            o.max_nodes = @min(try std.fmt.parseInt(usize, v, 10), 5000);
        } else if (std.mem.eql(u8, a, "--max-attempts")) {
            o.max_attempts = @min(try std.fmt.parseInt(u32, v, 10), 20_000);
        } else if (std.mem.eql(u8, a, "--handoff-dials")) {
            o.handoff_dials = @min(try std.fmt.parseInt(u32, v, 10), 1500);
        } else if (std.mem.eql(u8, a, "--redial-ms")) {
            o.redial_ms = @max(30_000, try std.fmt.parseInt(i64, v, 10));
        } else if (std.mem.eql(u8, a, "--max-backoff-ms")) {
            o.max_backoff_ms = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--follow")) {
            o.follow = std.mem.eql(u8, v, "1");
        } else if (std.mem.eql(u8, a, "--lag-csv")) {
            o.lag_csv = v;
        } else if (std.mem.eql(u8, a, "--confirm")) {
            o.confirm = !std.mem.eql(u8, v, "0");
        } else if (std.mem.eql(u8, a, "--verbose")) {
            o.verbose = std.mem.eql(u8, v, "1");
        } else usage();
    }

    var obuf: [8192]u8 = undefined;
    var ow: Io.File.Writer = .init(.stdout(), io, &obuf);
    const out = &ow.interface;
    defer out.flush() catch {};

    if (o.execute) |dir| {
        try executeStore(io, arena, dir, o.genesis, o.db orelse usage(), if (last_set) o.last else null, out);
        return;
    }
    if (o.verify) |dir| {
        try verifyStore(gpa, io, dir, if (last_set) o.last else null, out);
        return;
    }
    if (o.export_dir) |dir| {
        try exportStore(gpa, io, o.db orelse usage(), dir, o.last, out);
        return;
    }
    if (o.db != null and o.out == null) {
        try runPipelined(gpa, io, arena, &o, out);
        return;
    }
    const dir = o.out orelse usage();

    const now_s: u64 = @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
    const fid = forkid.forkId(chain.schedule, std.math.maxInt(u64), now_s);
    try out.print("{s: <9} network {d}, genesis 0x{x}, fork id now 0x{x}/{d}\n", .{ chain.name, chain.network_id, &chain.genesis_hash, &fid.hash, fid.next });
    try out.print("limits    {d} s, {d} dials, {d} sessions, {d} concurrent dials, {d} discovery nodes; outbound only; target blocks 0..{d}\n", .{ o.max_secs, o.max_dials, o.max_peers, o.max_dialing, o.max_nodes, o.last });

    var fs = try sync.store.FileStore.open(gpa, io, dir);
    defer fs.close();
    const start_block: u64 = if (fs.store().head()) |h| h.number + 1 else 0;
    try out.print("store     {s}: {d} blocks already (resume at {d})\n", .{ dir, start_block, start_block });
    try out.flush();
    if (start_block > o.last) {
        try verifyStore(gpa, io, dir, o.last, out);
        return;
    }

    const sk = try p2p.secp.generateSecretKey(io);
    const net = chain.net();
    const m = try peers.Manager.init(gpa, io, .{
        .net = net,
        .sk = sk,
        .client_id = client_id,
        .max_dialing = o.max_dialing,
        .max_peers = o.max_peers,
        .max_dial_attempts = o.max_dials,
        // Block 0 is known (genesis hash): Nethermind announces earliest = 1.
        .need_from = @max(start_block, 1),
        .need_to = o.last,
        .verbose = o.verbose,
    });
    defer m.deinit();
    var dl = sync.download.Downloader.init(gpa, io, m, fs.store(), .{ .genesis_hash = chain.genesis_hash, .last = o.last, .confirm = o.confirm, .lookahead = 32768 });
    defer dl.deinit();

    if (o.enrs) |path| {
        const text = try Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 << 20));
        var lines = std.mem.tokenizeAny(u8, text, "\r\n");
        var n_ok: usize = 0;
        var n_bad: usize = 0;
        var n_other: usize = 0;
        while (lines.next()) |line| {
            const l = std.mem.trim(u8, line, " \t");
            if (!std.mem.startsWith(u8, l, "enr:")) continue;
            var buf: [p2p.enr.max_size]u8 = undefined;
            const rec = p2p.enr.decodeText(&buf, l) catch {
                n_bad += 1;
                continue;
            };
            const r = rec.record;
            const e = r.eth orelse {
                n_other += 1;
                continue;
            };
            if (!chain.matches(e.hash) or r.ip4 == null or r.tcp == null) {
                n_other += 1;
                continue;
            }
            if (m.addCandidate(.{ .ip = .v4(r.ip4.?), .udp = r.udp orelse 0, .tcp = r.tcp.?, .id = r.pubkey }, r.seq)) n_ok += 1;
        }
        try out.print("enrs      {s}: {d} candidates of this chain added, {d} other chains / no tcp, {d} bad records\n", .{ path, n_ok, n_other, n_bad });
        try out.flush();
    }

    var d: Discovery = .{ .gpa = gpa, .io = io, .sk = sk, .mgr = m, .max_nodes = o.max_nodes };
    const dt = try std.Thread.spawn(.{}, Discovery.run, .{&d});

    const t0 = nowMs(io);
    const deadline = t0 + o.max_secs * 1000;
    var next_report = t0 + 10_000;
    var first_block_ms: ?i64 = null;
    var first_block_at: u64 = start_block;
    var dl_err: ?anyerror = null;
    while (!dl.done() and nowMs(io) < deadline) {
        _ = dl.step(100) catch |e| {
            dl_err = e;
            break;
        };
        if (first_block_ms == null and dl.committed > start_block) {
            first_block_ms = nowMs(io);
            first_block_at = dl.committed;
        }
        // Nothing left to try: no peers, no dials, budget spent, no fresh candidates for 60 s.
        if (nowMs(io) >= next_report) {
            try progress(out, t0, io, m, &dl, &d, start_block);
            next_report += 10_000;
        }
        const c = m.counts();
        if (c.established == 0 and c.dialing == 0 and m.stats.attempts >= o.max_dials) {
            try out.print("          dial budget spent and no sessions left: stopping\n", .{});
            break;
        }
    }
    const t_end = nowMs(io);
    d.stop.store(true, .release);
    dt.join();
    m.stop();
    try fs.store().flush();
    try progress(out, t0, io, m, &dl, &d, start_block);

    // Summary.
    const ds = d.stats();
    const st = m.stats;
    const secs = @as(f64, @floatFromInt(t_end - t0)) / 1000.0;
    try out.print("\nsummary   {d:.1} s live, blocks {d}..{d} committed ({d} new){s}; headers linked to {d}, confirmed by a 2nd peer to {d}, bodies held {d}\n", .{ secs, start_block, dl.committed -| 1, dl.committed - start_block, if (dl.done()) " — target reached" else "", dl.linkedEnd(), dl.confirmed_end, dl.bodies.count() });
    if (dl_err) |e| try out.print("          downloader error: {s}\n", .{@errorName(e)});
    if (first_block_ms) |fb| {
        const span = @as(f64, @floatFromInt(t_end - fb)) / 1000.0;
        try out.print("          download rate after the first block: {d:.1} blocks/s ({d} blocks in {d:.1} s)\n", .{ @as(f64, @floatFromInt(dl.committed - first_block_at)) / @max(span, 0.001), dl.committed - first_block_at, span });
    }
    try out.print("discovery bootnodes bonded {d}/{d}, nodes {d}, bonded {d}, ENRs {d}, chain ENRs {d}, fed to manager {d}, lookups {d}, external ip {f}{s}{s}\n", .{
        ds.boot_bonded, chain.bootnodes.len, ds.nodes, ds.bonded, ds.enrs, ds.hoodi, ds.fed, ds.lookups, ds.external orelse p2p.discv4.Ip{}, if (ds.err != null) ", error " else "", if (ds.err) |e| @errorName(e) else "",
    });
    try out.print("dials     {d} attempts to {d} distinct nodes (candidates {d}, refused as non-public/self {d}); sessions established {d}\n", .{ st.attempts, st.distinct, st.candidates_added, st.candidates_rejected, st.established_total });
    try out.print("          outcomes:", .{});
    inline for (@typeInfo(peers.DialOutcome).@"enum".field_names, 0..) |n, k| {
        if (st.outcomes[k] > 0) try out.print(" {s}={d}", .{ n, st.outcomes[k] });
    }
    try out.print("\n", .{});
    try printReasons(out, "disconnect received while dialling", &st.dc_dial);
    try printReasons(out, "disconnect received in session", &st.dc_session);
    try printReasons(out, "disconnect sent by us", &st.dc_sent);
    try out.print("          sessions dropped without Disconnect {d}; bans {d}; evictions {d}\n", .{ st.dropped, st.bans, st.evictions });
    try out.print("clients   (name: sessions / requests served / bad / timeouts)\n", .{});
    for (m.clients.keys(), m.clients.values()) |k, v| try out.print("            {s:<24} {d} / {d} / {d} / {d}\n", .{ k, v.dials_ok, v.served, v.bad, v.timeouts });
    const s = dl.stats;
    try out.print("download  header reqs {d} ({d} headers), body reqs {d} ({d} bodies, {d} empty skipped), timeouts {d}, gone {d}, empty {d}, short {d}, requeued {d}\n", .{ s.header_reqs, s.headers_ok, s.body_reqs, s.bodies_ok, s.bodies_skipped_empty, s.timeouts, s.gone, s.empty, s.short, s.requeued });
    try out.print("          bad headers {d}, bad bodies {d}{s}{s}, link failures {d}, rollbacks {d}, tip confirms {d}; txs {d}, withdrawals {d}; eth payload {d} B\n", .{ s.bad_headers, s.bad_bodies, if (s.last_bad != null) " (last " else "", if (s.last_bad) |e| @errorName(e) else "", s.link_fail, s.rollbacks, s.confirms, s.txs, s.withdrawals, s.payload_bytes });
    try out.print("traffic   udp {d} B in / {d} B out, tcp {d} B in / {d} B out; pings {d} sent / {d} pongs; requests answered empty {d}; gossip skipped {d}\n", .{ ds.udp_in, ds.udp_out, st.bytes_in, st.bytes_out, st.pings_sent, st.pongs, st.requests_answered, st.gossip_skipped });
    try out.flush();
    if (dl.committed > 0) try verifyStore(gpa, io, dir, null, out);
}

// --- pipelined sync into the chain DB ----------------------------------------------------

const statedb = zest.db.statedb;
const chaindb = zest.db.chaindb;
const Tree = zest.chain.tree.Tree;
const pipeline = sync.pipeline;

const Node = struct {
    db: statedb.Db,
    st: zest.evm.State,
    tree: Tree,
    spec: zest.chain.spec.ChainSpec,
    resumed: bool,
    /// A snap-synced state without chain data: the hand-off runs first (tree not open yet).
    snapped: bool = false,
};

/// Open (or create from genesis.json) the disk node at `db_dir`.
fn openNode(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, n: *Node, o: *const Opts, out: *Io.Writer) !void {
    const genesis_mod = zest.chain.genesis;
    const cwd = Io.Dir.cwd();
    // Hoodi: genesis.json (block 0 can be built); mainnet: the built-in spec, and only a
    // snap-synced store can be opened (zest does not execute pre-Shanghai blocks).
    const g: ?genesis_mod.Genesis = if (chain.from_genesis) try genesis_mod.parse(arena, try cwd.readFileAlloc(io, o.genesis, arena, .limited(256 << 20))) else null;
    n.spec = if (g) |x| x.spec else chain.spec.*;
    if (!std.mem.eql(u8, &(n.spec.genesis_hash orelse chain.genesis_hash), &chain.genesis_hash)) return error.GenesisMismatch;
    const db_path = try std.fmt.allocPrintSentinel(arena, "{s}", .{o.db.?}, 0);
    try cwd.createDirPath(io, db_path);
    // The map never below the existing file (a snap-synced store is created with a 1 TiB
    // sparse map; with WRITEMAP LMDB sizes the file to the map).
    var map_size: usize = 1 << 36;
    if (cwd.openDir(io, db_path, .{})) |dd| {
        var d = dd;
        defer d.close(io);
        if (d.statFile(io, "data.mdb", .{})) |fst| map_size = @max(map_size, fst.size) else |_| {}
    } else |_| {}
    n.db = try statedb.Db.open(gpa, db_path, .{ .overlap_sync = o.sync_mode == .overlap, .lmdb = .{ .no_sync = o.sync_mode == .none, .map_size = map_size } });
    n.st = zest.evm.State.init(gpa);
    n.st.attach(&n.db);
    try n.st.enableTracking();
    n.snapped = false;
    sync.snap.bindChain(&n.db, chain.genesis_hash, chains.hoodi_chain.genesis_hash) catch |e| {
        if (e == error.WrongChain) try out.print("db        {s}: belongs to another chain than {s}\n", .{ o.db.?, chain.name });
        return e;
    };
    if (try n.db.getHead()) |h| if (try sync.handoff.status(&n.db) == .snapped) {
        n.snapped = true;
        n.resumed = false;
        try out.print("db        {s}: snap-synced state at block {d} (0x{x}, root 0x{x}), no chain data: hand-off first\n", .{ o.db.?, h.number, &h.hash, &h.state_root });
        try out.flush();
        return;
    };
    if (try n.db.getHead()) |h| {
        const t0 = nowMs(io);
        n.tree = try Tree.open(gpa, &n.spec, &n.st, .{});
        n.resumed = true;
        try out.print("db        {s}: resumed at block {d} (0x{x}), {d} blocks restored into the tree, repaired {}, {d} ms\n", .{ o.db.?, h.number, &h.hash, n.tree.restored, n.tree.repaired, nowMs(io) - t0 });
    } else {
        const gg = g orelse {
            try out.print("db        {s}: empty; {s} needs a snap-synced store (zest-snap-sync --chain {s})\n", .{ o.db.?, chain.name, chain.name });
            return error.NeedsSnapSync;
        };
        try genesis_mod.loadAlloc(gpa, arena, &n.st, gg.alloc);
        const root = try n.st.commitRoot();
        const genesis = try genesis_mod.header(arena, &gg, root);
        if (!std.mem.eql(u8, &genesis.hash, &chain.genesis_hash)) return error.GenesisMismatch;
        try Tree.commitBase(&n.st, &genesis);
        n.tree = try Tree.init(gpa, &n.spec, &n.st, genesis, 0);
        n.resumed = false;
        try out.print("db        {s}: new, genesis {d} accounts, state root 0x{x}, hash 0x{x} (= {s})\n", .{ o.db.?, gg.alloc.count(), &root, &genesis.hash, chain.name });
    }
    try out.flush();
}

fn closeNode(n: *Node) void {
    if (!n.snapped) n.tree.deinit();
    n.st.deinit();
    n.db.close();
}

fn plProgress(out: *Io.Writer, io: Io, t0: i64, pl: *pipeline.Pipeline, start: u64, m: ?*peers.Manager, dl: ?*const sync.download.Downloader) !void {
    const s = pl.snapshot();
    const secs = @as(f64, @floatFromInt(nowMs(io) - t0)) / 1000.0;
    const ex = @as(f64, @floatFromInt(s.stats.exec_ns)) / 1e9;
    try out.print("[{d:>6.1}s] head {d} (+{d}, {d:.1} blocks/s) | {d:.1} Mgas/s exec, {d:.2} ms/block exec, {d:.2} commit | queue {d} ({d} kB), full {d} | tx {d}", .{
        secs,                                                                             s.head.number, s.head.number - start, @as(f64, @floatFromInt(s.head.number - start)) / @max(secs, 0.001),
        if (ex > 0) @as(f64, @floatFromInt(s.stats.gas)) / 1e6 / ex else 0,              if (s.stats.blocks > 0) ex * 1000 / @as(f64, @floatFromInt(s.stats.blocks)) else 0,
        if (s.stats.blocks > 0) @as(f64, @floatFromInt(s.stats.commit_ns)) / 1e6 / @as(f64, @floatFromInt(s.stats.blocks)) else 0, s.queued,
        s.queued_bytes / 1024,                                                            s.stats.full,
        s.stats.txs,
    });
    if (m) |mm| {
        const c = mm.counts();
        const st = mm.stats;
        try out.print(" | peers {d} dialing {d} dials {d}/{d} cands {d} fresh {d} | dl linked {d} confirmed {d} queued {d} | served h/b/r {d}/{d}/{d}", .{ c.established, c.dialing, st.attempts, mm.cfg.max_dial_attempts, c.candidates, c.fresh, dl.?.linkedEnd(), dl.?.confirmed_end, dl.?.committed, st.served[0], st.served[1], st.served[2] });
    }
    try out.print("\n", .{});
    if (m) |mm| for (0..mm.slots.len) |i| {
        const sl = mm.slotCopy(i);
        if (!sl.used) continue;
        try out.print("            {f}:{d} \"{s}\" eth/{d} head {d} score {d} served {d} up {d} s\n", .{ sl.node.ip, sl.node.tcp, sl.client(), sl.eth_version, sl.latest, sl.score, sl.served, @divFloor(mm.nowMs() - sl.connected_ms, 1000) });
    };
    try out.flush();
}

fn plSummary(out: *Io.Writer, pl: *pipeline.Pipeline, start: u64, wall_s: f64) !void {
    const s = pl.snapshot();
    const st = s.stats;
    const ex = @as(f64, @floatFromInt(st.exec_ns)) / 1e9;
    const busy = @as(f64, @floatFromInt(st.header_ns + st.exec_ns + st.commit_ns + st.fc_ns)) / 1e9;
    try out.print("pipeline  blocks {d}..{d} executed + committed ({d} new), {d} txs, {d} gas; {d:.1} blocks/s and {d:.1} Mgas/s over {d:.1} s wall; exec {d:.1} s ({d:.1} Mgas/s), header {d:.1} s, decode {d:.1} s (decoder thread, overlapped), commit {d:.1} s, fork choice {d:.1} s ({d} updates), executor idle {d:.1} s; queue max {d}, downloader held back {d} times; head 0x{x}\n", .{
        start + 1,                                                start + st.blocks,                                                       st.blocks,                                               st.txs,           st.gas,
        @as(f64, @floatFromInt(st.blocks)) / @max(wall_s, 0.001), @as(f64, @floatFromInt(st.gas)) / 1e6 / @max(wall_s, 0.001),              wall_s,                                                  ex,               if (ex > 0) @as(f64, @floatFromInt(st.gas)) / 1e6 / ex else 0,
        @as(f64, @floatFromInt(st.header_ns)) / 1e9, @as(f64, @floatFromInt(st.decode_ns)) / 1e9,              @as(f64, @floatFromInt(st.commit_ns)) / 1e9,                             @as(f64, @floatFromInt(st.fc_ns)) / 1e9,                 st.fc_updates,    @as(f64, @floatFromInt(st.idle_ns)) / 1e9,
        st.queue_max,                                             st.full,                                                                 &s.head.hash,
    });
    _ = busy;
    if (pl.failure()) |f| try out.print("FAIL      block {d} (0x{x}) at {t}: {t}\n", .{ f.number, &f.hash, f.stage, f.err });
}

fn realMs(io: Io) i64 {
    return @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
}

/// Per-block head lag in follow mode: commit time (wall clock) − block timestamp. Filled by
/// the pipeline's `on_commit` hook on the executor thread (which owns the tree).
const LagLog = struct {
    gpa: std.mem.Allocator,
    io: Io,
    pl: *pipeline.Pipeline = undefined,
    mu: Io.Mutex = .init,
    rows: std.ArrayList(Row) = .empty,

    const Row = struct { number: u64, ts: u64, commit_ms: i64 };

    fn hook(ctx: ?*anyopaque, number: u64) void {
        const self: *LagLog = @ptrCast(@alignCast(ctx.?));
        const t = self.pl.tree;
        const h = t.header(t.head) orelse return;
        if (h.number != number) return;
        const row: Row = .{ .number = number, .ts = h.timestamp, .commit_ms = realMs(self.io) };
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.rows.append(self.gpa, row) catch {};
    }

    fn lagMs(r: Row) i64 {
        return r.commit_ms - @as(i64, @intCast(r.ts)) * 1000;
    }

    /// First row committed within `ms` of its block's timestamp (caught up), or null.
    fn caughtUp(self: *LagLog, ms: i64) ?usize {
        for (self.rows.items, 0..) |r, i| if (lagMs(r) < ms) return i;
        return null;
    }

    fn summary(self: *LagLog, out: *Io.Writer, t0_real: i64, csv: ?[]const u8) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const rows = self.rows.items;
        if (rows.len == 0) return;
        if (csv) |path| {
            var buf: std.ArrayList(u8) = .empty;
            defer buf.deinit(self.gpa);
            try buf.appendSlice(self.gpa, "number,timestamp,commit_ms,lag_ms\n");
            for (rows) |r| try buf.print(self.gpa, "{d},{d},{d},{d}\n", .{ r.number, r.ts, r.commit_ms, lagMs(r) });
            try Io.Dir.cwd().writeFile(self.io, .{ .sub_path = path, .data = buf.items });
        }
        var idx: ?usize = null;
        for (rows, 0..) |r, i| if (lagMs(r) < 30_000) {
            idx = i;
            break;
        };
        const first = rows[0];
        try out.print("head lag  {d} blocks committed {d}..{d}; first block lag {d:.1} s\n", .{ rows.len, first.number, rows[rows.len - 1].number, @as(f64, @floatFromInt(lagMs(first))) / 1000.0 });
        const k0 = idx orelse {
            try out.print("          never within 30 s of the network head\n", .{});
            return;
        };
        const tip = rows[k0];
        const catch_s = @as(f64, @floatFromInt(tip.commit_ms - t0_real)) / 1000.0;
        try out.print("          caught up (lag < 30 s) at block {d} after {d:.1} s: {d} blocks before it ({d:.1} blocks/s)\n", .{ tip.number, catch_s, k0, @as(f64, @floatFromInt(k0)) / @max(catch_s, 0.001) });
        const fol = rows[k0..];
        const lags = try self.gpa.alloc(i64, fol.len);
        defer self.gpa.free(lags);
        for (fol, lags) |r, *l| l.* = lagMs(r);
        std.mem.sort(i64, lags, {}, std.sort.asc(i64));
        var sum: i64 = 0;
        for (lags) |l| sum += l;
        const span_s = @as(f64, @floatFromInt(fol[fol.len - 1].commit_ms - tip.commit_ms)) / 1000.0;
        const slots = (fol[fol.len - 1].ts - tip.ts) / 12 + 1;
        try out.print("          following: {d} blocks over {d:.1} s ({d} slots of 12 s: {d} without a block or missed); lag (commit − block timestamp) mean {d:.2} s, median {d:.2}, p90 {d:.2}, p99 {d:.2}, min {d:.2}, max {d:.2}\n", .{
            fol.len,                                                                 span_s,                                                    slots, slots -| fol.len,
            @as(f64, @floatFromInt(@divFloor(sum, @as(i64, @intCast(lags.len))))) / 1000.0, @as(f64, @floatFromInt(lags[lags.len / 2])) / 1000.0, @as(f64, @floatFromInt(lags[@min(lags.len - 1, lags.len * 9 / 10)])) / 1000.0,
            @as(f64, @floatFromInt(lags[@min(lags.len - 1, lags.len * 99 / 100)])) / 1000.0, @as(f64, @floatFromInt(lags[0])) / 1000.0, @as(f64, @floatFromInt(lags[lags.len - 1])) / 1000.0,
        });
        var over: [3]usize = .{ 0, 0, 0 };
        for (lags) |l| {
            if (l > 4_000) over[0] += 1;
            if (l > 12_000) over[1] += 1;
            if (l > 24_000) over[2] += 1;
        }
        try out.print("          blocks with lag > 4 s: {d}, > 12 s (a slot behind): {d}, > 24 s: {d}\n", .{ over[0], over[1], over[2] });
    }
};

/// Highest head announced by a connected eth/69 peer (Status / BlockRangeUpdate).
fn bestAnnounced(m: *peers.Manager) u64 {
    var best: u64 = 0;
    for (0..m.slots.len) |i| {
        const sl = m.slotCopy(i);
        if (!sl.used or sl.latest == std.math.maxInt(u64)) continue;
        best = @max(best, sl.latest);
    }
    return best;
}

/// Hand-off on a snap-synced store: its own peer manager + discovery (eth only), then
/// `sync.handoff.run`. Returns the dials it used.
fn runHandoff(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, n: *Node, o: *const Opts, out: *Io.Writer) ![2]u32 {
    const h = (try n.db.getHead()).?;
    try out.print("handoff   pivot {d} 0x{x}: fetching its header + 256 ancestors (reverse from the hash), body, receipts; ≤ {d} dials\n", .{ h.number, &h.hash, o.handoff_dials });
    try out.flush();
    const sk = try p2p.secp.generateSecretKey(io);
    const net = chain.net();
    const m = try peers.Manager.init(gpa, io, .{
        .net = net,
        .sk = sk,
        .client_id = client_id,
        .max_dialing = o.max_dialing,
        .max_peers = o.max_peers,
        .max_distinct_dials = @min(o.handoff_dials, o.max_dials),
        .max_dial_attempts = @max(@min(o.handoff_dials, o.max_dials), o.attempts() / 4),
        .too_many_backoff_ms = o.redial_ms,
        .redial_min_ms = @min(o.redial_ms, 120_000),
        .max_backoff_ms = o.max_backoff_ms,
        .need_from = h.number -| 256,
        .need_to = h.number,
        .verbose = o.verbose,
    });
    defer m.deinit();
    if (o.enrs) |path| try addEnrs(io, arena, m, path, out);
    var d: Discovery = .{ .gpa = gpa, .io = io, .sk = sk, .mgr = m, .max_nodes = o.max_nodes };
    const dt = try std.Thread.spawn(.{}, Discovery.run, .{&d});
    var hs: sync.handoff.Stats = .{};
    const r = sync.handoff.run(gpa, io, m, &n.db, n.spec.chain_id, .{ .verbose = true }, &hs);
    d.stop.store(true, .release);
    dt.join();
    m.stop();
    try out.print("handoff   {s} in {d} ms: requests headers {d}, bodies {d}, receipts {d}; empty {d}, timeouts {d}, gone {d}, bad {d}{s}{s}; dials {d}\n", .{
        if (r) |_| "committed" else |_| "FAILED", hs.ms,                                 hs.header_reqs,                                hs.body_reqs, hs.receipt_reqs, hs.empty, hs.timeouts, hs.gone, hs.bad,
        if (hs.last_bad != null) " last " else "", if (hs.last_bad) |e| @errorName(e) else "", m.stats.attempts,
    });
    try out.flush();
    try r;
    return .{ m.stats.distinct, m.stats.attempts };
}

fn runPipelined(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, o: *const Opts, out: *Io.Writer) !void {
    var n: Node = undefined;
    try openNode(gpa, io, arena, &n, o, out);
    defer closeNode(&n);
    var dials_used: u32 = 0;
    var attempts_used: u32 = 0;
    if (n.snapped) {
        if (o.source != null) return error.SnappedStoreNeedsTheNetwork;
        const used = try runHandoff(gpa, io, arena, &n, o, out);
        dials_used = used[0];
        attempts_used = used[1];
        n.tree = try Tree.open(gpa, &n.spec, &n.st, .{});
        n.snapped = false;
        const r = try chaindb.Reader.begin(&n.db);
        const hr = try r.historyRange();
        const anchor = try r.anchor();
        r.end();
        try out.print("db        chain base = block {d}; headers from {d}; history (bodies/receipts) {d}..{d}\n", .{ hr.earliest, anchor orelse hr.earliest, hr.earliest, hr.latest });
        try out.flush();
    }
    var lag: LagLog = .{ .gpa = gpa, .io = io };
    defer lag.rows.deinit(gpa);
    const pl = try pipeline.Pipeline.init(gpa, io, &n.spec, &n.tree, .{ .on_commit = LagLog.hook, .on_commit_ctx = &lag });
    lag.pl = pl;
    defer pl.deinit();
    try pl.start();
    const start = pl.head().number;
    if (!o.follow and start >= o.last) {
        try out.print("          head {d} ≥ target {d}: nothing to do\n", .{ start, o.last });
        pl.stop();
        try finishNode(io, &n, pl, o, out);
        return;
    }
    const t0 = nowMs(io);
    const deadline = t0 + o.max_secs * 1000;
    var next_report = t0 + 10_000;

    if (o.source) |src| {
        // Offline: blocks from a FileStore (e.g. `--export`), same pipeline.
        var fs = try sync.store.FileStore.open(gpa, io, src);
        defer fs.close();
        const s = pl.store();
        const top = @min(o.last, (fs.store().head() orelse return error.EmptyStore).number);
        try out.print("source    {s}: blocks to {d}; feeding {d}..{d}\n", .{ src, fs.store().head().?.number, start + 1, top });
        try out.flush();
        var next = start + 1;
        while (next <= top and nowMs(io) < deadline) {
            if (pl.failure() != null) break;
            if (s.room() == 0) {
                pl.waitDrained(50);
            } else {
                const b = (try fs.store().get(gpa, next)).?;
                defer gpa.free(b);
                const h = try sync.store.blockHash(b);
                s.put(next, h, b) catch break;
                next += 1;
            }
            if (nowMs(io) >= next_report) {
                try plProgress(out, io, t0, pl, start, null, null);
                next_report += 10_000;
            }
        }
        _ = pl.finish();
        try plProgress(out, io, t0, pl, start, null, null);
        try plSummary(out, pl, start, @as(f64, @floatFromInt(nowMs(io) - t0)) / 1000.0);
        try finishNode(io, &n, pl, o, out);
        return;
    }

    const now_s: u64 = @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
    const fid = forkid.forkId(chain.schedule, std.math.maxInt(u64), now_s);
    try out.print("{s: <9} network {d}, genesis 0x{x}, fork id now 0x{x}/{d}; serving {s}\n", .{ chain.name, chain.network_id, &chain.genesis_hash, &fid.hash, fid.next, if (o.serve) "on (Status = our head, headers/bodies/receipts from the chain DB, BlockRangeUpdate)" else "OFF (genesis-only Status, empty answers)" });
    if (o.follow) {
        try out.print("limits    {d} s, {d} distinct dials ({d} used by the hand-off), {d} connects, {d} sessions, {d} concurrent dials, {d} discovery nodes; outbound only; FOLLOW the head from {d} (polled every 1 s + announced heads)\n", .{ o.max_secs, o.max_dials, dials_used, o.attempts(), o.max_peers, o.max_dialing, o.max_nodes, start });
    } else try out.print("limits    {d} s, {d} dials, {d} sessions, {d} concurrent dials, {d} discovery nodes; outbound only; target {d}\n", .{ o.max_secs, o.max_dials, o.max_peers, o.max_dialing, o.max_nodes, o.last });
    try out.flush();
    const t0_real = realMs(io);
    const sk = try p2p.secp.generateSecretKey(io);
    const net = chain.net();
    const m = try peers.Manager.init(gpa, io, .{
        .net = net,
        .sk = sk,
        .client_id = client_id,
        .max_dialing = o.max_dialing,
        .max_peers = o.max_peers,
        .max_distinct_dials = o.max_dials -| dials_used,
        .max_dial_attempts = o.attempts() -| attempts_used,
        .too_many_backoff_ms = o.redial_ms,
        .redial_min_ms = @min(o.redial_ms, 120_000),
        .max_backoff_ms = o.max_backoff_ms,
        .need_from = @max(start + 1, 1),
        .need_to = if (o.follow) start + 1 else o.last,
        .verbose = o.verbose,
        .provider = if (o.serve) pl.provider() else null,
    });
    defer m.deinit();
    var dl = sync.download.Downloader.init(gpa, io, m, pl.store(), .{ .genesis_hash = chain.genesis_hash, .last = if (o.follow) start else o.last, .confirm = o.confirm, .lookahead = 4096, .follow = o.follow });
    defer dl.deinit();
    if (o.enrs) |path| try addEnrs(io, arena, m, path, out);
    var d: Discovery = .{ .gpa = gpa, .io = io, .sk = sk, .mgr = m, .max_nodes = o.max_nodes };
    const dt = try std.Thread.spawn(.{}, Discovery.run, .{&d});
    var dl_err: ?anyerror = null;
    var progress_head: u64 = start;
    var progress_ms = nowMs(io);
    installSignals();
    while ((o.follow or !dl.done()) and nowMs(io) < deadline and stop_signal.load(.acquire) == 0) {
        if (pl.failure() != null) break;
        if (o.follow) {
            const b = bestAnnounced(m);
            if (b > dl.cfg.last) dl.cfg.last = b;
        }
        _ = dl.step(100) catch |e| {
            dl_err = e;
            break;
        };
        if (dl.reorg) |r| {
            const was = pl.head();
            try out.print("reorg     peers' chain leaves ours at block {d} 0x{x}: undoing {d} executed block(s) (head was {d} 0x{x})\n", .{ r.number, &r.hash, was.number -| r.number, was.number, &was.hash });
            try out.flush();
            pl.rewind(r.hash) catch |e| {
                try out.print("          rewind failed: {s}\n", .{@errorName(e)});
                dl_err = e;
                break;
            };
            dl.rewind(r);
        }
        if (nowMs(io) >= next_report) {
            try plProgress(out, io, t0, pl, start, m, &dl);
            if (o.follow) {
                const hd = pl.head();
                try out.print("            follow: target {d}, probes {d} (+{d} headers), tip forks {d}, reorgs {d}; head {d} lag {d:.1} s\n", .{ dl.cfg.last, dl.stats.probes, dl.stats.probe_headers, dl.stats.tip_forks, dl.stats.reorgs, hd.number, @as(f64, @floatFromInt(realMs(io) - @as(i64, @intCast(hd.time)) * 1000)) / 1000.0 });
                try out.flush();
            }
            next_report += 10_000;
        }
        // Following: no progress for 5 min while peers keep offering a chain that does not
        // link (a reorg below our head: not handled without a consensus client) → stop.
        if (pl.head().number != progress_head) {
            progress_head = pl.head().number;
            progress_ms = nowMs(io);
        } else if (o.follow and dl.stats.tip_forks > 0 and nowMs(io) - progress_ms > 300_000) {
            try out.print("          no progress for 300 s with {d} tip forks: the network reorganized below our head? stopping\n", .{dl.stats.tip_forks});
            break;
        }
        const c = m.counts();
        if (c.established == 0 and c.dialing == 0 and m.stats.attempts >= o.attempts() -| attempts_used) {
            try out.print("          dial budget spent and no sessions left: stopping\n", .{});
            break;
        }
    }
    // Downloaded to the target: keep serving while the executor catches up.
    while (!o.follow and dl.done() and pl.failure() == null and pl.head().number < o.last and nowMs(io) < deadline) {
        pl.waitDrained(1000);
        m.tick();
        if (nowMs(io) >= next_report) {
            try plProgress(out, io, t0, pl, start, m, &dl);
            next_report += 10_000;
        }
    }
    const t_end = nowMs(io);
    d.stop.store(true, .release);
    dt.join();
    m.stop();
    pl.stop(); // drop what is still queued (it is re-downloaded on the next run)
    try plProgress(out, io, t0, pl, start, m, &dl);
    const wall = @as(f64, @floatFromInt(t_end - t0)) / 1000.0;
    try out.print("\nsummary   {d:.1} s live\n", .{wall});
    if (dl_err) |e| try out.print("          downloader error: {s}\n", .{@errorName(e)});
    try plSummary(out, pl, start, wall);
    if (o.follow) {
        try out.print("follow    probes {d} (+{d} headers), tip forks {d}, reorgs {d} (deepest {d} blocks, pipeline rewinds {d}), forks beyond {d} blocks {d}, final target {d}\n", .{ dl.stats.probes, dl.stats.probe_headers, dl.stats.tip_forks, dl.stats.reorgs, dl.stats.reorg_depth_max, pl.stats.rewinds, dl.cfg.reorg_depth, dl.stats.deep_forks, dl.cfg.last });
        try lag.summary(out, t0_real, o.lag_csv);
    }
    try netSummary(out, m, &dl, &d);
    try finishNode(io, &n, pl, o, out);
}

fn finishNode(io: Io, n: *Node, pl: *pipeline.Pipeline, o: *const Opts, out: *Io.Writer) !void {
    _ = io;
    const gpa = std.heap.smp_allocator;
    const h = pl.head();
    const hh = n.tree.header(n.tree.head).?;
    try out.print("db        head {d} 0x{x}, state root 0x{x} (header); tree at = head: {}\n", .{ h.number, &h.hash, &hh.state_root, std.mem.eql(u8, &n.tree.at, &n.tree.head) });
    if (o.check_root) {
        const r = try n.db.referenceRoot(gpa);
        try out.print("          from-scratch root of the flat state 0x{x}: {s}\n", .{ &r, if (std.mem.eql(u8, &r, &hh.state_root)) "= head state root" else "MISMATCH" });
    }
    if (o.verify_db) {
        var a = std.heap.ArenaAllocator.init(gpa);
        defer a.deinit();
        const v = try chaindb.verify(&n.db, a.allocator(), .{});
        try out.print("          chaindb.verify: {d} canonical blocks, {d} txs indexed, {d} stored, state head {d}\n", .{ v.canonical, v.txs, v.stored, v.state_head.number });
    }
    try out.flush();
}

/// Canonical blocks 0..last of the chain DB → a FileStore (an offline block source).
fn exportStore(gpa: std.mem.Allocator, io: Io, db_dir: []const u8, dir: []const u8, last: u64, out: *Io.Writer) !void {
    const db_path = try std.fmt.allocPrintSentinel(gpa, "{s}", .{db_dir}, 0);
    defer gpa.free(db_path);
    var db = try statedb.Db.open(gpa, db_path, .{ .lmdb = .{ .map_size = 1 << 36 } });
    defer db.close();
    var fs = try sync.store.FileStore.open(gpa, io, dir);
    defer fs.close();
    const s = fs.store();
    const r = try chaindb.Reader.begin(&db);
    defer r.end();
    var i: u64 = if (s.head()) |h| h.number + 1 else 0;
    var n: u64 = 0;
    while (i <= last) : (i += 1) {
        const hash = try r.canonicalHash(i) orelse break;
        const b = (try pipeline.blockRlp(gpa, r, &hash)).?;
        defer gpa.free(b);
        try s.put(i, hash, b);
        n += 1;
    }
    try s.flush();
    try out.print("export    {d} blocks → {s} (head {d})\n", .{ n, dir, if (s.head()) |h| h.number else 0 });
}

fn addEnrs(io: Io, arena: std.mem.Allocator, m: *peers.Manager, path: []const u8, out: *Io.Writer) !void {
    const text = try Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16 << 20));
    var lines = std.mem.tokenizeAny(u8, text, "\r\n");
    var n_ok: usize = 0;
    var n_bad: usize = 0;
    var n_other: usize = 0;
    while (lines.next()) |line| {
        const l = std.mem.trim(u8, line, " \t");
        if (!std.mem.startsWith(u8, l, "enr:")) continue;
        var buf: [p2p.enr.max_size]u8 = undefined;
        const rec = p2p.enr.decodeText(&buf, l) catch {
            n_bad += 1;
            continue;
        };
        const r = rec.record;
        const e = r.eth orelse {
            n_other += 1;
            continue;
        };
        if (!chain.matches(e.hash) or r.ip4 == null or r.tcp == null) {
            n_other += 1;
            continue;
        }
        if (m.addCandidate(.{ .ip = .v4(r.ip4.?), .udp = r.udp orelse 0, .tcp = r.tcp.?, .id = r.pubkey }, r.seq)) n_ok += 1;
    }
    try out.print("enrs      {s}: {d} candidates of this chain added, {d} other chains / no tcp, {d} bad records\n", .{ path, n_ok, n_other, n_bad });
    try out.flush();
}

fn netSummary(out: *Io.Writer, m: *peers.Manager, dl: *const sync.download.Downloader, d: *Discovery) !void {
    const ds = d.stats();
    const st = m.stats;
    try out.print("discovery bootnodes bonded {d}/{d}, nodes {d}, bonded {d}, ENRs {d}, chain ENRs {d}, fed to manager {d}, lookups {d}{s}{s}\n", .{
        ds.boot_bonded, chain.bootnodes.len, ds.nodes, ds.bonded, ds.enrs, ds.hoodi, ds.fed, ds.lookups, if (ds.err != null) ", error " else "", if (ds.err) |e| @errorName(e) else "",
    });
    try out.print("dials     {d} attempts to {d} distinct nodes (candidates {d}, refused as non-public/self {d}); sessions established {d}\n", .{ st.attempts, st.distinct, st.candidates_added, st.candidates_rejected, st.established_total });
    try out.print("          outcomes:", .{});
    inline for (@typeInfo(peers.DialOutcome).@"enum".field_names, 0..) |nm, k| {
        if (st.outcomes[k] > 0) try out.print(" {s}={d}", .{ nm, st.outcomes[k] });
    }
    try out.print("\n", .{});
    try printReasons(out, "disconnect received while dialling", &st.dc_dial);
    try printReasons(out, "disconnect received in session", &st.dc_session);
    try printReasons(out, "disconnect sent by us", &st.dc_sent);
    try out.print("          sessions dropped without Disconnect {d}; bans {d}; evictions {d}\n", .{ st.dropped, st.bans, st.evictions });
    try out.print("retention sessions by length: < 1 min {d}, 1–5 min {d}, ≥ 5 min {d}; longest {d} s\n", .{ st.sessions_by_len[0], st.sessions_by_len[1], st.sessions_by_len[2], @divFloor(st.longest_session_ms, 1000) });
    try out.print("serving   requests answered: headers {d}, bodies {d}, receipts {d} ({d} with no items), {d} items, {d} B; store errors {d}; BlockRangeUpdates sent {d}; other requests answered empty {d}\n", .{ st.served[0], st.served[1], st.served[2], st.served_empty, st.served_items, st.served_bytes, st.serve_errors, st.range_updates_sent, st.requests_answered });
    try out.print("clients   (name: sessions / requests served / bad / timeouts)\n", .{});
    for (m.clients.keys(), m.clients.values()) |k, v| try out.print("            {s:<24} {d} / {d} / {d} / {d}\n", .{ k, v.dials_ok, v.served, v.bad, v.timeouts });
    const s = dl.stats;
    try out.print("download  header reqs {d} ({d} headers), body reqs {d} ({d} bodies, {d} empty skipped), timeouts {d}, gone {d}, empty {d}, short {d}, requeued {d}\n", .{ s.header_reqs, s.headers_ok, s.body_reqs, s.bodies_ok, s.bodies_skipped_empty, s.timeouts, s.gone, s.empty, s.short, s.requeued });
    try out.print("          bad headers {d}, bad bodies {d}{s}{s}, link failures {d}, rollbacks {d}, tip confirms {d}; txs {d}, withdrawals {d}; eth payload {d} B\n", .{ s.bad_headers, s.bad_bodies, if (s.last_bad != null) " (last " else "", if (s.last_bad) |e| @errorName(e) else "", s.link_fail, s.rollbacks, s.confirms, s.txs, s.withdrawals, s.payload_bytes });
    try out.print("traffic   udp {d} B in / {d} B out, tcp {d} B in / {d} B out; pings {d} sent / {d} pongs; gossip skipped {d}\n", .{ ds.udp_in, ds.udp_out, st.bytes_in, st.bytes_out, st.pings_sent, st.pongs, st.gossip_skipped });
    try out.flush();
}
