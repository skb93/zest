//! The `zest` node: one process with the persistent chain (`--datadir`: LMDB state + chain DB),
//! the Engine API (HTTP + JWT), the user JSON-RPC, devp2p (discovery, peer manager, serving),
//! the sync pipeline + driver (`sync.zig`) and a Prometheus endpoint, all sharing ONE tree /
//! state under `engine.Node`'s mutex (`enter` / `leave`; the pipeline's executor takes it per
//! block). Every listener binds loopback unless explicitly allowed; the p2p side only dials out
//! (no TCP listener; discovery replies from an ephemeral UDP port).
//!
//! Lifecycle (`run`):
//!   open the datadir (fresh: base state + header committed as the chain base) → `Node.openDisk`
//!   (`Tree.open`: same head / safe / finalized as before) → pipeline (executor thread) → Engine
//!   API + user RPC servers → peer manager + discovery → sync driver → metrics → wait for
//!   SIGINT / SIGTERM. Shutdown, in this order: stop the RPC servers (no new calls; a call in
//!   flight — e.g. a newPayload executing — completes, its connection threads are joined), the
//!   sync driver, discovery and the peer manager (Disconnect sent), the pipeline (the block being
//!   executed is finished and committed, queued ones dropped: re-downloaded next time), metrics;
//!   then the tree and the store are closed (`Db.close`: with `--db.sync overlap` it waits for
//!   the background fsync and removes the unsynced marker, so the next start needs no repair).
//!   A second signal during shutdown exits at once (the store then recovers like after a crash).

const std = @import("std");
const zest = @import("../root.zig");
const blk = zest.chain.block;
const spec_mod = zest.chain.spec;
const genesis_mod = zest.chain.genesis;
const statedb = zest.db.statedb;
const chaindb = zest.db.chaindb;
const lmdb = zest.db.lmdb;
const State = zest.evm.State;
const engine = zest.rpc.engine;
const server = zest.rpc.server;
const p2p = zest.p2p;
const peers = p2p.peers;
const serve = p2p.serve;
const pipeline = zest.sync.pipeline;
const logm = @import("log.zig");
const metrics = @import("metrics.zig");
const discovery = @import("discovery.zig");
const sync = @import("sync.zig");
const log = logm.scoped("node");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const allocm = @import("alloc.zig");
const Hash = [32]u8;
const zero32: Hash = @splat(0);

pub const hoodi_genesis_json = @embedFile("hoodi-genesis.json");

/// How a fresh datadir gets its base (genesis) state.
pub const Base = struct {
    ctx: ?*anyopaque = null,
    /// Load the base state into `st` (accounts only; the caller computes the root) and return
    /// the base header for that root.
    load: *const fn (ctx: ?*anyopaque, gpa: Allocator, ar: Allocator, st: *State) anyerror!blk.Header,
};

pub const Chain = struct {
    name: []const u8,
    spec: spec_mod.ChainSpec,
    /// Expected block 0 / base hash (null: whatever `base` builds).
    genesis_hash: ?Hash = null,
    base: ?Base,
    /// devp2p parameters (null: this chain has no p2p network zest knows).
    net: ?p2p.session.Network = null,
    bootnodes: []const discovery.Bootnode = &.{},
};

pub const DbSync = enum { overlap, full, none };

pub const Config = struct {
    datadir: []const u8,
    chain: Chain,
    authrpc: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(8551) },
    /// JWT secret file (hex); null: `<datadir>/jwt.hex`, created if missing.
    jwt_path: ?[]const u8 = null,
    http: ?Io.net.IpAddress = null,
    /// Namespaces of the user RPC port (`--http.api`).
    http_api: zest.rpc.eth.Apis = .{},
    /// WebSocket JSON-RPC listener (`--ws`): subscriptions + the user RPC.
    ws: ?Io.net.IpAddress = null,
    /// Namespaces of the WebSocket port (`--ws.api`).
    ws_api: zest.rpc.eth.Apis = .{},
    metrics: ?Io.net.IpAddress = null,
    allow_non_loopback: bool = false,
    p2p: bool = true,
    /// eth/68 tx gossip into / out of the node's pool (`--txgossip`).
    tx_gossip: bool = true,
    /// Inbound devp2p from private / loopback sources (`--p2p.allow-private-inbound`; Hive).
    p2p_allow_private_inbound: bool = false,
    /// Inbound connections per source IP (`--p2p.max-per-ip`).
    p2p_max_per_ip: u32 = 2,
    /// Pooled txs per sender (`--txpool.accountslots`; `chain/pool.zig` `max_per_sender`).
    txpool_per_sender: usize = 64,
    /// Blob sidecar bytes the pool may hold (`--txpool.blobcap`, MiB on the command line).
    txpool_blob_bytes: usize = 2 << 30,
    max_peers: u32 = 10,
    max_dialing: u32 = 8,
    max_dials: u32 = 600,
    enrs_path: ?[]const u8 = null,
    extra_bootnodes: []const p2p.discv4.Node = &.{},
    serve: bool = true,
    sync_mode: sync.Mode = .cl,
    /// latest mode: stop following at this block.
    max_block: ?u64 = null,
    db_sync: DbSync = .overlap,
    /// State-root threads (`statedb.Options.threads`, `--db.threads`; 0: one per CPU we may
    /// run on). The walks are page-fault-bound on a large store, so more threads than cores
    /// help: 8 by default.
    db_threads: usize = 8,
    /// Prefetch workers per executed payload (`chain/prefetch.zig`, `--prefetch`; 0: off).
    prefetch_threads: usize = 8,
    /// History expiry policy (`--history`).
    history: chaindb.Options = .{},
    map_size: usize = 1 << 36,
    build: zest.chain.builder.Options = .{},
    client_commit: [4]u8 = .{ 0, 0, 0, 0 },
    /// Status line every this many seconds (0: off).
    status_secs: u64 = 30,
    /// Testing: exit after this many seconds as if SIGTERM arrived.
    exit_after_s: ?u64 = null,
    /// Inbound devp2p TCP listener (`--p2p.listen`; off by default). Loopback unless
    /// `allow_non_loopback`.
    p2p_listen: ?Io.net.IpAddress = null,
    /// devp2p network id for a chain without a built-in network (`--networkid`; a
    /// genesis-file chain then gets a network: fork id from its spec + genesis hash).
    network_id: ?u64 = null,
    /// Discovery (discv4) on/off (`--discovery`).
    discovery: bool = true,
    /// Write `enode://…@ip:port` of the listener here (e.g. for hive's enode.sh).
    enode_file: ?[]const u8 = null,
};

// --- signals -------------------------------------------------------------------------------

var stop_signal: std.atomic.Value(u32) = .init(0);

fn onSignal(sig: std.posix.SIG) callconv(.c) void {
    const n = stop_signal.fetchAdd(1, .acq_rel);
    if (n >= 1) std.os.linux.exit_group(130); // second signal: give up on the clean shutdown
    _ = sig;
}

pub fn installSignals() void {
    const act: std.posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.INT, &act, null);
    std.posix.sigaction(.TERM, &act, null);
    const ign: std.posix.Sigaction = .{ .handler = .{ .handler = std.posix.SIG.IGN }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.PIPE, &ign, null);
}

pub fn stopRequested() bool {
    return stop_signal.load(.acquire) > 0;
}

pub fn requestStop() void {
    _ = stop_signal.fetchAdd(1, .acq_rel);
}

/// Pin the whole process (every thread created afterwards) to the CPUs in `list` ("18,22",
/// "0-3,8").
pub fn setCores(list: []const u8) !void {
    var set: std.os.linux.cpu_set_t = @splat(0);
    var it = std.mem.tokenizeScalar(u8, list, ',');
    var any = false;
    while (it.next()) |part| {
        const dash = std.mem.indexOfScalar(u8, part, '-');
        const lo = try std.fmt.parseInt(usize, if (dash) |d| part[0..d] else part, 10);
        const hi = if (dash) |d| try std.fmt.parseInt(usize, part[d + 1 ..], 10) else lo;
        if (hi < lo or hi >= set.len * @bitSizeOf(usize)) return error.BadCpuList;
        for (lo..hi + 1) |c| set[c / @bitSizeOf(usize)] |= @as(usize, 1) << @intCast(c % @bitSizeOf(usize));
        any = true;
    }
    if (!any) return error.BadCpuList;
    try std.os.linux.sched_setaffinity(0, &set);
}

// --- serving provider: the node's head, read-only chain DB snapshots ----------------------

const Published = struct {
    mu: Io.Mutex = .init,
    io: Io,
    gpa: Allocator,
    db: *statedb.Db,
    head: ?serve.Head = null,
    finalized: u64 = 0,
    safe: u64 = 0,
    tree_blocks: usize = 0,
    pending: usize = 0,
    pool: usize = 0,
    pruned: usize = 0,
    // Node counters for /metrics, copied under the node lock (the metrics thread must not read
    // `engine.Node` fields directly: a data race, review 2026-11-12 #5).
    node_stats: @FieldType(engine.Node, "stats") = .{},
    prof_sums: @FieldType(engine.Node, "prof_sums") = .{ .{}, .{} },
    prof_calls: @FieldType(engine.Node, "prof_calls") = .{ 0, 0 },
    codes_wanted: usize = 0,
    // Memory accounting (the soak's growth hunt, 2026-11-17).
    state_arena_bytes: usize = 0,
    code_cache: usize = 0,
    accounts_cached: usize = 0,
    slots_cached: usize = 0,
    blob_bytes: usize = 0,

    fn provider(self: *Published) serve.Provider {
        return .{ .ptr = self, .vt = &.{ .head = pHead, .begin = pBegin } };
    }
    fn pHead(p: *anyopaque) ?serve.Head {
        const self: *Published = @ptrCast(@alignCast(p));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.head;
    }
    fn pBegin(p: *anyopaque) anyerror!serve.View {
        const self: *Published = @ptrCast(@alignCast(p));
        return pipeline.ChainView.begin(self.gpa, self.db);
    }
    fn get(self: *Published) Published {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.*;
    }

    /// `engine.Node.on_leave`: lock held, the tree is consistent.
    fn onLeave(ctx: *anyopaque, n: *engine.Node) void {
        const self: *Published = @ptrCast(@alignCast(ctx));
        if (n.tree.pruned != self.pruned) n.freePrunedArenas();
        const h = n.tree.header(n.tree.head).?;
        const earliest = self.headEarliest(n);
        // The CL's values, else the tree's (the sync pipeline finalizes head − 64 as it goes).
        const fin_h = if (std.mem.eql(u8, &n.finalized, &zero32)) n.tree.finalized else n.finalized;
        const safe_h = if (std.mem.eql(u8, &n.safe, &zero32)) n.tree.safe else n.safe;
        const fin = if (n.headerOf(fin_h)) |x| x.number else 0;
        const safe = if (n.headerOf(safe_h)) |x| x.number else 0;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.head = .{ .earliest = earliest, .number = h.number, .hash = h.hash, .time = h.timestamp };
        self.finalized = fin;
        self.safe = safe;
        self.tree_blocks = n.tree.nodes.count();
        self.pending = n.pending.items.len;
        self.pool = n.pool.count;
        self.pruned = n.tree.pruned;
        self.node_stats = n.stats;
        self.prof_sums = n.prof_sums;
        self.prof_calls = n.prof_calls;
        self.codes_wanted = n.missing_codes.count();
        self.state_arena_bytes = n.st.arena.queryCapacity();
        self.code_cache = n.st.code_cache.count();
        self.accounts_cached = n.st.accounts.count();
        self.slots_cached = n.st.cached_slots;
        self.blob_bytes = n.pool.blobs.bytes + n.pool.blobs.limbo_bytes;
    }

    /// eth/69 `earliestBlock`: the history tail (history expiry), else the base.
    fn headEarliest(self: *Published, n: *engine.Node) u64 {
        _ = self;
        if (n.st.backend) |db| {
            const r = chaindb.Reader.of(db) catch return 0;
            if (r.historyRange() catch null) |hr| return hr.earliest;
        }
        return if (n.headerOf(n.earliestHash())) |x| x.number else 0;
    }
};

fn nodeEnter(ctx: *anyopaque) void {
    const n: *engine.Node = @ptrCast(@alignCast(ctx));
    n.enter();
}
fn nodeLeave(ctx: *anyopaque) void {
    const n: *engine.Node = @ptrCast(@alignCast(ctx));
    n.leave();
}

pub fn pipelineLock(n: *engine.Node) pipeline.Lock {
    return .{ .ctx = n, .enter = nodeEnter, .leave = nodeLeave };
}

/// The pipeline's missing-bytecode hook: the hash goes to the node's wanted list (the sync
/// driver fetches it); the executor polls until the store has it.
pub fn pipelineCodeHook(n: *engine.Node) pipeline.CodeHook {
    return .{ .ctx = n, .want = codeWant, .have = codeHave };
}

fn codeWant(ctx: *anyopaque, h: [32]u8) void {
    const n: *engine.Node = @ptrCast(@alignCast(ctx));
    n.enter();
    defer n.leave();
    n.wantCode(h) catch |e| log.err("queueing a missing bytecode", .{ .err = e });
}

fn codeHave(ctx: *anyopaque, h: [32]u8) bool {
    const n: *engine.Node = @ptrCast(@alignCast(ctx));
    n.enter();
    defer n.leave();
    return n.haveCode(h);
}

// --- the node ----------------------------------------------------------------------------

pub const Opened = struct {
    /// Outlives every user of its allocators: `closeOpened` runs last in `run`.
    mem: allocm.Subsystems,
    db: statedb.Db,
    st: State,
    node: *engine.Node,
    fresh: bool,
    clean: bool,
    /// The base state's memory (fresh datadir): the State keeps slices into it (code).
    base_arena: std.heap.ArenaAllocator,
};

/// Open (or create) the datadir's store and the persistent Engine API node. `o` must stay
/// where it is (the state points at the db, the node at the state).
pub fn open(gpa: Allocator, io: Io, cfg: *const Config, o: *Opened) !void {
    o.mem = .init(gpa);
    const L = logm.scoped("db");
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, cfg.datadir);
    const path = try std.fmt.allocPrintSentinel(gpa, "{s}", .{cfg.datadir}, 0);
    defer gpa.free(path);
    // A store left without a clean close: the unsynced marker (overlap mode) is still there.
    const unclean = lmdb.fileExists(path, statedb.unsynced_marker);
    const t0 = Io.Clock.awake.now(io);
    o.db = try statedb.Db.open(o.mem.db.allocator(), path, .{
        .overlap_sync = cfg.db_sync == .overlap,
        .threads = cfg.db_threads,
        .lmdb =.{ .no_sync = cfg.db_sync == .none, .map_size = cfg.map_size },
    });
    errdefer o.db.close();
    o.clean = !unclean;
    o.base_arena = .init(o.mem.other.allocator());
    errdefer o.base_arena.deinit();
    o.st = State.init(o.mem.state.allocator());
    errdefer o.st.deinit();
    o.st.attach(&o.db);
    try o.st.enableTracking();
    o.fresh = (try o.db.getHead()) == null;
    if (o.fresh) {
        const base = cfg.chain.base orelse {
            L.err("empty datadir and no way to create the chain base (mainnet: snap-sync a store with zest-snap-sync --chain mainnet; the node does not run snap itself yet)", .{ .chain = cfg.chain.name });
            return error.NoBaseState;
        };
        const h0 = try base.load(base.ctx, gpa, o.base_arena.allocator(), &o.st);
        var g = h0;
        _ = &g;
        if (cfg.chain.genesis_hash) |want| if (!std.mem.eql(u8, &want, &g.hash)) {
            L.err("base header hash differs from the chain's genesis", .{ .got = g.hash, .want = want });
            return error.GenesisMismatch;
        };
        try zest.chain.tree.Tree.commitBase(&o.st, &g);
        L.info("new datadir: base committed", .{ .path = cfg.datadir, .number = g.number, .hash = g.hash, .state_root = g.state_root });
    }
    o.node = try engine.Node.openDisk(o.mem.engine.allocator(), io, cfg.chain.spec, &o.st, cfg.history);
    errdefer o.node.destroy();
    // The (still empty) tx + blob pool on its own counter.
    o.node.pool.deinit();
    o.node.pool = .init(o.mem.pool.allocator(), .{ .max_per_sender = cfg.txpool_per_sender, .blob = .{ .max_bytes = cfg.txpool_blob_bytes } });
    // The datadir must belong to this chain.
    {
        o.node.enter();
        defer o.node.leave();
        const base_hash = o.node.earliestHash();
        const bh = o.node.headerOf(base_hash).?;
        if (cfg.chain.genesis_hash) |want| if (bh.number == 0 and !std.mem.eql(u8, &want, &base_hash)) {
            L.err("datadir holds another chain", .{ .genesis = base_hash, .want = want });
            return error.WrongChain;
        };
        const h = o.node.tree.header(o.node.tree.head).?;
        const ms = @divFloor(t0.durationTo(Io.Clock.awake.now(io)).nanoseconds, std.time.ns_per_ms);
        L.info("opened", .{ .path = cfg.datadir, .head = h.number, .hash = h.hash, .state_root = h.state_root, .finalized = if (o.node.headerOf(o.node.finalized)) |x| x.number else 0, .restored = o.node.tree.restored, .repaired = o.node.tree.repaired, .clean = o.clean, .ms = ms });
    }
}

pub fn closeOpened(o: *Opened) void {
    o.node.destroy();
    o.st.deinit();
    o.db.close();
    o.base_arena.deinit();
}

/// `enode://<pubkey hex>@<listen ip>:<port>` + newline into `path` (hive's enode.sh reads it;
/// a wildcard listen address is written as is — the reader substitutes its own IP).
fn writeEnode(io: Io, path: []const u8, pk: *const p2p.secp.PublicKey, la: Io.net.IpAddress, port: u16) void {
    var ip_buf: [64]u8 = undefined;
    const full = std.fmt.bufPrint(&ip_buf, "{f}", .{la}) catch return;
    const host = if (std.mem.lastIndexOfScalar(u8, full, ':')) |c| full[0..c] else full;
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(&buf, "enode://{x}@{s}:{d}\n", .{ pk, host, port }) catch return;
    Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = line }) catch |e|
        log.warn("cannot write --p2p.enode-file", .{ .path = path, .err = e });
}

/// What `importFiles` did.
pub const ImportStats = struct { imported: u64 = 0, known: u64 = 0, rejected: u64 = 0, files_failed: u64 = 0 };

/// `zest import`: open (or create) the datadir like `run`, then import the RLP blocks of
/// every file in order (a file may hold several concatenated blocks, e.g. hive's `chain.rlp`;
/// each imported block becomes the head). Like geth's `import`, the first block of a file
/// that is rejected ends that file and the next file is tried (later blocks of a failed file
/// would only have an unknown parent). The store is closed cleanly afterwards. Returns the
/// stats; `error` only for store / IO failures.
pub fn importFiles(gpa: Allocator, io: Io, cfg: *const Config, paths: []const []const u8) !ImportStats {
    const L = logm.scoped("import");
    var o: Opened = undefined;
    try open(gpa, io, cfg, &o);
    defer closeOpened(&o);
    const node = o.node;
    var stats: ImportStats = .{};
    for (paths) |p| {
        const data = Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(4 << 30)) catch |e| {
            L.err("cannot read", .{ .path = p, .err = e });
            stats.files_failed += 1;
            continue;
        };
        defer gpa.free(data);
        var off: usize = 0;
        var n_in_file: u64 = 0;
        while (off < data.len) {
            const pre = zest.rlp.decodePrefix(data[off..]) catch {
                L.err("bad RLP item", .{ .path = p, .offset = off });
                stats.files_failed += 1;
                break;
            };
            if (pre.item.kind != .list) {
                L.err("bad RLP block", .{ .path = p, .offset = off });
                stats.files_failed += 1;
                break;
            }
            const raw = pre.item.raw;
            off += raw.len;
            node.enter();
            const r = node.importBlockRlp(raw);
            node.freePrunedArenas();
            node.leave();
            switch (try r) {
                .imported => |num| {
                    stats.imported += 1;
                    n_in_file += 1;
                    L.debug("imported", .{ .number = num });
                },
                .known => stats.known += 1,
                .rejected => |e| {
                    stats.rejected += 1;
                    L.warn("block rejected", .{ .path = p, .index = n_in_file, .err = e });
                    stats.files_failed += 1;
                    break;
                },
            }
        }
    }
    node.enter();
    const h = node.tree.header(node.tree.head).?;
    L.info("import done", .{ .imported = stats.imported, .known = stats.known, .rejected = stats.rejected, .head = h.number, .hash = h.hash, .state_root = h.state_root });
    node.leave();
    return stats;
}

fn readOrCreateJwt(gpa: Allocator, io: Io, cfg: *const Config) !zest.rpc.jwt.Secret {
    const cwd = Io.Dir.cwd();
    const path = if (cfg.jwt_path) |p| try gpa.dupe(u8, p) else try std.fs.path.join(gpa, &.{ cfg.datadir, "jwt.hex" });
    defer gpa.free(path);
    const text = cwd.readFileAlloc(io, path, gpa, .limited(4096)) catch |e| switch (e) {
        error.FileNotFound => blk: {
            if (cfg.jwt_path != null) return e;
            var raw: [32]u8 = undefined;
            try io.randomSecure(&raw); // no weaker fallback for a long-lived secret (review S13)
            var hex: [66]u8 = undefined;
            _ = std.fmt.bufPrint(&hex, "0x{x}", .{&raw}) catch unreachable;
            const f = try cwd.createFile(io, path, .{ .permissions = .fromMode(0o600) });
            defer f.close(io);
            try f.writeStreamingAll(io, &hex);
            log.info("JWT secret created", .{ .path = path });
            break :blk try gpa.dupe(u8, &hex);
        },
        else => return e,
    };
    defer gpa.free(text);
    return zest.rpc.jwt.parseSecret(text) catch error.BadJwtSecret;
}

/// Shared counters the status line and `/metrics` read.
const Live = struct {
    t0_ms: i64,
    rate_bits: std.atomic.Value(u64) = .init(0), // f64 blocks/s over the last status interval
};

const MetricsCtx = struct {
    gpa: Allocator,
    pub_: *Published,
    o: *Opened,
    pl: *pipeline.Pipeline,
    mgr: ?*peers.Manager,
    drv: *sync.Driver,
    disc: ?*discovery.Discovery,
    engine_srv: *server.Server,
    user_srv: ?*server.Server,
    live: *Live,
    io: Io,

    fn write(ctx: *anyopaque, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const m: *MetricsCtx = @ptrCast(@alignCast(ctx));
        const p = m.pub_.get();
        const head = p.head orelse serve.Head{ .earliest = 0, .number = 0, .hash = @splat(0), .time = 0 };
        try metrics.gauge(w, "zest_head_number", "Canonical head block number.", head.number);
        try metrics.gauge(w, "zest_head_timestamp_seconds", "Timestamp of the head block.", head.time);
        try metrics.gauge(w, "zest_safe_number", "Safe block number (0: unset).", p.safe);
        try metrics.gauge(w, "zest_finalized_number", "Finalized block number (0: unset).", p.finalized);
        try metrics.gauge(w, "zest_tree_blocks", "Blocks held in the in-memory block tree.", p.tree_blocks);
        try metrics.gauge(w, "zest_engine_pending_payloads", "Payloads with an unknown parent kept for import.", p.pending);
        try metrics.gauge(w, "zest_txpool_transactions", "Transactions in the pool.", p.pool);
        const ps = m.pl.snapshot();
        try metrics.counter(w, "zest_sync_blocks_total", "Blocks executed and committed by the sync pipeline.", ps.stats.blocks);
        try metrics.counter(w, "zest_sync_txs_total", "Transactions in blocks executed by the sync pipeline.", ps.stats.txs);
        try metrics.counter(w, "zest_sync_gas_total", "Gas of blocks executed by the sync pipeline.", ps.stats.gas);
        try metrics.counter(w, "zest_sync_exec_seconds_total", "Pipeline time in block execution.", @as(f64, @floatFromInt(ps.stats.exec_ns)) / 1e9);
        try metrics.counter(w, "zest_sync_commit_seconds_total", "Pipeline time in commits.", @as(f64, @floatFromInt(ps.stats.commit_ns)) / 1e9);
        try metrics.gauge(w, "zest_sync_queue_blocks", "Blocks queued for the executor.", ps.queued);
        try metrics.gauge(w, "zest_sync_rate_blocks_per_second", "Head advance over the last status interval.", @as(f64, @bitCast(m.live.rate_bits.load(.monotonic))));
        try metrics.gauge(w, "zest_sync_highest_block", "Sync target block number (0: none).", m.o.node.sync_highest.load(.monotonic));
        try w.writeAll("# HELP zest_sync_state Sync driver state (1 = current).\n# TYPE zest_sync_state gauge\n");
        const cur = m.drv.getState();
        inline for (@typeInfo(sync.State).@"enum".field_names, 0..) |nm, i| try w.print("zest_sync_state{{state=\"{s}\"}} {d}\n", .{ nm, @intFromBool(@intFromEnum(cur) == i) });
        try metrics.counter(w, "zest_sync_jobs_total", "CL sync targets started.", @atomicLoad(u64, &m.drv.stats.jobs, .monotonic));
        try metrics.counter(w, "zest_sync_jobs_failed_total", "CL sync targets abandoned.", @atomicLoad(u64, &m.drv.stats.jobs_failed, .monotonic));
        if (m.mgr) |mg| {
            const c = mg.counts();
            try metrics.gauge(w, "zest_p2p_peers", "Established devp2p sessions.", c.established);
            try metrics.gauge(w, "zest_p2p_dialing", "Dials in progress.", c.dialing);
            try metrics.gauge(w, "zest_p2p_candidates", "Known dial candidates.", c.candidates);
            const st = mg.statsCopy();
            try metrics.counter(w, "zest_p2p_dials_total", "TCP dials made.", st.attempts);
            try metrics.counter(w, "zest_p2p_sessions_total", "Sessions established.", st.established_total);
            try metrics.counter(w, "zest_p2p_tcp_in_bytes_total", "devp2p bytes received.", st.bytes_in);
            try metrics.counter(w, "zest_p2p_tcp_out_bytes_total", "devp2p bytes sent.", st.bytes_out);
            try metrics.counter(w, "zest_p2p_served_requests_total", "GetBlockHeaders/Bodies/Receipts answered.", st.served[0] + st.served[1] + st.served[2]);
            try metrics.gauge(w, "zest_p2p_inbound_peers", "Established inbound sessions.", mg.inboundCounts().established);
            try metrics.counter(w, "zest_p2p_inbound_accepted_total", "TCP connections accepted.", st.accepted);
            try metrics.counter(w, "zest_p2p_snap_served_total", "snap/1 requests answered from the state.", st.snap_served);
            if (mg.gossip) |g| {
                const gs = g.statsCopy();
                try metrics.counter(w, "zest_txgossip_announced_hashes_total", "Tx hashes announced to us.", gs.ann_hashes_in);
                try metrics.counter(w, "zest_txgossip_fetched_total", "Txs delivered by PooledTransactions.", gs.delivered);
                try metrics.counter(w, "zest_txgossip_broadcast_in_total", "Txs received in Transactions messages.", gs.txs_in);
                try metrics.counter(w, "zest_txgossip_added_total", "Received txs the pool accepted.", gs.added);
                try metrics.counter(w, "zest_txgossip_rejected_total", "Received txs the pool rejected.", gs.rejected);
                try metrics.counter(w, "zest_txgossip_announced_out_total", "Tx hashes we announced.", gs.ann_hashes_out);
                try metrics.counter(w, "zest_txgossip_served_txs_total", "Txs served by GetPooledTransactions.", gs.serve_txs);
            }
        } else try metrics.gauge(w, "zest_p2p_peers", "Established devp2p sessions.", 0);
        const n = m.o.node; // atomics only (rpc_stats); everything else from the snapshot `p`
        try metrics.counter(w, "zest_engine_new_payload_total", "engine_newPayload calls.", p.node_stats.new_payload);
        try metrics.counter(w, "zest_engine_forkchoice_updated_total", "engine_forkchoiceUpdated calls.", p.node_stats.fcu);
        try metrics.counter(w, "zest_engine_codes_missing_total", "Bytecodes blocks needed that the store lacked.", p.node_stats.codes_missing);
        try metrics.counter(w, "zest_engine_codes_fetched_total", "Missing bytecodes fetched from peers (GetByteCodes) and stored.", p.node_stats.codes_fetched);
        try metrics.gauge(w, "zest_engine_codes_wanted", "Missing bytecodes still wanted.", p.codes_wanted);
        try metrics.counter(w, "zest_engine_forkchoice_old_head_total", "forkchoiceUpdated to a canonical ancestor of the head: VALID, nothing changed.", p.node_stats.old_head);
        try w.writeAll("# HELP zest_engine_phase_seconds_total Time of engine_newPayload / engine_forkchoiceUpdated calls by phase (summed; `engine.Prof`).\n# TYPE zest_engine_phase_seconds_total counter\n");
        for (p.prof_sums, [_][]const u8{ "new_payload", "forkchoice_updated" }) |s, call| {
            inline for (@typeInfo(engine.Prof).@"struct".field_names) |name| {
                if (@TypeOf(@field(s, name)) == u64 and !comptime (std.mem.eql(u8, name, "number") or std.mem.eql(u8, name, "txs") or std.mem.eql(u8, name, "gas") or std.mem.eql(u8, name, "reads") or std.mem.startsWith(u8, name, "flt_") or std.mem.startsWith(u8, name, "pf_")))
                    try w.print("zest_engine_phase_seconds_total{{call=\"{s}\",phase=\"{s}\"}} {d}\n", .{ call, name, @as(f64, @floatFromInt(@field(s, name))) / 1e9 });
            }
        }
        try metrics.counter(w, "zest_engine_phase_calls_total", "engine_newPayload calls timed by phase.", p.prof_calls[0]);
        try metrics.counter(w, "zest_engine_forkchoice_deferred_total", "forkchoiceUpdated calls whose persistence waited for the previous commit's sync in the background.", p.node_stats.fc_deferred);
        try metrics.counter(w, "zest_engine_major_faults_total", "Major page faults during engine_newPayload calls.", p.prof_sums[0].flt_total);
        try metrics.counter(w, "zest_engine_state_reads_total", "Store point reads (cache misses) during engine_newPayload execution.", p.prof_sums[0].reads);
        try w.writeAll("# HELP zest_engine_payload_status_total PayloadStatus answers.\n# TYPE zest_engine_payload_status_total counter\n");
        try w.print("zest_engine_payload_status_total{{status=\"VALID\"}} {d}\nzest_engine_payload_status_total{{status=\"INVALID\"}} {d}\nzest_engine_payload_status_total{{status=\"SYNCING\"}} {d}\nzest_engine_payload_status_total{{status=\"ACCEPTED\"}} {d}\n", .{ p.node_stats.valid, p.node_stats.invalid, p.node_stats.syncing, p.node_stats.accepted });
        try w.writeAll("# HELP zest_rpc_requests_total JSON-RPC calls by method (Engine API + user port).\n# TYPE zest_rpc_requests_total counter\n");
        for (engine.stat_names, &n.rpc_stats) |nm, *s| {
            const c = s.count.load(.monotonic);
            if (c > 0) try w.print("zest_rpc_requests_total{{method=\"{s}\"}} {d}\n", .{ nm, c });
        }
        try w.writeAll("# HELP zest_rpc_errors_total JSON-RPC calls answered with an error, by method.\n# TYPE zest_rpc_errors_total counter\n");
        for (engine.stat_names, &n.rpc_stats) |nm, *s| {
            const c = s.errors.load(.monotonic);
            if (c > 0) try w.print("zest_rpc_errors_total{{method=\"{s}\"}} {d}\n", .{ nm, c });
        }
        try w.writeAll("# HELP zest_rpc_duration_seconds Time in JSON-RPC methods (incl. waiting for the node lock).\n# TYPE zest_rpc_duration_seconds summary\n");
        for (engine.stat_names, &n.rpc_stats) |nm, *s| {
            const c = s.count.load(.monotonic);
            if (c == 0) continue;
            try w.print("zest_rpc_duration_seconds_sum{{method=\"{s}\"}} {d}\nzest_rpc_duration_seconds_count{{method=\"{s}\"}} {d}\n", .{ nm, @as(f64, @floatFromInt(s.ns.load(.monotonic))) / 1e9, nm, c });
        }
        try metrics.counter(w, "zest_rpc_http_requests_total", "HTTP requests on the Engine API port.", m.engine_srv.stats.requests.load(.monotonic));
        try metrics.counter(w, "zest_rpc_unauthorized_total", "Engine API requests refused (JWT).", m.engine_srv.stats.unauthorized.load(.monotonic));
        if (m.user_srv) |us| try metrics.counter(w, "zest_rpc_user_http_requests_total", "HTTP requests on the user RPC port.", us.stats.requests.load(.monotonic));
        const info = m.o.db.env.info();
        try metrics.gauge(w, "zest_db_size_bytes", "LMDB pages in use × page size.", (info.last_pgno + 1) * 4096);
        try metrics.gauge(w, "zest_db_map_size_bytes", "LMDB map size.", info.mapsize);
        try w.writeAll("# HELP zest_log_lines_total Log lines written, by level.\n# TYPE zest_log_lines_total counter\n");
        inline for (@typeInfo(logm.Level).@"enum".field_names, 0..) |nm, i| try w.print("zest_log_lines_total{{level=\"{s}\"}} {d}\n", .{ nm, logm.counts[i].load(.monotonic) });
        try metrics.gauge(w, "zest_uptime_seconds", "Seconds since start.", @divFloor(nowMs(m.io) - m.live.t0_ms, 1000));
        try metrics.gauge(w, "zest_jumpdest_cache_bytes", "Code analyses held by all threads' jumpdest caches.", zest.evm.interpreter.jumpdest_live_bytes.load(.monotonic));
        try metrics.gauge(w, "zest_state_arena_bytes", "Bytecode copies held by the state (arena capacity).", p.state_arena_bytes);
        try metrics.gauge(w, "zest_state_code_cache_entries", "Bytecodes cached by hash.", p.code_cache);
        try metrics.gauge(w, "zest_state_accounts_cached", "Accounts in the state cache.", p.accounts_cached);
        try metrics.gauge(w, "zest_state_slots_cached", "Storage slots in the state cache (upper bound).", p.slots_cached);
        try metrics.gauge(w, "zest_blobpool_bytes", "Sidecar bytes in the blob pool and its limbo.", p.blob_bytes);
        const mem = &m.o.mem;
        inline for (.{
            .{ "zest_alloc_live_bytes", "Live heap bytes, by allocating subsystem (negative: it freed another's memory).", "gauge", "live" },
            .{ "zest_alloc_peak_bytes", "Peak live heap bytes, by subsystem.", "gauge", "peak" },
            .{ "zest_alloc_bytes_total", "Heap bytes allocated since start, by subsystem.", "counter", "bytes_total" },
            .{ "zest_allocs_total", "Allocations since start, by subsystem.", "counter", "allocs" },
            .{ "zest_frees_total", "Frees since start, by subsystem.", "counter", "frees" },
        }) |x| {
            try w.writeAll("# HELP " ++ x[0] ++ " " ++ x[1] ++ "\n# TYPE " ++ x[0] ++ " " ++ x[2] ++ "\n");
            inline for (allocm.Subsystems.names) |nm|
                try w.print(x[0] ++ "{{subsystem=\"{s}\"}} {d}\n", .{ nm, @field(@field(mem, nm).snapshot(), x[3]) });
        }
        const rss = allocm.readProcRss(m.io);
        try metrics.gauge(w, "zest_process_rss_anon_bytes", "RssAnon of /proc/self/status.", rss.anon_bytes);
        try metrics.gauge(w, "zest_process_rss_file_bytes", "RssFile of /proc/self/status.", rss.file_bytes);
        try metrics.gauge(w, "zest_process_swap_bytes", "VmSwap of /proc/self/status.", rss.swap_bytes);
        try metrics.gauge(w, "zest_memory_unaccounted_bytes", "RssAnon + VmSwap minus the tracked live bytes (libc, stacks, jumpdest caches, allocator slack; can be < 0: tracked bytes not yet touched).", @as(i64, @intCast(rss.anon_bytes + rss.swap_bytes)) - mem.totalLive());
    }
};

fn nowMs(io: Io) i64 {
    return @intCast(@divFloor(Io.Clock.awake.now(io).nanoseconds, std.time.ns_per_ms));
}

/// The node's tx pool behind the gossip (`p2p/txgossip.zig` `TxPool`): every received tx is
/// validated by `Pool.add` against the head state under the node lock, exactly like
/// `eth_sendRawTransaction`; pooled ones are announced to `newPendingTransactions`
/// subscribers (`subs.pendingTx`, flushed by `leave`). Lookups take the bare mutex (no state
/// reads, no LMDB transaction).
pub const NodeTxPool = struct {
    node: *engine.Node,
    gossip: ?*p2p.txgossip.Gossip = null,

    pub fn iface(self: *NodeTxPool) p2p.txgossip.TxPool {
        return .{ .ptr = self, .vt = &.{ .has = has, .add = add, .get = get, .pending = pending } };
    }

    fn has(ptr: *anyopaque, h: *const Hash) bool {
        const self: *NodeTxPool = @ptrCast(@alignCast(ptr));
        const n = self.node;
        n.mutex.lockUncancelable(n.io);
        defer n.mutex.unlock(n.io);
        return n.pool.get(h.*) != null;
    }

    fn add(ptr: *anyopaque, raw: []const u8) p2p.txgossip.AddOutcome {
        const self: *NodeTxPool = @ptrCast(@alignCast(ptr));
        const n = self.node;
        n.enter();
        defer n.leave();
        const head = n.tree.header(n.tree.head).?.*;
        const cfg = n.spec.configAt(head.timestamp) orelse return .{ .result = .rejected, .reason = "fork of the head not supported" };
        n.poolState() catch return .{ .result = .rejected, .reason = "state unavailable" };
        const r = p2p.txpool.outcome(n.pool.add(n.st, &cfg, &head, raw));
        if (r.result == .rejected) logm.scoped("txpool").debug("gossiped tx rejected", .{ .reason = r.reason, .fault = r.fault, .breach = r.breach, .size = raw.len });
        if (r.result == .added) {
            n.stats.txs_added += 1;
            n.subs.pendingTx(r.hash);
        }
        return r;
    }

    fn get(ptr: *anyopaque, ar: Allocator, h: *const Hash) ?[]const u8 {
        const self: *NodeTxPool = @ptrCast(@alignCast(ptr));
        const n = self.node;
        n.mutex.lockUncancelable(n.io);
        defer n.mutex.unlock(n.io);
        const e = n.pool.get(h.*) orelse return null;
        return p2p.txpool.wireForm(ar, e);
    }

    fn pending(ptr: *anyopaque, out: []p2p.txgossip.TxInfo) usize {
        const self: *NodeTxPool = @ptrCast(@alignCast(ptr));
        const n = self.node;
        n.mutex.lockUncancelable(n.io);
        defer n.mutex.unlock(n.io);
        return p2p.txpool.pendingInfos(&n.pool, out);
    }

    /// `engine.Node.on_local_tx` (node lock held): a tx from `eth_sendRawTransaction` → peers.
    pub fn onLocalTx(ctx: *anyopaque, n: *engine.Node, h: Hash) void {
        const self: *NodeTxPool = @ptrCast(@alignCast(ctx));
        const g = self.gossip orelse return;
        const e = n.pool.get(h) orelse return;
        g.propagate(p2p.txpool.infoOf(h, e));
    }
};

/// Run the node until SIGINT / SIGTERM. Returns the process exit code.
pub fn run(gpa: Allocator, io: Io, cfg: *const Config) !u8 {
    var o: Opened = undefined;
    open(gpa, io, cfg, &o) catch |e| {
        log.err("cannot open the datadir", .{ .path = cfg.datadir, .err = e });
        return 1;
    };
    defer {
        closeOpened(&o);
        log.info("store closed", .{});
    }
    const rpc_gpa = o.mem.rpc.allocator();
    const p2p_gpa = o.mem.p2p.allocator();
    const other_gpa = o.mem.other.allocator();
    const node = o.node;
    node.build_opts = cfg.build;
    node.prefetch_threads = cfg.prefetch_threads;
    node.user_opts.apis = cfg.http_api;
    node.client.commit = cfg.client_commit;

    var publ: Published = .{ .io = io, .gpa = other_gpa, .db = &o.db };
    node.enter();
    node.on_leave = .{ .ctx = &publ, .f = Published.onLeave };
    node.leave(); // publishes the head

    // Pipeline (executor thread) on the shared tree.
    const pl = try pipeline.Pipeline.init(o.mem.pipeline.allocator(), io, &node.spec, &node.tree, .{ .lock = pipelineLock(node), .code_hook = pipelineCodeHook(node) });
    defer pl.deinit();
    try pl.start();

    // Engine API + user RPC.
    const secret = readOrCreateJwt(gpa, io, cfg) catch |e| {
        log.err("JWT secret", .{ .err = e });
        return 1;
    };
    const engine_srv = server.Server.start(rpc_gpa, io, .{ .address = cfg.authrpc, .allow_non_loopback = cfg.allow_non_loopback, .secret = secret, .limits = zest.rpc.jsonrpc.engine_limits }, node.handler()) catch |e| {
        log.err("cannot listen (engine API)", .{ .addr = cfg.authrpc, .err = e });
        return 1;
    };
    var engine_up = true;
    defer if (engine_up) engine_srv.stop();
    log.info("engine API listening", .{ .addr = cfg.authrpc, .port = engine_srv.port });
    var user_srv: ?*server.Server = null;
    defer if (user_srv) |us| us.stop();
    if (cfg.http) |a| {
        user_srv = server.Server.start(rpc_gpa, io, .{ .address = a, .allow_non_loopback = cfg.allow_non_loopback, .secret = null, .max_body = zest.rpc.eth.user_max_body, .limits = zest.rpc.eth.user_limits }, zest.rpc.eth.handler(node)) catch |e| {
            log.err("cannot listen (user RPC)", .{ .addr = a, .err = e });
            return 1;
        };
        log.info("user RPC listening", .{ .addr = a, .port = user_srv.?.port, .debug = cfg.http_api.debug });
    }
    var ws_sessions: zest.rpc.subs.Sessions = .{ .node = node, .apis = cfg.ws_api, .gpa = rpc_gpa };
    var ws_srv: ?*server.Server = null;
    defer if (ws_srv) |s| s.stop();
    if (cfg.ws) |a| {
        ws_srv = server.Server.start(rpc_gpa, io, .{ .address = a, .allow_non_loopback = cfg.allow_non_loopback, .secret = null, .max_body = zest.rpc.eth.user_max_body, .limits = zest.rpc.eth.user_limits, .ws = .{ .sessions = ws_sessions.iface(), .max_message = zest.rpc.eth.user_max_body }, .max_conns = 256 }, zest.rpc.eth.handler(node)) catch |e| {
            log.err("cannot listen (WebSocket RPC)", .{ .addr = a, .err = e });
            return 1;
        };
        log.info("WebSocket RPC listening", .{ .addr = a, .port = ws_srv.?.port, .debug = cfg.ws_api.debug });
    }

    // devp2p: dials out; listens only with --p2p.listen (before discovery, so the ENR has the port).
    var mgr: ?*peers.Manager = null;
    var disc_state: ?discovery.Discovery = null;
    var ntp: NodeTxPool = .{ .node = node };
    var snap_srv: p2p.snapserve.DiskServer = .{ .db = &o.db };
    // A chain without a built-in network (genesis file) gets one from --networkid: fork id
    // from its spec, genesis hash = the base block's.
    var gen_sched: p2p.forkid.Schedule = undefined;
    var gen_times: []u64 = &.{};
    defer gpa.free(gen_times);
    var chain_net: ?p2p.session.Network = cfg.chain.net;
    if (chain_net == null) if (cfg.network_id) |nid| {
        node.enter();
        const base_hash = node.earliestHash();
        const bh = node.headerOf(base_hash).?.*;
        node.leave();
        if (bh.number == 0) {
            gen_times = try gpa.alloc(u64, node.spec.forks.len);
            for (gen_times, node.spec.forks) |*t, f| t.* = f.time;
            gen_sched = .{ .genesis = base_hash, .genesis_time = bh.timestamp, .blocks = node.spec.block_forks, .times = gen_times };
            chain_net = .{ .network_id = nid, .schedule = &gen_sched, .genesis_td = bh.difficulty };
        } else log.warn("--networkid: the store's base is not a genesis block (no fork id)", .{ .base = bh.number });
    };
    const p2p_on = cfg.p2p and chain_net != null;
    if (cfg.p2p and chain_net == null) log.warn("p2p off: no devp2p network known for this chain (genesis file: pass --networkid)", .{ .chain = cfg.chain.name });
    if (p2p_on) {
        const sk = try p2p.secp.generateSecretKey(io);
        const head_n = (publ.get().head orelse unreachable).number;
        mgr = peers.Manager.init(p2p_gpa, io, .{
            .net = chain_net.?,
            .sk = sk,
            .client_id = "zest/v0.5.0",
            .max_dialing = cfg.max_dialing,
            .max_peers = cfg.max_peers,
            .max_dial_attempts = cfg.max_dials,
            .allow_private_inbound = cfg.p2p_allow_private_inbound,
            .max_per_ip = cfg.p2p_max_per_ip,
            .need_from = head_n + 1,
            .need_to = head_n + 1,
            .provider = if (cfg.serve) publ.provider() else null,
            .snap = true, // GetByteCodes for bytecodes the store lacks; serving only with --serve
            .snap_server = if (cfg.serve) snap_srv.server() else null,
            .txpool = if (cfg.tx_gossip) ntp.iface() else null,
        }) catch |e| {
            log.err("p2p start failed", .{ .listen = cfg.p2p_listen, .err = e });
            return 1;
        };
        if (mgr.?.gossip) |g| {
            ntp.gossip = g;
            node.enter();
            node.on_local_tx = .{ .ctx = &ntp, .f = NodeTxPool.onLocalTx };
            node.leave();
        }
        for (cfg.extra_bootnodes) |b| _ = mgr.?.addCandidate(b, 0);
        if (cfg.enrs_path) |path| {
            const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(16 << 20)) catch |e| blk: {
                log.warn("cannot read --enrs", .{ .path = path, .err = e });
                break :blk null;
            };
            if (text) |t| {
                defer gpa.free(t);
                log.info("ENR list", .{ .path = path, .added = discovery.addEnrs(mgr.?, chain_net.?.schedule, t) });
            }
        }
        if (cfg.p2p_listen) |la| {
            const port = mgr.?.listen(la) catch |e| {
                log.err("cannot listen (devp2p)", .{ .addr = la, .err = e });
                return 1;
            };
            const pk = try p2p.secp.publicKey(&sk);
            log.info("devp2p listening", .{ .addr = la, .port = port, .max_inbound = mgr.?.maxInbound(), .max_outbound = mgr.?.maxOutbound() });
            if (cfg.enode_file) |ef| writeEnode(io, ef, &pk, la, port);
        }
        if (cfg.discovery) {
            disc_state = .{ .gpa = p2p_gpa, .io = io, .sk = sk, .mgr = mgr.?, .schedule = chain_net.?.schedule, .bootnodes = cfg.chain.bootnodes };
            if (cfg.p2p_listen) |la| {
                // discv4 on the same port (UDP), advertising it + the TCP port in the ENR.
                var ua = la;
                ua.setPort(mgr.?.listen_port);
                disc_state.?.bind = ua;
                disc_state.?.listen_tcp = mgr.?.listen_port;
                const h = publ.get().head.?;
                disc_state.?.enr_eth = p2p.forkid.forkId(chain_net.?.schedule, h.number, h.time);
            }
            try disc_state.?.start();
        }
        log.info("p2p started", .{ .max_peers = cfg.max_peers, .max_dials = cfg.max_dials, .serve = cfg.serve, .tx_gossip = cfg.tx_gossip, .discovery = cfg.discovery, .listen_port = mgr.?.listen_port });
    } else {
        // The driver still needs a manager to wait on: one with no candidates never dials.
        mgr = try peers.Manager.init(p2p_gpa, io, .{ .net = chain_net orelse .{ .network_id = 0, .schedule = &p2p.hoodi.schedule, .genesis_td = 0 }, .sk = @splat(1), .max_dial_attempts = 0 });
    }
    defer {
        mgr.?.stop();
        node.enter();
        node.on_local_tx = null; // the gossip goes with the manager
        node.leave();
        mgr.?.deinit();
    }
    defer if (disc_state) |*d| d.stop();

    var drv = sync.Driver.init(p2p_gpa, io, node, mgr.?, pl, .{ .mode = if (p2p_on) cfg.sync_mode else .cl, .genesis_hash = cfg.chain.genesis_hash orelse @splat(0), .max_block = cfg.max_block });
    drv.attach();
    try drv.start();
    var drv_up = true;
    defer if (drv_up) drv.deinit();
    log.info("sync driver started", .{ .mode = drv.opts.mode });

    var live: Live = .{ .t0_ms = nowMs(io) };
    var mctx: MetricsCtx = .{ .gpa = gpa, .pub_ = &publ, .o = &o, .pl = pl, .mgr = if (p2p_on) mgr else null, .drv = &drv, .disc = if (disc_state) |*d| d else null, .engine_srv = engine_srv, .user_srv = user_srv, .live = &live, .io = io };
    var msrv: ?*metrics.Server = null;
    defer if (msrv) |s| s.stop();
    if (cfg.metrics) |a| {
        msrv = metrics.Server.start(other_gpa, io, a, .{ .ctx = &mctx, .write = MetricsCtx.write }) catch |e| {
            log.err("cannot listen (metrics)", .{ .addr = a, .err = e });
            return 1;
        };
        log.info("metrics listening", .{ .addr = a, .port = msrv.?.port, .path = "/metrics" });
    }

    // Main loop: signals, status.
    var last_ms = live.t0_ms;
    var last_head = (publ.get().head orelse unreachable).number;
    var next_status = live.t0_ms + @as(i64, @intCast(cfg.status_secs * 1000));
    // History expiry catch-up (e.g. a policy switched on for an existing store): one bounded
    // batch per tick while idle, until the tail reaches the policy's target.
    var expire_done = cfg.history.history == .full;
    var expired_total: u64 = 0;
    while (!stopRequested()) {
        io.sleep(.fromMilliseconds(100), .awake) catch {};
        const now = nowMs(io);
        if (cfg.exit_after_s) |s| if (now - live.t0_ms >= @as(i64, @intCast(s * 1000))) requestStop();
        if (p2p_on) node.peer_count.store(mgr.?.counts().established, .monotonic);
        node.flushForkChoice(false); // a fork choice an fcU left in memory, once the disk is free
        if (!expire_done and pl.queued() == 0) {
            node.enter();
            const es = node.tree.expireHistory(64, 16384);
            node.leave();
            if (es) |x| {
                expired_total += x.blocks;
                if (x.done() or x.waiting or x.blocks == 0) {
                    expire_done = true;
                    log.info("history expiry caught up", .{ .tail = x.tail, .target = x.target, .expired = expired_total, .waiting = x.waiting });
                }
            } else |e| {
                expire_done = true;
                log.warn("history expiry", .{ .err = e });
            }
        }
        if (cfg.status_secs > 0 and now >= next_status) {
            next_status += @intCast(cfg.status_secs * 1000);
            const p = publ.get();
            const h = p.head.?;
            const rate = @as(f64, @floatFromInt(h.number -| last_head)) * 1000.0 / @as(f64, @floatFromInt(@max(1, now - last_ms)));
            live.rate_bits.store(@bitCast(rate), .monotonic);
            last_head = h.number;
            last_ms = now;
            const c = mgr.?.counts();
            const ps = pl.snapshot();
            log.info("status", .{ .head = h.number, .hash = h.hash, .finalized = p.finalized, .rate = rate, .peers = c.established, .inbound = mgr.?.inboundCounts().established, .dialing = c.dialing, .dials = mgr.?.stats.attempts, .sync = drv.getState(), .target = node.sync_highest.load(.monotonic), .queue = ps.queued, .pending = p.pending, .pool = p.pool });
            const rss = allocm.readProcRss(io);
            const tracked = o.mem.totalLive();
            log.info("mem", .{ .rss_anon_mb = rss.anon_bytes >> 20, .rss_file_mb = rss.file_bytes >> 20, .swap_mb = rss.swap_bytes >> 20, .tracked_mb = @divTrunc(tracked, 1 << 20), .unaccounted_mb = @divTrunc(@as(i64, @intCast(rss.anon_bytes + rss.swap_bytes)) - tracked, 1 << 20), .jumpdest_mb = zest.evm.interpreter.jumpdest_live_bytes.load(.monotonic) >> 20, .db_mb = @divTrunc(o.mem.db.snapshot().live, 1 << 20), .state_mb = @divTrunc(o.mem.state.snapshot().live, 1 << 20), .engine_mb = @divTrunc(o.mem.engine.snapshot().live, 1 << 20), .pipeline_mb = @divTrunc(o.mem.pipeline.snapshot().live, 1 << 20), .rpc_mb = @divTrunc(o.mem.rpc.snapshot().live, 1 << 20), .p2p_mb = @divTrunc(o.mem.p2p.snapshot().live, 1 << 20), .pool_mb = @divTrunc(o.mem.pool.snapshot().live, 1 << 20), .blob_mb = p.blob_bytes >> 20, .other_mb = @divTrunc(o.mem.other.snapshot().live, 1 << 20) });
            if (mgr.?.gossip) |g| {
                const gs = g.statsCopy();
                log.info("txgossip", .{ .ann_in = gs.ann_hashes_in, .ann_new = gs.ann_new, .fetch_reqs = gs.fetch_requests, .fetched = gs.delivered, .not_delivered = gs.not_delivered, .fetch_timeouts = gs.fetch_timeouts, .bcast_in = gs.txs_in, .added = gs.added, .blobs = gs.added_blobs, .known = gs.known, .rejected = gs.rejected, .fault = gs.rejected_fault, .breaches = gs.breaches, .ann_out = gs.ann_hashes_out, .bcast_out = gs.txs_out, .served_reqs = gs.serve_requests, .served_txs = gs.serve_txs, .tracked = g.trackedCount() });
            }
        }
    }

    // --- graceful shutdown ---
    log.info("shutdown requested", .{});
    engine_srv.stop();
    engine_up = false;
    if (user_srv) |us| us.stop();
    user_srv = null;
    if (ws_srv) |s| s.stop();
    ws_srv = null;
    log.info("RPC servers stopped", .{});
    drv.deinit();
    drv_up = false;
    if (disc_state) |*d| d.stop();
    mgr.?.stop();
    log.info("p2p stopped", .{ .dials = mgr.?.stats.attempts, .sessions = mgr.?.stats.established_total, .inbound_accepted = mgr.?.stats.accepted, .snap_served = mgr.?.stats.snap_served, .tx_breaches = mgr.?.stats.tx_breaches, .bad_txs = mgr.?.stats.bad_txs, .lt_1min = mgr.?.stats.sessions_by_len[0], .min_1_5 = mgr.?.stats.sessions_by_len[1], .ge_5min = mgr.?.stats.sessions_by_len[2], .longest_s = @divFloor(mgr.?.stats.longest_session_ms, 1000) });
    if (mgr.?.gossip) |g| {
        var ra = std.heap.ArenaAllocator.init(gpa);
        defer ra.deinit();
        const rs = g.reasonCounts(ra.allocator()) catch &.{};
        for (rs) |r| log.info("txgossip rejected", .{ .reason = r.reason, .n = r.n });
    }
    {
        var buf: [256]u8 = undefined;
        var fw = std.Io.Writer.fixed(&buf);
        for (mgr.?.stats.dc_session, 0..) |n, i| if (n > 0) fw.print("{s}={d} ", .{ @tagName(@as(p2p.proto.DisconnectReason, @enumFromInt(i))), n }) catch {};
        log.info("p2p disconnects from peers in session", .{ .reasons = fw.buffered() });
    }
    pl.stop(); // the block in execution is committed; queued ones are dropped
    node.flushForkChoice(true);
    if (msrv) |s| s.stop();
    msrv = null;
    const ps = pl.snapshot();
    node.enter();
    const h = node.tree.header(node.tree.head).?.*;
    const at_head = std.mem.eql(u8, &node.tree.at, &node.tree.head);
    node.leave();
    log.info("stopped cleanly", .{ .head = h.number, .hash = h.hash, .state_root = h.state_root, .at_head = at_head, .synced_blocks = ps.stats.blocks, .uptime_s = @divFloor(nowMs(io) - live.t0_ms, 1000) });
    if (pl.failure()) |f| log.warn("pipeline had stopped", .{ .number = f.number, .stage = f.stage, .err = f.err });
    return 0;
}

// --- chains ------------------------------------------------------------------------------

fn loadGenesisJson(ctx: ?*anyopaque, gpa: Allocator, ar: Allocator, st: *State) anyerror!blk.Header {
    const text: [*:0]const u8 = @ptrCast(ctx.?);
    const g = try genesis_mod.parse(ar, std.mem.span(text));
    try genesis_mod.loadAlloc(gpa, ar, st, g.alloc);
    const root = try st.commitRoot();
    return genesis_mod.header(ar, &g, root);
}

/// Built-in Hoodi: spec, embedded genesis.json, devp2p network + bootnodes.
pub fn hoodiChain() Chain {
    return .{
        .name = "hoodi",
        .spec = spec_mod.hoodi,
        .genesis_hash = p2p.hoodi.genesis_hash,
        .base = .{ .ctx = @constCast(@ptrCast(hoodi_genesis_json.ptr)), .load = loadGenesisJson },
        .net = .{ .network_id = p2p.hoodi.network_id, .schedule = &p2p.hoodi.schedule, .genesis_td = p2p.hoodi.genesis_td },
        .bootnodes = &p2p.hoodi.bootnodes,
    };
}

/// Mainnet: the spec and devp2p network; no base state (zest cannot execute pre-Shanghai
/// blocks, and the node does not run snap sync itself: `zest-snap-sync --chain mainnet`): only an
/// existing datadir can be opened.
pub fn mainnetChain() Chain {
    return .{
        .name = "mainnet",
        .spec = spec_mod.mainnet,
        .genesis_hash = spec_mod.mainnet_genesis_hash,
        .base = null,
        .net = p2p.chains.mainnet_chain.net(),
        .bootnodes = &p2p.mainnet.bootnodes,
    };
}

/// A geth-style genesis.json (`text` must stay alive, NUL-terminated). No devp2p network
/// unless its chain id is Hoodi's.
pub fn genesisChain(ar: Allocator, text: [:0]const u8) !Chain {
    const g = try genesis_mod.parse(ar, text);
    var c: Chain = .{ .name = "genesis", .spec = g.spec, .base = .{ .ctx = @constCast(@ptrCast(text.ptr)), .load = loadGenesisJson } };
    if (g.spec.chain_id == p2p.hoodi.chain_id) {
        const h = hoodiChain();
        c.net = h.net;
        c.bootnodes = h.bootnodes;
        c.genesis_hash = h.genesis_hash;
        c.name = "hoodi (genesis file)";
    }
    return c;
}

test "node: built-in Hoodi genesis hashes to the Hoodi genesis" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var st = State.init(gpa);
    defer st.deinit();
    const c = hoodiChain();
    try st.enableTracking();
    const h = try c.base.?.load(c.base.?.ctx, gpa, arena.allocator(), &st);
    try std.testing.expectEqualSlices(u8, &p2p.hoodi.genesis_hash, &h.hash);
    try std.testing.expectEqual(p2p.hoodi.chain_id, c.spec.chain_id);
    try std.testing.expect(c.spec.configAt(h.timestamp) != null);
}

test "node: cpu list parsing" {
    try std.testing.expectError(error.BadCpuList, setCores(""));
    try std.testing.expectError(error.BadCpuList, setCores("5-2"));
}
