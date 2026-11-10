//! zest-snap-sync: snap/1 state sync of Hoodi or mainnet into a disk state store (src/sync/snap.zig).
//!
//!   zest-snap-sync --db DBDIR [--chain hoodi|mainnet] [--enrs FILE] [--max-secs S] [--max-dials N] [--max-peers N]
//!                  [--max-dialing N] [--max-nodes N] [--verbose 0|1] [--record-min N]
//!                  [--heal-round-items N] [--heal-round-range-slots N] [--heal-ranges 0|1]
//!
//! Picks a recent pivot (best eth/69 head announced by snap peers − 8, header confirmed by two
//! peers), downloads every account / storage range (Merkle range proofs checked) and the
//! bytecodes, builds the branch records, compares the state root with the pivot's, heals with
//! GetTrieNodes against the newest pivot until it matches, and commits the store's base =
//! the pivot (number, hash, root). Progress is committed in the store: a rerun resumes.
//! Outbound only (no listening TCP port; ephemeral UDP for discv4), public IPv4 only, never
//! our own external address; peers come from `--enrs` (EIP-1459 list, `tools/enrtree-fetch.py`)
//! and discv4 (from the chain's bootnodes: `p2p/chains.zig`). A store remembers its chain
//! (meta `net/genesis`): resuming with another `--chain` is refused.
//!
//!   zest-snap-sync --db DBDIR --chain mainnet --check-codes 1 [--repair 1 --enrs FILE --max-secs S …]
//!
//! Bytecode completeness of a store (the state root commits to code hashes only, so a
//! VERIFIED store can lack bodies — mainnet 11-09): one pass over every account, the distinct
//! code hashes without a body are counted and listed (no network). With `--repair 1` they are
//! then fetched from snap peers (GetByteCodes, each body checked against its hash), committed,
//! and checked again. Run it on a store no other process has open.

const std = @import("std");
const zest = @import("zest");
const p2p = zest.p2p;
const chains = p2p.chains;
const forkid = p2p.forkid;
const disc = p2p.disc;
const peers = p2p.peers;
const proto = p2p.proto;
const snap = zest.sync.snap;
const statedb = zest.db.statedb;
const Io = std.Io;

const client_id = "zest/v0.0.1-snap";

const Opts = struct {
    db: ?[]const u8 = null,
    chain: *const chains.Chain = &chains.hoodi_chain,
    enrs: ?[]const u8 = null,
    max_secs: i64 = 3600,
    /// Distinct nodes dialled per run (the run budget, ≤ 1,500).
    max_dials: u32 = 600,
    /// TCP connects per run incl. redials of nodes already tried (with backoff; mainnet peers
    /// are almost all full — too_many_peers — and slots open as their peers churn).
    max_attempts: u32 = 0,
    /// Redial backoff after too_many_peers: base (doubling per refusal) and cap, ms.
    redial_ms: i64 = 120_000,
    max_backoff_ms: i64 = 32 * 60_000,
    /// New dial every `dial_ms` below `slow_after` sessions, every `slow_dial_ms` above.
    dial_ms: i64 = 250,
    slow_dial_ms: i64 = 5000,
    slow_after: u32 = 3,
    /// Requests outstanding per peer (peers.Config.pipeline, 1 … 4).
    pipeline: u32 = 2,
    max_peers: u32 = 10,
    max_dialing: u32 = 8,
    max_nodes: usize = 3000,
    record_min: u64 = 64,
    /// Heal rounds before giving up (each ends when the pivot goes stale; mainnet needs more
    /// than Hoodi's one round — the deadline is the real bound).
    max_heal_rounds: u32 = 10_000,
    /// Heal round bounds (snap.Options.heal_round_items / heal_round_range_slots).
    heal_round_items: u64 = 2_000_000,
    heal_round_range_slots: u64 = 20_000_000,
    /// 0 = heal storage tries node by node only (no range re-downloads).
    heal_ranges: bool = true,
    verbose: bool = false,
    /// Offline: build the branch records of what is stored (no network), print the local root
    /// next to the saved pivot's; 1 = then abort the transaction (the store stays as
    /// downloaded), 2 = commit them with the `snap/built` marker (only once every range is
    /// downloaded: the next run goes straight to healing, and the build costs no network time).
    build_only: u8 = 0,
    /// `--check-codes 1`: list the code hashes without a body (no network); `--repair 1`: then
    /// fetch and commit them.
    check_codes: u8 = 0,
    repair: u8 = 0,
};

fn buildOnly(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, db_dir: []const u8, record_min: u64, keep: bool) !void {
    const dbz = try arena.dupeSentinel(u8, db_dir, 0);
    var db = try statedb.Db.open(gpa, dbz, .{ .record_min = record_min });
    defer db.close();
    if (keep) {
        // Only a completely downloaded store: every account task done, nothing pending.
        var s = snap.Syncer.init(gpa, io, undefined, &db, .{});
        defer s.deinit();
        if (!try s.loadProgress() or !s.downloadComplete()) {
            std.debug.print("build-only 2: the download is not complete (or no snap progress): nothing built\n", .{});
            return error.DownloadIncomplete;
        }
        db.abort();
        const t1 = nowMs(io);
        var st1: zest.db.snapshot.BuildStats = .{};
        const r = try snap.buildAndMark(&db, gpa, &st1);
        std.debug.print("build-only 2: {d} accounts, {d} storage tries, {d} slots, {d} records, {d} storage roots fixed; local root 0x{x} in {d} ms — committed (snap/built)\n", .{ st1.accounts, st1.storage_tries, st1.slots, st1.records, st1.fixed_storage_roots, &r, nowMs(io) - t1 });
        return;
    }
    const t0 = nowMs(io);
    var st: zest.db.snapshot.BuildStats = .{};
    const root = try zest.db.snapshot.buildRecords(&db, gpa, &st);
    const ms = nowMs(io) - t0;
    const t = try db.tx();
    const pv = try t.get(db.meta, "snap/pivot");
    std.debug.print("build-only: {d} accounts, {d} storage tries, {d} slots, {d} records, {d} storage roots differed from the peers' (stale or partial storage); local root 0x{x} in {d} ms\n", .{ st.accounts, st.storage_tries, st.slots, st.records, st.fixed_storage_roots, &root, ms });
    if (pv) |v| if (v.len == 72) std.debug.print("            saved pivot {d} root 0x{x} ({s})\n", .{ std.mem.readInt(u64, v[0..8], .big), v[40..72], if (std.mem.eql(u8, v[40..72], &root)) "MATCH" else "differs: healing needed" });
    db.abort();
}

fn usage() noreturn {
    std.debug.print("usage: zest-snap-sync --db DBDIR [--chain hoodi|mainnet] [--enrs FILE] [--max-secs S ≤ 36000] [--max-dials N ≤ 1500] [--max-peers N ≤ 10] [--max-dialing N ≤ 8] [--max-nodes N] [--verbose 0|1] [--check-codes 1 [--repair 1]] [--build-only 1|2]\n", .{});
    std.process.exit(2);
}

/// SIGINT / SIGTERM: the sync stops at the next check (≤ ~0.5 s), commits its progress and
/// prints the summary; a second signal exits at once.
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

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var o: Opts = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (i + 1 >= args.len) usage();
        i += 1;
        const v = args[i];
        if (std.mem.eql(u8, a, "--db")) o.db = v else if (std.mem.eql(u8, a, "--chain")) {
            o.chain = chains.byName(v) orelse usage();
        } else if (std.mem.eql(u8, a, "--enrs")) o.enrs = v else if (std.mem.eql(u8, a, "--max-secs")) {
            o.max_secs = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--max-dials")) {
            o.max_dials = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-attempts")) {
            o.max_attempts = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--redial-ms")) {
            o.redial_ms = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--max-backoff-ms")) {
            o.max_backoff_ms = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--dial-ms")) {
            o.dial_ms = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--slow-dial-ms")) {
            o.slow_dial_ms = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--pipeline")) {
            o.pipeline = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--slow-after")) {
            o.slow_after = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-peers")) {
            o.max_peers = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-dialing")) {
            o.max_dialing = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-nodes")) {
            o.max_nodes = try std.fmt.parseInt(usize, v, 10);
        } else if (std.mem.eql(u8, a, "--max-heal-rounds")) {
            o.max_heal_rounds = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--heal-round-items")) {
            o.heal_round_items = try std.fmt.parseInt(u64, v, 10);
        } else if (std.mem.eql(u8, a, "--heal-round-range-slots")) {
            o.heal_round_range_slots = try std.fmt.parseInt(u64, v, 10);
        } else if (std.mem.eql(u8, a, "--heal-ranges")) {
            o.heal_ranges = !std.mem.eql(u8, v, "0");
        } else if (std.mem.eql(u8, a, "--record-min")) {
            o.record_min = try std.fmt.parseInt(u64, v, 10);
        } else if (std.mem.eql(u8, a, "--check-codes")) {
            o.check_codes = try std.fmt.parseInt(u8, v, 10);
        } else if (std.mem.eql(u8, a, "--repair")) {
            o.repair = try std.fmt.parseInt(u8, v, 10);
        } else if (std.mem.eql(u8, a, "--build-only")) {
            o.build_only = try std.fmt.parseInt(u8, v, 10);
        } else if (std.mem.eql(u8, a, "--verbose")) {
            o.verbose = std.mem.eql(u8, v, "1");
        } else usage();
    }
    const db_dir = o.db orelse usage();
    if (o.build_only != 0) return buildOnly(gpa, io, arena, db_dir, o.record_min, o.build_only == 2);
    var missing: std.ArrayList(statedb.Hash) = .empty;
    defer missing.deinit(gpa);
    if (o.check_codes != 0) {
        const dbz = try arena.dupeSentinel(u8, db_dir, 0);
        var db = try statedb.Db.open(gpa, dbz, .{ .record_min = o.record_min });
        defer db.close();
        const t0 = nowMs(io);
        const cc = try snap.missingCodes(&db, gpa, &missing, 10_000_000);
        db.abort();
        std.debug.print("check-codes: {d} accounts, {d} with code, {d} distinct code hashes, {d} without a body ({d} ms)\n", .{ cc.accounts, cc.with_code, cc.distinct, cc.missing, nowMs(io) - t0 });
        for (missing.items, 0..) |h, k| {
            if (k == 50) {
                std.debug.print("  … {d} more\n", .{missing.items.len - 50});
                break;
            }
            std.debug.print("  missing 0x{x}\n", .{&h});
        }
        if (o.repair == 0 or missing.items.len == 0) return;
    }
    // Budgets of this host's live-network rules.
    if (o.max_attempts == 0) o.max_attempts = o.max_dials;
    if (o.max_secs > 36000 or o.max_dials > 1500 or o.max_attempts > 20_000 or o.max_attempts < o.max_dials or o.max_peers > 10 or o.max_dialing > 8 or o.dial_ms < 100 or o.redial_ms < 30_000) usage();

    var obuf: [4096]u8 = undefined;
    var ow: Io.File.Writer = .init(.stdout(), io, &obuf);
    const out = &ow.interface;

    Io.Dir.cwd().createDirPath(io, db_dir) catch {};
    const dbz = try arena.dupeSentinel(u8, db_dir, 0);
    var db = try statedb.Db.open(gpa, dbz, .{ .record_min = o.record_min });
    defer db.close();

    const now_s: u64 = @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
    const chain = o.chain;
    try checkChain(&db, chain);
    const fid = forkid.forkId(chain.schedule, std.math.maxInt(u64), now_s);
    try out.print("{s: <9} network {d}, genesis 0x{x}, fork id now 0x{x}/{d}; snap/1 state sync into {s}\n", .{ chain.name, chain.network_id, &chain.genesis_hash, &fid.hash, fid.next, db_dir });
    try out.print("limits    {d} s, {d} distinct dials ({d} connects incl. redials, backoff {d}..{d} s), {d} sessions, {d} concurrent dials, {d} discovery nodes; outbound only\n", .{ o.max_secs, o.max_dials, o.max_attempts, @divFloor(o.redial_ms, 1000), @divFloor(o.max_backoff_ms, 1000), o.max_peers, o.max_dialing, o.max_nodes });
    try out.flush();

    const sk = try p2p.secp.generateSecretKey(io);
    const net = chain.net();
    const m = try peers.Manager.init(gpa, io, .{
        .net = net,
        .sk = sk,
        .client_id = client_id,
        .max_dialing = o.max_dialing,
        .max_peers = o.max_peers,
        .max_dial_attempts = o.max_attempts,
        .max_distinct_dials = o.max_dials,
        .too_many_backoff_ms = o.redial_ms,
        .redial_min_ms = @min(o.redial_ms, 120_000),
        .max_backoff_ms = o.max_backoff_ms,
        .dial_interval_ms = o.dial_ms,
        .slow_dial_interval_ms = o.slow_dial_ms,
        .slow_after_peers = o.slow_after,
        .pipeline = o.pipeline,
        // eth/69 peers announcing 0..0 (crawlers, nodes still syncing themselves: mainnet 11-08,
        // Geth v1.16.7 among them) cannot serve a recent state: turned away (useless_range).
        .need_to = 1,
        .verbose = o.verbose,
        .snap = true,
        .require_snap = true,
        .request_timeout_ms = 20_000,
    });
    defer m.deinit();
    if (o.enrs) |path| try addEnrs(io, arena, m, chain, path, out);
    var d: Discovery = .{ .gpa = gpa, .io = io, .sk = sk, .mgr = m, .chain = chain, .max_nodes = o.max_nodes };
    const dt = try std.Thread.spawn(.{}, Discovery.run, .{&d});

    installSignals();
    var s = snap.Syncer.init(gpa, io, m, &db, .{ .verbose = true, .cancel = &stop_signal, .max_heal_rounds = o.max_heal_rounds, .heal_round_items = o.heal_round_items, .heal_round_range_slots = o.heal_round_range_slots, .heal_ranges = o.heal_ranges, .max_pivot_age_s = 900, .max_behind = 1024 });
    defer s.deinit();
    s.t0 = s.nowMs();
    if (o.repair != 0) return repairCodes(&s, &db, gpa, missing.items, s.nowMs() + o.max_secs * 1000, &d, dt, m, out);
    const resumed = try s.loadProgress();
    if (!resumed) s.initTasks();
    try out.print("progress  {s}\n", .{if (resumed) "resumed from the store" else "fresh start"});
    try out.flush();
    const t0 = nowMs(io);
    const deadline = s.nowMs() + o.max_secs * 1000;
    var result: anyerror!snap.Pivot = error.NotRun;
    if (s.download(deadline)) |_| {
        const t_dl = nowMs(io);
        try out.print("download  done in {d:.1} s\n", .{@as(f64, @floatFromInt(t_dl - t0)) / 1000.0});
        try out.flush();
        result = s.finish(deadline);
    } else |e| {
        result = e;
        s.maybeCommit(true) catch {};
    }
    const wall = @as(f64, @floatFromInt(nowMs(io) - t0)) / 1000.0;
    d.stop.store(true, .release);
    dt.join();
    m.stop();
    s.progress(true);
    const st = s.st;
    try out.print("\nsummary   {d:.1} s live\n", .{wall});
    if (result) |p| {
        const h = (try db.getHead()).?;
        try out.print("          VERIFIED: state root of pivot {d} 0x{x} = 0x{x}; store head {d} root 0x{x} ({s})\n", .{ p.number, &p.hash, &p.root, h.number, &h.state_root, if (std.mem.eql(u8, &h.state_root, &p.root)) "match" else "MISMATCH" });
    } else |e| try out.print("          not finished: {s} (progress saved; rerun to resume)\n", .{@errorName(e)});
    try out.print("          accounts {d}, slots {d}, codes {d} ({d} bytes), written {d} bytes; pivots {d}; large tries {d} ({d} chunks); stale storage {d}; old pivots rejected {d}, stuck peers dismissed {d}\n", .{ s.w.accounts, s.w.slots, s.w.codes, st.code_bytes, s.w.bytes, st.pivots, st.large_tries, st.chunks, st.stale_storage, st.old_pivots, st.stuck_peers });
    try out.print("          requests: account {d}, storage {d}, code {d}, trie {d}, header {d}; {d} bytes of responses; empty {d}, timeouts {d}, gone {d}, bad {d}{s}{s}\n", .{ st.account_reqs, st.storage_reqs, st.code_reqs, st.trie_reqs, st.header_reqs, st.bytes_in, st.empty, st.timeouts, st.gone, st.bad, if (st.last_bad != null) " last bad " else "", if (st.last_bad) |e| @errorName(e) else "" });
    try out.print("          build {d} ms; heal {d} rounds ({d} committed), {d} ms: {d} trie nodes, {d} accounts, {d} slots, {d} deletes\n", .{ st.build_ms, st.heal_rounds, st.heal_commits, st.heal_ms, st.trie_nodes, st.heal_accounts, st.heal_slots, st.heal_deletes });
    try out.print("          heal ranges: {d} storage tries re-downloaded ({d} finished, {d} continued from a round before, {d} root mismatches), {d} slots; max per round {d} items / {d} range slots; download: {d} refreshes, {d} storage tasks re-targeted\n", .{ st.heal_ranged, st.heal_ranged_done, st.heal_ranged_resumed, st.heal_range_mismatch, st.heal_range_slots, st.max_round_items, st.max_round_range_slots, st.refreshes, st.retargeted });
    const ds = d.stats();
    try out.print("network   dials {d} ({d} distinct), sessions {d}, TCP {d} in / {d} out bytes, UDP {d} in / {d} out; disc nodes {d}, {s} ENRs {d}\n", .{ m.stats.attempts, m.stats.distinct, m.stats.established_total, m.stats.bytes_in, m.stats.bytes_out, ds.udp_in, ds.udp_out, ds.nodes, chain.name, ds.hoodi });
    inline for (@typeInfo(peers.DialOutcome).@"enum".field_names, 0..) |name, k| {
        if (m.stats.outcomes[k] > 0) try out.print("          {s}: {d}\n", .{ name, m.stats.outcomes[k] });
    }
    try printReasons(out, "disconnects at dial", &m.stats.dc_dial);
    try printReasons(out, "disconnects in session", &m.stats.dc_session);
    var it = m.clients.iterator();
    while (it.next()) |e| try out.print("          client {s}: sessions {d}, served {d}, bad {d}, timeouts {d}\n", .{ e.key_ptr.*, e.value_ptr.dials_ok, e.value_ptr.served, e.value_ptr.bad, e.value_ptr.timeouts });
    try out.flush();
}

/// `--repair 1`: fetch the bytecodes `missing` lists (GetByteCodes from snap peers, each body
/// checked against its hash by the syncer), commit them, check the hashes again.
fn repairCodes(s: *snap.Syncer, db: *statedb.Db, gpa: std.mem.Allocator, missing: []const statedb.Hash, deadline: i64, d: *Discovery, dt: std.Thread, m: *peers.Manager, out: *Io.Writer) !void {
    try s.codes.appendSlice(gpa, missing);
    const r = s.drainCodes(deadline);
    s.w.commit() catch |e| std.debug.print("repair: commit failed: {s}\n", .{@errorName(e)});
    d.stop.store(true, .release);
    dt.join();
    m.stop();
    var still: usize = 0;
    for (missing) |*h| if ((try db.getCode(h)) == null) {
        still += 1;
    };
    db.abort();
    try out.print("repair    {s}: {d} of {d} bytecodes fetched + committed, {d} still missing; {d} GetByteCodes requests, {d} bytes; empty {d}, timeouts {d}, bad {d}; dials {d}, sessions {d}\n", .{ if (r) |_| "done" else |e| @errorName(e), missing.len - still, missing.len, still, s.st.code_reqs, s.st.code_bytes, s.st.empty, s.st.timeouts, s.st.bad, m.stats.attempts, m.stats.established_total });
    try out.flush();
    if (still != 0) return error.CodesStillMissing;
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
    chain: *const chains.Chain,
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
        if (!self.chain.matches(e.hash)) return false;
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
        for (self.chain.bootnodes) |b| {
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
                if (r.eth) |e| if (self.chain.matches(e.hash)) {
                    st.hoodi += 1;
                };
            }
            self.mu.lockUncancelable(self.io);
            self.st = st;
            self.mu.unlock(self.io);
        }
    }
};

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

fn addEnrs(io: Io, arena: std.mem.Allocator, m: *peers.Manager, chain: *const chains.Chain, path: []const u8, out: *Io.Writer) !void {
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
    try out.print("enrs      {s}: {d} {s} candidates added, {d} other chains / no tcp, {d} bad records\n", .{ path, n_ok, chain.name, n_other, n_bad });
    try out.flush();
}

/// The store must belong to `chain` (`snap.bindChain`; stores from before the key are Hoodi's).
fn checkChain(db: *statedb.Db, chain: *const chains.Chain) !void {
    snap.bindChain(db, chain.genesis_hash, chains.hoodi_chain.genesis_hash) catch |e| {
        if (e == error.WrongChain) std.debug.print("error: this store belongs to another chain than {s}\n", .{chain.name});
        return e;
    };
}
