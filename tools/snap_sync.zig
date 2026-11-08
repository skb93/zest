//! zest-snap-sync: snap/1 state sync of Hoodi into a disk state store (src/sync/snap.zig).
//!
//!   zest-snap-sync --db DBDIR [--enrs FILE] [--max-secs S] [--max-dials N] [--max-peers N]
//!                  [--max-dialing N] [--max-nodes N] [--verbose 0|1] [--record-min N]
//!
//! Picks a recent pivot (best eth/69 head announced by snap peers − 8, header confirmed by two
//! peers), downloads every account / storage range (Merkle range proofs checked) and the
//! bytecodes, builds the branch records, compares the state root with the pivot's, heals with
//! GetTrieNodes against the newest pivot until it matches, and commits the store's base =
//! the pivot (number, hash, root). Progress is committed in the store: a rerun resumes.
//! Outbound only (no listening TCP port; ephemeral UDP for discv4), public IPv4 only, never
//! our own external address; peers come from `--enrs` (EIP-1459 list, `tools/enrtree-fetch.py`)
//! and discv4. Hoodi only.

const std = @import("std");
const zest = @import("zest");
const p2p = zest.p2p;
const hoodi = p2p.hoodi;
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
    enrs: ?[]const u8 = null,
    max_secs: i64 = 3600,
    max_dials: u32 = 600,
    max_peers: u32 = 10,
    max_dialing: u32 = 8,
    max_nodes: usize = 3000,
    record_min: u64 = 64,
    verbose: bool = false,
    /// Offline: build the branch records of what is stored (no network), print the local root
    /// next to the saved pivot's, then abort the transaction (the store stays as downloaded).
    build_only: bool = false,
};

fn buildOnly(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, db_dir: []const u8, record_min: u64) !void {
    const dbz = try arena.dupeSentinel(u8, db_dir, 0);
    var db = try statedb.Db.open(gpa, dbz, .{ .record_min = record_min });
    defer db.close();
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
    std.debug.print("usage: zest-snap-sync --db DBDIR [--enrs FILE] [--max-secs S ≤ 7200] [--max-dials N ≤ 600] [--max-peers N ≤ 10] [--max-dialing N ≤ 8] [--max-nodes N] [--verbose 0|1]\n", .{});
    std.process.exit(2);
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
        if (std.mem.eql(u8, a, "--db")) o.db = v else if (std.mem.eql(u8, a, "--enrs")) o.enrs = v else if (std.mem.eql(u8, a, "--max-secs")) {
            o.max_secs = try std.fmt.parseInt(i64, v, 10);
        } else if (std.mem.eql(u8, a, "--max-dials")) {
            o.max_dials = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-peers")) {
            o.max_peers = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-dialing")) {
            o.max_dialing = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, a, "--max-nodes")) {
            o.max_nodes = try std.fmt.parseInt(usize, v, 10);
        } else if (std.mem.eql(u8, a, "--record-min")) {
            o.record_min = try std.fmt.parseInt(u64, v, 10);
        } else if (std.mem.eql(u8, a, "--build-only")) {
            o.build_only = std.mem.eql(u8, v, "1");
        } else if (std.mem.eql(u8, a, "--verbose")) {
            o.verbose = std.mem.eql(u8, v, "1");
        } else usage();
    }
    const db_dir = o.db orelse usage();
    if (o.build_only) return buildOnly(gpa, io, arena, db_dir, o.record_min);
    // Budgets of this host's live-network rules.
    if (o.max_secs > 7200 or o.max_dials > 600 or o.max_peers > 10 or o.max_dialing > 8) usage();

    var obuf: [4096]u8 = undefined;
    var ow: Io.File.Writer = .init(.stdout(), io, &obuf);
    const out = &ow.interface;

    Io.Dir.cwd().createDirPath(io, db_dir) catch {};
    const dbz = try arena.dupeSentinel(u8, db_dir, 0);
    var db = try statedb.Db.open(gpa, dbz, .{ .record_min = o.record_min });
    defer db.close();

    const now_s: u64 = @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
    const fid = forkid.forkId(&hoodi.schedule, std.math.maxInt(u64), now_s);
    try out.print("hoodi     network {d}, genesis 0x{x}, fork id now 0x{x}/{d}; snap/1 state sync into {s}\n", .{ hoodi.network_id, &hoodi.genesis_hash, &fid.hash, fid.next, db_dir });
    try out.print("limits    {d} s, {d} dials, {d} sessions, {d} concurrent dials, {d} discovery nodes; outbound only\n", .{ o.max_secs, o.max_dials, o.max_peers, o.max_dialing, o.max_nodes });
    try out.flush();

    const sk = try p2p.secp.generateSecretKey(io);
    const net: p2p.session.Network = .{ .network_id = hoodi.network_id, .schedule = &hoodi.schedule, .genesis_td = hoodi.genesis_td };
    const m = try peers.Manager.init(gpa, io, .{
        .net = net,
        .sk = sk,
        .client_id = client_id,
        .max_dialing = o.max_dialing,
        .max_peers = o.max_peers,
        .max_dial_attempts = o.max_dials,
        .verbose = o.verbose,
        .snap = true,
        .require_snap = true,
        .request_timeout_ms = 20_000,
    });
    defer m.deinit();
    if (o.enrs) |path| try addEnrs(io, arena, m, path, out);
    var d: Discovery = .{ .gpa = gpa, .io = io, .sk = sk, .mgr = m, .max_nodes = o.max_nodes };
    const dt = try std.Thread.spawn(.{}, Discovery.run, .{&d});

    var s = snap.Syncer.init(gpa, io, m, &db, .{ .verbose = true });
    defer s.deinit();
    s.t0 = s.nowMs();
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
    try out.print("          accounts {d}, slots {d}, codes {d} ({d} bytes), written {d} bytes; pivots {d}; large tries {d} ({d} chunks); stale storage {d}\n", .{ s.w.accounts, s.w.slots, s.w.codes, st.code_bytes, s.w.bytes, st.pivots, st.large_tries, st.chunks, st.stale_storage });
    try out.print("          requests: account {d}, storage {d}, code {d}, trie {d}, header {d}; {d} bytes of responses; empty {d}, timeouts {d}, gone {d}, bad {d}{s}{s}\n", .{ st.account_reqs, st.storage_reqs, st.code_reqs, st.trie_reqs, st.header_reqs, st.bytes_in, st.empty, st.timeouts, st.gone, st.bad, if (st.last_bad != null) " last bad " else "", if (st.last_bad) |e| @errorName(e) else "" });
    try out.print("          build {d} ms; heal {d} rounds, {d} ms: {d} trie nodes, {d} accounts, {d} slots, {d} deletes\n", .{ st.build_ms, st.heal_rounds, st.heal_ms, st.trie_nodes, st.heal_accounts, st.heal_slots, st.heal_deletes });
    const ds = d.stats();
    try out.print("network   dials {d} ({d} distinct), sessions {d}, TCP {d} in / {d} out bytes, UDP {d} in / {d} out; disc nodes {d}, hoodi ENRs {d}\n", .{ m.stats.attempts, m.stats.distinct, m.stats.established_total, m.stats.bytes_in, m.stats.bytes_out, ds.udp_in, ds.udp_out, ds.nodes, ds.hoodi });
    inline for (@typeInfo(peers.DialOutcome).@"enum".field_names, 0..) |name, k| {
        if (m.stats.outcomes[k] > 0) try out.print("          {s}: {d}\n", .{ name, m.stats.outcomes[k] });
    }
    try printReasons(out, "disconnects at dial", &m.stats.dc_dial);
    try printReasons(out, "disconnects in session", &m.stats.dc_session);
    var it = m.clients.iterator();
    while (it.next()) |e| try out.print("          client {s}: sessions {d}, served {d}, bad {d}, timeouts {d}\n", .{ e.key_ptr.*, e.value_ptr.dials_ok, e.value_ptr.served, e.value_ptr.bad, e.value_ptr.timeouts });
    try out.flush();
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
        if (!forkid.isChainHash(&hoodi.schedule, e.hash)) return false;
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
        for (hoodi.bootnodes) |b| {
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
                if (r.eth) |e| if (forkid.isChainHash(&hoodi.schedule, e.hash)) {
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
        if (!forkid.isChainHash(&hoodi.schedule, e.hash) or r.ip4 == null or r.tcp == null) {
            n_other += 1;
            continue;
        }
        if (m.addCandidate(.{ .ip = .v4(r.ip4.?), .udp = r.udp orelse 0, .tcp = r.tcp.?, .id = r.pubkey }, r.seq)) n_ok += 1;
    }
    try out.print("enrs      {s}: {d} Hoodi candidates added, {d} not Hoodi / no tcp, {d} bad records\n", .{ path, n_ok, n_other, n_bad });
    try out.flush();
}

