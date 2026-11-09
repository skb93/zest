//! Discovery thread for the node (same loop as `zest-p2p-sync`'s): discv4 from the network's
//! bootnodes (random-target lookups, ENR requests), feeding the peer manager with nodes whose
//! ENR `eth` fork id is a fork hash of our chain. The UDP socket is bound to an ephemeral
//! port on all interfaces (replies only: no fixed listening port is announced) unless the node
//! listens (`bind` / `listen_tcp`: the listening port, announced in the ENR).

const std = @import("std");
const p2p = @import("../p2p/p2p.zig");
const forkid = p2p.forkid;
const disc = p2p.disc;
const peers = p2p.peers;
const Io = std.Io;

pub const Bootnode = p2p.hoodi.Bootnode;

pub const Stats = struct {
    nodes: usize = 0,
    enrs: usize = 0,
    matching: usize = 0,
    fed: usize = 0,
    lookups: usize = 0,
    udp_in: u64 = 0,
    udp_out: u64 = 0,
    boot_bonded: usize = 0,
    external: ?p2p.discv4.Ip = null,
    err: ?anyerror = null,
};

pub const Discovery = struct {
    gpa: std.mem.Allocator,
    io: Io,
    sk: p2p.secp.SecretKey,
    mgr: *peers.Manager,
    schedule: *const forkid.Schedule,
    bootnodes: []const Bootnode,
    max_nodes: usize = 3000,
    /// UDP bind address (default: any interface, ephemeral port). With `listen_tcp` set (the
    /// node listens: `--p2p.listen`) this is the listening port and discv4 answers inbound
    /// packets and advertises tcp/udp (+ `enr_eth`) in its ENR (`disc.Options.listen_tcp`).
    bind: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) },
    listen_tcp: u16 = 0,
    enr_eth: ?forkid.ForkId = null,
    stop_flag: std.atomic.Value(bool) = .init(false),
    mu: Io.Mutex = .init,
    st: Stats = .{},
    thread: ?std.Thread = null,

    pub fn start(self: *Discovery) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    /// Stop the loop (it notices within ~1 s) and join.
    pub fn stop(self: *Discovery) void {
        self.stop_flag.store(true, .release);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    fn run(self: *Discovery) void {
        self.loop() catch |e| {
            self.mu.lockUncancelable(self.io);
            self.st.err = e;
            self.mu.unlock(self.io);
        };
    }

    pub fn stats(self: *Discovery) Stats {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.st;
    }

    fn feed(self: *Discovery, svc: *disc.Service, id: [32]u8) bool {
        const p = svc.peers.getPtr(id) orelse return false;
        const r = p.enr orelse return false;
        const e = r.eth orelse return false;
        if (!forkid.isChainHash(self.schedule, e.hash)) return false;
        var n = p.node;
        if (r.ip4) |ip| n.ip = .v4(ip);
        if (r.tcp) |t| n.tcp = t;
        if (n.tcp == 0) return false;
        return self.mgr.addCandidate(n, r.seq);
    }

    fn loop(self: *Discovery) !void {
        const gpa = self.gpa;
        var svc = try disc.Service.init(gpa, self.io, self.sk, self.bind, .{ .max_nodes = self.max_nodes, .listen_tcp = self.listen_tcp, .enr_eth = self.enr_eth });
        defer svc.deinit();
        var boot_ids: std.ArrayList([32]u8) = .empty;
        defer boot_ids.deinit(gpa);
        for (self.bootnodes) |b| {
            const pk = try p2p.hex.parseFixed(64, b.pubkey);
            try boot_ids.append(gpa, (try svc.addNode(.{ .ip = .v4(b.ip), .udp = b.udp, .tcp = b.tcp, .id = pk }, true)).?);
        }
        const nb = if (boot_ids.items.len > 0) try svc.bond(boot_ids.items, 3000) else 0;
        if (boot_ids.items.len > 0) try svc.requestEnrs(boot_ids.items, 2000);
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
        while (!self.stop_flag.load(.acquire)) {
            if (!blocked) if (svc.external_ip) |ip| {
                self.mgr.setBlockedIp(ip);
                blocked = true;
            };
            const c = self.mgr.counts();
            const want_more = c.fresh < 40;
            if (want_more and svc.peers.count() < self.max_nodes and boot_ids.items.len > 0) {
                var target = svc.pubkey;
                if (lookups > 0) {
                    const rk = try p2p.secp.generateSecretKey(self.io);
                    target = try p2p.secp.publicKey(&rk);
                }
                _ = try svc.lookup(&target, svc.nowMs() + 5000);
                lookups += 1;
            }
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
            } else {
                try svc.pollUntil(svc.nowMs() + 1000); // answer pings, nothing else to do
            }
            var st: Stats = .{ .nodes = svc.peers.count(), .fed = fed, .lookups = lookups, .udp_in = svc.stats.bytes_in, .udp_out = svc.stats.bytes_out, .boot_bonded = nb, .external = svc.external_ip };
            for (svc.peers.values()) |*p| {
                const r = p.enr orelse continue;
                st.enrs += 1;
                if (r.eth) |e| if (forkid.isChainHash(self.schedule, e.hash)) {
                    st.matching += 1;
                };
            }
            self.mu.lockUncancelable(self.io);
            self.st = st;
            self.mu.unlock(self.io);
        }
    }
};

/// `enr:` records (one per line, e.g. `tools/enrtree-fetch.py` output) whose `eth` fork id is
/// one of our chain's → candidates. Returns how many were added.
pub fn addEnrs(mgr: *peers.Manager, schedule: *const forkid.Schedule, text: []const u8) usize {
    var lines = std.mem.tokenizeAny(u8, text, "\r\n");
    var n_ok: usize = 0;
    while (lines.next()) |line| {
        const l = std.mem.trim(u8, line, " \t");
        if (!std.mem.startsWith(u8, l, "enr:")) continue;
        var buf: [p2p.enr.max_size]u8 = undefined;
        const rec = p2p.enr.decodeText(&buf, l) catch continue;
        const r = rec.record;
        const e = r.eth orelse continue;
        if (!forkid.isChainHash(schedule, e.hash) or r.ip4 == null or r.tcp == null) continue;
        if (mgr.addCandidate(.{ .ip = .v4(r.ip4.?), .udp = r.udp orelse 0, .tcp = r.tcp.?, .id = r.pubkey }, r.seq)) n_ok += 1;
    }
    return n_ok;
}

/// `enode://<128 hex>@a.b.c.d:port[?discport=N]` → a candidate (IPv4 only).
pub fn parseEnode(s: []const u8) !p2p.discv4.Node {
    if (!std.mem.startsWith(u8, s, "enode://")) return error.BadEnode;
    const rest = s["enode://".len..];
    const at = std.mem.indexOfScalar(u8, rest, '@') orelse return error.BadEnode;
    const id = p2p.hex.parseFixed(64, rest[0..at]) catch return error.BadEnode;
    var hp = rest[at + 1 ..];
    var udp: ?u16 = null;
    if (std.mem.indexOfScalar(u8, hp, '?')) |q| {
        const qs = hp[q + 1 ..];
        hp = hp[0..q];
        if (std.mem.startsWith(u8, qs, "discport=")) udp = std.fmt.parseInt(u16, qs["discport=".len..], 10) catch return error.BadEnode;
    }
    const colon = std.mem.lastIndexOfScalar(u8, hp, ':') orelse return error.BadEnode;
    const port = std.fmt.parseInt(u16, hp[colon + 1 ..], 10) catch return error.BadEnode;
    var ip: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, hp[0..colon], '.');
    for (&ip) |*o| o.* = std.fmt.parseInt(u8, it.next() orelse return error.BadEnode, 10) catch return error.BadEnode;
    if (it.next() != null) return error.BadEnode;
    return .{ .ip = .v4(ip), .udp = udp orelse port, .tcp = port, .id = id };
}

test "discovery: enode parsing" {
    const n = try parseEnode("enode://e9e62e53861ee404eaca33e5d3f110e6f6d45c34229ec8e83060b1b35959df8412267f1d73f0a37597b4e5c5c5cf1f69da8631c62d38da290139a7120ee15e37@65.21.201.146:30303?discport=30304");
    try std.testing.expectEqual(@as(u16, 30303), n.tcp);
    try std.testing.expectEqual(@as(u16, 30304), n.udp);
    try std.testing.expectEqual(@as(u8, 0xe9), n.id[0]);
    try std.testing.expectError(error.BadEnode, parseEnode("enode://zz@1.2.3.4:1"));
    try std.testing.expectError(error.BadEnode, parseEnode("enode://e9e62e53861ee404eaca33e5d3f110e6f6d45c34229ec8e83060b1b35959df8412267f1d73f0a37597b4e5c5c5cf1f69da8631c62d38da290139a7120ee15e37@1.2.3:30303"));
}
