//! zest-p2p-crawl: Hoodi live test. discv4 from the Hoodi bootnodes (bounded), ENR requests to
//! find nodes whose `eth` fork id is Hoodi's current one, then dial up to N of them one at a
//! time: RLPx + Hello + Status, download headers 0..H and their bodies from the first peer that
//! serves them (every header/body verified, hash chain from Hoodi genesis), cross-check the tip
//! hash with the other peers, Disconnect cleanly.
//!
//!   zest-p2p-crawl [--genesis genesis.json] [--out DIR] [--max-nodes 200] [--max-secs 300]
//!                  [--dial 5] [--headers 1000] [--want 200] [--skip <key16>,...] [--dial-boot 1] [--recent 1]
//!
//! Outbound only: one UDP socket on an ephemeral port (replies come back to it), at most one TCP
//! connection at a time, only public IPv4 endpoints, never our own external address.

const std = @import("std");
const zest = @import("zest");
const p2p = zest.p2p;
const hoodi = p2p.hoodi;
const forkid = p2p.forkid;
const disc = p2p.disc;
const eth = p2p.eth;
const session = p2p.session;
const keccak = zest.keccak.hash;
const Io = std.Io;

const client_id = "zest/v0.0.1-crawl";

const Opts = struct {
    genesis: ?[]const u8 = null,
    out: ?[]const u8 = null,
    max_nodes: usize = 200,
    max_secs: i64 = 300,
    dial: usize = 5,
    headers: u64 = 1000,
    /// Stop requesting ENRs once this many current-Hoodi dialable nodes are known.
    want: usize = 200,
    /// Comma-separated 16-hex node key prefixes not to dial (tried by an earlier run).
    skip: ?[]const u8 = null,
    /// `--dial-boot 1`: dial the bootnodes that list a TCP port first.
    dial_boot: bool = false,
    /// `--recent 1`: dial the highest ENR seq first. geth-family clients use a millisecond
    /// timestamp of the last record change (restart), and a recently restarted node is the most
    /// likely to have free inbound slots.
    recent: bool = false,
};

/// A dial candidate: endpoint from its (signed) ENR, plus the record's seq.
const Cand = struct {
    node: p2p.discv4.Node,
    seq: u64,

    fn newer(_: void, a: Cand, b: Cand) bool {
        return a.seq > b.seq;
    }
};

fn usage() noreturn {
    std.debug.print("usage: zest-p2p-crawl [--genesis genesis.json] [--out DIR] [--max-nodes N] [--max-secs S] [--dial N] [--headers H] [--want N]\n", .{});
    std.process.exit(2);
}

fn unixNow(io: Io) u64 {
    return @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
}

// --- genesis check ------------------------------------------------------------------------

fn parseNum(comptime T: type, s: []const u8) !T {
    if (std.mem.startsWith(u8, s, "0x")) return if (s.len == 2) 0 else std.fmt.parseInt(T, s[2..], 16);
    return std.fmt.parseInt(T, s, 10);
}

fn hexAlloc(ar: std.mem.Allocator, s: []const u8) ![]u8 {
    const t = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    const out = try ar.alloc(u8, t.len / 2);
    _ = try std.fmt.hexToBytes(out, t);
    return out;
}

/// State root of genesis.json's alloc, then the Hoodi genesis header around it.
fn genesisCheck(gpa: std.mem.Allocator, io: Io, path: []const u8, out: *Io.Writer) !bool {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const src = try Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(64 << 20));
    const root = try std.json.parseFromSliceLeaky(std.json.Value, ar, src, .{});
    const cfg = root.object.get("config").?.object;
    const alloc = root.object.get("alloc").?.object;
    var st = zest.evm.State.init(gpa);
    defer st.deinit();
    var it = alloc.iterator();
    while (it.next()) |kv| {
        const a = kv.value_ptr.object;
        var addr: [20]u8 = undefined;
        _ = try std.fmt.hexToBytes(&addr, kv.key_ptr.*[2..]);
        const acct = try st.getOrCreate(addr);
        if (a.get("balance")) |b| acct.balance = try parseNum(u256, b.string);
        if (a.get("nonce")) |n| acct.nonce = try parseNum(u64, n.string);
        if (a.get("code")) |c| {
            const code = try hexAlloc(ar, c.string);
            if (code.len > 0) {
                acct.code = code;
                acct.code_hash = keccak(code);
            }
        }
        if (a.get("storage")) |s| {
            var sit = s.object.iterator();
            while (sit.next()) |e| {
                const v = try parseNum(u256, e.value_ptr.string);
                if (v != 0) try acct.storage.put(gpa, try parseNum(u256, e.key_ptr.*), v);
            }
        }
    }
    st.endTx();
    const state_root = try st.stateRoot(gpa);
    const hdr = try hoodi.genesisHeader(ar, state_root);
    const h = keccak(hdr);
    const chain_id = cfg.get("chainId").?.integer;
    const ok = std.mem.eql(u8, &h, &hoodi.genesis_hash) and chain_id == hoodi.chain_id and
        try parseNum(u64, root.object.get("timestamp").?.string) == hoodi.genesis_time and
        cfg.get("pragueTime").?.integer == hoodi.prague_time and cfg.get("osakaTime").?.integer == hoodi.osaka_time and
        cfg.get("bpo1Time").?.integer == hoodi.bpo1_time and cfg.get("bpo2Time").?.integer == hoodi.bpo2_time;
    try out.print("genesis   {s}: {d} accounts, chainId {d}, state root 0x{x}\n          header hash 0x{x} — {s} (zest built-in 0x{x}; fork times {s})\n", .{
        path, alloc.count(), chain_id, &state_root, &h, if (std.mem.eql(u8, &h, &hoodi.genesis_hash)) "MATCH" else "MISMATCH", &hoodi.genesis_hash, if (ok) "match" else "CHECK",
    });
    var keys: [8][]const u8 = undefined;
    var nk: usize = 0;
    var cit = cfg.iterator();
    while (cit.next()) |kv| if (std.mem.endsWith(u8, kv.key_ptr.*, "Time") and nk < keys.len) {
        keys[nk] = kv.key_ptr.*;
        nk += 1;
    };
    try out.print("          time forks in genesis.json:", .{});
    for (keys[0..nk]) |k| try out.print(" {s}={d}", .{ k, cfg.get(k).?.integer });
    try out.print("\n", .{});
    try out.flush();
    return ok;
}

// --- discovery ----------------------------------------------------------------------------

const ForkCount = struct { id: forkid.ForkId, n: usize };

fn discover(gpa: std.mem.Allocator, io: Io, sk: p2p.secp.SecretKey, o: Opts, out: *Io.Writer, want_id: forkid.ForkId, found: *std.ArrayList(Cand)) !struct { in: u64, out: u64 } {
    const bind: Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
    var svc = try disc.Service.init(gpa, io, sk, bind, .{ .max_nodes = o.max_nodes });
    defer svc.deinit();
    const t0 = svc.nowMs();
    const deadline = t0 + o.max_secs * 1000;
    try out.print("discv4    udp socket on port {d} (ephemeral; replies only), node id 0x{x}\n", .{ svc.localPort(), &svc.table.self_id });

    var boot_ids: std.ArrayList([32]u8) = .empty;
    defer boot_ids.deinit(gpa);
    for (hoodi.bootnodes) |b| {
        const pk = try p2p.hex.parseFixed(64, b.pubkey);
        const id = (try svc.addNode(.{ .ip = .v4(b.ip), .udp = b.udp, .tcp = b.tcp, .id = pk }, true)).?;
        try boot_ids.append(gpa, id);
    }
    const nb = try svc.bond(boot_ids.items, 3000);
    try svc.requestEnrs(boot_ids.items, 2000);
    try out.print("bootnodes {d}/{d} bonded; external address seen by them: {f}\n", .{ nb, boot_ids.items.len, svc.external_ip orelse p2p.discv4.Ip{} });
    for (hoodi.bootnodes, boot_ids.items) |b, id| {
        const p = svc.peers.getPtr(id).?;
        try out.print("          {s:<28} {s}", .{ b.name, if (p.bonded()) "bonded" else "no pong" });
        if (p.enr) |r| {
            try out.print("  enr seq {d}", .{r.seq});
            if (r.eth) |e| try out.print(" eth 0x{x}/{d}", .{ &e.hash, e.next });
        }
        try out.print("\n", .{});
    }
    try out.flush();

    // Lookups: our own id first, then random targets, until enough nodes are known.
    var lookups: usize = 0;
    var stale: usize = 0;
    while (svc.peers.count() < o.max_nodes and svc.nowMs() < deadline and stale < 4 and lookups < 32) {
        var target = svc.pubkey;
        if (lookups > 0) {
            const rk = try p2p.secp.generateSecretKey(io);
            target = try p2p.secp.publicKey(&rk);
        }
        const before = svc.peers.count();
        const r = try svc.lookup(&target, deadline);
        lookups += 1;
        stale = if (svc.peers.count() == before) stale + 1 else 0;
        try out.print("lookup {d:>2}  rounds {d}  queried {d}  answered {d}  nodes known {d}  table {d}\n", .{ lookups, r.rounds, r.queried, r.responded, svc.peers.count(), svc.table.len() });
        try out.flush();
    }

    // ENR requests (bond first) until enough Hoodi nodes with a TCP port are found.
    var batch: std.ArrayList([32]u8) = .empty;
    defer batch.deinit(gpa);
    var matching: usize = 0;
    var i: usize = 0;
    const keys = svc.peers.keys();
    while (i < keys.len and svc.nowMs() < deadline) {
        batch.clearRetainingCapacity();
        while (i < keys.len and batch.items.len < 16) : (i += 1) {
            const p = svc.peers.getPtr(keys[i]).?;
            if (p.enr != null or !svc.contactable(&p.node)) continue;
            try batch.append(gpa, keys[i]);
        }
        if (batch.items.len == 0) break;
        _ = try svc.bond(batch.items, 1500);
        try svc.requestEnrs(batch.items, 1500);
        matching = 0;
        for (svc.peers.values()) |p| if (p.enr) |r| if (r.eth) |e| {
            if (std.mem.eql(u8, &e.hash, &want_id.hash) and e.next == want_id.next and (r.tcp orelse p.node.tcp) != 0) matching += 1;
        };
        if (matching >= o.want) break;
    }

    // Report.
    var bonded: usize = 0;
    var contactable: usize = 0;
    var with_enr: usize = 0;
    var with_eth: usize = 0;
    var counts: std.ArrayList(ForkCount) = .empty;
    defer counts.deinit(gpa);
    for (svc.peers.values()) |*p| {
        if (svc.contactable(&p.node)) contactable += 1;
        if (p.bonded()) bonded += 1;
        const r = p.enr orelse continue;
        with_enr += 1;
        const e = r.eth orelse continue;
        with_eth += 1;
        for (counts.items) |*c| {
            if (std.mem.eql(u8, &c.id.hash, &e.hash) and c.id.next == e.next) {
                c.n += 1;
                break;
            }
        } else try counts.append(gpa, .{ .id = e, .n = 1 });
        if (std.mem.eql(u8, &e.hash, &want_id.hash) and e.next == want_id.next) {
            var n = p.node;
            if (r.ip4) |ip| n.ip = .v4(ip);
            if (r.tcp) |t| n.tcp = t;
            if (n.tcp != 0 and n.ip.isPublicV4() and !(svc.external_ip != null and svc.external_ip.?.eql(n.ip))) try found.append(gpa, .{ .node = n, .seq = r.seq });
        }
    }
    std.mem.sort(ForkCount, counts.items, {}, struct {
        fn gt(_: void, a: ForkCount, b: ForkCount) bool {
            return a.n > b.n;
        }
    }.gt);
    const s = svc.stats;
    try out.print("discovery {d:.1} s: nodes seen {d} (contactable {d}), bonded {d}, ENRs {d} ({d} with eth entry, {d} bad), Hoodi-current & dialable {d}\n", .{
        @as(f64, @floatFromInt(svc.nowMs() - t0)) / 1000.0, svc.peers.count(), contactable, bonded, with_enr, with_eth, s.enr_bad, found.items.len,
    });
    try out.print("          udp out {d} pkts / {d} B, in {d} pkts / {d} B; rejected {d} (last {s}), unsolicited ignored {d}; answered: ping {d}, findnode {d}, enr {d}\n", .{
        s.pkts_out, s.bytes_out, s.pkts_in, s.bytes_in, s.rejected, if (s.last_reject) |e| @errorName(e) else "-", s.unsolicited, s.pings_answered, s.findnode_answered, s.enr_answered,
    });
    try out.print("          eth fork ids in ENRs (count, hash/next):\n", .{});
    for (counts.items[0..@min(counts.items.len, 12)]) |c| {
        const tag = if (std.mem.eql(u8, &c.id.hash, &want_id.hash) and c.id.next == want_id.next) "  <- Hoodi now (zest)" else if (std.mem.eql(u8, &c.id.hash, &forkid.forkId(&forkid.mainnet, std.math.maxInt(u64), unixNow(io)).hash)) "  (mainnet now)" else "";
        try out.print("            {d:>4}  0x{x}/{d}{s}\n", .{ c.n, &c.id.hash, c.id.next, tag });
    }
    try out.flush();
    return .{ .in = s.bytes_in, .out = s.bytes_out };
}

// --- download -----------------------------------------------------------------------------

const Chain = struct {
    headers: std.ArrayList(eth.Header) = .empty,
    bodies: std.ArrayList([]const u8) = .empty,
    txs: usize = 0,
    withdrawals: usize = 0,
};

fn download(peer: *session.Peer, ar: std.mem.Allocator, ch: *Chain, last: u64, out: *Io.Writer) !void {
    // Headers 0..last, verified per response and linked across responses from Hoodi genesis.
    while (ch.headers.items.len <= last) {
        const from: u64 = ch.headers.items.len;
        const n = @min(256, last + 1 - from);
        const hs = try peer.getHeaders(ar, .{ .origin = .{ .number = from }, .limit = n });
        if (hs.len == 0) return error.NoHeaders;
        if (from == 0) {
            if (!std.mem.eql(u8, &hs[0].hash, &hoodi.genesis_hash)) return error.WrongGenesis;
        } else if (!std.mem.eql(u8, &hs[0].parent_hash, &ch.headers.items[from - 1].hash)) return error.BrokenChain;
        try ch.headers.appendSlice(ar, hs);
        try out.print("          headers {d}..{d} ({d} fields) ok\n", .{ from, from + hs.len - 1, hs[0].fields });
        try out.flush();
    }
    // The other request shapes against the downloaded chain: by hash, reverse, skip.
    const tip = ch.headers.items[last];
    const rev = try peer.getHeaders(ar, .{ .origin = .{ .hash = tip.hash }, .limit = 5, .skip = 9, .reverse = true });
    for (rev, 0..) |h, j| if (!std.mem.eql(u8, &h.hash, &ch.headers.items[last - 10 * j].hash)) return error.ReverseMismatch;
    const fwd = try peer.getHeaders(ar, .{ .origin = .{ .number = 1 }, .limit = 4, .skip = 99 });
    for (fwd, 0..) |h, j| if (!std.mem.eql(u8, &h.hash, &ch.headers.items[1 + 100 * j].hash)) return error.SkipMismatch;
    try out.print("          by-hash reverse skip 9 ({d} headers) and forward skip 99 ({d}) match the chain\n", .{ rev.len, fwd.len });
    // Bodies.
    while (ch.bodies.items.len <= last) {
        const from = ch.bodies.items.len;
        const n = @min(128, last + 1 - from);
        const info = try ar.alloc(eth.BodyInfo, n);
        const bs = try peer.getBodies(ar, ch.headers.items[from .. from + n], info);
        if (bs.len == 0) return error.NoBodies;
        try ch.bodies.appendSlice(ar, bs);
        for (info[0..bs.len]) |x| {
            ch.txs += x.txs;
            ch.withdrawals += x.withdrawals;
        }
        try out.print("          bodies {d}..{d} ok (roots verified)\n", .{ from, from + bs.len - 1 });
        try out.flush();
    }
}

fn writeOut(io: Io, dir_path: []const u8, ch: *const Chain, ar: std.mem.Allocator) !void {
    var dir = try Io.Dir.cwd().createDirPathOpen(io, dir_path, .{});
    defer dir.close(io);
    var hb: std.ArrayList(u8) = .empty;
    for (ch.headers.items) |h| try hb.appendSlice(ar, h.raw);
    try dir.writeFile(io, .{ .sub_path = "hoodi-headers.rlp", .data = hb.items });
    var bb: std.ArrayList(u8) = .empty;
    for (ch.bodies.items) |b| try bb.appendSlice(ar, b);
    try dir.writeFile(io, .{ .sub_path = "hoodi-bodies.rlp", .data = bb.items });
    var hashes: std.ArrayList(u8) = .empty;
    for (ch.headers.items) |h| try hashes.print(ar, "{d} 0x{x}\n", .{ h.number, &h.hash });
    try dir.writeFile(io, .{ .sub_path = "hoodi-hashes.txt", .data = hashes.items });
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
        if (std.mem.eql(u8, a, "--genesis")) o.genesis = v else if (std.mem.eql(u8, a, "--out")) o.out = v else if (std.mem.eql(u8, a, "--max-nodes")) {
            o.max_nodes = @min(try std.fmt.parseInt(usize, v, 10), 200);
        } else if (std.mem.eql(u8, a, "--max-secs")) {
            o.max_secs = @min(try std.fmt.parseInt(i64, v, 10), 300);
        } else if (std.mem.eql(u8, a, "--dial")) {
            o.dial = @min(try std.fmt.parseInt(usize, v, 10), 5);
        } else if (std.mem.eql(u8, a, "--headers")) {
            o.headers = try std.fmt.parseInt(u64, v, 10);
        } else if (std.mem.eql(u8, a, "--want")) {
            o.want = try std.fmt.parseInt(usize, v, 10);
        } else if (std.mem.eql(u8, a, "--recent")) {
            o.recent = std.mem.eql(u8, v, "1");
        } else if (std.mem.eql(u8, a, "--dial-boot")) {
            o.dial_boot = std.mem.eql(u8, v, "1");
        } else if (std.mem.eql(u8, a, "--skip")) {
            o.skip = v;
        } else usage();
    }

    var obuf: [8192]u8 = undefined;
    var ow: Io.File.Writer = .init(.stdout(), io, &obuf);
    const out = &ow.interface;
    defer out.flush() catch {};

    const now = unixNow(io);
    const want_id = forkid.forkId(&hoodi.schedule, std.math.maxInt(u64), now);
    try out.print("hoodi     network {d}, genesis 0x{x}\n          fork id now (time {d}): 0x{x} next {d}; genesis-only 0x{x} next {d}\n", .{
        hoodi.network_id, &hoodi.genesis_hash, now, &want_id.hash, want_id.next, &forkid.forkId(&hoodi.schedule, 0, hoodi.genesis_time).hash, hoodi.prague_time,
    });
    if (o.genesis) |g| _ = try genesisCheck(gpa, io, g, out);
    try out.flush();

    const sk = try p2p.secp.generateSecretKey(io);
    const our_pub = try p2p.secp.publicKey(&sk);
    var found: std.ArrayList(Cand) = .empty;
    defer found.deinit(gpa);
    const udp = try discover(gpa, io, sk, o, out, want_id, &found);

    // Dial phase: one TCP connection at a time.
    const net: session.Network = .{ .network_id = hoodi.network_id, .schedule = &hoodi.schedule, .genesis_td = hoodi.genesis_td };
    var ch: Chain = .{};
    var downloaded = false;
    var tcp_in: u64 = 0;
    var tcp_out: u64 = 0;
    var status_ok: usize = 0;
    var dialled: usize = 0;
    var tip_agree: usize = 0;
    // Random order, minus the --skip'ped key prefixes (peers an earlier run already tried).
    var rng_seed: [8]u8 = undefined;
    io.random(&rng_seed);
    var prng: std.Random.DefaultPrng = .init(std.mem.readInt(u64, &rng_seed, .little));
    prng.random().shuffle(Cand, found.items);
    if (o.recent) std.mem.sort(Cand, found.items, {}, Cand.newer);
    if (o.dial_boot) for (hoodi.bootnodes) |b| if (b.tcp != 0) {
        // Official Hoodi enodes with a TCP port go first (their fork id is not checked by ENR).
        try found.insert(gpa, 0, .{ .node = .{ .ip = .v4(b.ip), .udp = b.udp, .tcp = b.tcp, .id = try p2p.hex.parseFixed(64, b.pubkey) }, .seq = 0 });
    };
    for (found.items) |cand| {
        const n = cand.node;
        if (dialled == o.dial) break;
        var hexid: [16]u8 = undefined;
        _ = std.fmt.bufPrint(&hexid, "{x}", .{n.id[0..8]}) catch unreachable;
        if (o.skip) |s| if (std.mem.indexOf(u8, s, &hexid) != null) continue;
        dialled += 1;
        const addr = n.ip.toAddress(n.tcp).?;
        try out.print("dial {d}    {f} id 0x{x}.. enr seq {d}\n", .{ dialled, addr, n.id[0..8], cand.seq });
        try out.flush();
        const t0 = Io.Clock.awake.now(io).nanoseconds;
        const peer = session.Peer.dial(gpa, io, addr, n.id, sk, 10_000) catch |e| {
            try out.print("          dial/handshake failed: {s}\n", .{@errorName(e)});
            continue;
        };
        defer {
            tcp_in += peer.bytesIn();
            tcp_out += peer.bytesOut();
            peer.close();
        }
        peer.hello(client_id, our_pub) catch |e| {
            try out.print("          hello failed: {s}{s}{s}\n", .{ @errorName(e), if (peer.disconnect_reason != null) " reason " else "", if (peer.disconnect_reason) |r| @tagName(r) else "" });
            continue;
        };
        try out.print("          client \"{s}\"  caps", .{peer.client_id});
        for (peer.caps()) |c| try out.print(" {s}/{d}", .{ c.name, c.version });
        try out.print("  -> eth/{d}\n", .{peer.eth_version});
        const verdict = peer.exchangeStatus(net, unixNow(io)) catch |e| {
            try out.print("          status failed: {s}{s}{s} (read: {s})\n", .{ @errorName(e), if (peer.disconnect_reason != null) " reason " else "", if (peer.disconnect_reason) |r| @tagName(r) else "", if (peer.readError()) |x| @errorName(x) else "-" });
            continue;
        };
        const ps = peer.status;
        try out.print("          status eth/{d} network {d} genesis ok, fork id 0x{x}/{d} ({s})", .{ ps.version, ps.network_id, &ps.fork_id.hash, ps.fork_id.next, @tagName(verdict) });
        if (ps.version >= 69) try out.print(", blocks {d}..{d}", .{ ps.earliest, ps.latest });
        try out.print(", {d} ms\n", .{@divFloor(Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms)});
        try out.flush();
        if (verdict != .ok) {
            peer.disconnect(.useless_peer);
            continue;
        }
        status_ok += 1;
        if (!downloaded) {
            download(peer, arena, &ch, o.headers, out) catch |e| {
                try out.print("          download stopped: {s} (read: {s}; have {d} headers, {d} bodies)\n", .{ @errorName(e), if (peer.readError()) |x| @errorName(x) else "-", ch.headers.items.len, ch.bodies.items.len });
                peer.disconnect(.client_quitting);
                continue;
            };
            downloaded = true;
            tip_agree += 1;
            try out.print("          chain 0..{d} verified from Hoodi genesis: {d} txs, {d} withdrawals; ping answered {d}, requests answered {d}, gossip skipped {d}\n", .{ o.headers, ch.txs, ch.withdrawals, peer.pings_answered, peer.requests_answered, peer.gossip_skipped });
        } else {
            const hs = peer.getHeaders(arena, .{ .origin = .{ .number = o.headers }, .limit = 1 }) catch |e| {
                try out.print("          tip cross-check failed: {s}\n", .{@errorName(e)});
                peer.disconnect(.client_quitting);
                continue;
            };
            const agree = hs.len == 1 and std.mem.eql(u8, &hs[0].hash, &ch.headers.items[o.headers].hash);
            if (agree) tip_agree += 1;
            try out.print("          block {d} hash cross-check: {s}\n", .{ o.headers, if (agree) "same" else "DIFFERENT" });
        }
        peer.disconnect(.client_quitting);
        try out.print("          sent Disconnect(client_quitting); in {d} B, out {d} B\n", .{ peer.bytesIn(), peer.bytesOut() });
        try out.flush();
    }

    try out.print("summary   dialled {d}, Status ok {d}, chain downloaded {s}, peers agreeing on block {d}: {d}\n", .{ dialled, status_ok, if (downloaded) "yes" else "no", o.headers, tip_agree });
    try out.print("          traffic: udp {d} B in / {d} B out, tcp {d} B in / {d} B out\n", .{ udp.in, udp.out, tcp_in, tcp_out });
    if (downloaded) if (o.out) |dir| {
        try writeOut(io, dir, &ch, arena);
        try out.print("          wrote {s}/hoodi-headers.rlp, hoodi-bodies.rlp, hoodi-hashes.txt\n", .{dir});
    };
}
