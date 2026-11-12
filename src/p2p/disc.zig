//! discv4 over UDP: one socket, single-threaded. Bonding (endpoint proof), FindNode lookups
//! (α = 3, k = 16), ENR requests (EIP-868), and replies to the peers we talk to.
//!
//! Contact policy (outbound client): only public unicast IPv4 endpoints are ever sent to, never
//! our own external address (learnt from Pong `to`), and — unless `accept_unsolicited` — packets
//! are only answered when they come from the endpoint of a node we have pinged ourselves.

const std = @import("std");
const keccak = @import("../keccak.zig").hash;
const secp = @import("secp.zig");
const enr = @import("enr.zig");
const v4 = @import("discv4.zig");
const Allocator = std.mem.Allocator;
const Node = v4.Node;
const Ip = v4.Ip;
const Id = [32]u8;

pub const alpha = 3;
pub const k = v4.bucket_size;
/// Nodes taken from the Neighbors answers to one FindNode (a bucket's worth, as go-ethereum).
pub const k_nodes_per_findnode = k;

pub const Options = struct {
    /// Answer Ping/FindNode/ENRRequest from nodes we never pinged (a listener; tests only).
    accept_unsolicited: bool = false,
    /// Allow loopback/private endpoints (tests only).
    allow_private: bool = false,
    /// Stop adding nodes learnt from Neighbors once this many are known.
    max_nodes: usize = 200,
    /// We listen for devp2p TCP on this port (0 = outbound only). Then — and only then — our
    /// ENR carries `tcp` + `udp` (+ `ip` once the external address is known from Pongs, + the
    /// `eth` fork id if given), Pings announce the TCP port, and Ping / FindNode / ENRRequest
    /// from nodes we never contacted are answered (from public endpoints only, unless
    /// `allow_private`), like any discv4 listener.
    listen_tcp: u16 = 0,
    /// `eth` ENR entry (fork id) while listening.
    enr_eth: ?@import("forkid.zig").ForkId = null,
};

pub const Peer = struct {
    node: Node,
    ping_hash: ?[32]u8 = null,
    ping_sent: i64 = 0,
    pings_sent: u8 = 0,
    /// Last valid Pong (ms, awake clock); 0 = never (not bonded).
    pong_at: i64 = 0,
    /// Last Ping from them that we answered; 0 = never.
    they_pinged_at: i64 = 0,
    enr_seq: ?u64 = null,
    findnode_at: i64 = 0,
    neighbors_pkts: u32 = 0,
    last_neighbors_at: i64 = 0,
    /// Nodes taken from Neighbors since the last FindNode to this peer (≤ k_nodes_per_findnode).
    findnode_got: u32 = 0,
    enr_req_hash: ?[32]u8 = null,
    enr_req_at: i64 = 0,
    enr: ?enr.Record = null,
    enr_err: ?anyerror = null,
    from_boot: bool = false,

    pub fn bonded(self: *const Peer) bool {
        return self.pong_at != 0;
    }
};

pub const Stats = struct {
    pkts_out: u64 = 0,
    bytes_out: u64 = 0,
    pkts_in: u64 = 0,
    bytes_in: u64 = 0,
    rejected: u64 = 0,
    unsolicited: u64 = 0,
    pings_answered: u64 = 0,
    pongs: u64 = 0,
    neighbors_pkts: u64 = 0,
    neighbors_nodes: u64 = 0,
    enr_ok: u64 = 0,
    enr_bad: u64 = 0,
    findnode_answered: u64 = 0,
    enr_answered: u64 = 0,
    last_reject: ?anyerror = null,
};

pub const Service = struct {
    gpa: Allocator,
    io: std.Io,
    sock: std.Io.net.Socket,
    sk: secp.SecretKey,
    pubkey: secp.PublicKey,
    table: v4.Table,
    peers: std.AutoArrayHashMapUnmanaged(Id, Peer) = .empty,
    our_enr: []u8,
    enr_seq: u64 = 1,
    external_ip: ?Ip = null,
    opts: Options,
    stats: Stats = .{},
    /// Candidates of the running lookup (ids), fed by Neighbors.
    lookup_cands: ?*std.ArrayList(Id) = null,
    rbuf: [v4.max_packet + 64]u8 = undefined,
    nodes_buf: [v4.max_neighbors]Node = undefined,

    pub fn init(gpa: Allocator, io: std.Io, sk: secp.SecretKey, bind: std.Io.net.IpAddress, opts: Options) !Service {
        const pubkey = try secp.publicKey(&sk);
        const sock = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer sock.close(io);
        var s: Service = .{
            .gpa = gpa,
            .io = io,
            .sock = sock,
            .sk = sk,
            .pubkey = pubkey,
            .table = .init(&pubkey),
            .our_enr = &.{},
            .opts = opts,
        };
        s.our_enr = try s.encodeOurEnr();
        return s;
    }

    /// Our record at `enr_seq`: id + key only, or (listening) + ip / tcp / udp / eth.
    fn encodeOurEnr(self: *const Service) ![]u8 {
        if (self.opts.listen_tcp == 0) return enr.encode(self.gpa, &self.sk, self.enr_seq, &.{});
        var ip_v: [5]u8 = undefined;
        var tcp_v: [3]u8 = undefined;
        var udp_v: [3]u8 = undefined;
        var eth_v: [16]u8 = undefined;
        var pairs: [4]enr.Pair = undefined;
        var n: usize = 0;
        if (self.external_ip) |ip| if (ip.len == 4) {
            ip_v[0] = 0x84;
            @memcpy(ip_v[1..5], ip.b[0..4]);
            pairs[n] = .{ .key = "ip", .value = &ip_v };
            n += 1;
        };
        pairs[n] = .{ .key = "tcp", .value = portRlp(&tcp_v, self.opts.listen_tcp) };
        n += 1;
        pairs[n] = .{ .key = "udp", .value = portRlp(&udp_v, self.localPort()) };
        n += 1;
        if (self.opts.enr_eth) |f| {
            // [[fork-hash, fork-next]]
            var inner: [14]u8 = undefined;
            inner[0] = 0x84;
            @memcpy(inner[1..5], &f.hash);
            var nb: [8]u8 = undefined;
            std.mem.writeInt(u64, &nb, f.next, .big);
            const lz = for (nb, 0..) |b, i| {
                if (b != 0) break i;
            } else 8;
            var len: usize = 5;
            const nx = nb[lz..];
            if (nx.len == 0) {
                inner[len] = 0x80;
                len += 1;
            } else if (nx.len == 1 and nx[0] < 0x80) {
                inner[len] = nx[0];
                len += 1;
            } else {
                inner[len] = @intCast(0x80 + nx.len);
                @memcpy(inner[len + 1 ..][0..nx.len], nx);
                len += 1 + nx.len;
            }
            eth_v[0] = @intCast(0xc0 + len + 1);
            eth_v[1] = @intCast(0xc0 + len);
            @memcpy(eth_v[2..][0..len], inner[0..len]);
            pairs[n] = .{ .key = "eth", .value = eth_v[0 .. len + 2] };
            n += 1;
        }
        return enr.encode(self.gpa, &self.sk, self.enr_seq, pairs[0..n]);
    }

    fn portRlp(buf: *[3]u8, p: u16) []const u8 {
        if (p == 0) {
            buf[0] = 0x80;
            return buf[0..1];
        }
        if (p < 0x80) {
            buf[0] = @intCast(p);
            return buf[0..1];
        }
        if (p < 0x100) {
            buf[0] = 0x81;
            buf[1] = @intCast(p);
            return buf[0..2];
        }
        buf[0] = 0x82;
        std.mem.writeInt(u16, buf[1..3], p, .big);
        return buf[0..3];
    }

    /// Listening: the external address became known → new record (seq + 1).
    fn refreshEnr(self: *Service) void {
        if (self.opts.listen_tcp == 0) return;
        self.enr_seq += 1;
        const e = self.encodeOurEnr() catch {
            self.enr_seq -= 1;
            return;
        };
        self.gpa.free(self.our_enr);
        self.our_enr = e;
    }

    pub fn listening(self: *const Service) bool {
        return self.opts.listen_tcp != 0;
    }

    pub fn deinit(self: *Service) void {
        self.sock.close(self.io);
        self.peers.deinit(self.gpa);
        self.gpa.free(self.our_enr);
    }

    pub fn nowMs(self: *const Service) i64 {
        return @intCast(@divFloor(std.Io.Clock.awake.now(self.io).nanoseconds, std.time.ns_per_ms));
    }

    fn unixNow(self: *const Service) u64 {
        return @intCast(@divFloor(std.Io.Clock.real.now(self.io).nanoseconds, std.time.ns_per_s));
    }

    pub fn localPort(self: *const Service) u16 {
        return self.sock.address.getPort();
    }

    /// May we send to this endpoint at all?
    pub fn contactable(self: *const Service, n: *const Node) bool {
        if (n.udp == 0) return false;
        if (n.ip.len != 4) return false; // IPv4 socket
        if (!self.opts.allow_private and !n.ip.isPublicV4()) return false;
        if (self.external_ip) |e| if (e.eql(n.ip)) return false;
        return true;
    }

    /// Record a node (bootnode or learnt). Returns its id, or null if it is us.
    pub fn addNode(self: *Service, n: Node, boot: bool) !?Id {
        const id = keccak(&n.id);
        if (std.mem.eql(u8, &id, &self.table.self_id)) return null;
        const gop = try self.peers.getOrPut(self.gpa, id);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .node = n, .from_boot = boot };
            if (self.contactable(&n)) _ = self.table.add(n);
        }
        return id;
    }

    fn send(self: *Service, n: *const Node, p: v4.Packet) !v4.Encoded {
        var out: [v4.max_packet]u8 = undefined;
        const e = try v4.encode(&out, &self.sk, p);
        const addr = n.ip.toAddress(n.udp) orelse return error.BadAddress;
        try self.sock.send(self.io, &addr, e.bytes);
        self.stats.pkts_out += 1;
        self.stats.bytes_out += e.bytes.len;
        return e;
    }

    fn exp(self: *const Service) u64 {
        return self.unixNow() + v4.expiration_s;
    }

    fn ourEndpoint(self: *const Service) v4.Endpoint {
        return .{ .ip = Ip.fromAddress(self.sock.address), .udp = self.localPort(), .tcp = self.opts.listen_tcp };
    }

    pub fn ping(self: *Service, id: *const Id) !void {
        const p = self.peers.getPtr(id.*) orelse return;
        if (!self.contactable(&p.node)) return;
        const e = try self.send(&p.node, .{ .ping = .{ .from = self.ourEndpoint(), .to = p.node.endpoint(), .expiration = self.exp(), .enr_seq = self.enr_seq } });
        p.ping_hash = e.hash;
        p.ping_sent = self.nowMs();
        p.pings_sent +|= 1;
    }

    pub fn findNode(self: *Service, id: *const Id, target: *const secp.PublicKey) !void {
        const p = self.peers.getPtr(id.*) orelse return;
        if (!p.bonded() or !self.contactable(&p.node)) return;
        _ = try self.send(&p.node, .{ .find_node = .{ .target = target.*, .expiration = self.exp() } });
        p.findnode_at = self.nowMs();
        p.findnode_got = 0;
    }

    pub fn requestEnr(self: *Service, id: *const Id) !void {
        const p = self.peers.getPtr(id.*) orelse return;
        if (!p.bonded() or !self.contactable(&p.node)) return;
        const e = try self.send(&p.node, .{ .enr_request = .{ .expiration = self.exp() } });
        p.enr_req_hash = e.hash;
        p.enr_req_at = self.nowMs();
    }

    /// Receive and handle packets until `deadline_ms` (awake clock) or the first timeout.
    pub fn pollUntil(self: *Service, deadline_ms: i64) !void {
        while (true) {
            const left = deadline_ms - self.nowMs();
            if (left <= 0) return;
            const to: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } };
            const msg = self.sock.receiveTimeout(self.io, &self.rbuf, to) catch |e| switch (e) {
                error.Timeout => return,
                else => return e,
            };
            self.stats.pkts_in += 1;
            self.stats.bytes_in += msg.data.len;
            if (msg.flags.trunc) {
                self.stats.rejected += 1;
                continue;
            }
            self.handle(msg.data, msg.from) catch |err| {
                self.stats.rejected += 1;
                self.stats.last_reject = err;
            };
        }
    }

    fn handle(self: *Service, data: []const u8, from: std.Io.net.IpAddress) !void {
        const d = try v4.decode(data, self.unixNow(), &self.nodes_buf);
        const id = keccak(&d.sender);
        // Our own packet sent back to us (captured / reflected): `addNode` refuses our id, so the
        // lookup below would stay null (Gemini review 2026-11-12 #1: one UDP packet = crash).
        if (std.mem.eql(u8, &id, &self.table.self_id)) return error.SelfPacket;
        const from_ip = Ip.fromAddress(from);
        const from_port = from.getPort();
        var p = self.peers.getPtr(id);
        const known_ep = if (p) |x| x.ping_sent != 0 and x.node.ip.eql(from_ip) and x.node.udp == from_port else false;
        if (!known_ep) {
            if (!self.opts.accept_unsolicited and !self.listening()) {
                self.stats.unsolicited += 1;
                return;
            }
            // A listener still never talks to private / loopback / our own endpoints.
            const from_node: Node = .{ .ip = from_ip, .udp = from_port, .tcp = 0, .id = d.sender };
            if (!self.contactable(&from_node)) {
                self.stats.unsolicited += 1;
                return;
            }
            if (p == null) {
                if (d.packet != .ping) {
                    self.stats.unsolicited += 1;
                    return;
                }
                // Unsolicited pings must not fill the node set (then lookups stop for good and the
                // map grows without bound: review #10).
                if (self.peers.count() >= self.opts.max_nodes) {
                    self.stats.unsolicited += 1;
                    return;
                }
                _ = try self.addNode(.{ .ip = from_ip, .udp = from_port, .tcp = d.packet.ping.from.tcp, .id = d.sender }, false);
                p = self.peers.getPtr(id);
            }
        }
        const peer = p orelse return error.UnknownSender;
        const now = self.nowMs();
        switch (d.packet) {
            .ping => |x| {
                const reply_to: Node = .{ .ip = from_ip, .udp = from_port, .tcp = x.from.tcp, .id = d.sender };
                _ = try self.send(&reply_to, .{ .pong = .{ .to = reply_to.endpoint(), .ping_hash = d.hash, .expiration = self.exp(), .enr_seq = self.enr_seq } });
                peer.they_pinged_at = now;
                self.stats.pings_answered += 1;
                if (!peer.bonded() and peer.ping_hash == null) try self.ping(&id);
            },
            .pong => |x| {
                const want = peer.ping_hash orelse return error.UnsolicitedPong;
                if (!std.mem.eql(u8, &want, &x.ping_hash)) return error.PongHashMismatch;
                peer.ping_hash = null;
                peer.pong_at = now;
                peer.enr_seq = x.enr_seq;
                self.stats.pongs += 1;
                if (self.external_ip == null and x.to.ip.len == 4 and x.to.ip.isPublicV4()) {
                    self.external_ip = x.to.ip;
                    self.refreshEnr();
                }
            },
            .find_node => |x| {
                if (!peer.bonded()) return error.NotBonded;
                var near: [12]v4.Table.Entry = undefined;
                const got = self.table.closest(&keccak(&x.target), &near);
                var ns: [12]Node = undefined;
                for (got, 0..) |e, i| ns[i] = e.node;
                _ = try self.send(&peer.node, .{ .neighbors = .{ .nodes = ns[0..got.len], .expiration = self.exp() } });
                self.stats.findnode_answered += 1;
            },
            .neighbors => |x| {
                if (peer.findnode_at == 0 or now - peer.findnode_at > 10_000) return error.UnsolicitedNeighbors;
                peer.neighbors_pkts += 1;
                peer.last_neighbors_at = now;
                self.stats.neighbors_pkts += 1;
                self.stats.neighbors_nodes += x.nodes.len;
                // `addNode` grows `self.peers`, which invalidates `peer` (a pointer into that map):
                // count in a local and write it back through a fresh lookup. (The first version
                // read `peer.findnode_got` inside the loop: a segfault on the mainnet soak, and
                // silent memory corruption in ReleaseFast.)
                var got_n = peer.findnode_got;
                defer if (self.peers.getPtr(id)) |pp| {
                    pp.findnode_got = got_n;
                };
                for (x.nodes) |n| {
                    if (self.peers.count() >= self.opts.max_nodes) break;
                    // One FindNode is answered with at most a bucket of nodes, however many
                    // Neighbors packets arrive (else one responder fills `max_nodes`: S5).
                    if (got_n >= k_nodes_per_findnode) break;
                    got_n += 1;
                    const nid = keccak(&n.id);
                    const fresh = !self.peers.contains(nid);
                    const got = try self.addNode(n, false) orelse continue;
                    if (fresh and self.contactable(&n)) if (self.lookup_cands) |c| try c.append(self.gpa, got);
                }
            },
            .enr_request => {
                if (!peer.bonded()) return error.NotBonded;
                _ = try self.send(&peer.node, .{ .enr_response = .{ .request_hash = d.hash, .record = self.our_enr } });
                self.stats.enr_answered += 1;
            },
            .enr_response => |x| {
                const want = peer.enr_req_hash orelse return error.UnsolicitedEnr;
                if (!std.mem.eql(u8, &want, &x.request_hash)) return error.EnrHashMismatch;
                peer.enr_req_hash = null;
                const rec = enr.decode(x.record) catch |e| {
                    peer.enr_err = e;
                    self.stats.enr_bad += 1;
                    return e;
                };
                if (!std.mem.eql(u8, &rec.pubkey, &d.sender)) {
                    peer.enr_err = error.EnrKeyMismatch;
                    self.stats.enr_bad += 1;
                    return error.EnrKeyMismatch;
                }
                peer.enr = rec;
                self.stats.enr_ok += 1;
            },
        }
    }

    /// Ping every not-yet-bonded node in `ids`; wait (≤ timeout) for Pongs and for each bonded
    /// node's own Ping (geth needs our Pong before it answers FindNode), or 500 ms after its Pong.
    pub fn bond(self: *Service, ids: []const Id, timeout_ms: i64) !usize {
        const start = self.nowMs();
        for (ids) |*id| {
            const p = self.peers.getPtr(id.*) orelse continue;
            if (!p.bonded() and self.contactable(&p.node)) try self.ping(id);
        }
        while (self.nowMs() - start < timeout_ms) {
            var waiting = false;
            const now = self.nowMs();
            for (ids) |id| {
                const p = self.peers.getPtr(id) orelse continue;
                if (!self.contactable(&p.node)) continue;
                if (!p.bonded()) {
                    waiting = true;
                } else if (p.they_pinged_at == 0 and now - p.pong_at < 500) waiting = true;
            }
            if (!waiting) break;
            try self.pollUntil(@min(start + timeout_ms, self.nowMs() + 50));
        }
        var n: usize = 0;
        for (ids) |id| if (self.peers.getPtr(id)) |p| {
            if (p.bonded()) n += 1 else p.ping_hash = null; // timed out
        };
        return n;
    }

    /// FindNode(target) to the bonded nodes in `ids`; wait until each answered and 300 ms passed
    /// without another Neighbors packet, or the timeout.
    pub fn queryNeighbors(self: *Service, ids: []const Id, target: *const secp.PublicKey, timeout_ms: i64) !void {
        const start = self.nowMs();
        for (ids) |*id| try self.findNode(id, target);
        while (self.nowMs() - start < timeout_ms) {
            var waiting = false;
            const now = self.nowMs();
            for (ids) |id| {
                const p = self.peers.getPtr(id) orelse continue;
                if (p.findnode_at < start) continue;
                if (p.last_neighbors_at < start or now - p.last_neighbors_at < 300) waiting = true;
            }
            if (!waiting) break;
            try self.pollUntil(@min(start + timeout_ms, self.nowMs() + 50));
        }
    }

    /// ENRRequest to the bonded nodes in `ids`; wait for the answers (≤ timeout).
    pub fn requestEnrs(self: *Service, ids: []const Id, timeout_ms: i64) !void {
        const start = self.nowMs();
        for (ids) |*id| try self.requestEnr(id);
        while (self.nowMs() - start < timeout_ms) {
            var waiting = false;
            for (ids) |id| if (self.peers.getPtr(id)) |p| {
                if (p.enr_req_hash != null) waiting = true;
            };
            if (!waiting) break;
            try self.pollUntil(@min(start + timeout_ms, self.nowMs() + 50));
        }
        for (ids) |id| if (self.peers.getPtr(id)) |p| {
            p.enr_req_hash = null;
        };
    }

    pub const LookupResult = struct { queried: usize = 0, responded: usize = 0, rounds: usize = 0 };

    /// Iterative Kademlia lookup of `target`: query α of the k closest unqueried candidates per
    /// round until the k closest known have all been queried, `max_nodes` are known, or the
    /// deadline passes.
    pub fn lookup(self: *Service, target: *const secp.PublicKey, deadline_ms: i64) !LookupResult {
        const tid = keccak(target);
        var cands: std.ArrayList(Id) = .empty;
        defer cands.deinit(self.gpa);
        var queried: std.AutoHashMapUnmanaged(Id, void) = .empty;
        defer queried.deinit(self.gpa);
        var seed: [k]v4.Table.Entry = undefined;
        for (self.table.closest(&tid, &seed)) |e| try cands.append(self.gpa, e.id);
        self.lookup_cands = &cands;
        defer self.lookup_cands = null;
        var res: LookupResult = .{};
        while (self.nowMs() < deadline_ms and self.peers.count() < self.opts.max_nodes) {
            std.mem.sort(Id, cands.items, &tid, struct {
                fn lt(t: *const Id, a: Id, b: Id) bool {
                    return v4.closer(t, &a, &b);
                }
            }.lt);
            // dedupe (sorted ⇒ equal ids adjacent)
            var w: usize = 0;
            for (cands.items, 0..) |c, i| {
                if (i > 0 and std.mem.eql(u8, &c, &cands.items[w - 1])) continue;
                cands.items[w] = c;
                w += 1;
            }
            cands.shrinkRetainingCapacity(w);
            var pick: [alpha]Id = undefined;
            var np: usize = 0;
            for (cands.items[0..@min(k, cands.items.len)]) |c| {
                if (np == alpha) break;
                if (queried.contains(c)) continue;
                try queried.put(self.gpa, c, {});
                pick[np] = c;
                np += 1;
            }
            if (np == 0) break;
            res.rounds += 1;
            res.queried += np;
            const left = deadline_ms - self.nowMs();
            _ = try self.bond(pick[0..np], @min(1500, left));
            try self.queryNeighbors(pick[0..np], target, @min(1500, @max(0, deadline_ms - self.nowMs())));
            for (pick[0..np]) |id| {
                const p = self.peers.getPtr(id).?;
                if (p.neighbors_pkts > 0) res.responded += 1 else {
                    // unresponsive: out of consideration (and out of the table)
                    _ = self.table.remove(&id);
                }
            }
        }
        return res;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

fn serveThread(s: *Service, until: i64) void {
    s.pollUntil(until) catch |e| std.debug.panic("serve: {s}", .{@errorName(e)});
}

test "loopback: bond, FindNode/Neighbors, ENR request between three nodes" {
    const gpa = testing.allocator;
    const io = testing.io;
    const lo: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const opts: Options = .{ .allow_private = true, .accept_unsolicited = true };
    var a = try Service.init(gpa, io, @splat(0x11), lo, .{ .allow_private = true });
    defer a.deinit();
    var b = try Service.init(gpa, io, @splat(0x22), lo, opts);
    defer b.deinit();
    var c = try Service.init(gpa, io, @splat(0x33), lo, opts);
    defer c.deinit();
    const node = struct {
        fn of(s: *const Service) Node {
            return .{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = s.localPort(), .tcp = 0, .id = s.pubkey };
        }
    }.of;

    // C serves while B bonds with it (B learns C into its table).
    {
        const t = try std.Thread.spawn(.{}, serveThread, .{ &c, c.nowMs() + 1500 });
        defer t.join();
        const cid = (try b.addNode(node(&c), false)).?;
        try testing.expectEqual(@as(usize, 1), try b.bond(&.{cid}, 1000));
        try testing.expect(b.peers.getPtr(cid).?.they_pinged_at != 0); // C pinged back (endpoint proof)
    }
    try testing.expectEqual(@as(usize, 1), b.table.len());

    // B and C serve while A bonds with B, asks B for neighbours of A, then B's record.
    const tb = try std.Thread.spawn(.{}, serveThread, .{ &b, b.nowMs() + 3000 });
    defer tb.join();
    const tc = try std.Thread.spawn(.{}, serveThread, .{ &c, c.nowMs() + 3000 });
    defer tc.join();
    const bid = (try a.addNode(node(&b), true)).?;
    try testing.expectEqual(@as(usize, 1), try a.bond(&.{bid}, 1000));
    try a.queryNeighbors(&.{bid}, &a.pubkey, 1000);
    const cid = keccak(&c.pubkey);
    try testing.expect(a.peers.contains(cid)); // learnt C from B's Neighbors
    try a.requestEnrs(&.{bid}, 1000);
    const rec = a.peers.getPtr(bid).?.enr orelse return error.NoEnr;
    try testing.expectEqual(b.pubkey, rec.pubkey);
    // A lookup from A reaches C too (bond + FindNode to C).
    const res = try a.lookup(&a.pubkey, a.nowMs() + 1500);
    try testing.expect(res.queried >= 1);
    try testing.expect(a.peers.getPtr(cid).?.bonded());
    try testing.expectEqual(@as(u64, 0), a.stats.rejected);
    try testing.expectEqual(@as(u64, 0), a.stats.unsolicited);
}

test "unsolicited packets are ignored by an outbound-only service" {
    const gpa = testing.allocator;
    const io = testing.io;
    const lo: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var a = try Service.init(gpa, io, @splat(0x44), lo, .{ .allow_private = true });
    defer a.deinit();
    var b = try Service.init(gpa, io, @splat(0x55), lo, .{ .allow_private = true });
    defer b.deinit();
    // B pings A, but A never pinged B: A must not answer (B never bonds).
    const aid = (try b.addNode(.{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = a.localPort(), .tcp = 0, .id = a.pubkey }, false)).?;
    try b.ping(&aid);
    try a.pollUntil(a.nowMs() + 300);
    try testing.expectEqual(@as(u64, 1), a.stats.unsolicited);
    try testing.expectEqual(@as(u64, 0), a.stats.pkts_out);
    // Private endpoints are not contactable without allow_private.
    var c = try Service.init(gpa, io, @splat(0x66), lo, .{});
    defer c.deinit();
    const n: Node = .{ .ip = .v4(.{ 192, 168, 86, 69 }), .udp = 30303, .tcp = 30303, .id = a.pubkey };
    try testing.expect(!c.contactable(&n));
    const nid = (try c.addNode(n, false)).?;
    try c.ping(&nid);
    try testing.expectEqual(@as(u64, 0), c.stats.pkts_out);
    try testing.expectEqual(@as(usize, 0), c.table.len());
}

test "listening: the ENR advertises tcp/udp (+ eth) only when listening; unsolicited discovery answered on the same port, public sources only" {
    const gpa = testing.allocator;
    const io = testing.io;
    const lo: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    // Outbound only: no endpoint in the record.
    var plain = try Service.init(gpa, io, @splat(0x71), lo, .{ .allow_private = true });
    defer plain.deinit();
    const r0 = try enr.decode(plain.our_enr);
    try testing.expect(r0.tcp == null and r0.udp == null and r0.ip4 == null and r0.eth == null);
    // Listening on TCP 30399 (the UDP socket is the discovery port).
    const fid: @import("forkid.zig").ForkId = .{ .hash = .{ 0x23, 0xaa, 0x13, 0x51 }, .next = 1_762_955_544 };
    var a = try Service.init(gpa, io, @splat(0x72), lo, .{ .allow_private = true, .listen_tcp = 30399, .enr_eth = fid });
    defer a.deinit();
    const r1 = try enr.decode(a.our_enr);
    try testing.expectEqual(@as(?u16, 30399), r1.tcp);
    try testing.expectEqual(@as(?u16, a.localPort()), r1.udp);
    try testing.expectEqual(fid, r1.eth.?);
    try testing.expect(r1.ip4 == null); // external address not known yet
    // The external address (from a Pong) goes into a new record.
    a.external_ip = .v4(.{ 203, 0, 113, 7 });
    a.refreshEnr();
    const r2 = try enr.decode(a.our_enr);
    try testing.expectEqual([4]u8{ 203, 0, 113, 7 }, r2.ip4.?);
    try testing.expectEqual(@as(u64, 2), r2.seq);
    a.external_ip = null;
    // B (never pinged by A) pings A, bonds, asks for A's ENR: all answered on A's port.
    var b = try Service.init(gpa, io, @splat(0x73), lo, .{ .allow_private = true });
    defer b.deinit();
    const aid = (try b.addNode(.{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = a.localPort(), .tcp = 0, .id = a.pubkey }, false)).?;
    try b.ping(&aid);
    var i: usize = 0;
    while (i < 20 and !b.peers.getPtr(aid).?.bonded()) : (i += 1) {
        try a.pollUntil(a.nowMs() + 30);
        try b.pollUntil(b.nowMs() + 30);
    }
    try testing.expect(b.peers.getPtr(aid).?.bonded());
    try testing.expect(a.stats.pings_answered >= 1);
    // A pinged B back (bonding both ways), so B answers it; let B ask for A's record.
    i = 0;
    while (i < 10) : (i += 1) {
        try a.pollUntil(a.nowMs() + 20);
        try b.pollUntil(b.nowMs() + 20);
    }
    try b.requestEnr(&aid);
    i = 0;
    while (i < 20 and b.peers.getPtr(aid).?.enr == null) : (i += 1) {
        try a.pollUntil(a.nowMs() + 30);
        try b.pollUntil(b.nowMs() + 30);
    }
    const got = b.peers.getPtr(aid).?.enr.?;
    try testing.expectEqual(@as(?u16, 30399), got.tcp);
    try testing.expectEqual(@as(?u16, a.localPort()), got.udp);
    // A listener without allow_private ignores loopback sources.
    var c = try Service.init(gpa, io, @splat(0x74), lo, .{ .listen_tcp = 30398 });
    defer c.deinit();
    const cid = (try b.addNode(.{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = c.localPort(), .tcp = 0, .id = c.pubkey }, false)).?;
    try b.ping(&cid);
    try c.pollUntil(c.nowMs() + 200);
    try testing.expectEqual(@as(u64, 1), c.stats.unsolicited);
    try testing.expectEqual(@as(u64, 0), c.stats.pkts_out);
}

test "our own ping reflected back to a listening node is refused, not dereferenced (review 2026-11-12 #1)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const lo: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var a = try Service.init(gpa, io, @splat(0x75), lo, .{ .allow_private = true, .listen_tcp = 30396 });
    defer a.deinit();
    var b = try Service.init(gpa, io, @splat(0x76), lo, .{ .allow_private = true });
    defer b.deinit();
    // A Ping signed with A's own key, sent to A from B's socket (a captured / reflected packet).
    var out: [v4.max_packet]u8 = undefined;
    const ep: v4.Endpoint = .{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = a.localPort(), .tcp = 30396 };
    const e = try v4.encode(&out, &a.sk, .{ .ping = .{ .from = ep, .to = ep, .expiration = a.exp() } });
    const to: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(a.localPort()) };
    try b.sock.send(io, &to, e.bytes);
    try a.pollUntil(a.nowMs() + 200);
    try testing.expectEqual(@as(?anyerror, error.SelfPacket), a.stats.last_reject);
    try testing.expectEqual(@as(u64, 0), a.stats.pings_answered);
}

test "Neighbors flood: one bonded peer cannot fill the node set (security review S5)" {
    // Before the fix a bonded node could answer one FindNode with any number of Neighbors
    // packets within the 10 s window; every node in them was recorded (and put in the table,
    // unverified) until `max_nodes`, after which nothing else is learnt: one responder could
    // make every later candidate its own (eclipse).
    const gpa = testing.allocator;
    const io = testing.io;
    const lo: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var a = try Service.init(gpa, io, @splat(0x71), lo, .{ .allow_private = true });
    defer a.deinit();
    var b = try Service.init(gpa, io, @splat(0x72), lo, .{ .allow_private = true, .accept_unsolicited = true });
    defer b.deinit();
    {
        const t = try std.Thread.spawn(.{}, serveThread, .{ &b, b.nowMs() + 1200 });
        defer t.join();
        const bid = (try a.addNode(.{ .ip = .v4(.{ 127, 0, 0, 1 }), .udp = b.localPort(), .tcp = 0, .id = b.pubkey }, false)).?;
        try testing.expectEqual(@as(usize, 1), try a.bond(&.{bid}, 1000));
        try a.findNode(&bid, &a.pubkey);
    }
    // B answers the one FindNode with 20 packets of 12 made-up (public) nodes each.
    const to: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(a.localPort()) };
    var fake: u16 = 0;
    for (0..20) |_| {
        var ns: [12]Node = undefined;
        for (&ns) |*n| {
            var id: secp.PublicKey = @splat(0x5a);
            std.mem.writeInt(u16, id[0..2], fake, .big);
            n.* = .{ .ip = .v4(.{ 1, 2, @truncate(fake >> 8), @truncate(fake) }), .udp = 30303, .tcp = 30303, .id = id };
            fake += 1;
        }
        var out: [v4.max_packet]u8 = undefined;
        const e = try v4.encode(&out, &b.sk, .{ .neighbors = .{ .nodes = &ns, .expiration = b.exp() } });
        try b.sock.send(io, &to, e.bytes);
    }
    try a.pollUntil(a.nowMs() + 300);
    // At most one bucket's worth (k = 16) per FindNode, plus B itself.
    try testing.expect(a.peers.count() <= 1 + k_nodes_per_findnode);
    try testing.expect(a.peers.count() < a.opts.max_nodes);
}
