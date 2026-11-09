//! Peer manager: a candidate pool (fed by discovery or by hand), a dial scheduler, and one
//! thread per connection that keeps the session alive and runs requests for the downloader.
//!
//! Dialling (outbound only):
//!   * at most `max_dialing` dials at once, at most `max_peers` established sessions, at most
//!     `max_dial_attempts` TCP connects per manager (the run budget), one new dial per
//!     `dial_interval_ms` (`slow_dial_interval_ms` once `slow_after_peers` sessions are up);
//!   * a node is never dialled again within `redial_min_ms` (2 min) of its last dial;
//!   * `Disconnect(too_many_peers)` → retry after 2, 4, 8, … min (capped), other failures →
//!     `fail_backoff_ms` doubling, dropped after `max_fails`; wrong network / genesis / fork,
//!     no shared eth version, or bad data → banned for the life of the manager;
//!   * fresh candidates before retries; public IPv4 only (unless `allow_private`, tests), never
//!     `blocked_ip` (our own external address: a hairpin to this host).
//!
//! Sessions: Hello → Status (network, genesis, EIP-2124 fork id; an older fork hash of the
//! same chain is accepted too; ours announces `provider`'s head, else a genesis-only node),
//! then a loop that answers Ping, answers GetBlockHeaders / Bodies / Receipts from
//! `provider` (`serve.zig`: limits, eth/69 receipts; without a provider, and always for
//! PooledTransactions, with empty lists), sends eth/69 BlockRangeUpdate when our head has
//! moved by `range_update_blocks` (at most every `range_update_ms`), tracks the peer's
//! BlockRangeUpdate, pings every `ping_interval_ms` (no Pong within `ping_timeout_ms`
//! → drop), and runs at most one request at a time for the downloader (`submit` →
//! `waitCompletions`). Waiting is done with poll() before a frame starts; a frame, once
//! started, must complete within `frame_timeout_ms` or the session ends (a half-read frame
//! cannot be resumed). A request that gets no answer within `request_timeout_ms` completes as
//! `.timeout`; a late answer is ignored by request id.
//!
//! Scoring (`report`): a served request +1 (≤ 50), an empty answer −3, a timeout −5 (and
//! `max_timeouts` in a row → drop), bad data → disconnect + ban. A peer at or below
//! `evict_score` is disconnected (`useless_peer`); when all slots are full and fresh
//! candidates wait, the worst peer with a negative score is evicted.
//!
//! Listening (`Config.listen`, off by default; `--p2p.listen` in the node): one accept thread
//! (poll with a 200 ms tick, so `stop` is prompt), then per connection a thread that runs the
//! RLPx recipient handshake, Hello and Status and enters the same session loop as a dialled
//! peer. Limits (geth `p2p/server.go` semantics where it has them):
//!   * inbound sessions ≤ `max_inbound` (default ⌊2·max_peers/3⌋), dialled sessions ≤
//!     `max_peers − max_inbound` while listening (geth `DialRatio` 3), all ≤ `max_peers`;
//!     a full node answers `Disconnect(too_many_peers)` after the handshake (as geth);
//!   * ≤ `max_pending_inbound` (16) handshakes at once, ≤ `max_per_ip` (2) connections per
//!     source IP (handshakes + sessions), one accepted connection per IP per
//!     `inbound_throttle_ms` (30 s, geth `inboundThrottleTime`); over any of these the socket is
//!     closed before a byte is read;
//!   * the whole handshake (auth, Hello, Status) within `handshake_timeout_ms` (5 s);
//!   * a banned key, our own key, or a key already connected / being dialled is refused
//!     (`useless_peer` / `already_connected`); the same Status checks as for dials (network,
//!     genesis, fork id), but no block-range filter (an inbound peer wants our data);
//!   * private / loopback sources only with `allow_private` (tests).
//! An inbound peer becomes a candidate that is never dialled unless its Hello announced a
//! listening port on a public address.
//!
//! Transaction gossip (`Config.txpool`, `txgossip.zig`): eth/68 announcements, fetches,
//! broadcasts and GetPooledTransactions serving, driven from the session loop (every
//! `gossip_ms`); faults: protocol breaches → disconnect + ban, invalid txs → score −10.
//! snap/1 serving (`Config.snap_server`, `snapserve.zig`): requests answered from the state.

const std = @import("std");
const secp = @import("secp.zig");
const proto = @import("proto.zig");
const eth = @import("eth.zig");
const rlp = @import("../rlp.zig");
const forkid = @import("forkid.zig");
const session = @import("session.zig");
const v4 = @import("discv4.zig");
const serve = @import("serve.zig");
const snap = @import("snap.zig");
pub const txgossip = @import("txgossip.zig");
pub const snapserve = @import("snapserve.zig");
const keccak = @import("../keccak.zig").hash;
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const Id = [32]u8;

pub const Config = struct {
    net: session.Network,
    sk: secp.SecretKey,
    client_id: []const u8 = "zest/v0.0.1",
    max_dialing: u32 = 8,
    max_peers: u32 = 10,
    max_dial_attempts: u32 = 300,
    dial_interval_ms: i64 = 250,
    /// With this many sessions up, dial only every `slow_dial_interval_ms` (keeps the dial
    /// budget for replacing peers instead of spending it all in the first minute).
    slow_after_peers: u32 = 3,
    slow_dial_interval_ms: i64 = 5000,
    dial_timeout_ms: i64 = 10_000,
    redial_min_ms: i64 = 120_000,
    too_many_backoff_ms: i64 = 120_000,
    max_backoff_ms: i64 = 32 * 60_000,
    fail_backoff_ms: i64 = 300_000,
    max_fails: u32 = 3,
    request_timeout_ms: i64 = 15_000,
    frame_timeout_ms: i64 = 20_000,
    ping_interval_ms: i64 = 15_000,
    ping_timeout_ms: i64 = 20_000,
    max_timeouts: u32 = 3,
    evict_score: i32 = -20,
    /// Loopback/private endpoints allowed (tests only).
    allow_private: bool = false,
    /// Accept a Status fork id whose hash is any fork hash of `net.schedule` (nodes of the same
    /// chain on an older schedule), not only an EIP-2124 `ok`.
    accept_chain_forks: bool = true,
    /// eth/69 peers must serve this block range (`earliest ≤ need_from`, `latest ≥ need_to`);
    /// others (crawlers announcing 0..0, history-expired nodes) are disconnected and banned.
    need_from: u64 = std.math.maxInt(u64),
    need_to: u64 = 0,
    /// Print dial / session events to stderr.
    verbose: bool = false,
    /// Block data we serve and announce (Status head, BlockRangeUpdate); null = none.
    provider: ?serve.Provider = null,
    serve_limits: serve.Limits = .{},
    range_update_blocks: u64 = 32,
    range_update_ms: i64 = 10_000,
    /// Offer snap/1 alongside eth (snap requests from peers get empty answers).
    snap: bool = false,
    /// Only keep peers that negotiated snap/1 (others are disconnected and not redialled).
    require_snap: bool = false,
    /// Answer snap/1 requests from this server (else empty answers). Needs `snap`.
    snap_server: ?snapserve.Server = null,
    /// TCP listener address (null = outbound only). Port 0 = any (see `Manager.listen_port`).
    listen: ?Io.net.IpAddress = null,
    /// Inbound session cap while listening (null: ⌊2·max_peers/3⌋).
    max_inbound: ?u32 = null,
    max_pending_inbound: u32 = 16,
    max_per_ip: u32 = 2,
    inbound_throttle_ms: i64 = 30_000,
    handshake_timeout_ms: i64 = 5_000,
    /// eth/68 tx gossip through this pool (null: announcements ignored, requests answered empty).
    txpool: ?txgossip.TxPool = null,
    gossip: txgossip.Options = .{},
    /// Gossip work (announce / broadcast / fetch) at most this often per session.
    gossip_ms: i64 = 100,
};

pub const CandState = enum { idle, dialing, connected, banned };

pub const DialOutcome = enum {
    connect_timeout,
    connect_refused,
    net_unreachable,
    connect_failed,
    /// TCP up, RLPx auth/ack failed (EOF, reset, timeout, bad ack).
    rlpx_failed,
    /// Disconnect instead of Hello (reason in `Stats.dc_dial`).
    disconnect_at_hello,
    hello_failed,
    no_shared_eth,
    disconnect_at_status,
    status_failed,
    wrong_network,
    wrong_fork,
    /// Handshake fine but our own slots were full by then.
    local_full,
    /// eth/69 block range does not cover what we need (`need_from`/`need_to`).
    useless_range,
    /// `require_snap` and the peer has no snap/1.
    no_snap,
    established,
};

pub const Candidate = struct {
    node: v4.Node,
    enr_seq: u64 = 0,
    state: CandState = .idle,
    attempts: u32 = 0,
    fails: u32 = 0,
    too_many: u32 = 0,
    last_dial_ms: i64 = 0,
    next_dial_ms: i64 = 0,
    last: ?DialOutcome = null,
    sessions: u32 = 0,
    /// Learnt from an inbound connection without a dialable endpoint: never dialled.
    no_dial: bool = false,
    inbound_sessions: u32 = 0,
};

pub const InboundOutcome = enum {
    /// Refused at accept (before any byte was read).
    over_pending,
    over_per_ip,
    throttled,
    private_source,
    /// RLPx auth/ack failed or timed out.
    rlpx_failed,
    banned,
    self_or_dup,
    hello_failed,
    status_failed,
    wrong_network,
    wrong_fork,
    no_shared_eth,
    /// Handshake fine, inbound slots full → `too_many_peers`.
    full,
    established,
};

pub const Request = union(enum) {
    headers: eth.HeadersRequest,
    /// Copied by `submit`.
    bodies: []const [32]u8,
    /// GetReceipts for these block hashes (copied by `submit`; the snap → full-sync hand-off).
    receipts: []const [32]u8,
    /// A snap/1 request (deep-copied by `submit`); the completion holds the response payload.
    snap: snap.Request,
};

pub const Result = union(enum) {
    /// The response payload `[request-id, [...]]` (gpa-owned: the receiver frees it).
    ok: struct { payload: []u8, latency_ms: i64 },
    timeout,
    /// Session ended before the answer.
    gone,
};

pub const Completion = struct { tag: u64, slot: u32, gen: u32, result: Result };

pub const Report = enum { good, empty, timeout, bad, useless };

pub const PeerInfo = struct {
    slot: u32,
    gen: u32,
    key: Id,
    eth_version: u64,
    snap: bool,
    /// eth/69 served range; eth/68: 0 .. maxInt (unknown).
    earliest: u64,
    latest: u64,
    score: i32,
    latency_ms: i64,
};

const Job = struct {
    tag: u64,
    req: Request,
    sent: bool = false,
};

pub const Slot = struct {
    used: bool = false,
    gen: u32 = 0,
    key: Id = undefined,
    node: v4.Node = undefined,
    client_buf: [64]u8 = undefined,
    client_len: usize = 0,
    eth_version: u64 = 0,
    snap: bool = false,
    earliest: u64 = 0,
    latest: u64 = 0,
    connected_ms: i64 = 0,
    score: i32 = 0,
    latency_ms: i64 = 0,
    served: u32 = 0,
    empty: u32 = 0,
    timeouts: u32 = 0,
    timeouts_in_row: u32 = 0,
    bad: u32 = 0,
    job: ?Job = null,
    quit: ?proto.DisconnectReason = null,
    ban: bool = false,
    inbound: bool = false,
    /// Txs it sent that the pool rejected for the sender's fault.
    bad_txs: u32 = 0,

    pub fn client(self: *const Slot) []const u8 {
        return self.client_buf[0..self.client_len];
    }
};

pub const ClientStat = struct { dials_ok: u32 = 0, served: u32 = 0, bad: u32 = 0, timeouts: u32 = 0 };

pub const Stats = struct {
    attempts: u32 = 0,
    distinct: u32 = 0,
    established_total: u32 = 0,
    outcomes: [@typeInfo(DialOutcome).@"enum".field_names.len]u32 = @splat(0),
    /// Disconnect reasons received while dialling (instead of Hello / Status).
    dc_dial: [256]u32 = @splat(0),
    /// Disconnect reasons received from established peers.
    dc_session: [256]u32 = @splat(0),
    /// Disconnect reasons we sent to established peers.
    dc_sent: [256]u32 = @splat(0),
    /// Sessions that ended without a Disconnect (EOF, reset, frame timeout, ping timeout).
    dropped: u32 = 0,
    bytes_in: u64 = 0,
    bytes_out: u64 = 0,
    bans: u32 = 0,
    evictions: u32 = 0,
    requests: u32 = 0,
    timeouts: u32 = 0,
    pings_sent: u32 = 0,
    pongs: u32 = 0,
    requests_answered: u32 = 0,
    gossip_skipped: u32 = 0,
    candidates_added: u32 = 0,
    candidates_rejected: u32 = 0,
    /// Requests answered from the provider (with ≥ 1 item / empty), items and bytes sent.
    served: [3]u32 = @splat(0),
    served_empty: u32 = 0,
    served_items: u64 = 0,
    served_bytes: u64 = 0,
    serve_errors: u32 = 0,
    range_updates_sent: u32 = 0,
    /// Session lengths at their end: < 1 min, 1–5 min, ≥ 5 min; the longest (ms).
    sessions_by_len: [3]u32 = @splat(0),
    longest_session_ms: i64 = 0,
    /// Inbound connections by outcome; accepted TCP connections.
    inbound: [@typeInfo(InboundOutcome).@"enum".field_names.len]u32 = @splat(0),
    accepted: u32 = 0,
    /// Tx gossip faults: protocol breaches (→ ban) and invalid txs (score −10).
    tx_breaches: u32 = 0,
    bad_txs: u32 = 0,
    /// snap/1 requests answered from `snap_server` (vs empty answers).
    snap_served: u32 = 0,
};

pub const Manager = struct {
    gpa: Allocator,
    io: Io,
    cfg: Config,
    pubkey: secp.PublicKey,
    self_id: Id,
    mu: Io.Mutex = .init,
    /// Signalled on completions and thread exits.
    cond: Io.Condition = .init,
    cands: std.AutoArrayHashMapUnmanaged(Id, Candidate) = .empty,
    slots: []Slot,
    completions: std.ArrayList(Completion) = .empty,
    dialing: u32 = 0,
    established: u32 = 0,
    threads: u32 = 0,
    blocked_ip: ?v4.Ip = null,
    stopping: bool = false,
    last_dial_start: i64 = std.math.minInt(i64) / 2,
    stats: Stats = .{},
    clients: std.StringArrayHashMapUnmanaged(ClientStat) = .empty,
    /// Listening: the TCP port bound (0 = not listening), sessions / handshakes in progress
    /// by direction, connections per source IP, last accept per source IP.
    listen_port: u16 = 0,
    listener: ?Io.net.Server = null,
    listening: bool = false,
    established_in: u32 = 0,
    pending_in: u32 = 0,
    ip_conns: std.AutoHashMapUnmanaged([4]u8, u32) = .empty,
    ip_last: std.AutoHashMapUnmanaged([4]u8, i64) = .empty,
    gossip: ?*txgossip.Gossip = null,

    pub fn init(gpa: Allocator, io: Io, cfg: Config) !*Manager {
        const m = try gpa.create(Manager);
        errdefer gpa.destroy(m);
        const pk = try secp.publicKey(&cfg.sk);
        const slots = try gpa.alloc(Slot, cfg.max_peers);
        errdefer gpa.free(slots);
        for (slots) |*s| s.* = .{};
        m.* = .{ .gpa = gpa, .io = io, .cfg = cfg, .pubkey = pk, .self_id = keccak(&pk), .slots = slots };
        if (cfg.txpool) |tp| m.gossip = try txgossip.Gossip.init(gpa, io, tp, cfg.max_peers, cfg.gossip);
        errdefer if (m.gossip) |g| g.deinit();
        if (cfg.listen) |addr| _ = try m.listen(addr);
        return m;
    }

    /// Start accepting devp2p connections on `addr` (port 0 = any); returns the bound port.
    /// `init` calls it for `Config.listen`. The caller enforces the loopback policy.
    pub fn listen(self: *Manager, addr: Io.net.IpAddress) !u16 {
        std.debug.assert(self.listener == null);
        var srv = try addr.listen(self.io, .{});
        self.lock();
        defer self.unlock();
        self.listen_port = srv.socket.address.getPort();
        self.listener = srv;
        self.listening = true;
        self.threads += 1;
        const t = std.Thread.spawn(.{}, acceptMain, .{self}) catch |e| {
            self.threads -= 1;
            srv.deinit(self.io);
            self.listener = null;
            self.listening = false;
            return e;
        };
        t.detach();
        return self.listen_port;
    }

    /// Inbound session cap (listening only).
    pub fn maxInbound(self: *const Manager) u32 {
        if (!self.listening) return 0;
        return @min(self.cfg.max_peers, self.cfg.max_inbound orelse self.cfg.max_peers * 2 / 3);
    }

    /// Dialled session cap: all slots when not listening, else what inbound leaves (≥ 1).
    pub fn maxOutbound(self: *const Manager) u32 {
        if (!self.listening) return self.cfg.max_peers;
        return @max(1, self.cfg.max_peers - self.maxInbound());
    }

    /// Stops first (idempotent) if `stop` was not called.
    pub fn deinit(self: *Manager) void {
        self.stop();
        if (self.gossip) |g| g.deinit();
        self.ip_conns.deinit(self.gpa);
        self.ip_last.deinit(self.gpa);
        for (self.completions.items) |c| if (c.result == .ok) self.gpa.free(c.result.ok.payload);
        self.completions.deinit(self.gpa);
        for (self.slots) |*s| self.freeJob(s);
        self.gpa.free(self.slots);
        self.cands.deinit(self.gpa);
        for (self.clients.keys()) |k| self.gpa.free(k);
        self.clients.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    fn lock(self: *Manager) void {
        self.mu.lockUncancelable(self.io);
    }
    fn unlock(self: *Manager) void {
        self.mu.unlock(self.io);
    }

    pub fn nowMs(self: *const Manager) i64 {
        return @intCast(@divFloor(Io.Clock.awake.now(self.io).nanoseconds, std.time.ns_per_ms));
    }

    fn log(self: *const Manager, comptime fmt: []const u8, args: anytype) void {
        if (self.cfg.verbose) std.debug.print("peers  " ++ fmt ++ "\n", args);
    }

    /// Our external address (learnt by discovery): never dialled (it would hairpin to this host).
    pub fn setBlockedIp(self: *Manager, ip: v4.Ip) void {
        self.lock();
        defer self.unlock();
        self.blocked_ip = ip;
    }

    /// Add a dial candidate (TCP endpoint + key). Returns true if it is new and dialable.
    pub fn addCandidate(self: *Manager, node: v4.Node, enr_seq: u64) bool {
        self.lock();
        defer self.unlock();
        const ok_ep = node.tcp != 0 and node.ip.len == 4 and (self.cfg.allow_private or node.ip.isPublicV4()) and
            !(self.blocked_ip != null and self.blocked_ip.?.eql(node.ip));
        const id = keccak(&node.id);
        if (!ok_ep or std.mem.eql(u8, &id, &self.self_id)) {
            self.stats.candidates_rejected += 1;
            return false;
        }
        const gop = self.cands.getOrPut(self.gpa, id) catch return false;
        if (gop.found_existing) {
            const c = gop.value_ptr;
            // A newer record of an idle node: take its endpoint.
            if (c.state == .idle and enr_seq > c.enr_seq) {
                c.node = node;
                c.enr_seq = enr_seq;
            }
            return false;
        }
        gop.value_ptr.* = .{ .node = node, .enr_seq = enr_seq };
        self.stats.candidates_added += 1;
        return true;
    }

    pub const Counts = struct { candidates: usize, fresh: usize, waiting: usize, banned: usize, dialing: u32, established: u32 };

    pub fn counts(self: *Manager) Counts {
        self.lock();
        defer self.unlock();
        var c: Counts = .{ .candidates = self.cands.count(), .fresh = 0, .waiting = 0, .banned = 0, .dialing = self.dialing, .established = self.established };
        for (self.cands.values()) |x| switch (x.state) {
            .idle => if (x.attempts == 0) {
                c.fresh += 1;
            } else {
                c.waiting += 1;
            },
            .banned => c.banned += 1,
            else => {},
        };
        return c;
    }

    // --- scheduler -------------------------------------------------------------------------

    /// Evictions and new dials. Call regularly (the downloader does, every loop).
    pub fn tick(self: *Manager) void {
        self.lock();
        defer self.unlock();
        if (self.stopping) return;
        const now = self.nowMs();
        // Evict peers at or below the score floor.
        var worst: ?usize = null;
        for (self.slots, 0..) |*s, i| {
            if (!s.used or s.quit != null) continue;
            if (s.score <= self.cfg.evict_score) {
                self.quitSlot(s, .useless_peer, false);
                self.stats.evictions += 1;
                continue;
            }
            if (s.score < 0 and (worst == null or s.score < self.slots[worst.?].score)) worst = i;
        }
        var fresh_waiting = false;
        for (self.cands.values()) |c| if (c.state == .idle and c.attempts == 0 and !c.no_dial) {
            fresh_waiting = true;
            break;
        };
        if (self.established >= self.cfg.max_peers and fresh_waiting and self.dialing == 0 and self.stats.attempts < self.cfg.max_dial_attempts) {
            if (worst) |w| if (now - self.slots[w].connected_ms > 60_000) {
                self.quitSlot(&self.slots[w], .useless_peer, false);
                self.stats.evictions += 1;
            };
        }
        // New dials (dialled sessions + dials in flight ≤ the outbound cap).
        while (self.dialing < self.cfg.max_dialing and self.established < self.cfg.max_peers and
            self.established - self.established_in + self.dialing < self.maxOutbound() and
            self.stats.attempts < self.cfg.max_dial_attempts and
            now - self.last_dial_start >= (if (self.established >= self.cfg.slow_after_peers) self.cfg.slow_dial_interval_ms else self.cfg.dial_interval_ms))
        {
            const idx = self.pickCandidate(now) orelse break;
            const c = &self.cands.values()[idx];
            const id = self.cands.keys()[idx];
            c.state = .dialing;
            c.attempts += 1;
            c.last_dial_ms = now;
            if (c.attempts == 1) self.stats.distinct += 1;
            self.stats.attempts += 1;
            self.dialing += 1;
            self.threads += 1;
            self.last_dial_start = now;
            const t = std.Thread.spawn(.{}, dialMain, .{ self, id, c.node }) catch {
                c.state = .idle;
                self.dialing -= 1;
                self.threads -= 1;
                break;
            };
            t.detach();
        }
    }

    fn pickCandidate(self: *Manager, now: i64) ?usize {
        var best: ?usize = null;
        for (self.cands.values(), 0..) |c, i| {
            if (c.state != .idle or c.no_dial) continue;
            if (c.attempts > 0 and (now < c.next_dial_ms or now - c.last_dial_ms < self.cfg.redial_min_ms)) continue;
            if (c.attempts == 0) return i; // fresh first, in discovery order
            if (best == null or c.next_dial_ms < self.cands.values()[best.?].next_dial_ms) best = i;
        }
        return best;
    }

    fn backoff(self: *const Manager, base: i64, n: u32) i64 {
        const sh: u6 = @intCast(@min(n -| 1, 20));
        return @min(self.cfg.max_backoff_ms, base << sh);
    }

    // --- dial + session threads ------------------------------------------------------------

    const Dialed = union(enum) { peer: *session.Peer, fail: DialOutcome };

    fn handshake(self: *Manager, node: v4.Node) Dialed {
        const addr = node.ip.toAddress(node.tcp) orelse return .{ .fail = .connect_failed };
        const stream = session.connectTimeout(addr, self.cfg.dial_timeout_ms) catch |e| return .{ .fail = switch (e) {
            error.Timeout => .connect_timeout,
            error.ConnectionRefused => .connect_refused,
            error.NetworkUnreachable => .net_unreachable,
            else => .connect_failed,
        } };
        const peer = session.Peer.fromStream(self.gpa, self.io, stream, node.id, self.cfg.sk, self.cfg.dial_timeout_ms) catch {
            stream.close(self.io);
            return .{ .fail = .rlpx_failed };
        };
        peer.want_snap = self.cfg.snap;
        peer.our_listen_port = self.listen_port;
        peer.hello(self.cfg.client_id, self.pubkey) catch |e| {
            const r: DialOutcome = switch (e) {
                error.Disconnected => .disconnect_at_hello,
                error.NoSharedEth => .no_shared_eth,
                else => .hello_failed,
            };
            if (peer.disconnect_reason) |dr| self.countDc(&self.stats.dc_dial, dr);
            self.finishPeer(peer);
            return .{ .fail = r };
        };
        const now_s: u64 = @intCast(@divFloor(Io.Clock.real.now(self.io).nanoseconds, std.time.ns_per_s));
        const ours: ?serve.Head = if (self.cfg.provider) |p| p.head() else null;
        const verdict = peer.exchangeStatusAt(self.cfg.net, now_s, ours) catch |e| {
            const r: DialOutcome = switch (e) {
                error.Disconnected => .disconnect_at_status,
                error.WrongNetwork, error.WrongGenesis => .wrong_network,
                else => .status_failed,
            };
            if (peer.disconnect_reason) |dr| self.countDc(&self.stats.dc_dial, dr);
            if (r == .wrong_network) peer.disconnect(.useless_peer);
            self.finishPeer(peer);
            return .{ .fail = r };
        };
        if (verdict != .ok and !(self.cfg.accept_chain_forks and forkid.isChainHash(self.cfg.net.schedule, peer.status.fork_id.hash))) {
            peer.disconnect(.useless_peer);
            self.finishPeer(peer);
            return .{ .fail = .wrong_fork };
        }
        if (peer.eth_version >= 69 and (peer.status.earliest > self.cfg.need_from or peer.status.latest < self.cfg.need_to)) {
            self.log("dial {f}:{d} \"{s}\" serves blocks {d}..{d} only", .{ node.ip, node.tcp, peer.client_id, peer.status.earliest, peer.status.latest });
            peer.disconnect(.useless_peer);
            self.finishPeer(peer);
            return .{ .fail = .useless_range };
        }
        if (self.cfg.require_snap and peer.snap_version == 0) {
            peer.disconnect(.useless_peer);
            self.finishPeer(peer);
            return .{ .fail = .no_snap };
        }
        return .{ .peer = peer };
    }

    fn countDc(self: *Manager, arr: *[256]u32, r: proto.DisconnectReason) void {
        self.lock();
        defer self.unlock();
        arr[@intFromEnum(r)] += 1;
    }

    /// Close a session object, adding its traffic to the totals.
    fn finishPeer(self: *Manager, peer: *session.Peer) void {
        const in = peer.bytesIn();
        const out = peer.bytesOut();
        peer.close();
        self.lock();
        defer self.unlock();
        self.stats.bytes_in += in;
        self.stats.bytes_out += out;
    }

    fn clientName(id: []const u8) []const u8 {
        const end = std.mem.indexOfScalar(u8, id, '/') orelse id.len;
        return id[0..@min(end, 24)];
    }

    fn clientStat(self: *Manager, client_id: []const u8) ?*ClientStat {
        const name = clientName(client_id);
        if (self.clients.getPtr(name)) |p| return p;
        const k = self.gpa.dupe(u8, name) catch return null;
        self.clients.put(self.gpa, k, .{}) catch {
            self.gpa.free(k);
            return null;
        };
        return self.clients.getPtr(name);
    }

    fn dialMain(self: *Manager, id: Id, node: v4.Node) void {
        const d = self.handshake(node);
        var slot_i: ?u32 = null;
        var full_peer: ?*session.Peer = null;
        {
            self.lock();
            defer self.unlock();
            self.dialing -= 1;
            const now = self.nowMs();
            const c = self.cands.getPtr(id).?;
            switch (d) {
                .fail => |o| {
                    self.stats.outcomes[@intFromEnum(o)] += 1;
                    c.last = o;
                    c.state = .idle;
                    switch (o) {
                        .disconnect_at_hello, .disconnect_at_status => {
                            c.too_many += 1;
                            c.next_dial_ms = now + self.backoff(self.cfg.too_many_backoff_ms, c.too_many);
                        },
                        .wrong_network, .wrong_fork, .no_shared_eth, .useless_range, .no_snap => {
                            c.state = .banned;
                            self.stats.bans += 1;
                        },
                        else => {
                            c.fails += 1;
                            if (c.fails >= self.cfg.max_fails) c.state = .banned else c.next_dial_ms = now + self.backoff(self.cfg.fail_backoff_ms, c.fails);
                        },
                    }
                    self.log("dial {f}:{d} {s}", .{ node.ip, node.tcp, @tagName(o) });
                },
                .peer => |p| {
                    if (self.stopping or self.established >= self.cfg.max_peers) {
                        self.stats.outcomes[@intFromEnum(DialOutcome.local_full)] += 1;
                        c.state = .idle;
                        c.next_dial_ms = now + self.cfg.redial_min_ms;
                        full_peer = p;
                    } else {
                        self.stats.outcomes[@intFromEnum(DialOutcome.established)] += 1;
                        c.last = .established;
                        if (self.clientStat(p.client_id)) |cs| cs.dials_ok += 1;
                        slot_i = self.takeSlot(id, node, p, now);
                    }
                },
            }
        }
        if (full_peer) |p| {
            p.disconnect(.too_many_peers);
            self.finishPeer(p);
        }
        if (slot_i) |si| self.sessionLoop(si, d.peer);
        self.lock();
        self.threads -= 1;
        self.cond.broadcast(self.io);
        self.unlock();
    }

    /// Lock held, a slot is free: the session of `p` (key id, endpoint `node`) gets one.
    fn takeSlot(self: *Manager, id: Id, node: v4.Node, p: *session.Peer, now: i64) u32 {
        const c = self.cands.getPtr(id).?;
        const si = for (self.slots, 0..) |s, i| {
            if (!s.used) break i;
        } else unreachable;
        const s = &self.slots[si];
        const gen = s.gen +% 1;
        s.* = .{ .used = true, .gen = gen, .key = id, .node = node, .eth_version = p.eth_version, .snap = p.snap_version != 0, .connected_ms = now, .inbound = p.inbound };
        s.client_len = @min(p.client_id.len, s.client_buf.len);
        @memcpy(s.client_buf[0..s.client_len], p.client_id[0..s.client_len]);
        if (p.eth_version >= 69) {
            s.earliest = p.status.earliest;
            s.latest = p.status.latest;
        } else {
            s.earliest = 0;
            s.latest = std.math.maxInt(u64);
        }
        self.stats.established_total += 1;
        self.established += 1;
        if (p.inbound) self.established_in += 1;
        c.state = .connected;
        c.sessions += 1;
        if (p.inbound) c.inbound_sessions += 1;
        c.fails = 0;
        self.log("peer {f}:{d} \"{s}\" eth/{d} blocks {d}..{d}{s}", .{ node.ip, node.tcp, p.client_id, p.eth_version, s.earliest, s.latest, if (p.inbound) " (inbound)" else "" });
        return @intCast(si);
    }

    // --- listener --------------------------------------------------------------------------

    fn acceptMain(self: *Manager) void {
        const linux = std.os.linux;
        const fd = self.listener.?.socket.handle;
        while (true) {
            self.lock();
            const stop_now = self.stopping;
            self.unlock();
            if (stop_now) break;
            var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
            const rc = linux.poll(&pfd, 1, 200);
            if (linux.errno(rc) != .SUCCESS or rc == 0) continue;
            const stream = self.listener.?.accept(self.io) catch continue;
            self.admit(stream);
        }
        self.lock();
        self.listener.?.deinit(self.io);
        self.listener = null;
        self.threads -= 1;
        self.cond.broadcast(self.io);
        self.unlock();
    }

    fn ipKey(addr: Io.net.IpAddress) [4]u8 {
        return switch (addr) {
            .ip4 => |a| a.bytes,
            .ip6 => |a| a.bytes[12..16].*,
        };
    }

    /// Accept-time limits; on success a handshake thread owns the stream.
    fn admit(self: *Manager, stream: Io.net.Stream) void {
        const addr = stream.socket.address;
        const ip = ipKey(addr);
        const now = self.nowMs();
        self.lock();
        self.stats.accepted += 1;
        const refuse: ?InboundOutcome = blk: {
            const v4ip: v4.Ip = .v4(ip);
            if (addr != .ip4 or (!self.cfg.allow_private and !v4ip.isPublicV4())) break :blk .private_source;
            if (self.pending_in >= self.cfg.max_pending_inbound) break :blk .over_pending;
            if ((self.ip_conns.get(ip) orelse 0) >= self.cfg.max_per_ip) break :blk .over_per_ip;
            if (self.ip_last.get(ip)) |t| if (now - t < self.cfg.inbound_throttle_ms) break :blk .throttled;
            break :blk null;
        };
        if (refuse) |r| {
            self.stats.inbound[@intFromEnum(r)] += 1;
            self.unlock();
            stream.close(self.io);
            return;
        }
        if (self.ip_last.count() > 4096) self.pruneIpLast(now);
        self.ip_last.put(self.gpa, ip, now) catch {};
        const gop = self.ip_conns.getOrPut(self.gpa, ip) catch {
            self.unlock();
            stream.close(self.io);
            return;
        };
        if (!gop.found_existing) gop.value_ptr.* = 0;
        gop.value_ptr.* += 1;
        self.pending_in += 1;
        self.threads += 1;
        self.unlock();
        const t = std.Thread.spawn(.{}, inboundMain, .{ self, stream, ip }) catch {
            stream.close(self.io);
            self.lock();
            self.pending_in -= 1;
            self.releaseIp(ip);
            self.threads -= 1;
            self.unlock();
            return;
        };
        t.detach();
    }

    fn pruneIpLast(self: *Manager, now: i64) void {
        var i: usize = 0;
        var it = self.ip_last.iterator();
        var drop: [256][4]u8 = undefined;
        while (it.next()) |e| {
            if (now - e.value_ptr.* >= self.cfg.inbound_throttle_ms and i < drop.len) {
                drop[i] = e.key_ptr.*;
                i += 1;
            }
        }
        for (drop[0..i]) |k| _ = self.ip_last.remove(k);
    }

    fn releaseIp(self: *Manager, ip: [4]u8) void {
        if (self.ip_conns.getPtr(ip)) |n| {
            n.* -|= 1;
            if (n.* == 0) _ = self.ip_conns.remove(ip);
        }
    }

    fn countIn(self: *Manager, o: InboundOutcome) void {
        self.lock();
        defer self.unlock();
        self.stats.inbound[@intFromEnum(o)] += 1;
    }

    fn inboundMain(self: *Manager, stream: Io.net.Stream, ip: [4]u8) void {
        var slot_i: ?u32 = null;
        var peer_opt: ?*session.Peer = null;
        defer {
            self.lock();
            self.releaseIp(ip);
            self.threads -= 1;
            self.cond.broadcast(self.io);
            self.unlock();
        }
        {
            defer {
                self.lock();
                self.pending_in -= 1;
                self.unlock();
            }
            const port = stream.socket.address.getPort();
            const peer = session.Peer.acceptStream(self.gpa, self.io, stream, self.cfg.sk, self.cfg.handshake_timeout_ms) catch {
                self.countIn(.rlpx_failed);
                return;
            };
            const id = keccak(&peer.remote);
            // Before Hello (geth's post-handshake checks): banned / own / already connected keys,
            // and no inbound room.
            var stopping = false;
            const pre: ?InboundOutcome = blk: {
                self.lock();
                defer self.unlock();
                stopping = self.stopping;
                if (self.stopping) break :blk .full;
                if (std.mem.eql(u8, &id, &self.self_id)) break :blk .self_or_dup;
                if (self.cands.get(id)) |c| switch (c.state) {
                    .banned => break :blk .banned,
                    .dialing, .connected => break :blk .self_or_dup,
                    .idle => {},
                };
                if (self.established >= self.cfg.max_peers or self.established_in >= self.maxInbound()) break :blk .full;
                break :blk null;
            };
            if (pre) |o| {
                self.countIn(o);
                peer.disconnect(switch (o) {
                    .self_or_dup => .already_connected,
                    .full => if (stopping) .client_quitting else .too_many_peers,
                    else => .useless_peer,
                });
                self.finishPeer(peer);
                return;
            }
            peer.want_snap = self.cfg.snap;
            peer.our_listen_port = self.listen_port;
            peer.hello(self.cfg.client_id, self.pubkey) catch |e| {
                if (peer.disconnect_reason) |dr| self.countDc(&self.stats.dc_dial, dr);
                self.countIn(if (e == error.NoSharedEth) .no_shared_eth else .hello_failed);
                self.finishPeer(peer);
                return;
            };
            const now_s: u64 = @intCast(@divFloor(Io.Clock.real.now(self.io).nanoseconds, std.time.ns_per_s));
            const ours: ?serve.Head = if (self.cfg.provider) |p| p.head() else null;
            const verdict = peer.exchangeStatusAt(self.cfg.net, now_s, ours) catch |e| {
                const wrong = e == error.WrongNetwork or e == error.WrongGenesis;
                self.countIn(if (wrong) .wrong_network else .status_failed);
                if (wrong) peer.disconnect(.useless_peer);
                self.finishPeer(peer);
                return;
            };
            if (verdict != .ok and !(self.cfg.accept_chain_forks and forkid.isChainHash(self.cfg.net.schedule, peer.status.fork_id.hash))) {
                self.countIn(.wrong_fork);
                peer.disconnect(.useless_peer);
                self.finishPeer(peer);
                return;
            }
            const v4ip: v4.Ip = .v4(ip);
            const node: v4.Node = .{ .ip = v4ip, .tcp = peer.listen_port, .udp = 0, .id = peer.remote };
            _ = port;
            self.lock();
            const full = self.stopping or self.established >= self.cfg.max_peers or self.established_in >= self.maxInbound();
            const dup = if (self.cands.get(id)) |c| c.state != .idle else false;
            if (full or dup) {
                self.stats.inbound[@intFromEnum(if (dup) InboundOutcome.self_or_dup else InboundOutcome.full)] += 1;
                self.unlock();
                peer.disconnect(if (dup) .already_connected else .too_many_peers);
                self.finishPeer(peer);
                return;
            }
            const gop = self.cands.getOrPut(self.gpa, id) catch {
                self.unlock();
                self.finishPeer(peer);
                return;
            };
            if (!gop.found_existing) {
                const dialable = peer.listen_port != 0 and (self.cfg.allow_private or v4ip.isPublicV4()) and
                    !(self.blocked_ip != null and self.blocked_ip.?.eql(v4ip));
                gop.value_ptr.* = .{ .node = node, .no_dial = !dialable };
            }
            self.stats.inbound[@intFromEnum(InboundOutcome.established)] += 1;
            if (self.clientStat(peer.client_id)) |cs| cs.dials_ok += 1;
            slot_i = self.takeSlot(id, gop.value_ptr.node, peer, self.nowMs());
            self.unlock();
            peer_opt = peer;
        }
        if (slot_i) |si| self.sessionLoop(si, peer_opt.?);
    }

    const Outstanding = struct { tag: u64, id: u64, code: u64, sent_ms: i64 };

    fn sessionLoop(self: *Manager, si: u32, peer: *session.Peer) void {
        const s = &self.slots[si];
        const gen = s.gen;
        var out: ?Outstanding = null;
        var ping_at: ?i64 = null;
        var last_ping = self.nowMs();
        var sent_reason: ?proto.DisconnectReason = null;
        var end: enum { quit, remote, dropped } = .dropped;
        // eth/69: the latest block we told this peer about (Status or BlockRangeUpdate).
        var told: ?u64 = if (self.cfg.provider) |p| (if (p.head()) |h| h.number else null) else null;
        var told_ms = self.nowMs();
        // Tx gossip: eth/68+ sessions only (eth/69 keeps the eth/68 tx messages).
        const gsp: ?*txgossip.Gossip = if (peer.eth_version >= 68) self.gossip else null;
        if (gsp) |g| g.peerUp(si, gen, s.key) catch {};
        var gossip_at: i64 = 0;
        loop: while (true) {
            // Pick up a quit order or a new job.
            var send: ?Job = null;
            {
                self.lock();
                defer self.unlock();
                if (s.quit) |r| {
                    sent_reason = r;
                    end = .quit;
                    break :loop;
                }
                if (s.job) |*j| if (!j.sent) {
                    j.sent = true;
                    send = j.*;
                };
            }
            const now = self.nowMs();
            if (send) |j| {
                const id = peer.nextId();
                const code: u64, const q = switch (j.req) {
                    .headers => |h| .{ eth.Code.block_headers, eth.encodeGetBlockHeaders(self.gpa, id, h) catch break :loop },
                    .bodies => |b| .{ eth.Code.block_bodies, eth.encodeGetBlockBodies(self.gpa, id, b) catch break :loop },
                    // GetReceipts has the GetBlockBodies shape: [id, [hash…]].
                    .receipts => |b| .{ eth.Code.receipts, eth.encodeGetBlockBodies(self.gpa, id, b) catch break :loop },
                    .snap => |r| .{ peer.snapRel(r.code() + 1), snap.encodeRequest(self.gpa, id, r) catch break :loop },
                };
                const code_req: u64 = switch (j.req) {
                    .headers => eth.Code.get_block_headers,
                    .bodies => eth.Code.get_block_bodies,
                    .receipts => eth.Code.get_receipts,
                    .snap => |r| peer.snapRel(r.code()),
                };
                peer.sendEth(code_req, q) catch {
                    self.gpa.free(q);
                    break :loop;
                };
                self.gpa.free(q);
                out = .{ .tag = j.tag, .id = id, .code = code, .sent_ms = now };
                self.lock();
                self.stats.requests += 1;
                self.unlock();
            }
            if (ping_at == null and now - last_ping >= self.cfg.ping_interval_ms) {
                peer.sendPing() catch break :loop;
                ping_at = now;
                last_ping = now;
                self.lock();
                self.stats.pings_sent += 1;
                self.unlock();
            }
            if (ping_at) |t| if (now - t > self.cfg.ping_timeout_ms) {
                sent_reason = .ping_timeout;
                end = .quit;
                break :loop;
            };
            if (out) |o| if (now - o.sent_ms > self.cfg.request_timeout_ms) {
                self.complete(s, gen, o.tag, .timeout);
                out = null;
            };
            if (peer.eth_version >= 69 and now - told_ms >= self.cfg.range_update_ms) if (self.cfg.provider) |p| {
                told_ms = now;
                if (p.head()) |h| if (told == null or h.number >= told.? + self.cfg.range_update_blocks) {
                    const ru = serve.encodeRangeUpdate(self.gpa, h) catch break :loop;
                    defer self.gpa.free(ru);
                    peer.sendEth(eth.Code.block_range_update, ru) catch break :loop;
                    told = h.number;
                    self.lock();
                    self.stats.range_updates_sent += 1;
                    self.unlock();
                };
            };
            if (gsp) |g| if (now - gossip_at >= self.cfg.gossip_ms) {
                gossip_at = now;
                var o = g.outbound(si, gen);
                defer o.free(self.gpa);
                if (o.announce) |x| peer.sendEth(eth.Code.new_pooled_transaction_hashes, x) catch break :loop;
                if (o.txs) |x| peer.sendEth(eth.Code.transactions, x) catch break :loop;
                if (o.request) |x| peer.sendEth(eth.Code.get_pooled_transactions, x) catch break :loop;
                if (o.timed_out) {
                    self.lock();
                    s.score -= 5;
                    self.unlock();
                }
            };
            const ready = peer.waitReadable(20) catch break :loop;
            if (!ready) continue;
            const m = peer.readMsg(self.cfg.frame_timeout_ms) catch break :loop;
            switch (m.code) {
                proto.MsgId.disconnect => {
                    const r = proto.decodeDisconnect(m.payload) catch null;
                    if (r) |x| self.countDc(&self.stats.dc_session, x);
                    peer.disconnect_reason = r;
                    end = .remote;
                    break :loop;
                },
                proto.MsgId.ping => {
                    peer.conn.write(proto.MsgId.pong, &proto.empty_list) catch break :loop;
                    peer.pings_answered += 1;
                    continue;
                },
                proto.MsgId.pong => {
                    if (ping_at != null) {
                        ping_at = null;
                        self.lock();
                        self.stats.pongs += 1;
                        self.unlock();
                    }
                    continue;
                },
                else => {},
            }
            if (m.code < proto.MsgId.base) continue;
            const code = m.code - proto.MsgId.base;
            if (out) |o| if (code == o.code) {
                const rid = eth.requestId(m.payload) catch {
                    sent_reason = .protocol_breach;
                    end = .quit;
                    self.lock();
                    s.ban = true;
                    self.unlock();
                    break :loop;
                };
                if (rid == o.id) {
                    const copy = self.gpa.dupe(u8, m.payload) catch break :loop;
                    self.complete(s, gen, o.tag, .{ .ok = .{ .payload = copy, .latency_ms = self.nowMs() - o.sent_ms } });
                    out = null;
                }
                continue; // stale id: a late answer to a timed-out request
            };
            if (gsp) |g| {
                const fault: ?txgossip.Fault = switch (code) {
                    eth.Code.new_pooled_transaction_hashes => g.onAnnounce(si, gen, m.payload),
                    eth.Code.transactions => g.onTransactions(si, gen, m.payload),
                    eth.Code.pooled_transactions => g.onPooled(si, gen, m.payload),
                    eth.Code.get_pooled_transactions => blk: {
                        const a = g.serve(m.payload) catch |e| switch (e) {
                            error.BadMessage => break :blk .breach,
                            else => break :loop,
                        };
                        defer self.gpa.free(a);
                        peer.sendEth(eth.Code.pooled_transactions, a) catch break :loop;
                        break :blk .none;
                    },
                    else => null,
                };
                if (fault) |f| {
                    switch (f) {
                        .none => {},
                        .breach => {
                            sent_reason = .protocol_breach;
                            end = .quit;
                            self.lock();
                            s.ban = true;
                            self.stats.tx_breaches += 1;
                            self.unlock();
                            break :loop;
                        },
                        .bad_tx => {
                            self.lock();
                            s.score -= 10;
                            s.bad_txs += 1;
                            self.stats.bad_txs += 1;
                            self.unlock();
                        },
                    }
                    continue;
                }
            }
            if (peer.snap_version != 0 and code >= peer.snapRel(0)) {
                if (self.cfg.snap_server) |srv| if (code < peer.snapRel(snap.length)) {
                    const a = srv.answer(self.gpa, code - peer.snapRel(0), m.payload) catch |e| switch (e) {
                        error.BadRequest, error.BadMessage => {
                            sent_reason = .protocol_breach;
                            end = .quit;
                            self.lock();
                            s.ban = true;
                            self.unlock();
                            break :loop;
                        },
                        else => blk: {
                            self.lock();
                            self.stats.serve_errors += 1;
                            self.unlock();
                            break :blk null;
                        },
                    };
                    if (a) |ans| {
                        defer self.gpa.free(ans.payload);
                        peer.sendSnap(ans.code, ans.payload) catch break :loop;
                        self.lock();
                        self.stats.snap_served += 1;
                        self.unlock();
                        continue;
                    }
                };
                // A snap request we cannot serve (the spec's "don't have it": empty answers),
                // or a stale snap response; snap/1 has nothing else.
                if (code < peer.snapRel(snap.length)) {
                    if (snap.emptyAnswer(self.gpa, code - peer.snapRel(0), m.payload) catch null) |a| {
                        defer self.gpa.free(a.payload);
                        peer.sendSnap(a.code, a.payload) catch break :loop;
                        self.lock();
                        self.stats.requests_answered += 1;
                        self.unlock();
                    }
                }
                continue;
            }
            if (self.cfg.provider) |p| {
                const a = serve.answer(self.gpa, p, peer.eth_version, code, m.payload, self.cfg.serve_limits) catch |e| switch (e) {
                    error.BadRequest => {
                        sent_reason = .protocol_breach;
                        end = .quit;
                        self.lock();
                        s.ban = true;
                        self.unlock();
                        break :loop;
                    },
                    else => blk: {
                        // Our own store failed: answer empty (the peer is not at fault).
                        self.lock();
                        self.stats.serve_errors += 1;
                        self.unlock();
                        break :blk null;
                    },
                };
                if (a) |ans| {
                    defer self.gpa.free(ans.payload);
                    peer.sendEth(ans.code, ans.payload) catch break :loop;
                    self.lock();
                    const k: usize = switch (code) {
                        eth.Code.get_block_headers => 0,
                        eth.Code.get_block_bodies => 1,
                        else => 2,
                    };
                    self.stats.served[k] += 1;
                    if (ans.items == 0) self.stats.served_empty += 1;
                    self.stats.served_items += ans.items;
                    self.stats.served_bytes += ans.payload.len;
                    self.unlock();
                    continue;
                }
            }
            if (peer.answerUnservable(code, m.payload) catch break :loop) {
                self.lock();
                self.stats.requests_answered += 1;
                self.unlock();
                continue;
            }
            if (code == eth.Code.block_range_update) {
                if (parseRange(m.payload)) |r| {
                    self.lock();
                    s.earliest = r[0];
                    s.latest = r[1];
                    self.unlock();
                }
                continue;
            }
            self.lock();
            self.stats.gossip_skipped += 1;
            self.unlock();
        }
        if (gsp) |g| g.peerDown(si, gen);
        if (end == .quit) if (sent_reason) |r| {
            peer.disconnect(r);
            self.lock();
            self.stats.dc_sent[@intFromEnum(r)] += 1;
            self.unlock();
        };
        if (out) |o| self.complete(s, gen, o.tag, .gone);
        const remote_reason = peer.disconnect_reason;
        self.finishPeer(peer);
        self.lock();
        defer self.unlock();
        if (end == .dropped) self.stats.dropped += 1;
        {
            const dur = self.nowMs() - s.connected_ms;
            self.stats.sessions_by_len[if (dur < 60_000) 0 else if (dur < 300_000) @as(usize, 1) else 2] += 1;
            self.stats.longest_session_ms = @max(self.stats.longest_session_ms, dur);
        }
        // A job assigned but never sent completes as gone.
        if (s.job) |j| if (!j.sent) {
            self.pushCompletion(.{ .tag = j.tag, .slot = si, .gen = gen, .result = .gone });
        };
        self.freeJob(s);
        const c = self.cands.getPtr(s.key).?;
        const now = self.nowMs();
        if (s.ban) {
            c.state = .banned;
            self.stats.bans += 1;
        } else {
            c.state = .idle;
            c.next_dial_ms = now + self.cfg.redial_min_ms;
            if (remote_reason == .too_many_peers) {
                c.too_many += 1;
                c.next_dial_ms = now + self.backoff(self.cfg.too_many_backoff_ms, c.too_many);
            }
            // An inbound-only identity has no endpoint to redial: forget it (bans are kept).
            if (c.no_dial) _ = self.cands.swapRemove(s.key);
        }
        self.log("peer {f}:{d} \"{s}\" gone ({s}{s}) after {d} s: served {d}, empty {d}, timeouts {d}, bad {d}, score {d}", .{
            s.node.ip,                                      s.node.tcp,                                                 s.client(),
            @tagName(end),                                  if (remote_reason) |r| @tagName(r) else if (sent_reason) |r| @tagName(r) else "",
            @divFloor(now - s.connected_ms, 1000),          s.served,
            s.empty,                                        s.timeouts,
            s.bad,                                          s.score,
        });
        s.used = false;
        self.established -= 1;
        if (s.inbound) self.established_in -= 1;
        self.cond.broadcast(self.io);
    }

    fn parseRange(payload: []const u8) ?[2]u64 {
        const top = rlp.decode(payload) catch return null;
        var it = top.list() catch return null;
        const a = ((it.next() catch return null) orelse return null).uint(u64) catch return null;
        const b = ((it.next() catch return null) orelse return null).uint(u64) catch return null;
        return .{ a, b };
    }

    fn freeJob(self: *Manager, s: *Slot) void {
        if (s.job) |j| switch (j.req) {
            .bodies, .receipts => |b| self.gpa.free(b),
            .snap => |r| r.free(self.gpa),
            .headers => {},
        };
        s.job = null;
    }

    fn pushCompletion(self: *Manager, c: Completion) void {
        self.completions.append(self.gpa, c) catch {
            if (c.result == .ok) self.gpa.free(c.result.ok.payload);
            return;
        };
        self.cond.broadcast(self.io);
    }

    /// Peer thread: the job of `s` is done.
    fn complete(self: *Manager, s: *Slot, gen: u32, tag: u64, r: Result) void {
        self.lock();
        defer self.unlock();
        if (r == .timeout) {
            self.stats.timeouts += 1;
        }
        self.freeJob(s);
        self.pushCompletion(.{ .tag = tag, .slot = @intCast(s - self.slots.ptr), .gen = gen, .result = r });
    }

    fn quitSlot(self: *Manager, s: *Slot, reason: proto.DisconnectReason, ban: bool) void {
        _ = self;
        if (s.quit == null) s.quit = reason;
        if (ban) s.ban = true;
    }

    // --- downloader interface --------------------------------------------------------------

    /// Established peers with no job (best score first).
    pub fn idlePeers(self: *Manager, out: []PeerInfo) []PeerInfo {
        self.lock();
        defer self.unlock();
        var n: usize = 0;
        for (self.slots, 0..) |*s, i| {
            if (!s.used or s.quit != null or s.job != null) continue;
            if (n == out.len) break;
            out[n] = .{ .slot = @intCast(i), .gen = s.gen, .key = s.key, .eth_version = s.eth_version, .snap = s.snap, .earliest = s.earliest, .latest = s.latest, .score = s.score, .latency_ms = s.latency_ms };
            n += 1;
        }
        std.mem.sort(PeerInfo, out[0..n], {}, struct {
            fn gt(_: void, a: PeerInfo, b: PeerInfo) bool {
                return a.score > b.score;
            }
        }.gt);
        return out[0..n];
    }

    /// Give peer (slot, gen) a request; false if it is gone or busy.
    pub fn submit(self: *Manager, slot: u32, gen: u32, tag: u64, req: Request) bool {
        self.lock();
        defer self.unlock();
        const s = &self.slots[slot];
        if (!s.used or s.gen != gen or s.quit != null or s.job != null) return false;
        const r: Request = switch (req) {
            .headers => req,
            .bodies => |b| .{ .bodies = self.gpa.dupe([32]u8, b) catch return false },
            .receipts => |b| .{ .receipts = self.gpa.dupe([32]u8, b) catch return false },
            .snap => |r| .{ .snap = r.dupe(self.gpa) catch return false },
        };
        s.job = .{ .tag = tag, .req = r };
        return true;
    }

    /// Move finished jobs into `out` (waits up to `ms` if there are none).
    pub fn waitCompletions(self: *Manager, out: *std.ArrayList(Completion), ms: i64) !void {
        self.lock();
        defer self.unlock();
        if (self.completions.items.len == 0 and ms > 0) {
            const to: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
            self.cond.waitTimeout(self.io, &self.mu, to) catch {};
        }
        try out.appendSlice(self.gpa, self.completions.items);
        self.completions.clearRetainingCapacity();
    }

    /// Score a peer after a request (ignored if the slot has moved on).
    pub fn report(self: *Manager, slot: u32, gen: u32, r: Report, latency_ms: i64) void {
        self.lock();
        defer self.unlock();
        const s = &self.slots[slot];
        if (!s.used or s.gen != gen) return;
        const cs = self.clientStat(s.client());
        switch (r) {
            .good => {
                s.score = @min(50, s.score + 1);
                s.served += 1;
                s.timeouts_in_row = 0;
                s.latency_ms = if (s.latency_ms == 0) latency_ms else @divFloor(s.latency_ms * 7 + latency_ms, 8);
                if (cs) |x| x.served += 1;
            },
            .empty => {
                s.score -= 3;
                s.empty += 1;
            },
            .timeout => {
                s.score -= 5;
                s.timeouts += 1;
                s.timeouts_in_row += 1;
                if (cs) |x| x.timeouts += 1;
                if (s.timeouts_in_row >= self.cfg.max_timeouts) self.quitSlot(s, .useless_peer, false);
            },
            .bad => {
                s.bad += 1;
                if (cs) |x| x.bad += 1;
                self.quitSlot(s, .useless_peer, true);
            },
            .useless => self.quitSlot(s, .useless_peer, false),
        }
    }

    /// Key of the peer in a slot (if still that generation).
    pub fn slotKey(self: *Manager, slot: u32, gen: u32) ?Id {
        self.lock();
        defer self.unlock();
        const s = &self.slots[slot];
        return if (s.used and s.gen == gen) s.key else null;
    }

    /// Disconnect everyone, wait for every thread (dials finish within their timeouts).
    pub fn stop(self: *Manager) void {
        self.lock();
        defer self.unlock();
        self.stopping = true;
        for (self.slots) |*s| if (s.used) self.quitSlot(s, .client_quitting, false);
        while (self.threads > 0) {
            const to: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };
            self.cond.waitTimeout(self.io, &self.mu, to) catch {};
        }
    }

    /// Ban a node key for the life of the manager (dials and inbound connections refused).
    pub fn banKey(self: *Manager, key: secp.PublicKey) void {
        self.lock();
        defer self.unlock();
        const id = keccak(&key);
        const gop = self.cands.getOrPut(self.gpa, id) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .{ .node = .{ .ip = .v4(.{ 0, 0, 0, 0 }), .udp = 0, .tcp = 0, .id = key }, .no_dial = true };
        gop.value_ptr.state = .banned;
    }

    /// Inbound sessions / handshakes in progress (tests, metrics).
    pub fn inboundCounts(self: *Manager) struct { established: u32, pending: u32 } {
        self.lock();
        defer self.unlock();
        return .{ .established = self.established_in, .pending = self.pending_in };
    }

    /// Copy of a candidate's record.
    pub fn candidate(self: *Manager, id: Id) ?Candidate {
        self.lock();
        defer self.unlock();
        return self.cands.get(id);
    }

    /// Snapshot of a slot (for reports).
    pub fn slotCopy(self: *Manager, i: usize) Slot {
        self.lock();
        defer self.unlock();
        return self.slots[i];
    }
};

// ---------------------------------------------------------------------------
// Tests: the manager against in-process scripted peers (`testpeer.zig`).

const testing = std.testing;
const testpeer = @import("testpeer.zig");

fn testConfig(sk: secp.SecretKey) Config {
    return .{
        .net = undefined,
        .sk = sk,
        .allow_private = true,
        .dial_interval_ms = 0,
        .dial_timeout_ms = 2000,
        .redial_min_ms = 300,
        .too_many_backoff_ms = 300,
        .fail_backoff_ms = 300,
        .request_timeout_ms = 400,
        .frame_timeout_ms = 2000,
        .ping_interval_ms = 200,
        .ping_timeout_ms = 2000,
    };
}

test "manager: too_many_peers backoff and redial, ping keepalive, empty answers to peer requests" {
    const gpa = testing.allocator;
    const io = testing.io;
    var chain = try testpeer.Chain.init(gpa, 50);
    defer chain.deinit();
    const full = try testpeer.Server.start(gpa, io, &chain, .{ .behavior = .too_many_peers }, 0x51);
    defer full.stop();
    const good = try testpeer.Server.start(gpa, io, &chain, .{ .behavior = .honest, .ask_headers = true }, 0x52);
    defer good.stop();
    var cfg0 = testConfig(@splat(0x61));
    cfg0.net = chain.network();
    const m = try Manager.init(gpa, io, cfg0);
    defer m.deinit();
    try testing.expect(m.addCandidate(full.node(), 1));
    try testing.expect(!m.addCandidate(full.node(), 1)); // duplicate
    try testing.expect(m.addCandidate(good.node(), 1));
    // Private addresses are refused without allow_private.
    m.cfg.allow_private = false;
    var other = good.node();
    other.id[0] ^= 1;
    try testing.expect(!m.addCandidate(other, 1));
    m.cfg.allow_private = true;
    const t0 = m.nowMs();
    // Run ~1.6 s: the full node is dialled, refused, backed off 300 ms, 600 ms, … ; the good
    // node stays connected and is pinged.
    while (m.nowMs() - t0 < 1600) {
        m.tick();
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    const c = m.counts();
    try testing.expectEqual(@as(u32, 1), c.established);
    const fid = keccak(&full.node().id);
    const fc = m.candidate(fid).?;
    try testing.expect(fc.attempts >= 2 and fc.attempts <= 4); // 0, +300, +600 (+1200 > 1.6 s)
    try testing.expectEqual(DialOutcome.disconnect_at_hello, fc.last.?);
    try testing.expect(m.stats.dc_dial[@intFromEnum(proto.DisconnectReason.too_many_peers)] >= 2);
    try testing.expect(m.stats.pongs >= 3);
    try testing.expect(m.stats.requests_answered >= 1); // the scripted peer asked us for headers
    m.stop();
    const t1 = m.nowMs();
    while (!good.stats().got_disconnect and m.nowMs() - t1 < 2000) try io.sleep(.fromMilliseconds(10), .awake);
    try testing.expect(good.stats().got_disconnect);
    try testing.expect(good.stats().empty_answers >= 1);
}

test "manager: a peer whose eth/69 range misses what we need is disconnected and banned" {
    const gpa = testing.allocator;
    const io = testing.io;
    var chain = try testpeer.Chain.init(gpa, 50); // serves 0..49
    defer chain.deinit();
    const short = try testpeer.Server.start(gpa, io, &chain, .{}, 0x54);
    defer short.stop();
    var cfg = testConfig(@splat(0x63));
    cfg.net = chain.network();
    cfg.need_from = 0;
    cfg.need_to = 100;
    const m = try Manager.init(gpa, io, cfg);
    defer m.deinit();
    _ = m.addCandidate(short.node(), 1);
    const t0 = m.nowMs();
    while (m.nowMs() - t0 < 1000) {
        m.tick();
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    m.stop();
    const c = m.candidate(keccak(&short.node().id)).?;
    try testing.expectEqual(CandState.banned, c.state);
    try testing.expectEqual(DialOutcome.useless_range, c.last.?);
    try testing.expectEqual(@as(u32, 1), c.attempts);
    try testing.expectEqual(@as(u32, 0), m.stats.established_total);
}

test "manager: request timeout, max timeouts → drop; dial budget" {
    const gpa = testing.allocator;
    const io = testing.io;
    var chain = try testpeer.Chain.init(gpa, 10);
    defer chain.deinit();
    const silent = try testpeer.Server.start(gpa, io, &chain, .{ .behavior = .silent }, 0x53);
    defer silent.stop();
    var cfg = testConfig(@splat(0x62));
    cfg.net = chain.network();
    cfg.max_dial_attempts = 2;
    cfg.redial_min_ms = 50;
    cfg.ping_interval_ms = 100_000;
    const m = try Manager.init(gpa, io, cfg);
    defer m.deinit();
    _ = m.addCandidate(silent.node(), 1);
    var infos: [4]PeerInfo = undefined;
    var done: std.ArrayList(Completion) = .empty;
    defer done.deinit(gpa);
    var timeouts: usize = 0;
    var tag: u64 = 0;
    const t0 = m.nowMs();
    while (m.nowMs() - t0 < 4000 and timeouts < 3) {
        m.tick();
        for (m.idlePeers(&infos)) |p| {
            tag += 1;
            try testing.expect(m.submit(p.slot, p.gen, tag, .{ .headers = .{ .origin = .{ .number = 0 }, .limit = 5 } }));
            try testing.expect(!m.submit(p.slot, p.gen, tag + 100, .{ .headers = .{ .origin = .{ .number = 0 }, .limit = 5 } })); // busy
        }
        done.clearRetainingCapacity();
        try m.waitCompletions(&done, 50);
        for (done.items) |c| {
            try testing.expect(c.result == .timeout);
            m.report(c.slot, c.gen, .timeout, 0);
            timeouts += 1;
        }
    }
    try testing.expectEqual(@as(usize, 3), timeouts);
    // Third timeout in a row → the peer is dropped (useless_peer sent).
    const t1 = m.nowMs();
    while (m.counts().established != 0 and m.nowMs() - t1 < 2000) try io.sleep(.fromMilliseconds(10), .awake);
    try testing.expectEqual(@as(u32, 0), m.counts().established);
    try testing.expectEqual(@as(u32, 1), m.stats.dc_sent[@intFromEnum(proto.DisconnectReason.useless_peer)]);
    // The budget (2 attempts) holds no matter how long we tick.
    const t2 = m.nowMs();
    while (m.nowMs() - t2 < 600) {
        m.tick();
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    m.stop();
    try testing.expect(m.stats.attempts <= 2);
}

test {
    _ = @import("listen_test.zig");
}
