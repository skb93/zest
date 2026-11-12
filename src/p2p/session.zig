//! A live RLPx peer over TCP: dial (with a connect timeout), RLPx handshake, Hello, eth Status,
//! then request/response with request ids. Every read has a deadline (`TimedReader`: the
//! socket read goes through `std.Io.operateTimeout`, so a silent peer ends in error.Timeout).
//! While waiting for a response the session answers Ping with Pong, answers requests zest
//! cannot serve with empty responses, and skips gossip (tx announcements, BlockRangeUpdate).

const std = @import("std");
const snap = @import("snap.zig");
const secp = @import("secp.zig");
const proto = @import("proto.zig");
const eth = @import("eth.zig");
const forkid = @import("forkid.zig");
const rlp = @import("../rlp.zig");
const Conn = @import("conn.zig").Conn;
const serve = @import("serve.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

/// `std.Io.Reader` over a stream socket whose reads stop at `deadline` (awake clock, ns).
/// Bound blocking writes on `stream` (SO_SNDTIMEO): a peer / client that stops reading makes a
/// write fail after `ms` instead of holding the thread for ever (review 2026-11-12 #9). Reads
/// have their own deadlines (`TimedReader`). Best effort: an error here leaves the socket as is.
pub fn setSendTimeout(stream: Io.net.Stream, ms: i64) void {
    const linux = std.os.linux;
    var tv: linux.timeval = .{ .sec = @intCast(@divFloor(ms, 1000)), .usec = @intCast(@mod(ms, 1000) * 1000) };
    _ = linux.setsockopt(stream.socket.handle, linux.SOL.SOCKET, linux.SO.SNDTIMEO, @ptrCast(&tv), @sizeOf(linux.timeval));
}

pub const TimedReader = struct {
    io: Io,
    handle: Io.net.Socket.Handle,
    interface: Io.Reader,
    deadline: ?i96 = null,
    err: ?anyerror = null,
    bytes: u64 = 0,

    pub fn init(io: Io, stream: Io.net.Stream, buffer: []u8) TimedReader {
        return .{
            .io = io,
            .handle = stream.socket.handle,
            .interface = .{ .vtable = &.{ .stream = streamImpl, .readVec = readVec }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    /// Bound the next reads to `ms` from now.
    pub fn setTimeout(self: *TimedReader, ms: i64) void {
        self.deadline = Io.Clock.awake.now(self.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms;
    }

    fn streamImpl(io_r: *Io.Reader, io_w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    fn readVec(io_r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const r: *TimedReader = @alignCast(@fieldParentPtr("interface", io_r));
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs, data);
        const timeout: Io.Timeout = if (r.deadline) |d| .{ .deadline = .{ .raw = .{ .nanoseconds = d }, .clock = .awake } } else .none;
        const res = r.io.operateTimeout(.{ .net_read = .{ .socket_handle = r.handle, .data = iovecs[0..dest_n] } }, timeout) catch |e| {
            r.err = e;
            return error.ReadFailed;
        };
        const got = res.net_read catch |e| {
            r.err = e;
            return error.ReadFailed;
        };
        if (got.data_len == 0) return error.EndOfStream;
        r.bytes += got.data_len;
        if (got.data_len > data_size) {
            io_r.end += got.data_len - data_size;
            return data_size;
        }
        return got.data_len;
    }
};

/// TCP connect (IPv4) bounded by `ms`. Zig 0.17's `IpAddress.connect` panics on a timeout
/// ("TODO implement netConnectIpPosix with timeout"), so: non-blocking connect + poll on Linux,
/// then back to blocking mode for `std.Io` reads/writes.
pub fn connectTimeout(addr: Io.net.IpAddress, ms: i64) !Io.net.Stream {
    const linux = std.os.linux;
    const a4 = switch (addr) {
        .ip4 => |x| x,
        .ip6 => return error.AddressFamilyUnsupported,
    };
    const nonblock: u32 = 0o4000; // SOCK_NONBLOCK == O_NONBLOCK on Linux
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | nonblock, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    var sa: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, a4.port), .addr = @bitCast(a4.bytes) };
    switch (linux.errno(linux.connect(fd, &sa, @sizeOf(linux.sockaddr.in)))) {
        .SUCCESS, .INPROGRESS => {},
        .CONNREFUSED => return error.ConnectionRefused,
        .NETUNREACH, .HOSTUNREACH => return error.NetworkUnreachable,
        else => return error.ConnectFailed,
    }
    var pfd = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 }};
    const pr = linux.poll(&pfd, 1, @intCast(@max(0, @min(ms, std.math.maxInt(i32)))));
    if (linux.errno(pr) != .SUCCESS) return error.ConnectFailed;
    if (pr == 0) return error.Timeout;
    var soerr: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    _ = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&soerr), &len);
    switch (soerr) {
        0 => {},
        @intFromEnum(linux.E.CONNREFUSED) => return error.ConnectionRefused,
        @intFromEnum(linux.E.TIMEDOUT) => return error.Timeout,
        @intFromEnum(linux.E.NETUNREACH), @intFromEnum(linux.E.HOSTUNREACH) => return error.NetworkUnreachable,
        else => return error.ConnectFailed,
    }
    const fl = linux.fcntl(fd, linux.F.GETFL, 0);
    if (linux.errno(linux.fcntl(fd, linux.F.SETFL, fl & ~@as(usize, nonblock))) != .SUCCESS) return error.ConnectFailed;
    return .{ .socket = .{ .handle = fd, .address = addr } };
}

pub const Network = struct {
    network_id: u64,
    schedule: *const forkid.Schedule,
    /// Total difficulty of a genesis-only node (eth/68 Status).
    genesis_td: u256,
};

pub const our_caps = [_]proto.Cap{ .{ .name = "eth", .version = 68 }, .{ .name = "eth", .version = 69 } };
/// `our_caps` + snap/1 (`Peer.want_snap`).
pub const our_caps_snap = our_caps ++ [_]proto.Cap{.{ .name = "snap", .version = snap.version }};

pub const Peer = struct {
    gpa: Allocator,
    io: Io,
    stream: Io.net.Stream,
    tr: TimedReader,
    sw: Io.net.Stream.Writer,
    conn: Conn,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [16 * 1024]u8 = undefined,
    remote: secp.PublicKey,
    client_id_buf: [256]u8 = undefined,
    client_id: []const u8 = "",
    peer_caps: [proto.max_caps]proto.Cap = undefined,
    caps_raw: [1024]u8 = undefined,
    n_caps: usize = 0,
    eth_version: u64 = 0,
    /// Offer snap/1 in Hello (set before `hello`); `snap_version` = negotiated (0 = none).
    want_snap: bool = false,
    snap_version: u64 = 0,
    status: proto.Status = undefined,
    next_id: u64,
    timeout_ms: i64,
    pings_answered: u32 = 0,
    requests_answered: u32 = 0,
    gossip_skipped: u32 = 0,
    disconnect_reason: ?proto.DisconnectReason = null,
    /// TCP port we announce in Hello (our listener; 0 = not listening).
    our_listen_port: u16 = 0,
    /// The peer's Hello `listen_port` (its own listener, 0 = none).
    listen_port: u16 = 0,
    /// The peer dialled us (`acceptStream`).
    inbound: bool = false,

    /// TCP connect + RLPx handshake. The returned peer is heap-allocated (the connection keeps
    /// pointers into it); `close` frees it.
    pub fn dial(gpa: Allocator, io: Io, addr: Io.net.IpAddress, remote: secp.PublicKey, sk: secp.SecretKey, timeout_ms: i64) !*Peer {
        const self = try gpa.create(Peer);
        errdefer gpa.destroy(self);
        const stream = try connectTimeout(addr, timeout_ms);
        errdefer stream.close(io);
        try self.begin(gpa, io, stream, remote, sk, timeout_ms);
        return self;
    }

    /// The handshake on an already connected stream (owned by the peer from here on).
    pub fn fromStream(gpa: Allocator, io: Io, stream: Io.net.Stream, remote: secp.PublicKey, sk: secp.SecretKey, timeout_ms: i64) !*Peer {
        const self = try gpa.create(Peer);
        errdefer gpa.destroy(self);
        try self.begin(gpa, io, stream, remote, sk, timeout_ms);
        return self;
    }

    /// Listen side: the RLPx recipient handshake on an accepted stream (owned by the peer from
    /// here on, closed on failure too). The remote key is learnt from the auth message; every
    /// read is bounded by `timeout_ms`.
    pub fn acceptStream(gpa: Allocator, io: Io, stream: Io.net.Stream, sk: secp.SecretKey, timeout_ms: i64) !*Peer {
        const self = gpa.create(Peer) catch |e| {
            stream.close(io);
            return e;
        };
        self.init0(gpa, io, stream, undefined, timeout_ms);
        self.inbound = true;
        self.conn = Conn.accept(gpa, io, &self.tr.interface, &self.sw.interface, sk) catch |e| {
            stream.close(io);
            gpa.destroy(self);
            return e;
        };
        self.remote = self.conn.remote_pub;
        return self;
    }

    fn init0(self: *Peer, gpa: Allocator, io: Io, stream: Io.net.Stream, remote: secp.PublicKey, timeout_ms: i64) void {
        var seed: [8]u8 = undefined;
        io.random(&seed); // request ids only (not secret)
        self.* = .{
            .gpa = gpa,
            .io = io,
            .stream = stream,
            .tr = undefined,
            .sw = undefined,
            .conn = undefined,
            .remote = remote,
            .next_id = std.mem.readInt(u64, &seed, .little) >> 16,
            .timeout_ms = timeout_ms,
        };
        self.tr = .init(io, self.stream, &self.rbuf);
        self.sw = self.stream.writer(io, &self.wbuf);
        self.tr.setTimeout(timeout_ms);
        setSendTimeout(self.stream, @max(timeout_ms, 30_000));
    }

    /// `acceptStream` with the dial side's ownership rule: on failure the stream is NOT
    /// closed (the caller closes it). Kept for the Hive work's callers.
    pub fn accepted(gpa: Allocator, io: Io, stream: Io.net.Stream, sk: secp.SecretKey, timeout_ms: i64) !*Peer {
        const self = try gpa.create(Peer);
        errdefer gpa.destroy(self);
        try self.begin2(gpa, io, stream, null, sk, timeout_ms);
        self.inbound = true;
        return self;
    }

    fn begin(self: *Peer, gpa: Allocator, io: Io, stream: Io.net.Stream, remote: secp.PublicKey, sk: secp.SecretKey, timeout_ms: i64) !void {
        return self.begin2(gpa, io, stream, remote, sk, timeout_ms);
    }

    /// `remote` null = we accepted the connection.
    fn begin2(self: *Peer, gpa: Allocator, io: Io, stream: Io.net.Stream, remote: ?secp.PublicKey, sk: secp.SecretKey, timeout_ms: i64) !void {
        var seed: [8]u8 = undefined;
        io.random(&seed); // request ids only (not secret)
        self.* = .{
            .gpa = gpa,
            .io = io,
            .stream = stream,
            .tr = undefined,
            .sw = undefined,
            .conn = undefined,
            .remote = remote orelse undefined,
            .next_id = std.mem.readInt(u64, &seed, .little) >> 16,
            .timeout_ms = timeout_ms,
        };
        self.tr = .init(io, self.stream, &self.rbuf);
        self.sw = self.stream.writer(io, &self.wbuf);
        self.tr.setTimeout(timeout_ms);
        setSendTimeout(self.stream, @max(timeout_ms, 30_000));
        if (remote) |r| {
            self.conn = try Conn.initiate(gpa, io, &self.tr.interface, &self.sw.interface, sk, r);
        } else {
            self.conn = try Conn.accept(gpa, io, &self.tr.interface, &self.sw.interface, sk);
            self.remote = self.conn.remote_pub;
        }
    }

    /// Bytes received / sent on the TCP stream so far.
    pub fn bytesIn(self: *const Peer) u64 {
        return self.tr.bytes;
    }
    pub fn bytesOut(self: *const Peer) u64 {
        return self.conn.bytes_out;
    }

    pub fn close(self: *Peer) void {
        self.conn.deinit();
        self.stream.close(self.io);
        self.gpa.destroy(self);
    }

    /// Why the last read failed (timeout, reset, …) when `read` returned ReadFailed.
    pub fn readError(self: *const Peer) ?anyerror {
        return self.tr.err;
    }

    pub fn disconnect(self: *Peer, reason: proto.DisconnectReason) void {
        self.conn.write(proto.MsgId.disconnect, proto.encodeDisconnect(reason)) catch {};
    }

    fn ethCode(code: u64) u64 {
        return proto.MsgId.base + code;
    }

    /// Hello exchange (copies the peer's client id and caps), eth version negotiation.
    pub fn hello(self: *Peer, client_id: []const u8, our_pub: secp.PublicKey) !void {
        const ours: []const proto.Cap = if (self.want_snap) &our_caps_snap else &our_caps;
        const h = try proto.encodeHello(self.gpa, .{ .version = proto.p2p_version, .client_id = client_id, .caps = ours, .listen_port = self.our_listen_port, .id = our_pub });
        defer self.gpa.free(h);
        try self.conn.write(proto.MsgId.hello, h);
        self.tr.setTimeout(self.timeout_ms);
        const m = try self.conn.read();
        if (m.code == proto.MsgId.disconnect) {
            self.disconnect_reason = proto.decodeDisconnect(m.payload) catch null;
            return error.Disconnected;
        }
        if (m.code != proto.MsgId.hello) return error.ExpectedHello;
        var caps_tmp: [proto.max_caps]proto.Cap = undefined;
        const ph = try proto.decodeHello(m.payload, &caps_tmp);
        if (!std.mem.eql(u8, &ph.id, &self.remote)) return error.UnexpectedIdentity;
        self.listen_port = std.math.cast(u16, ph.listen_port) orelse 0;
        const n = @min(ph.client_id.len, self.client_id_buf.len);
        @memcpy(self.client_id_buf[0..n], ph.client_id[0..n]);
        self.client_id = self.client_id_buf[0..n];
        var off: usize = 0;
        for (ph.caps) |c| {
            if (off + c.name.len > self.caps_raw.len) break;
            @memcpy(self.caps_raw[off..][0..c.name.len], c.name);
            self.peer_caps[self.n_caps] = .{ .name = self.caps_raw[off..][0..c.name.len], .version = c.version };
            self.n_caps += 1;
            off += c.name.len;
        }
        self.conn.compress = ph.version >= 5;
        self.eth_version = proto.sharedVersion(&our_caps, self.caps(), "eth") orelse {
            self.disconnect(.useless_peer);
            return error.NoSharedEth;
        };
        if (self.want_snap) self.snap_version = proto.sharedVersion(ours, self.caps(), "snap") orelse 0;
    }

    pub fn caps(self: *const Peer) []const proto.Cap {
        return self.peer_caps[0..self.n_caps];
    }

    /// Send our Status (a genesis-only node of `net`) and read theirs; checks network id,
    /// genesis and the fork id (EIP-2124 against our genesis-only head is not meaningful, so the
    /// peer's id is validated against `head_time`, the wall clock).
    pub fn exchangeStatus(self: *Peer, net: Network, head_time: u64) !forkid.Verdict {
        return self.exchangeStatusAt(net, head_time, null);
    }

    /// `exchangeStatus` announcing `ours` (the block range we serve and our head; null = a
    /// genesis-only node): eth/69 `earliest..latest` + head hash, eth/68 the head hash as best
    /// block with the genesis total difficulty (post-merge chains: difficulty 0 after genesis,
    /// so the TD of every block is the genesis TD); the fork id is the one of our head.
    pub fn exchangeStatusAt(self: *Peer, net: Network, head_time: u64, ours: ?serve.Head) !forkid.Verdict {
        const s = net.schedule;
        const hd: serve.Head = ours orelse .{ .earliest = 0, .number = 0, .hash = s.genesis, .time = s.genesis_time };
        const ours_id = forkid.forkId(s, hd.number, @max(hd.time, s.genesis_time));
        var st: proto.Status = .{ .version = self.eth_version, .network_id = net.network_id, .genesis = s.genesis, .fork_id = ours_id };
        if (self.eth_version >= 69) {
            st.earliest = hd.earliest;
            st.latest = hd.number;
            st.latest_hash = hd.hash;
        } else {
            st.td = net.genesis_td;
            st.best_hash = hd.hash;
        }
        const enc = try proto.encodeStatus(self.gpa, st);
        defer self.gpa.free(enc);
        try self.conn.write(ethCode(eth.Code.status), enc);
        const m = try self.readUntil(eth.Code.status, null);
        self.status = try proto.decodeStatus(m, self.eth_version);
        if (self.status.network_id != net.network_id) return error.WrongNetwork;
        if (!std.mem.eql(u8, &self.status.genesis, &s.genesis)) return error.WrongGenesis;
        return forkid.validate(s, std.math.maxInt(u64), head_time, self.status.fork_id);
    }

    /// Read messages until one with eth code `want` (and request id `id`, if given) arrives;
    /// handle everything else. Returns its payload (valid until the next read).
    fn readUntil(self: *Peer, want: u64, id: ?u64) ![]const u8 {
        const start = Io.Clock.awake.now(self.io).nanoseconds;
        const limit = start + @as(i96, self.timeout_ms) * std.time.ns_per_ms;
        while (true) {
            self.tr.deadline = limit;
            const m = try self.conn.read();
            switch (m.code) {
                proto.MsgId.disconnect => {
                    self.disconnect_reason = proto.decodeDisconnect(m.payload) catch null;
                    return error.Disconnected;
                },
                proto.MsgId.ping => {
                    try self.conn.write(proto.MsgId.pong, &proto.empty_list);
                    self.pings_answered += 1;
                    continue;
                },
                proto.MsgId.pong, proto.MsgId.hello => continue,
                else => {},
            }
            if (m.code < proto.MsgId.base) continue;
            const code = m.code - proto.MsgId.base;
            if (code == want) {
                if (id) |want_id| {
                    if ((eth.requestId(m.payload) catch return error.BadMessage) != want_id) continue; // stale answer
                }
                return m.payload;
            }
            switch (code) {
                // Requests we cannot serve: answer empty, keep the id.
                eth.Code.get_block_headers => try self.answerEmpty(eth.Code.block_headers, m.payload),
                eth.Code.get_block_bodies => try self.answerEmpty(eth.Code.block_bodies, m.payload),
                eth.Code.get_receipts => try self.answerEmpty(eth.Code.receipts, m.payload),
                eth.Code.get_pooled_transactions => try self.answerEmpty(eth.Code.pooled_transactions, m.payload),
                else => self.gossip_skipped += 1,
            }
        }
    }

    // --- primitives for a long-lived session loop (`peers.zig`) ---------------------------

    /// Is a message (or EOF/error) ready within `ms`? Bytes already buffered count as ready.
    /// Waiting happens here, never inside `Conn.read`, so a quiet peer cannot leave a frame
    /// half-read (the frame MAC state would be lost).
    pub fn waitReadable(self: *Peer, ms: i32) !bool {
        if (self.tr.interface.bufferedLen() > 0) return true;
        const linux = std.os.linux;
        var pfd = [1]linux.pollfd{.{ .fd = self.stream.socket.handle, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&pfd, 1, ms);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc > 0,
            .INTR => return false,
            else => return error.PollFailed,
        }
    }

    /// Read one message; the whole frame must arrive within `ms`.
    pub fn readMsg(self: *Peer, ms: i64) !@import("conn.zig").Msg {
        self.tr.setTimeout(ms);
        return self.conn.read();
    }

    /// Send an eth message (`code` relative to the eth offset).
    pub fn sendEth(self: *Peer, code: u64, payload: []const u8) !void {
        try self.conn.write(ethCode(code), payload);
    }

    /// Message id (relative to the p2p base, like eth codes) of snap message `code`: snap's
    /// ids follow eth's (capabilities in alphabetical order).
    pub fn snapRel(self: *const Peer, code: u64) u64 {
        return snap.ethLength(self.eth_version) + code;
    }

    /// Send a snap message (`code` relative to the snap offset).
    pub fn sendSnap(self: *Peer, code: u64, payload: []const u8) !void {
        try self.conn.write(ethCode(self.snapRel(code)), payload);
    }

    pub fn sendPing(self: *Peer) !void {
        try self.conn.write(proto.MsgId.ping, &proto.empty_list);
    }

    /// Answer a request zest cannot serve (empty list, same id). Returns false if `code` is
    /// not such a request.
    pub fn answerUnservable(self: *Peer, code: u64, payload: []const u8) !bool {
        switch (code) {
            eth.Code.get_block_headers => try self.answerEmpty(eth.Code.block_headers, payload),
            eth.Code.get_block_bodies => try self.answerEmpty(eth.Code.block_bodies, payload),
            eth.Code.get_receipts => try self.answerEmpty(eth.Code.receipts, payload),
            eth.Code.get_pooled_transactions => try self.answerEmpty(eth.Code.pooled_transactions, payload),
            else => return false,
        }
        return true;
    }

    /// Request id for the next request.
    pub fn nextId(self: *Peer) u64 {
        const id = self.next_id;
        self.next_id +%= 1;
        return id;
    }

    fn answerEmpty(self: *Peer, code: u64, req: []const u8) !void {
        const rid = eth.requestId(req) catch return;
        const e = try eth.encodeResponse(self.gpa, rid, &.{});
        defer self.gpa.free(e);
        try self.conn.write(ethCode(code), e);
        self.requests_answered += 1;
    }

    /// GetBlockHeaders → verified headers, with raw RLP copied into `ar`.
    pub fn getHeaders(self: *Peer, ar: Allocator, req: eth.HeadersRequest) ![]eth.Header {
        const id = self.next_id;
        self.next_id += 1;
        const q = try eth.encodeGetBlockHeaders(self.gpa, id, req);
        defer self.gpa.free(q);
        try self.conn.write(ethCode(eth.Code.get_block_headers), q);
        const payload = try ar.dupe(u8, try self.readUntil(eth.Code.block_headers, id));
        var r = try eth.decodeResponse(payload);
        // Before allocating: a 16 MiB message of empty lists would otherwise allocate ~200
        // bytes of Header per byte received.
        if (r.count > req.limit) return error.TooMany;
        const hs = try ar.alloc(eth.Header, r.count);
        for (hs) |*h| h.* = try eth.parseHeader((r.items.next() catch return error.BadMessage).?);
        try eth.verifyHeaders(req, hs);
        return hs;
    }

    /// GetBlockBodies for `hs` → the bodies (raw RLP in `ar`), each verified against its header.
    /// A peer may answer fewer; the result is the verified prefix.
    pub fn getBodies(self: *Peer, ar: Allocator, hs: []const eth.Header, info: []eth.BodyInfo) ![]const []const u8 {
        const id = self.next_id;
        self.next_id += 1;
        const hashes = try self.gpa.alloc([32]u8, hs.len);
        defer self.gpa.free(hashes);
        for (hashes, hs) |*x, h| x.* = h.hash;
        const q = try eth.encodeGetBlockBodies(self.gpa, id, hashes);
        defer self.gpa.free(q);
        try self.conn.write(ethCode(eth.Code.get_block_bodies), q);
        const payload = try ar.dupe(u8, try self.readUntil(eth.Code.block_bodies, id));
        var r = try eth.decodeResponse(payload);
        if (r.count > hs.len) return error.TooMany;
        const out = try ar.alloc([]const u8, r.count);
        for (out, 0..) |*o, i| {
            const item = (r.items.next() catch return error.BadMessage).?;
            info[i] = try eth.verifyBody(self.gpa, &hs[i], item);
            o.* = item.raw;
        }
        return out;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const hoodi = @import("hoodi.zig");

const FakeServer = struct {
    stream: Io.net.Stream,
    sk: secp.SecretKey,
    err: ?anyerror = null,
    got_pong: bool = false,
    got_empty_answer: bool = false,
    got_disconnect: bool = false,

    fn run(self: *FakeServer) void {
        self.serve() catch |e| {
            self.err = e;
        };
    }

    fn serve(self: *FakeServer) !void {
        const gpa = testing.allocator;
        const io = testing.io;
        var rb: [16 * 1024]u8 = undefined;
        var wb: [16 * 1024]u8 = undefined;
        var r = self.stream.reader(io, &rb);
        var w = self.stream.writer(io, &wb);
        var c = try Conn.accept(gpa, io, &r.interface, &w.interface, self.sk);
        defer c.deinit();
        if ((try c.read()).code != proto.MsgId.hello) return error.ExpectedHello;
        const caps = [_]proto.Cap{ .{ .name = "eth", .version = 69 }, .{ .name = "snap", .version = 1 } };
        const h = try proto.encodeHello(gpa, .{ .version = 5, .client_id = "fake/v1", .caps = &caps, .listen_port = 30303, .id = try secp.publicKey(&self.sk) });
        defer gpa.free(h);
        try c.write(proto.MsgId.hello, h);
        c.compress = true;
        const sm = try c.read();
        if (sm.code != proto.MsgId.base) return error.ExpectedStatus;
        const st = try proto.encodeStatus(gpa, .{ .version = 69, .network_id = hoodi.network_id, .genesis = hoodi.genesis_hash, .fork_id = forkid.forkId(&hoodi.schedule, 1, hoodi.bpo2_time + 1), .latest = 5, .latest_hash = @splat(5) });
        defer gpa.free(st);
        try c.write(proto.MsgId.base, st);
        // Unprompted traffic the client must handle: a Ping, a request it cannot serve, gossip.
        try c.write(proto.MsgId.ping, &proto.empty_list);
        const req = try eth.encodeGetBlockHeaders(gpa, 42, .{ .origin = .{ .number = 7 }, .limit = 1 });
        defer gpa.free(req);
        try c.write(proto.MsgId.base + eth.Code.get_block_headers, req);
        try c.write(proto.MsgId.base + eth.Code.block_range_update, &[_]u8{ 0xc3, 0x00, 0x05, 0x80 });
        // Read the client's request, its Pong and its empty answer (any order).
        var client_req: ?u64 = null;
        while (client_req == null or !self.got_pong or !self.got_empty_answer) {
            const m = try c.read();
            switch (m.code) {
                proto.MsgId.pong => self.got_pong = true,
                proto.MsgId.base + eth.Code.get_block_headers => client_req = (try eth.decodeGetBlockHeaders(m.payload)).id,
                proto.MsgId.base + eth.Code.block_headers => {
                    const d = try eth.decodeResponse(m.payload);
                    self.got_empty_answer = d.id == 42 and d.count == 0;
                },
                else => return error.Unexpected,
            }
        }
        // A stale answer (wrong id) first, then the real one: headers 0 and 1 of a synthetic chain.
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        const e32: [32]u8 = @splat(0);
        const h0 = try eth.makeHeader(ar, e32, 0, e32, e32);
        const h1 = try eth.makeHeader(ar, @import("../keccak.zig").hash(h0), 1, e32, e32);
        const stale = try eth.encodeResponse(ar, client_req.? +% 1000, &.{h0});
        try c.write(proto.MsgId.base + eth.Code.block_headers, stale);
        const real = try eth.encodeResponse(ar, client_req.?, &.{ h0, h1 });
        try c.write(proto.MsgId.base + eth.Code.block_headers, real);
        // Then silence until the client gives up and disconnects.
        while (true) {
            const m = c.read() catch return;
            if (m.code == proto.MsgId.disconnect) {
                self.got_disconnect = true;
                return;
            }
        }
    }
};

test "session over a socket pair: Hello, Status, Ping/requests/gossip while waiting, headers, read timeout" {
    const gpa = testing.allocator;
    const io = testing.io;
    // A loopback-only TCP pair (socketpair(AF_INET) is EOPNOTSUPP; std has no AF_UNIX pair).
    const lo: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var srv = try lo.listen(io, .{});
    defer srv.deinit(io);
    const client_stream = try connectTimeout(srv.socket.address, 2000);
    const server_stream = try srv.accept(io);
    const server_sk: secp.SecretKey = @splat(0x77);
    var fake: FakeServer = .{ .stream = server_stream, .sk = server_sk };
    const t = try std.Thread.spawn(.{}, FakeServer.run, .{&fake});
    const client_sk: secp.SecretKey = @splat(0x78);
    const peer = try Peer.fromStream(gpa, io, client_stream, try secp.publicKey(&server_sk), client_sk, 2000);
    try peer.hello("zest-test", try secp.publicKey(&client_sk));
    try testing.expectEqualStrings("fake/v1", peer.client_id);
    try testing.expectEqual(@as(u64, 69), peer.eth_version);
    const net: Network = .{ .network_id = hoodi.network_id, .schedule = &hoodi.schedule, .genesis_td = hoodi.genesis_td };
    try testing.expectEqual(forkid.Verdict.ok, try peer.exchangeStatus(net, hoodi.bpo2_time + 100));
    try testing.expectEqual(@as(u64, 5), peer.status.latest);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const hs = try peer.getHeaders(arena.allocator(), .{ .origin = .{ .number = 0 }, .limit = 2 });
    try testing.expectEqual(@as(usize, 2), hs.len);
    try testing.expectEqual(@as(u32, 1), peer.pings_answered);
    try testing.expectEqual(@as(u32, 1), peer.requests_answered);
    try testing.expectEqual(@as(u32, 1), peer.gossip_skipped);
    // The server now stays silent: the next request ends in a timeout, not a hang.
    peer.timeout_ms = 300;
    const t0 = Io.Clock.awake.now(io).nanoseconds;
    try testing.expectError(error.ReadFailed, peer.getHeaders(arena.allocator(), .{ .origin = .{ .number = 2 }, .limit = 1 }));
    try testing.expectEqual(@as(?anyerror, error.Timeout), peer.readError());
    const waited_ms = @divFloor(Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try testing.expect(waited_ms >= 250 and waited_ms < 2000);
    peer.disconnect(.client_quitting);
    peer.close();
    t.join();
    server_stream.close(io);
    if (fake.err) |e| return e;
    try testing.expect(fake.got_pong and fake.got_empty_answer and fake.got_disconnect);
}
