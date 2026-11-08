//! HTTP/1.1 transport for JSON-RPC over POST, keep-alive, one thread per
//! connection (handler calls are serialized by the handler itself, see
//! `engine.Node`). Two uses: the Engine API (JWT required: `secret` set) and the
//! user-facing `eth_` port (`secret = null`: no authentication, so it must stay
//! on loopback unless the operator explicitly exposes it).
//!
//! Binding: loopback only (127.0.0.0/8, ::1) unless `allow_non_loopback` is
//! set explicitly. With a `secret`, every request must carry `Authorization:
//! Bearer <JWT>` (`jwt.zig`); a missing or invalid token is answered `401
//! Unauthorized` before the body is looked at. Other HTTP-level answers: non-POST → 405,
//! body over `max_body` → 413, a body of notifications only → 200 with an
//! empty body. JSON-RPC errors are always 200 (the error is in the body).

const std = @import("std");
const net = std.Io.net;
const http = std.http;
const Allocator = std.mem.Allocator;
const jwt = @import("jwt.zig");
const rpc = @import("jsonrpc.zig");
const TimedReader = @import("../p2p/session.zig").TimedReader;

pub const Options = struct {
    address: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(8551) },
    /// Refuse to start on anything but a loopback address unless this is set.
    allow_non_loopback: bool = false,
    /// JWT secret (Engine API). Null: no authentication (user RPC port).
    secret: ?jwt.Secret,
    max_body: usize = 64 << 20,
    /// JSON-RPC request-shape limits (batch size, nesting depth).
    limits: rpc.Limits = .{},
    /// Unix time in seconds (tests inject a fixed clock); null = the real clock.
    now: ?*const fn () i64 = null,
    /// Connections served at once; one more is accepted and closed right away. Each
    /// connection is a thread (256 MiB stack reservation) and 128 KiB of buffers, and nothing
    /// about it is authenticated before its first head arrives (security review S1).
    max_connections: usize = 64,
    /// A request's head and body must arrive within this many ms of its first byte.
    request_timeout_ms: i64 = 30_000,
    /// A connection with no request in progress is closed after this many ms (keep-alive idle).
    idle_timeout_ms: i64 = 120_000,
};

const ip6_loopback = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

pub fn isLoopback(a: net.IpAddress) bool {
    return switch (a) {
        .ip4 => |x| x.bytes[0] == 127,
        .ip6 => |x| std.mem.eql(u8, &x.bytes, &ip6_loopback),
    };
}

/// `address.listen` with SO_REUSEADDR (TIME_WAIT re-binds) but without SO_REUSEPORT, which
/// std's `reuse_address` also sets: with it, any process of the same user could bind the same
/// port and get a share of the connections (the CL's JWTs, forged answers) — security review S17.
pub fn listenExclusive(io: std.Io, address: net.IpAddress) !net.Server {
    var listener = try address.listen(io, .{ .reuse_address = true });
    errdefer listener.deinit(io);
    const linux = std.os.linux;
    var zero: i32 = 0;
    if (linux.errno(linux.setsockopt(listener.socket.handle, linux.SOL.SOCKET, linux.SO.REUSEPORT, @ptrCast(&zero), @sizeOf(i32))) != .SUCCESS)
        return error.SetSockOptFailed;
    return listener;
}

pub const Stats = struct {
    connections: std.atomic.Value(usize) = .init(0),
    requests: std.atomic.Value(usize) = .init(0),
    unauthorized: std.atomic.Value(usize) = .init(0),
    /// Connections closed at accept because `max_connections` were open.
    refused: std.atomic.Value(usize) = .init(0),
};

const Conn = struct {
    server: *Server,
    stream: net.Stream,
    thread: std.Thread = undefined,
    done: std.atomic.Value(bool) = .init(false),
};

pub const Server = struct {
    gpa: Allocator,
    io: std.Io,
    opts: Options,
    handler: rpc.Handler,
    listener: net.Server,
    /// The bound port (useful with port 0).
    port: u16,
    stopping: std.atomic.Value(bool) = .init(false),
    accept_thread: std.Thread = undefined,
    conns_mutex: std.Io.Mutex = .init,
    conns: std.ArrayList(*Conn) = .empty,
    stats: Stats = .{},

    /// Bind and start accepting in a background thread.
    pub fn start(gpa: Allocator, io: std.Io, opts: Options, handler: rpc.Handler) !*Server {
        if (!opts.allow_non_loopback and !isLoopback(opts.address)) return error.NonLoopbackAddress;
        const s = try gpa.create(Server);
        errdefer gpa.destroy(s);
        var listener = try listenExclusive(io, opts.address);
        errdefer listener.deinit(io);
        s.* = .{ .gpa = gpa, .io = io, .opts = opts, .handler = handler, .listener = listener, .port = listener.socket.address.getPort() };
        s.accept_thread = try std.Thread.spawn(.{}, acceptLoop, .{s});
        return s;
    }

    /// Stop accepting, close every connection, join all threads, free.
    pub fn stop(s: *Server) void {
        s.stopping.store(true, .release);
        // shutdown() wakes the blocked accept (error.SocketNotListening).
        const ls: net.Stream = .{ .socket = s.listener.socket };
        ls.shutdown(s.io, .both) catch {};
        s.accept_thread.join();
        s.listener.deinit(s.io);
        s.conns_mutex.lockUncancelable(s.io);
        const conns = s.conns.items;
        for (conns) |c| if (!c.done.load(.acquire)) c.stream.shutdown(s.io, .both) catch {};
        s.conns_mutex.unlock(s.io);
        for (conns) |c| {
            c.thread.join();
            c.stream.close(s.io);
            s.gpa.destroy(c);
        }
        s.conns.deinit(s.gpa);
        s.gpa.destroy(s);
    }

    fn now(s: *const Server) i64 {
        if (s.opts.now) |f| return f();
        return @intCast(@divFloor(std.Io.Clock.real.now(s.io).nanoseconds, std.time.ns_per_s));
    }

    fn acceptLoop(s: *Server) void {
        while (!s.stopping.load(.acquire)) {
            const stream = s.listener.accept(s.io) catch |e| {
                if (s.stopping.load(.acquire)) return;
                std.log.warn("engine rpc: accept: {t}", .{e});
                continue;
            };
            if (s.stopping.load(.acquire)) {
                stream.close(s.io);
                return;
            }
            s.reap();
            s.conns_mutex.lockUncancelable(s.io);
            const full = s.conns.items.len >= s.opts.max_connections;
            s.conns_mutex.unlock(s.io);
            if (full) {
                _ = s.stats.refused.fetchAdd(1, .monotonic);
                stream.close(s.io);
                continue;
            }
            const c = s.gpa.create(Conn) catch {
                stream.close(s.io);
                continue;
            };
            c.* = .{ .server = s, .stream = stream };
            // Blocks execute on this thread: same stack as the fixture runners (EVM call depth 1024).
            c.thread = std.Thread.spawn(.{ .stack_size = 256 << 20 }, connLoop, .{c}) catch {
                stream.close(s.io);
                s.gpa.destroy(c);
                continue;
            };
            s.conns_mutex.lockUncancelable(s.io);
            s.conns.append(s.gpa, c) catch {
                // Cannot track it: wait for it here.
                s.conns_mutex.unlock(s.io);
                c.thread.join();
                c.stream.close(s.io);
                s.gpa.destroy(c);
                continue;
            };
            s.conns_mutex.unlock(s.io);
            _ = s.stats.connections.fetchAdd(1, .monotonic);
        }
    }

    /// Join and free finished connections.
    fn reap(s: *Server) void {
        s.conns_mutex.lockUncancelable(s.io);
        defer s.conns_mutex.unlock(s.io);
        var i: usize = 0;
        while (i < s.conns.items.len) {
            const c = s.conns.items[i];
            if (c.done.load(.acquire)) {
                c.thread.join();
                c.stream.close(s.io);
                s.gpa.destroy(c);
                _ = s.conns.swapRemove(i);
            } else i += 1;
        }
    }

    fn connLoop(c: *Conn) void {
        const s = c.server;
        defer {
            // FIN from the server first: the TIME_WAIT stays on this (SO_REUSEADDR) side.
            c.stream.shutdown(s.io, .both) catch {};
            c.done.store(true, .release);
        }
        const in_buf = s.gpa.alloc(u8, 64 << 10) catch return;
        defer s.gpa.free(in_buf);
        const out_buf = s.gpa.alloc(u8, 64 << 10) catch return;
        defer s.gpa.free(out_buf);
        // Reads have deadlines (an idle wait, then one per request): a peer that connects and
        // sends nothing, or a head / body byte by byte, cannot hold the thread forever.
        var r: TimedReader = .init(s.io, c.stream, in_buf);
        var w = c.stream.writer(s.io, out_buf);
        var hs = http.Server.init(&r.interface, &w.interface);
        while (!s.stopping.load(.acquire)) {
            r.setTimeout(s.opts.idle_timeout_ms);
            if (r.interface.bufferedLen() == 0) r.interface.fillMore() catch return;
            r.setTimeout(s.opts.request_timeout_ms);
            var req = hs.receiveHead() catch return;
            const keep = s.serveOne(&req) catch return;
            if (!keep) return;
        }
    }

    /// Returns whether the connection may be reused. Public for the `http` fuzz target, which
    /// drives it over in-memory streams.
    pub fn serveOne(s: *Server, req: *http.Server.Request) !bool {
        _ = s.stats.requests.fetchAdd(1, .monotonic);
        const auth = authorizationHeader(req.head_buffer);
        const json_hdr: []const http.Header = &.{.{ .name = "content-type", .value = "application/json" }};

        if (req.head.method != .POST) {
            // Close instead of keeping the connection: keep-alive makes std.http discard the
            // unread body, and a Content-Length/chunked body cut short by EOF trips an assertion
            // there (`r.state == .ready`, http/Server.zig discardBody) — a pre-auth panic in safe
            // builds, UB in ReleaseFast (fuzz finding, `http` target).
            try req.respond("", .{ .status = .method_not_allowed, .keep_alive = false });
            return false;
        }
        if (s.opts.secret) |*secret| jwt.verifyHeader(secret, auth, s.now()) catch |e| {
            _ = s.stats.unauthorized.fetchAdd(1, .monotonic);
            var msg_buf: [96]u8 = undefined;
            const msg = std.fmt.bufPrint(&msg_buf, "{{\"error\":\"{t}\"}}", .{e}) catch unreachable;
            try req.respond(msg, .{ .status = .unauthorized, .keep_alive = false, .extra_headers = json_hdr });
            return false;
        };
        if (req.head.content_length) |len| if (len > s.opts.max_body) {
            try req.respond("", .{ .status = .payload_too_large, .keep_alive = false });
            return false;
        };
        const keep_alive = req.head.keep_alive;

        var arena = std.heap.ArenaAllocator.init(s.gpa);
        defer arena.deinit();
        const ar = arena.allocator();
        var body_buf: [16 << 10]u8 = undefined;
        const body_r = try req.readerExpectContinue(&body_buf);
        const body = body_r.allocRemaining(ar, .limited(s.opts.max_body)) catch |e| switch (e) {
            error.StreamTooLong => {
                try req.respond("", .{ .status = .payload_too_large, .keep_alive = false });
                return false;
            },
            else => return e,
        };
        const resp = try rpc.handleLimited(ar, body, s.handler, s.opts.limits);
        try req.respond(resp orelse "", .{ .keep_alive = keep_alive, .extra_headers = json_hdr });
        return keep_alive;
    }
};

/// The (last) `Authorization` header value of a request head, trimmed like std.http's
/// HeaderIterator does. Not `Request.iterateHeaders()`: Zig 0.17.1's HeadParser can end a
/// head 2 bytes early (`"POST  HTTP/1.0\r\nx\r\n\r\n"` → 19 of 21 bytes), and HeaderIterator
/// then unwraps a missing "\r\n" — a pre-auth panic / UB from a 21-byte request (fuzz finding,
/// `http` target). This never assumes the head is well terminated.
pub fn authorizationHeader(head: []const u8) ?[]const u8 {
    var auth: ?[]const u8 = null;
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next(); // request line
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], "authorization")) auth = std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return auth;
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 client (tests, the replay tool): keep-alive POSTs.

pub const Client = struct {
    io: std.Io,
    stream: net.Stream,
    in_buf: []u8,
    out_buf: []u8,
    reader: net.Stream.Reader,
    writer: net.Stream.Writer,
    gpa: Allocator,

    pub const Response = struct { status: u16, body: []u8 };

    pub fn connect(gpa: Allocator, io: std.Io, address: net.IpAddress) !*Client {
        if (!isLoopback(address)) return error.NonLoopbackAddress;
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        const stream = try address.connect(io, .{ .mode = .stream });
        errdefer stream.close(io);
        c.* = .{ .io = io, .stream = stream, .in_buf = try gpa.alloc(u8, 64 << 10), .out_buf = try gpa.alloc(u8, 64 << 10), .reader = undefined, .writer = undefined, .gpa = gpa };
        c.reader = stream.reader(io, c.in_buf);
        c.writer = stream.writer(io, c.out_buf);
        return c;
    }

    pub fn close(c: *Client) void {
        c.stream.close(c.io);
        c.gpa.free(c.in_buf);
        c.gpa.free(c.out_buf);
        c.gpa.destroy(c);
    }

    /// POST `body` to `/` with an optional `Authorization` header value; the
    /// response body is allocated in `ar`.
    pub fn post(c: *Client, ar: Allocator, auth: ?[]const u8, body: []const u8) !Response {
        const w = &c.writer.interface;
        try w.writeAll("POST / HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/json\r\n");
        if (auth) |a| try w.print("authorization: {s}\r\n", .{a});
        try w.print("content-length: {d}\r\n\r\n", .{body.len});
        try w.writeAll(body);
        try w.flush();

        const r = &c.reader.interface;
        const status_line = try r.takeDelimiterInclusive('\n');
        if (status_line.len < 12 or !std.mem.startsWith(u8, status_line, "HTTP/1.1 ")) return error.BadResponse;
        const status = try std.fmt.parseInt(u16, status_line[9..12], 10);
        var len: ?usize = null;
        while (true) {
            const line = try r.takeDelimiterInclusive('\n');
            const t = std.mem.trimEnd(u8, line, "\r\n");
            if (t.len == 0) break;
            const colon = std.mem.indexOfScalar(u8, t, ':') orelse return error.BadResponse;
            if (std.ascii.eqlIgnoreCase(t[0..colon], "content-length"))
                len = try std.fmt.parseInt(usize, std.mem.trim(u8, t[colon + 1 ..], " \t"), 10);
        }
        const n = len orelse return error.BadResponse;
        const out = try ar.alloc(u8, n);
        try r.readSliceAll(out);
        return .{ .status = status, .body = out };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

const TestHandler = struct {
    fn call(_: *anyopaque, _: Allocator, method: []const u8, _: []const std.json.Value) rpc.Outcome {
        if (std.mem.eql(u8, method, "eth_chainId")) return .{ .result = "\"0x1\"" };
        return .fail(rpc.method_not_found);
    }
};

var test_now_value: i64 = 1_762_500_000;
fn testNow() i64 {
    return test_now_value;
}

/// Bind 127.0.0.1 on the first free port of 48690..48699.
fn startTestServer(handler: rpc.Handler, secret: jwt.Secret) !*Server {
    var port: u16 = 48690;
    while (port < 48700) : (port += 1) {
        return Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = net.Ip4Address.loopback(port) }, .secret = secret, .now = testNow }, handler) catch |e| switch (e) {
            error.AddressInUse => continue,
            else => return e,
        };
    }
    return error.AddressInUse;
}

test "server: loopback only" {
    try testing.expect(isLoopback(.{ .ip4 = net.Ip4Address.loopback(1) }));
    try testing.expect(isLoopback(try net.IpAddress.parse("::1", 1)));
    try testing.expect(!isLoopback(try net.IpAddress.parse("0.0.0.0", 1)));
    try testing.expect(!isLoopback(try net.IpAddress.parse("::", 1)));
    try testing.expect(!isLoopback(try net.IpAddress.parse("192.168.1.2", 1)));
    var dummy: u8 = 0;
    const h: rpc.Handler = .{ .ctx = &dummy, .call = TestHandler.call };
    // Never actually bound: the check comes first.
    try testing.expectError(error.NonLoopbackAddress, Server.start(testing.allocator, testing.io, .{ .address = try net.IpAddress.parse("0.0.0.0", 48699), .secret = @as(jwt.Secret, @splat(0)) }, h));
}

test "server: JWT required on every request (HTTP 401), keep-alive, batch" {
    const secret: jwt.Secret = @splat(0x42);
    var dummy: u8 = 0;
    const s = try startTestServer(.{ .ctx = &dummy, .call = TestHandler.call }, secret);
    defer s.stop();
    const addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(s.port) };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}";
    var buf: [256]u8 = undefined;
    const now = test_now_value;
    const other: jwt.Secret = @splat(0x43);

    const bad = [_]?[]const u8{
        null,
        "Bearer ",
        try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&buf, &other, now)}), // wrong secret
        try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&buf, &secret, now - 61)}), // expired
        try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.signRaw(&buf, &secret, "{\"alg\":\"none\"}", "{\"iat\":1762500000}")}),
    };
    for (bad) |auth| {
        const c = try Client.connect(testing.allocator, testing.io, addr);
        defer c.close();
        const r = try c.post(ar, auth, body);
        try testing.expectEqual(@as(u16, 401), r.status);
    }

    // A valid token: several requests on one connection.
    const c = try Client.connect(testing.allocator, testing.io, addr);
    defer c.close();
    const good = try std.fmt.allocPrint(ar, "Bearer {s}", .{try jwt.sign(&buf, &secret, now + 30)});
    const r1 = try c.post(ar, good, body);
    try testing.expectEqual(@as(u16, 200), r1.status);
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"}", r1.body);
    const r2 = try c.post(ar, good, "[" ++ body ++ ",{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"x\"}]");
    try testing.expectEqualStrings("[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32601,\"message\":\"Method not found\",\"data\":null}}]", r2.body);
    const r3 = try c.post(ar, good, "{oops");
    try testing.expectEqual(@as(u16, 200), r3.status);
    try testing.expect(std.mem.indexOf(u8, r3.body, "-32700") != null);
    try testing.expectEqual(@as(usize, 5), s.stats.unauthorized.load(.monotonic));
}

/// Serve requests from `raw` through `serveOne` (no sockets); returns what was written.
fn serveBuffered(ar: Allocator, raw: []const u8, handler: rpc.Handler) ![]const u8 {
    var s: Server = .{ .gpa = ar, .io = undefined, .opts = .{ .secret = @splat(0x11), .now = testNow }, .handler = handler, .listener = undefined, .port = 0 };
    var in: std.Io.Reader = .fixed(raw);
    var out: std.Io.Writer.Allocating = .init(ar);
    var hs = http.Server.init(&in, &out.writer);
    for (0..8) |_| {
        var req = hs.receiveHead() catch break;
        if (!(s.serveOne(&req) catch break)) break;
    }
    return out.written();
}

test "server: non-POST with a body cut short by EOF closes instead of discarding (fuzz regression)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const h: rpc.Handler = .{ .ctx = undefined, .call = TestHandler.call };
    // Before the fix: keep-alive 405 → std.http discardBody → assertion `r.state == .ready`.
    for ([_][]const u8{
        "GET / HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\nabc",
        "PUT / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n10\r\nabc",
    }) |raw| {
        const out = try serveBuffered(arena.allocator(), raw, h);
        try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 405"));
        try testing.expect(std.mem.indexOf(u8, out, "connection: close") != null);
    }
}

test "server: a head std.http cuts short does not reach HeaderIterator (fuzz regression)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const h: rpc.Handler = .{ .ctx = undefined, .call = TestHandler.call };
    // HeadParser returns 19 of these 21 bytes; iterateHeaders() then panicked on `.?`.
    const out = try serveBuffered(arena.allocator(), "POST  HTTP/1.0\r\nx\r\n\r\n", h);
    try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 401"));
    try testing.expectEqualStrings("Bearer a.b.c", authorizationHeader("POST / HTTP/1.1\r\nx\r\nAuthorization:  Bearer a.b.c \r\n\r\n").?);
    try testing.expect(authorizationHeader("POST / HTTP/1.1\r\nauthorization") == null);
    try testing.expect(authorizationHeader("POST / HTTP/1.1\r\nhost: x") == null);
}

/// Raw TCP connect to the test server (no request sent).
fn rawConnect(port: u16) !net.Stream {
    return (net.IpAddress{ .ip4 = net.Ip4Address.loopback(port) }).connect(testing.io, .{ .mode = .stream });
}

/// Did the server close `s` within `ms`? (poll for readability, then a 0-byte read = EOF)
fn closedWithin(s: net.Stream, ms: i32) bool {
    const linux = std.os.linux;
    var pfd = [1]linux.pollfd{.{ .fd = s.socket.handle, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&pfd, 1, ms);
    if (rc == 0) return false;
    var b: [64]u8 = undefined;
    const n = linux.recvfrom(s.socket.handle, &b, b.len, 0, null, null);
    return linux.errno(n) != .SUCCESS or n == 0;
}

test "server: idle / slow pre-auth connections are capped and timed out (security review S1)" {
    // Before the fix every accepted connection got its own thread (256 MiB stack reservation)
    // and blocked in receiveHead forever: N idle sockets = N threads, no limit, no timeout —
    // a pre-auth slow-loris on the Engine API port (and the unauthenticated user port).
    const secret: jwt.Secret = @splat(0x42);
    var dummy: u8 = 0;
    const h: rpc.Handler = .{ .ctx = &dummy, .call = TestHandler.call };
    var port: u16 = 49100;
    const s = while (port < 49110) : (port += 1) {
        break Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = net.Ip4Address.loopback(port) }, .secret = secret, .now = testNow, .max_connections = 4, .request_timeout_ms = 300, .idle_timeout_ms = 400 }, h) catch |e| switch (e) {
            error.AddressInUse => continue,
            else => return e,
        };
    } else return error.AddressInUse;
    defer s.stop();
    var idle: [4]net.Stream = undefined;
    for (&idle) |*x| x.* = try rawConnect(s.port);
    defer for (idle) |x| x.close(testing.io);
    // A slow head: the request line and nothing else.
    const slow = try rawConnect(s.port);
    defer slow.close(testing.io);
    var wb: [64]u8 = undefined;
    var sw = slow.writer(testing.io, &wb);
    try sw.interface.writeAll("POST / HTTP/1.1\r\n");
    try sw.interface.flush();
    // The fifth / sixth connection is over the cap: closed at once.
    try testing.expect(closedWithin(slow, 1000));
    // The idle ones are closed after idle_timeout_ms.
    for (idle) |x| try testing.expect(closedWithin(x, 2000));
    // And the server still serves a well-behaved client.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var buf: [256]u8 = undefined;
    const good = try std.fmt.allocPrint(arena.allocator(), "Bearer {s}", .{try jwt.sign(&buf, &secret, test_now_value)});
    const c = try Client.connect(testing.allocator, testing.io, .{ .ip4 = net.Ip4Address.loopback(s.port) });
    defer c.close();
    const r = try c.post(arena.allocator(), good, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\"}");
    try testing.expectEqual(@as(u16, 200), r.status);
}

test "server: a second listener cannot share the port (no SO_REUSEPORT, security review S17)" {
    var dummy: u8 = 0;
    const h: rpc.Handler = .{ .ctx = &dummy, .call = TestHandler.call };
    var port: u16 = 49120;
    const a = while (port < 49130) : (port += 1) {
        break Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = net.Ip4Address.loopback(port) }, .secret = null }, h) catch |e| switch (e) {
            error.AddressInUse => continue,
            else => return e,
        };
    } else return error.AddressInUse;
    defer a.stop();
    // Before the fix this second start succeeded and the kernel split connections between the two.
    try testing.expectError(error.AddressInUse, Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = net.Ip4Address.loopback(a.port) }, .secret = null }, h));
}
