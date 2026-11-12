//! Prometheus endpoint: `GET /metrics` (text exposition format 0.0.4) on a loopback address
//! only. One accept thread; each connection gets one answer and is closed (scrapers reconnect).
//! The body comes from `Source.write`, called on the accept thread.

const std = @import("std");
const http = std.http;
const net = std.Io.net;
const Allocator = std.mem.Allocator;
const rpc_server = @import("../rpc/server.zig");
const isLoopback = rpc_server.isLoopback;
const TimedReader = @import("../p2p/session.zig").TimedReader;

/// A scrape's request head must arrive within this (one accept thread serves every scrape:
/// without a deadline one idle connection stopped the endpoint for good — security review S20).
pub const read_timeout_ms = 5_000;

pub const Source = struct {
    ctx: *anyopaque,
    write: *const fn (ctx: *anyopaque, w: *std.Io.Writer) std.Io.Writer.Error!void,
};

pub const Server = struct {
    gpa: Allocator,
    io: std.Io,
    source: Source,
    listener: net.Server,
    port: u16,
    stopping: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    scrapes: std.atomic.Value(u64) = .init(0),

    pub fn start(gpa: Allocator, io: std.Io, address: net.IpAddress, source: Source) !*Server {
        if (!isLoopback(address)) return error.NonLoopbackAddress;
        const s = try gpa.create(Server);
        errdefer gpa.destroy(s);
        var listener = try rpc_server.listenExclusive(io, address);
        errdefer listener.deinit(io);
        s.* = .{ .gpa = gpa, .io = io, .source = source, .listener = listener, .port = listener.socket.address.getPort() };
        s.thread = try std.Thread.spawn(.{}, loop, .{s});
        return s;
    }

    pub fn stop(s: *Server) void {
        s.stopping.store(true, .release);
        const ls: net.Stream = .{ .socket = s.listener.socket };
        ls.shutdown(s.io, .both) catch {};
        s.thread.join();
        s.listener.deinit(s.io);
        s.gpa.destroy(s);
    }

    fn loop(s: *Server) void {
        while (!s.stopping.load(.acquire)) {
            const stream = s.listener.accept(s.io) catch {
                if (s.stopping.load(.acquire)) return;
                continue;
            };
            defer stream.close(s.io);
            if (s.stopping.load(.acquire)) return;
            @import("../p2p/session.zig").setSendTimeout(stream, 10_000); // single-threaded: one stalled reader must not wedge it
            s.serve(stream) catch {};
            stream.shutdown(s.io, .both) catch {};
        }
    }

    fn serve(s: *Server, stream: net.Stream) !void {
        var in_buf: [8192]u8 = undefined;
        var out_buf: [8192]u8 = undefined;
        var r: TimedReader = .init(s.io, stream, &in_buf);
        r.setTimeout(read_timeout_ms);
        var w = stream.writer(s.io, &out_buf);
        var hs = http.Server.init(&r.interface, &w.interface);
        var req = try hs.receiveHead();
        const path = req.head.target;
        if (req.head.method != .GET or !(std.mem.eql(u8, path, "/metrics") or std.mem.startsWith(u8, path, "/metrics?"))) {
            try req.respond("not found\n", .{ .status = .not_found, .keep_alive = false });
            return;
        }
        var body: std.Io.Writer.Allocating = .init(s.gpa);
        defer body.deinit();
        try s.source.write(s.source.ctx, &body.writer);
        _ = s.scrapes.fetchAdd(1, .monotonic);
        try req.respond(body.written(), .{ .keep_alive = false, .extra_headers = &.{.{ .name = "content-type", .value = "text/plain; version=0.0.4" }} });
    }
};

/// Exposition helpers.
pub fn gauge(w: *std.Io.Writer, name: []const u8, help: []const u8, v: anytype) !void {
    try w.print("# HELP {s} {s}\n# TYPE {s} gauge\n{s} ", .{ name, help, name, name });
    try num(w, v);
    try w.writeByte('\n');
}

pub fn counter(w: *std.Io.Writer, name: []const u8, help: []const u8, v: anytype) !void {
    try w.print("# HELP {s} {s}\n# TYPE {s} counter\n{s} ", .{ name, help, name, name });
    try num(w, v);
    try w.writeByte('\n');
}

pub fn num(w: *std.Io.Writer, v: anytype) !void {
    switch (@typeInfo(@TypeOf(v))) {
        .float, .comptime_float => try w.print("{d}", .{v}),
        else => try w.print("{d}", .{v}),
    }
}

test "metrics: GET /metrics on loopback, 404 elsewhere, non-loopback refused" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Src = struct {
        fn write(_: *anyopaque, w: *std.Io.Writer) std.Io.Writer.Error!void {
            try gauge(w, "zest_head_number", "Head block number.", @as(u64, 42));
        }
    };
    var dummy: u8 = 0;
    try std.testing.expectError(error.NonLoopbackAddress, Server.start(gpa, io, try net.IpAddress.parse("0.0.0.0", 0), .{ .ctx = &dummy, .write = Src.write }));
    const s = try Server.start(gpa, io, .{ .ip4 = net.Ip4Address.loopback(0) }, .{ .ctx = &dummy, .write = Src.write });
    defer s.stop();
    for ([_][]const u8{ "/metrics", "/nope" }) |path| {
        const addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(s.port) };
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var wb: [256]u8 = undefined;
        var sw = stream.writer(io, &wb);
        try sw.interface.print("GET {s} HTTP/1.1\r\nHost: x\r\n\r\n", .{path});
        try sw.interface.flush();
        var rb: [4096]u8 = undefined;
        var sr = stream.reader(io, &rb);
        const all = try sr.interface.allocRemaining(gpa, .limited(1 << 16));
        defer gpa.free(all);
        if (std.mem.eql(u8, path, "/metrics")) {
            try std.testing.expect(std.mem.startsWith(u8, all, "HTTP/1.1 200"));
            try std.testing.expect(std.mem.indexOf(u8, all, "# TYPE zest_head_number gauge\nzest_head_number 42\n") != null);
        } else try std.testing.expect(std.mem.startsWith(u8, all, "HTTP/1.1 404"));
    }
    try std.testing.expectEqual(@as(u64, 1), s.scrapes.load(.monotonic));
}

test "metrics: an idle connection no longer stops the endpoint (security review S20)" {
    // Before the fix the single accept thread waited in receiveHead with no deadline: one
    // connected-but-silent client (any local process) blocked every later scrape for good.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Src = struct {
        fn write(_: *anyopaque, w: *std.Io.Writer) std.Io.Writer.Error!void {
            try gauge(w, "zest_up", "Up.", @as(u64, 1));
        }
    };
    var dummy: u8 = 0;
    const s = try Server.start(gpa, io, .{ .ip4 = net.Ip4Address.loopback(0) }, .{ .ctx = &dummy, .write = Src.write });
    defer s.stop();
    const addr: net.IpAddress = .{ .ip4 = net.Ip4Address.loopback(s.port) };
    const idle = try addr.connect(io, .{ .mode = .stream });
    defer idle.close(io);
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var wb: [256]u8 = undefined;
    var sw = stream.writer(io, &wb);
    try sw.interface.writeAll("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n");
    try sw.interface.flush();
    var rb: [4096]u8 = undefined;
    var sr = stream.reader(io, &rb);
    const all = try sr.interface.allocRemaining(gpa, .limited(1 << 16));
    defer gpa.free(all);
    const waited_ms = @divFloor(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(std.mem.startsWith(u8, all, "HTTP/1.1 200"));
    try std.testing.expect(waited_ms < read_timeout_ms + 3000);
    // And the port is not shareable (S17).
    try std.testing.expectError(error.AddressInUse, Server.start(gpa, io, addr, .{ .ctx = &dummy, .write = Src.write }));
}
