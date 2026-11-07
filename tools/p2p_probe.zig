//! zest-p2p-probe: dial one devp2p peer, complete RLPx + p2p Hello + eth Status, print what the
//! peer announced, send Disconnect, exit. No discovery, nothing sent after Status but Disconnect.
//!
//!   zest-p2p-probe enode://<pubkey-hex>@<ip>:<port>
//!   zest-p2p-probe <ip>:<port> --pubkey <hex>        [--key <secret-hex>] [--timeout <seconds>]
//!
//! The probe's own node key is random per run unless --key is given. Its Status describes a node
//! that has only the genesis block (mainnet), which a synced peer accepts as a syncing peer.

const std = @import("std");
const zest = @import("zest");
const p2p = zest.p2p;
const proto = p2p.proto;
const forkid = p2p.forkid;

const client_id = "zest/v0.0.1-probe";
const our_caps = [_]proto.Cap{ .{ .name = "eth", .version = 68 }, .{ .name = "eth", .version = 69 } };

const Target = struct { host: []const u8, port: u16, pubkey: ?p2p.secp.PublicKey };

fn usage() noreturn {
    std.debug.print("usage: zest-p2p-probe <enode://pub@ip:port | ip:port --pubkey <hex>> [--key <hex>] [--timeout <s>]\n", .{});
    std.process.exit(2);
}

fn parseTarget(s: []const u8) !Target {
    var rest = s;
    var pubkey: ?p2p.secp.PublicKey = null;
    if (std.mem.startsWith(u8, rest, "enode://")) {
        rest = rest["enode://".len..];
        const at = std.mem.indexOfScalar(u8, rest, '@') orelse return error.BadEnode;
        pubkey = try p2p.hex.parseFixed(64, rest[0..at]);
        rest = rest[at + 1 ..];
        if (std.mem.indexOfScalar(u8, rest, '?')) |q| rest = rest[0..q];
    }
    const colon = std.mem.lastIndexOfScalar(u8, rest, ':') orelse return error.MissingPort;
    var host = rest[0..colon];
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    return .{ .host = host, .port = try std.fmt.parseInt(u16, rest[colon + 1 ..], 10), .pubkey = pubkey };
}

fn capsLine(w: *std.Io.Writer, caps: []const proto.Cap) !void {
    for (caps, 0..) |c, i| try w.print("{s}{s}/{d}", .{ if (i == 0) "" else " ", c.name, c.version });
}

fn now(io: std.Io) u64 {
    const ns = std.Io.Clock.real.now(io).nanoseconds;
    return @intCast(@divFloor(ns, std.time.ns_per_s));
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var target_arg: ?[]const u8 = null;
    var pub_arg: ?[]const u8 = null;
    var key_arg: ?[]const u8 = null;
    var timeout_s: u32 = 10;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--pubkey") and i + 1 < args.len) {
            i += 1;
            pub_arg = args[i];
        } else if (std.mem.eql(u8, a, "--key") and i + 1 < args.len) {
            i += 1;
            key_arg = args[i];
        } else if (std.mem.eql(u8, a, "--timeout") and i + 1 < args.len) {
            i += 1;
            timeout_s = try std.fmt.parseInt(u32, args[i], 10);
        } else if (target_arg == null and !std.mem.startsWith(u8, a, "--")) {
            target_arg = a;
        } else usage();
    }
    var target = parseTarget(target_arg orelse usage()) catch |e| {
        std.debug.print("bad target: {s}\n", .{@errorName(e)});
        usage();
    };
    if (pub_arg) |p| target.pubkey = try p2p.hex.parseFixed(64, p);
    const remote_pub = target.pubkey orelse {
        std.debug.print("the peer's public key is required (enode:// or --pubkey): RLPx encrypts to it\n", .{});
        std.process.exit(2);
    };
    if (!p2p.secp.isValidPublicKey(&remote_pub)) return error.InvalidPublicKey;
    const sk = if (key_arg) |k| try p2p.hex.parseFixed(32, k) else try p2p.secp.generateSecretKey(io);
    const our_pub = try p2p.secp.publicKey(&sk);

    var obuf: [4096]u8 = undefined;
    var ow: std.Io.File.Writer = .init(.stdout(), io, &obuf);
    const out = &ow.interface;
    defer out.flush() catch {};

    const addr = try std.Io.net.IpAddress.parse(target.host, target.port);
    try out.print("dial      {f}  id {x}\n", .{ addr, &remote_pub });
    try out.flush();
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    // Bound every read (the peer may go silent); the probe never waits longer than this.
    const tv: std.posix.timeval = .{ .sec = timeout_s, .usec = 0 };
    try std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv));

    var rbuf: [64 * 1024]u8 = undefined;
    var wbuf: [64 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const t0 = std.Io.Clock.awake.now(io);
    var conn = p2p.Conn.initiate(gpa, io, &sr.interface, &sw.interface, sk, remote_pub) catch |e| {
        const ms = @divFloor(t0.durationTo(std.Io.Clock.awake.now(io)).nanoseconds, std.time.ns_per_ms);
        try out.print("rlpx      handshake failed after {d} ms: {s} (read: {s}, write: {s})\n", .{
            ms,                                                      @errorName(e),
            if (sr.err) |x| @errorName(x) else "-", if (sw.err) |x| @errorName(x) else "-",
        });
        return e;
    };
    defer conn.deinit();
    try out.print("rlpx      handshake ok (EIP-8 auth/ack), session keys derived; our id {x}\n", .{&our_pub});

    const hello = try proto.encodeHello(gpa, .{ .version = proto.p2p_version, .client_id = client_id, .caps = &our_caps, .listen_port = 0, .id = our_pub });
    defer gpa.free(hello);
    try conn.write(proto.MsgId.hello, hello);

    var caps_buf: [proto.max_caps]proto.Cap = undefined;
    const first = try conn.read();
    if (first.code == proto.MsgId.disconnect) {
        const r = proto.decodeDisconnect(first.payload) catch null;
        try out.print("peer disconnected before Hello: {s}\n", .{if (r) |x| @tagName(x) else "?"});
        return;
    }
    if (first.code != proto.MsgId.hello) return error.ExpectedHello;
    // Copy what we print: the read buffer is reused by the next message.
    const peer_hello_raw = try arena.dupe(u8, first.payload);
    const ph = try proto.decodeHello(peer_hello_raw, &caps_buf);
    try out.print("hello     p2p v{d}  client \"{s}\"  listen {d}\n          caps ", .{ ph.version, ph.client_id, ph.listen_port });
    try capsLine(out, ph.caps);
    try out.print("\n          id matches the dialed key: {s}\n", .{if (std.mem.eql(u8, &ph.id, &remote_pub)) "yes" else "NO"});
    conn.compress = ph.version >= 5;

    const eth_version = proto.sharedVersion(&our_caps, ph.caps, "eth") orelse {
        try out.print("no shared eth version; sending Disconnect(useless_peer)\n", .{});
        try conn.write(proto.MsgId.disconnect, &proto.encodeDisconnect(.useless_peer));
        return;
    };
    // Only eth is shared (zest offers nothing else), so it starts at the first capability id.
    const eth_base: u64 = proto.MsgId.base;
    try out.print("eth       negotiated eth/{d}, message ids from 0x{x}; snappy {s}\n", .{ eth_version, eth_base, if (conn.compress) "on" else "off" });

    // Our Status: a node with only mainnet genesis.
    const our_id = forkid.forkId(&forkid.mainnet, 0, 0);
    var st: proto.Status = .{ .version = eth_version, .network_id = forkid.mainnet_network_id, .genesis = forkid.mainnet.genesis, .fork_id = our_id };
    if (eth_version >= 69) {
        st.earliest = 0;
        st.latest = 0;
        st.latest_hash = forkid.mainnet.genesis;
    } else {
        st.td = forkid.mainnet_genesis_td;
        st.best_hash = forkid.mainnet.genesis;
    }
    const st_enc = try proto.encodeStatus(gpa, st);
    defer gpa.free(st_enc);
    try conn.write(eth_base + proto.eth_status, st_enc);

    // Wait for the peer's Status; anything else before it is reported and ignored (not answered).
    var peer_status: ?proto.Status = null;
    var tries: usize = 0;
    while (peer_status == null and tries < 16) : (tries += 1) {
        const m = conn.read() catch |e| {
            try out.print("read failed while waiting for Status: {s}\n", .{@errorName(e)});
            return e;
        };
        switch (m.code) {
            proto.MsgId.disconnect => {
                const r = proto.decodeDisconnect(m.payload) catch null;
                try out.print("peer disconnected: {s}\n", .{if (r) |x| @tagName(x) else "?"});
                return;
            },
            proto.MsgId.base + proto.eth_status => peer_status = try proto.decodeStatus(m.payload, eth_version),
            else => try out.print("          (ignored message 0x{x}, {d} bytes)\n", .{ m.code, m.payload.len }),
        }
    }
    const ps = peer_status orelse return error.NoStatus;
    try out.print("status    eth/{d}  network {d}  genesis 0x{x}\n          forkid 0x{x} next {d}\n", .{ ps.version, ps.network_id, &ps.genesis, &ps.fork_id.hash, ps.fork_id.next });
    if (eth_version >= 69) {
        try out.print("          blocks {d}..{d}  latest 0x{x}\n", .{ ps.earliest, ps.latest, &ps.latest_hash });
    } else {
        try out.print("          td {d}  best 0x{x}\n", .{ ps.td, &ps.best_hash });
    }
    const t = now(io);
    const head_block: u64 = if (eth_version >= 69) ps.latest else 30_000_000;
    const want = forkid.forkId(&forkid.mainnet, head_block, t);
    const match = std.mem.eql(u8, &want.hash, &ps.fork_id.hash) and want.next == ps.fork_id.next;
    try out.print("forkid    zest computes 0x{x} next {d} for mainnet at block {d}, time {d}: {s}\n", .{ &want.hash, want.next, head_block, t, if (match) "MATCH" else "MISMATCH" });
    try out.print("          genesis {s}, network {s}; EIP-2124 check of the peer's id from our genesis head: {s}\n", .{
        if (std.mem.eql(u8, &ps.genesis, &forkid.mainnet.genesis)) "matches" else "DIFFERS",
        if (ps.network_id == forkid.mainnet_network_id) "matches" else "DIFFERS",
        @tagName(forkid.validate(&forkid.mainnet, 0, 0, ps.fork_id)),
    });

    try conn.write(proto.MsgId.disconnect, &proto.encodeDisconnect(.client_quitting));
    try out.print("sent      Disconnect(client_quitting); closing\n", .{});
}
