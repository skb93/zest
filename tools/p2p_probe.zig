//! zest-p2p-probe: dial one devp2p peer, complete RLPx + p2p Hello + eth Status, print what the
//! peer announced, optionally hold the session open (answering Ping with Pong), send
//! Disconnect, exit. No discovery.
//!
//!   zest-p2p-probe enode://<pubkey-hex>@<ip>:<port>  [--hoodi] [--hold <seconds>]
//!   zest-p2p-probe <ip>:<port> --pubkey <hex>        [--key <secret-hex>] [--timeout <seconds>]
//!
//! The probe's own node key is random per run unless --key is given. Its Status describes a node
//! that has only the genesis block (mainnet, or Hoodi with --hoodi), which a synced peer accepts
//! as a syncing peer. Every read has a deadline (`--timeout`, default 10 s) via `std.Io`.

const std = @import("std");
const zest = @import("zest");
const p2p = zest.p2p;
const proto = p2p.proto;
const forkid = p2p.forkid;
const session = p2p.session;

const client_id = "zest/v0.0.1-probe";

const Target = struct { host: []const u8, port: u16, pubkey: ?p2p.secp.PublicKey };

fn usage() noreturn {
    std.debug.print("usage: zest-p2p-probe <enode://pub@ip:port | ip:port --pubkey <hex>> [--key <hex>] [--timeout <s>] [--hoodi] [--hold <s>]\n", .{});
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
    var hold_s: u32 = 0;
    var use_hoodi = false;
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
        } else if (std.mem.eql(u8, a, "--hold") and i + 1 < args.len) {
            i += 1;
            hold_s = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--hoodi")) {
            use_hoodi = true;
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

    const net: session.Network = if (use_hoodi)
        .{ .network_id = p2p.hoodi.network_id, .schedule = &p2p.hoodi.schedule, .genesis_td = p2p.hoodi.genesis_td }
    else
        .{ .network_id = forkid.mainnet_network_id, .schedule = &forkid.mainnet, .genesis_td = forkid.mainnet_genesis_td };
    const timeout_ms: i64 = @as(i64, timeout_s) * 1000;

    const addr = try std.Io.net.IpAddress.parse(target.host, target.port);
    try out.print("dial      {f}  id {x}\n", .{ addr, &remote_pub });
    try out.flush();
    const t0 = std.Io.Clock.awake.now(io);
    const peer = session.Peer.dial(gpa, io, addr, remote_pub, sk, timeout_ms) catch |e| {
        const ms = @divFloor(t0.durationTo(std.Io.Clock.awake.now(io)).nanoseconds, std.time.ns_per_ms);
        try out.print("rlpx      connect/handshake failed after {d} ms: {s}\n", .{ ms, @errorName(e) });
        return e;
    };
    defer peer.close();
    try out.print("rlpx      handshake ok (EIP-8 auth/ack), session keys derived; our id {x}\n", .{&our_pub});

    peer.hello(client_id, our_pub) catch |e| {
        try out.print("hello     failed: {s}{s}{s} (read: {s})\n", .{ @errorName(e), if (peer.disconnect_reason != null) ", peer reason " else "", if (peer.disconnect_reason) |r| @tagName(r) else "", if (peer.readError()) |x| @errorName(x) else "-" });
        return;
    };
    try out.print("hello     client \"{s}\"\n          caps", .{peer.client_id});
    for (peer.caps()) |c| try out.print(" {s}/{d}", .{ c.name, c.version });
    try out.print("\neth       negotiated eth/{d}; snappy {s}\n", .{ peer.eth_version, if (peer.conn.compress) "on" else "off" });

    const t = now(io);
    const verdict = peer.exchangeStatus(net, t) catch |e| {
        try out.print("status    failed: {s}{s}{s} (read: {s})\n", .{ @errorName(e), if (peer.disconnect_reason != null) ", peer reason " else "", if (peer.disconnect_reason) |r| @tagName(r) else "", if (peer.readError()) |x| @errorName(x) else "-" });
        if (e == error.WrongNetwork or e == error.WrongGenesis) try out.print("          peer: network {d} genesis 0x{x}\n", .{ peer.status.network_id, &peer.status.genesis });
        peer.disconnect(.useless_peer);
        return;
    };
    const ps = peer.status;
    try out.print("status    eth/{d}  network {d}  genesis 0x{x}\n          forkid 0x{x} next {d}\n", .{ ps.version, ps.network_id, &ps.genesis, &ps.fork_id.hash, ps.fork_id.next });
    if (ps.version >= 69) {
        try out.print("          blocks {d}..{d}  latest 0x{x}\n", .{ ps.earliest, ps.latest, &ps.latest_hash });
    } else {
        try out.print("          td {d}  best 0x{x}\n", .{ ps.td, &ps.best_hash });
    }
    const want = forkid.forkId(net.schedule, std.math.maxInt(u64), t);
    const match = std.mem.eql(u8, &want.hash, &ps.fork_id.hash) and want.next == ps.fork_id.next;
    try out.print("forkid    zest computes 0x{x} next {d} at time {d}: {s}; EIP-2124 verdict on the peer's id: {s}\n", .{ &want.hash, want.next, t, if (match) "MATCH" else "MISMATCH", @tagName(verdict) });

    if (hold_s > 0) {
        // Keep the session: one small request per few seconds, Pings answered meanwhile.
        const end = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, hold_s) * std.time.ns_per_s;
        var reqs: usize = 0;
        while (std.Io.Clock.awake.now(io).nanoseconds < end) : (reqs += 1) {
            _ = peer.getHeaders(arena, .{ .origin = .{ .number = 0 }, .limit = 1 }) catch |e| {
                try out.print("hold      request {d} failed: {s} (read: {s})\n", .{ reqs, @errorName(e), if (peer.readError()) |x| @errorName(x) else "-" });
                break;
            };
            try std.Io.Clock.Duration.sleep(.{ .raw = .fromSeconds(3), .clock = .awake }, io);
        }
        try out.print("hold      {d} s: {d} requests, {d} pings answered, {d} requests from the peer answered empty, {d} gossip skipped\n", .{ hold_s, reqs, peer.pings_answered, peer.requests_answered, peer.gossip_skipped });
    }
    peer.disconnect(.client_quitting);
    try out.print("sent      Disconnect(client_quitting); closing (in {d} B, out {d} B)\n", .{ peer.bytesIn(), peer.bytesOut() });
}
