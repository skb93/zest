//! zest-engine: an Engine API JSON-RPC server (HTTP + JWT) over an in-memory
//! chain started from an EEST engine fixture's genesis and pre-state.
//!
//!   zest-engine --jwt-secret <hex file> --fixture <file.json> [--case <name>]
//!               [--addr 127.0.0.1] [--port 8551] [--allow-non-loopback]
//!               [--exit-on-stdin-eof] [--gas-limit 60000000] [--extra-data <hex>]
//!               [--http] [--http-addr 127.0.0.1] [--http-port 8545]
//!
//! Binds to 127.0.0.1 by default and refuses any non-loopback address unless
//! `--allow-non-loopback` is given. Without `--case`, the first case of the
//! file whose network zest implements end to end is used. With
//! `--exit-on-stdin-eof` the server shuts down cleanly (all connections
//! closed, threads joined) when stdin reaches EOF, which is how test drivers
//! stop it; otherwise it runs until killed. `--gas-limit` is the target the
//! gas limit of built blocks moves toward (geth `CalcGasLimit`, default 60M),
//! `--extra-data` their extraData (≤ 32 bytes, default "zest").
//!
//! `--http` (or `--http-port`/`--http-addr`) also starts the user JSON-RPC
//! port (`eth_`/`net_`/`web3_`, no JWT, `rpc/eth.zig`) on 127.0.0.1:8545 by
//! default, sharing the node (and its lock) with the Engine API; a
//! non-loopback `--http-addr` needs `--allow-non-loopback` too.
//!
//! Mainnet is out of scope (no state sync): the chain is whatever the fixture
//! defines, which is enough for a consensus client or a test driver to feed it
//! payloads on top of that genesis.

const std = @import("std");
const zest = @import("zest");
const fx = @import("fixture.zig");
const build_options = @import("build_options");
const State = zest.evm.State;
const json = std.json;

fn usage() noreturn {
    std.debug.print("usage: zest-engine --jwt-secret <file> --fixture <file.json> [--case <name>] [--addr 127.0.0.1] [--port 8551] [--allow-non-loopback] [--exit-on-stdin-eof] [--gas-limit N] [--extra-data <hex>] [--http] [--http-addr 127.0.0.1] [--http-port 8545] [--http-api eth,net,web3[,debug]]\n", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(arena);

    var secret_path: ?[]const u8 = null;
    var fixture_path: ?[]const u8 = null;
    var case_name: ?[]const u8 = null;
    var addr_text: []const u8 = "127.0.0.1";
    var port: u16 = 8551;
    var allow_non_loopback = false;
    var exit_on_eof = false;
    var build_opts: zest.chain.builder.Options = .{};
    var http = false;
    var http_addr_text: []const u8 = "127.0.0.1";
    var http_port: u16 = 8545;
    var http_api: zest.rpc.eth.Apis = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const val = struct {
            fn f(as: []const []const u8, j: *usize) []const u8 {
                j.* += 1;
                if (j.* >= as.len) usage();
                return as[j.*];
            }
        }.f;
        if (std.mem.eql(u8, a, "--jwt-secret")) {
            secret_path = val(args, &i);
        } else if (std.mem.eql(u8, a, "--fixture")) {
            fixture_path = val(args, &i);
        } else if (std.mem.eql(u8, a, "--case")) {
            case_name = val(args, &i);
        } else if (std.mem.eql(u8, a, "--addr")) {
            addr_text = val(args, &i);
        } else if (std.mem.eql(u8, a, "--port")) {
            port = std.fmt.parseInt(u16, val(args, &i), 10) catch usage();
        } else if (std.mem.eql(u8, a, "--allow-non-loopback")) {
            allow_non_loopback = true;
        } else if (std.mem.eql(u8, a, "--exit-on-stdin-eof")) {
            exit_on_eof = true;
        } else if (std.mem.eql(u8, a, "--http")) {
            http = true;
        } else if (std.mem.eql(u8, a, "--http-addr")) {
            http = true;
            http_addr_text = val(args, &i);
        } else if (std.mem.eql(u8, a, "--http-port")) {
            http = true;
            http_port = std.fmt.parseInt(u16, val(args, &i), 10) catch usage();
        } else if (std.mem.eql(u8, a, "--http-api")) {
            http = true;
            http_api = zest.rpc.eth.Apis.parse(val(args, &i)) catch usage();
        } else if (std.mem.eql(u8, a, "--gas-limit")) {
            build_opts.gas_limit_target = std.fmt.parseInt(u64, val(args, &i), 10) catch usage();
        } else if (std.mem.eql(u8, a, "--extra-data")) {
            const hx = val(args, &i);
            const h = if (std.mem.startsWith(u8, hx, "0x")) hx[2..] else hx;
            const buf = try arena.alloc(u8, h.len / 2);
            build_opts.extra_data = std.fmt.hexToBytes(buf, h) catch usage();
            if (build_opts.extra_data.len > 32 or h.len % 2 != 0) usage();
        } else usage();
    }

    // The spec: without a usable secret the authenticated port must not be exposed.
    const secret_text = std.Io.Dir.cwd().readFileAlloc(io, secret_path orelse usage(), arena, .limited(4096)) catch |e| {
        std.debug.print("zest-engine: cannot read JWT secret: {t}\n", .{e});
        std.process.exit(1);
    };
    const secret = zest.rpc.jwt.parseSecret(secret_text) catch {
        std.debug.print("zest-engine: JWT secret must be 32 bytes of hex\n", .{});
        std.process.exit(1);
    };
    const address = std.Io.net.IpAddress.parse(addr_text, port) catch {
        std.debug.print("zest-engine: bad address {s}\n", .{addr_text});
        std.process.exit(2);
    };
    if (!allow_non_loopback and !zest.rpc.server.isLoopback(address)) {
        std.debug.print("zest-engine: refusing to bind non-loopback {s} (pass --allow-non-loopback)\n", .{addr_text});
        std.process.exit(1);
    }
    const http_address = std.Io.net.IpAddress.parse(http_addr_text, http_port) catch {
        std.debug.print("zest-engine: bad address {s}\n", .{http_addr_text});
        std.process.exit(2);
    };
    if (http and !allow_non_loopback and !zest.rpc.server.isLoopback(http_address)) {
        std.debug.print("zest-engine: refusing to bind non-loopback {s} (pass --allow-non-loopback)\n", .{http_addr_text});
        std.process.exit(1);
    }

    // Genesis + pre-state from the fixture.
    const src = try std.Io.Dir.cwd().readFileAlloc(io, fixture_path orelse usage(), arena, .limited(1 << 30));
    const root = try json.parseFromSliceLeaky(json.Value, arena, src, .{});
    var chosen: ?std.json.ObjectMap = null;
    var chosen_name: []const u8 = "";
    var spec: zest.chain.spec.ChainSpec = undefined;
    var it = root.object.iterator();
    while (it.next()) |kv| {
        if (case_name) |want| if (!std.mem.eql(u8, want, kv.key_ptr.*)) continue;
        const t = kv.value_ptr.object;
        const s = try zest.chain.spec.fromFixture(arena, t.get("network").?.string, t.get("config").?.object);
        if (!s.supportsAll()) {
            if (case_name != null) {
                std.debug.print("zest-engine: network {s} has forks zest does not implement\n", .{t.get("network").?.string});
                std.process.exit(1);
            }
            continue;
        }
        chosen = t;
        chosen_name = kv.key_ptr.*;
        spec = s;
        break;
    }
    const t = chosen orelse {
        std.debug.print("zest-engine: no usable case in the fixture\n", .{});
        std.process.exit(1);
    };

    var st = State.init(gpa);
    defer st.deinit();
    const genesis = try fx.loadEngineCase(gpa, arena, t, &st);
    const node = try zest.rpc.engine.Node.create(gpa, io, spec, &st, genesis);
    defer node.destroy();
    node.build_opts = build_opts;
    node.user_opts.apis = http_api;
    _ = std.fmt.hexToBytes(&node.client.commit, build_options.commit[0..8]) catch {};

    const server = zest.rpc.server.Server.start(gpa, io, .{ .address = address, .allow_non_loopback = allow_non_loopback, .secret = secret, .limits = zest.rpc.jsonrpc.engine_limits }, node.handler()) catch |e| {
        std.debug.print("zest-engine: cannot listen on {s}:{d}: {t}\n", .{ addr_text, port, e });
        std.process.exit(1);
    };
    std.debug.print("zest-engine: case {s}\nzest-engine: genesis 0x{x} chain id {d}\nzest-engine: listening on {s}:{d}\n", .{ chosen_name, &genesis.hash, spec.chain_id, addr_text, server.port });
    const user_server: ?*zest.rpc.server.Server = if (http) zest.rpc.server.Server.start(gpa, io, .{ .address = http_address, .allow_non_loopback = allow_non_loopback, .secret = null, .max_body = zest.rpc.eth.user_max_body, .limits = zest.rpc.eth.user_limits }, zest.rpc.eth.handler(node)) catch |e| {
        std.debug.print("zest-engine: cannot listen on {s}:{d} (user rpc): {t}\n", .{ http_addr_text, http_port, e });
        server.stop();
        std.process.exit(1);
    } else null;
    if (user_server) |us| std.debug.print("zest-engine: user rpc on {s}:{d}\n", .{ http_addr_text, us.port });

    if (exit_on_eof) {
        var buf: [256]u8 = undefined;
        const stdin = std.Io.File.stdin();
        while (true) {
            var b = [_][]u8{&buf};
            const n = stdin.readStreaming(io, &b) catch break;
            if (n == 0) break;
        }
        const stats = server.stats;
        if (user_server) |us| {
            std.debug.print("zest-engine: user rpc stopped ({d} connections, {d} requests)\n", .{ us.stats.connections.raw, us.stats.requests.raw });
            us.stop();
        }
        server.stop();
        std.debug.print("zest-engine: stopped ({d} connections, {d} requests, {d} unauthorized; {d} newPayload, {d} forkchoiceUpdated)\n", .{ stats.connections.raw, stats.requests.raw, stats.unauthorized.raw, node.stats.new_payload, node.stats.fcu });
        return;
    }
    while (true) io.sleep(.fromNanoseconds(3600 * std.time.ns_per_s), .awake) catch {};
}
