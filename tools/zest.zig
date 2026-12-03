//! zest: the node binary (execution client). See `src/node/node.zig` for what runs and the
//! shutdown order, `src/node/sync.zig` for the sync state machine.
//!
//!   zest --datadir DIR (--network hoodi|mainnet | --genesis FILE | --fixture FILE [--case NAME])
//!        [--authrpc.addr 127.0.0.1] [--authrpc.port 8551] [--authrpc.jwtsecret FILE]
//!        [--http] [--http.addr 127.0.0.1] [--http.port 8545] [--http.api eth,net,web3[,debug]]
//!        [--ws] [--ws.addr 127.0.0.1] [--ws.port 8546] [--ws.api eth,net,web3[,debug]]
//!        [--metrics] [--metrics.addr 127.0.0.1] [--metrics.port 6060]
//!        [--p2p on|off] [--maxpeers 10] [--maxdials 600] [--maxdialing 8] [--enrs FILE]
//!        [--bootnodes enode://…,enode://…] [--serve on|off] [--txgossip on|off]
//!        [--p2p.allow-private-inbound] [--p2p.max-per-ip 2] [--txpool.accountslots 64] [--txpool.blobcap MiB]
//!        [--sync-target cl|latest] [--sync-max-block N]
//!        [--db.sync overlap|full|none] [--db.map-gb 64] [--history full|postmerge|keep-last:N|since:N]
//!        [--log.level error|warn|info|debug|trace] [--cores 18,22] [--status-secs 30]
//!        [--gas-limit 60000000] [--extra-data HEX] [--allow-non-loopback] [--exit-after S]
//!        [--p2p.listen IP:PORT] [--p2p.enode-file FILE] [--networkid N] [--discovery on|off]
//!   zest import --datadir DIR (--genesis FILE | …) [--db.sync …] FILE.rlp…   (import, then exit)
//!   zest version
//!
//! Defaults: Engine API on 127.0.0.1:8551 (JWT secret `<datadir>/jwt.hex`, created if
//! missing), user RPC, WebSocket RPC and metrics off (on: 127.0.0.1:8545 / 127.0.0.1:8546 / 127.0.0.1:6060), p2p on (outbound
//! only unless `--p2p.listen`, which adds the TCP listener and discv4 on the same UDP port, announced
//! in the ENR; a `--genesis` chain needs `--networkid` to have a devp2p network at all), eth/68 tx
//! gossip on, sync target `cl` (follow the
//! consensus client's forkchoiceUpdated; `latest` follows the peers' best without a CL).
//! Every listener must be loopback unless `--allow-non-loopback`. `--fixture` (an EEST
//! blockchain_tests_engine file; the first runnable case or `--case`) is for tests: its
//! genesis + pre-state become the chain base, p2p is off.

const std = @import("std");
const zest = @import("zest");
const fx = @import("fixture.zig");
const build_options = @import("build_options");
const node = zest.node;
const json = std.json;
const Io = std.Io;

pub const version = "0.5.0";

fn usage() noreturn {
    std.debug.print(
        \\usage: zest --datadir DIR (--network hoodi|mainnet | --genesis FILE | --fixture FILE [--case NAME])
        \\            [--authrpc.addr A] [--authrpc.port P] [--authrpc.jwtsecret FILE]
        \\            [--http] [--http.addr A] [--http.port P] [--http.api eth,net,web3[,debug]]
        \\            [--ws] [--ws.addr A] [--ws.port P] [--ws.api eth,net,web3[,debug]]
        \\            [--metrics] [--metrics.addr A] [--metrics.port P]
        \\            [--p2p on|off] [--maxpeers N] [--maxdials N] [--maxdialing N] [--enrs FILE] [--bootnodes LIST] [--serve on|off]
        \\            [--txgossip on|off] [--p2p.allow-private-inbound] [--p2p.max-per-ip N] [--txpool.accountslots N] [--txpool.blobcap MiB]
        \\            [--sync-target cl|latest] [--sync-max-block N] [--db.sync overlap|full|none] [--db.map-gb N]
        \\            [--db.threads N] [--prefetch N]
        \\            [--history full|postmerge|keep-last:N|since:N]
        \\            [--log.level LEVEL] [--cores LIST] [--status-secs N] [--gas-limit N] [--extra-data HEX]
        \\            [--allow-non-loopback] [--exit-after S]
        \\            [--p2p.listen IP:PORT] [--p2p.enode-file FILE] [--networkid N] [--discovery on|off]
        \\       zest import --datadir DIR (--genesis FILE | --network N) [--db.sync MODE] FILE.rlp…
        \\       zest version
        \\
    , .{});
    std.process.exit(2);
}

fn onOff(s: []const u8) bool {
    if (std.mem.eql(u8, s, "on") or std.mem.eql(u8, s, "1") or std.mem.eql(u8, s, "true")) return true;
    if (std.mem.eql(u8, s, "off") or std.mem.eql(u8, s, "0") or std.mem.eql(u8, s, "false")) return false;
    usage();
}

const FixtureBase = struct {
    t: json.ObjectMap,
    fn load(ctx: ?*anyopaque, gpa: std.mem.Allocator, ar: std.mem.Allocator, st: *zest.evm.State) anyerror!zest.chain.block.Header {
        const self: *FixtureBase = @ptrCast(@alignCast(ctx.?));
        try fx.loadAlloc(gpa, ar, st, (self.t.get("pre") orelse return error.MissingPre).object);
        const g = try fx.genesisHeader(ar, (self.t.get("genesisBlockHeader") orelse return error.MissingGenesis).object);
        const root = try st.commitRoot();
        if (!std.mem.eql(u8, &root, &g.state_root)) return error.GenesisStateRootMismatch;
        return g;
    }
};

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const gpa = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len == 2 and std.mem.eql(u8, args[1], "version")) {
        std.debug.print("zest {s} (commit {s})\n", .{ version, build_options.commit[0..8] });
        return 0;
    }

    var datadir: ?[]const u8 = null;
    var network: ?[]const u8 = null;
    var genesis_path: ?[]const u8 = null;
    var fixture_path: ?[]const u8 = null;
    var case_name: ?[]const u8 = null;
    var auth_addr: []const u8 = "127.0.0.1";
    var auth_port: u16 = 8551;
    var http = false;
    var http_addr: []const u8 = "127.0.0.1";
    var http_port: u16 = 8545;
    var ws_on = false;
    var ws_addr: []const u8 = "127.0.0.1";
    var ws_port: u16 = 8546;
    var met = false;
    var met_addr: []const u8 = "127.0.0.1";
    var met_port: u16 = 6060;
    var cores: ?[]const u8 = null;
    var level: zest.node.log.Level = .info;
    var bootnodes: std.ArrayList(zest.p2p.discv4.Node) = .empty;
    var cfg: node.node.Config = .{ .datadir = undefined, .chain = undefined };
    var map_gb: usize = 64;
    // `zest import [flags] FILE…`: import RLP blocks into the datadir, then exit.
    const import_mode = args.len >= 2 and std.mem.eql(u8, args[1], "import");
    var import_files: std.ArrayList([]const u8) = .empty;
    var p2p_listen: ?struct { []const u8, u16 } = null;

    var i: usize = if (import_mode) 2 else 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const val = struct {
            fn f(as: []const []const u8, j: *usize) []const u8 {
                j.* += 1;
                if (j.* >= as.len) usage();
                return as[j.*];
            }
        }.f;
        const eql = struct {
            fn f(x: []const u8, y: []const u8) bool {
                return std.mem.eql(u8, x, y);
            }
        }.f;
        if (eql(a, "--datadir")) datadir = val(args, &i) else if (eql(a, "--network")) network = val(args, &i) else if (eql(a, "--genesis")) genesis_path = val(args, &i) else if (eql(a, "--fixture")) fixture_path = val(args, &i) else if (eql(a, "--case")) case_name = val(args, &i) else if (eql(a, "--authrpc.addr")) auth_addr = val(args, &i) else if (eql(a, "--authrpc.port")) {
            auth_port = std.fmt.parseInt(u16, val(args, &i), 10) catch usage();
        } else if (eql(a, "--authrpc.jwtsecret")) cfg.jwt_path = val(args, &i) else if (eql(a, "--http")) http = true else if (eql(a, "--http.addr")) {
            http = true;
            http_addr = val(args, &i);
        } else if (eql(a, "--http.port")) {
            http = true;
            http_port = std.fmt.parseInt(u16, val(args, &i), 10) catch usage();
        } else if (eql(a, "--ws")) ws_on = true else if (eql(a, "--ws.addr")) {
            ws_on = true;
            ws_addr = val(args, &i);
        } else if (eql(a, "--ws.port")) {
            ws_on = true;
            ws_port = std.fmt.parseInt(u16, val(args, &i), 10) catch usage();
        } else if (eql(a, "--ws.api")) {
            ws_on = true;
            cfg.ws_api = zest.rpc.eth.Apis.parse(val(args, &i)) catch {
                std.debug.print("zest: --ws.api takes a list out of eth, net, web3, debug\n", .{});
                std.process.exit(2);
            };
        } else if (eql(a, "--http.api")) {
            http = true;
            cfg.http_api = zest.rpc.eth.Apis.parse(val(args, &i)) catch {
                std.debug.print("zest: --http.api takes a list out of eth, net, web3, debug\n", .{});
                std.process.exit(2);
            };
        } else if (eql(a, "--metrics")) met = true else if (eql(a, "--metrics.addr")) {
            met = true;
            met_addr = val(args, &i);
        } else if (eql(a, "--metrics.port")) {
            met = true;
            met_port = std.fmt.parseInt(u16, val(args, &i), 10) catch usage();
        } else if (eql(a, "--txgossip")) cfg.tx_gossip = onOff(val(args, &i)) else if (eql(a, "--p2p.allow-private-inbound")) cfg.p2p_allow_private_inbound = true else if (eql(a, "--txpool.accountslots")) {
            cfg.txpool_per_sender = @max(1, @min(std.fmt.parseInt(usize, val(args, &i), 10) catch usage(), 4096));
        } else if (eql(a, "--txpool.blobcap")) {
            const mib: usize = @max(1, @min(std.fmt.parseInt(usize, val(args, &i), 10) catch usage(), 64 << 10));
            cfg.txpool_blob_bytes = mib << 20;
        } else if (eql(a, "--p2p.max-per-ip")) {
            cfg.p2p_max_per_ip = @max(1, @min(std.fmt.parseInt(u32, val(args, &i), 10) catch usage(), 64));
        } else if (eql(a, "--p2p")) cfg.p2p = onOff(val(args, &i)) else if (eql(a, "--serve")) cfg.serve = onOff(val(args, &i)) else if (eql(a, "--maxpeers")) {
            cfg.max_peers = @max(1, @min(std.fmt.parseInt(u32, val(args, &i), 10) catch usage(), 50));
        } else if (eql(a, "--maxdials")) {
            cfg.max_dials = std.fmt.parseInt(u32, val(args, &i), 10) catch usage();
        } else if (eql(a, "--maxdialing")) {
            cfg.max_dialing = @max(1, @min(std.fmt.parseInt(u32, val(args, &i), 10) catch usage(), 16));
        } else if (eql(a, "--enrs")) cfg.enrs_path = val(args, &i) else if (eql(a, "--bootnodes")) {
            var it = std.mem.tokenizeScalar(u8, val(args, &i), ',');
            while (it.next()) |e| try bootnodes.append(arena, zest.node.discovery.parseEnode(e) catch {
                std.debug.print("zest: bad enode {s}\n", .{e});
                return 2;
            });
        } else if (eql(a, "--sync-target")) {
            cfg.sync_mode = std.meta.stringToEnum(zest.node.sync.Mode, val(args, &i)) orelse usage();
        } else if (eql(a, "--sync-max-block")) {
            cfg.max_block = std.fmt.parseInt(u64, val(args, &i), 10) catch usage();
        } else if (eql(a, "--db.sync")) {
            cfg.db_sync = std.meta.stringToEnum(node.node.DbSync, val(args, &i)) orelse usage();
        } else if (eql(a, "--history")) {
            const hv = val(args, &i);
            if (eql(hv, "full")) {
                cfg.history = .{};
            } else if (eql(hv, "postmerge")) {
                cfg.history = zest.db.chaindb.Options.since(zest.db.chaindb.pre_merge.mainnet);
            } else if (std.mem.startsWith(u8, hv, "keep-last:")) {
                cfg.history = .{ .history = .{ .keep_last = std.fmt.parseInt(u64, hv["keep-last:".len..], 10) catch usage() } };
            } else if (std.mem.startsWith(u8, hv, "since:")) {
                cfg.history = .{ .history = .{ .since_block = std.fmt.parseInt(u64, hv["since:".len..], 10) catch usage() } };
            } else usage();
        } else if (eql(a, "--db.threads")) {
            cfg.db_threads = std.fmt.parseInt(usize, val(args, &i), 10) catch usage();
        } else if (eql(a, "--prefetch")) {
            cfg.prefetch_threads = std.fmt.parseInt(usize, val(args, &i), 10) catch usage();
        } else if (eql(a, "--db.map-gb")) {
            map_gb = std.fmt.parseInt(usize, val(args, &i), 10) catch usage();
        } else if (eql(a, "--log.level")) {
            level = zest.node.log.Level.parse(val(args, &i)) orelse usage();
        } else if (eql(a, "--cores")) cores = val(args, &i) else if (eql(a, "--status-secs")) {
            cfg.status_secs = std.fmt.parseInt(u64, val(args, &i), 10) catch usage();
        } else if (eql(a, "--gas-limit")) {
            cfg.build.gas_limit_target = std.fmt.parseInt(u64, val(args, &i), 10) catch usage();
        } else if (eql(a, "--extra-data")) {
            const hx = val(args, &i);
            const h = if (std.mem.startsWith(u8, hx, "0x")) hx[2..] else hx;
            if (h.len % 2 != 0 or h.len > 64) usage();
            const buf = try arena.alloc(u8, h.len / 2);
            cfg.build.extra_data = std.fmt.hexToBytes(buf, h) catch usage();
        } else if (eql(a, "--allow-non-loopback")) cfg.allow_non_loopback = true else if (eql(a, "--exit-after")) {
            cfg.exit_after_s = std.fmt.parseInt(u64, val(args, &i), 10) catch usage();
        } else if (eql(a, "--p2p.listen")) {
            const v = val(args, &i);
            const c = std.mem.lastIndexOfScalar(u8, v, ':') orelse usage();
            p2p_listen = .{ v[0..c], std.fmt.parseInt(u16, v[c + 1 ..], 10) catch usage() };
        } else if (eql(a, "--networkid")) {
            cfg.network_id = std.fmt.parseInt(u64, val(args, &i), 10) catch usage();
        } else if (eql(a, "--discovery")) cfg.discovery = onOff(val(args, &i)) else if (eql(a, "--p2p.enode-file")) {
            cfg.enode_file = val(args, &i);
        } else if (import_mode and !std.mem.startsWith(u8, a, "--")) {
            try import_files.append(arena, a);
        } else usage();
    }
    cfg.datadir = datadir orelse usage();
    cfg.map_size = map_gb << 30;
    cfg.extra_bootnodes = bootnodes.items;
    _ = std.fmt.hexToBytes(&cfg.client_commit, build_options.commit[0..8]) catch {};
    zest.node.log.init(io, level);
    const L = zest.node.log.scoped("main");

    if (cores) |c| node.node.setCores(c) catch |e| {
        L.err("--cores", .{ .list = c, .err = e });
        return 2;
    };
    const parse = struct {
        fn f(text: []const u8, port: u16) Io.net.IpAddress {
            return Io.net.IpAddress.parse(text, port) catch {
                std.debug.print("zest: bad address {s}\n", .{text});
                std.process.exit(2);
            };
        }
    }.f;
    cfg.authrpc = parse(auth_addr, auth_port);
    if (http) cfg.http = parse(http_addr, http_port);
    if (ws_on) cfg.ws = parse(ws_addr, ws_port);
    if (met) cfg.metrics = parse(met_addr, met_port);
    if (p2p_listen) |pl| cfg.p2p_listen = parse(pl[0], pl[1]);
    for ([_]?Io.net.IpAddress{ cfg.authrpc, cfg.http, cfg.ws, cfg.metrics, cfg.p2p_listen }) |maybe| if (maybe) |ad| {
        if (!cfg.allow_non_loopback and !zest.rpc.server.isLoopback(ad)) {
            L.err("refusing a non-loopback listener (pass --allow-non-loopback)", .{ .addr = ad });
            return 1;
        }
    };

    // The chain.
    var nsel: usize = 0;
    for ([_]bool{ network != null, genesis_path != null, fixture_path != null }) |b| nsel += @intFromBool(b);
    if (nsel != 1) {
        std.debug.print("zest: exactly one of --network, --genesis, --fixture\n", .{});
        usage();
    }
    var fbase: FixtureBase = undefined;
    if (network) |nw| {
        if (std.mem.eql(u8, nw, "hoodi")) cfg.chain = node.node.hoodiChain() else if (std.mem.eql(u8, nw, "mainnet")) cfg.chain = node.node.mainnetChain() else usage();
    } else if (genesis_path) |gp| {
        const text = Io.Dir.cwd().readFileAllocOptions(io, gp, arena, .limited(512 << 20), .of(u8), 0) catch |e| {
            L.err("cannot read --genesis", .{ .path = gp, .err = e });
            return 1;
        };
        cfg.chain = node.node.genesisChain(arena, text) catch |e| {
            L.err("bad genesis file", .{ .path = gp, .err = e });
            return 1;
        };
    } else if (fixture_path) |fp| {
        const src = try Io.Dir.cwd().readFileAlloc(io, fp, arena, .limited(1 << 30));
        const root = try json.parseFromSliceLeaky(json.Value, arena, src, .{});
        var it = root.object.iterator();
        const found = while (it.next()) |kv| {
            if (case_name) |want| if (!std.mem.eql(u8, want, kv.key_ptr.*)) continue;
            const t = kv.value_ptr.object;
            const s = try zest.chain.spec.fromFixture(arena, t.get("network").?.string, t.get("config").?.object);
            if (!s.supportsAll()) continue;
            fbase = .{ .t = t };
            break .{ kv.key_ptr.*, s };
        } else {
            L.err("no runnable case in the fixture", .{ .path = fp });
            return 1;
        };
        cfg.chain = .{ .name = found[0], .spec = found[1], .base = .{ .ctx = &fbase, .load = FixtureBase.load } };
    }
    if (import_mode) {
        const st = node.node.importFiles(gpa, io, &cfg, import_files.items) catch |e| {
            L.err("import failed", .{ .err = e });
            return 1;
        };
        // Rejected blocks are not a failure of the command (hive imports blocks meant to fail);
        // exit 1 only when no file could be read at all.
        return if (import_files.items.len > 0 and st.files_failed == import_files.items.len and st.imported + st.known + st.rejected == 0) 1 else 0;
    }
    L.info("zest starting", .{ .version = version, .chain = cfg.chain.name, .chain_id = @as(u64, @intCast(cfg.chain.spec.chain_id)), .datadir = cfg.datadir, .sync = cfg.sync_mode, .p2p = cfg.p2p, .db_sync = cfg.db_sync });
    node.node.installSignals();
    return node.node.run(gpa, io, &cfg);
}
