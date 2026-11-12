//! zest-nodetest: the real `zest` binary in `--datadir` mode over HTTP + JWT, with restarts.
//!
//!   zest-nodetest --zest <zig-out/bin/zest> --scratch <dir> [--cases 20] [--fork Osaka]
//!                 [--kill term|kill] [--port-base 48900] [--seed N] [--db-sync overlap|full|none]
//!                 <dir-or-file>...
//!
//! For the first N runnable EEST `blockchain_tests_engine` cases with ≥ 2 VALID payloads (one
//! per file), with a fresh datadir each:
//!   1. start `zest --fixture F --case C --datadir D --p2p off --http …` on 127.0.0.1
//!      (ports port-base + 0..2: Engine API, user RPC, metrics);
//!   2. replay the payloads (newPayloadV4, then forkchoiceUpdatedV3 to every VALID one), and
//!      stop the node part-way:
//!        `--kill term` (default): SIGTERM after half of the VALID payloads → it must exit 0
//!          and log "stopped cleanly";
//!        `--kill kill`: SIGKILL after a pseudo-random number of requests (any point,
//!          including between a newPayload and its forkchoiceUpdated);
//!   3. restart on the same datadir: the store must open without repair (`clean=true` in the
//!      log after SIGTERM) and the head must be the last forkchoiceUpdated head (SIGTERM) or
//!      one of the heads sent, at most two behind the last acknowledged one in overlap mode
//!      (one deferred fork choice + the stepped-back commit), at most one otherwise;
//!   4. continue the replay from the payload after the reopened head; at the end the head
//!      must be the fixture's `lastblockhash` and every `postState` account (balance, nonce,
//!      code, every storage slot) must answer the fixture's value over `eth_*`;
//!   5. SIGTERM, restart once more: the same head, byte-identical `eth_getBlockByNumber
//!      ("latest", true)` and the same account answers; SIGTERM → exit 0.
//! Prints a TOTAL line; exit 1 on any failure. Every child is killed and waited for.

const std = @import("std");
const zest = @import("zest");
const fx = @import("fixture.zig");
const P = zest.primitives;
const jwt = zest.rpc.jwt;
const srv = zest.rpc.server;
const json = std.json;
const Allocator = std.mem.Allocator;
const Io = std.Io;

const secret: jwt.Secret = P.hexBytes(32, "0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9fa");

const Opts = struct {
    zest: []const u8 = "",
    scratch: []const u8 = "",
    cases: usize = 20,
    fork: []const u8 = "Osaka",
    kill: enum { term, kill } = .term,
    port_base: u16 = 48900,
    seed: u64 = 1,
    db_sync: []const u8 = "overlap",
};

const Totals = struct {
    cases: usize = 0,
    ok: usize = 0,
    restarts: usize = 0,
    requests: usize = 0,
    accounts: usize = 0,
    slots: usize = 0,
    proofs: usize = 0,
    behind: usize = 0,
    killed_between: usize = 0,
};

fn usage() noreturn {
    std.debug.print("usage: zest-nodetest --zest BIN --scratch DIR [--cases N] [--fork Osaka] [--kill term|kill] [--port-base 48900] [--seed N] <dir-or-file>...\n", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var o: Opts = .{};
    var paths: std.ArrayList([]const u8) = .empty;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.startsWith(u8, a, "--")) {
            i += 1;
            if (i >= args.len) usage();
            const v = args[i];
            if (std.mem.eql(u8, a, "--zest")) o.zest = v else if (std.mem.eql(u8, a, "--scratch")) o.scratch = v else if (std.mem.eql(u8, a, "--cases")) {
                o.cases = try std.fmt.parseInt(usize, v, 10);
            } else if (std.mem.eql(u8, a, "--fork")) o.fork = v else if (std.mem.eql(u8, a, "--kill")) {
                o.kill = std.meta.stringToEnum(@TypeOf(o.kill), v) orelse usage();
            } else if (std.mem.eql(u8, a, "--port-base")) {
                o.port_base = try std.fmt.parseInt(u16, v, 10);
            } else if (std.mem.eql(u8, a, "--db-sync")) {
                o.db_sync = v;
            } else if (std.mem.eql(u8, a, "--seed")) {
                o.seed = try std.fmt.parseInt(u64, v, 10);
            } else usage();
        } else try paths.append(arena, a);
    }
    if (o.zest.len == 0 or o.scratch.len == 0 or paths.items.len == 0) usage();
    const fork_id = std.meta.stringToEnum(zest.evm.interpreter.Fork, blk: {
        var buf: [32]u8 = undefined;
        break :blk std.ascii.lowerString(&buf, o.fork);
    }) orelse usage();
    var flist: std.ArrayList([]const u8) = .empty;
    for (paths.items) |p| try fx.collect(io, arena, p, &flist);
    fx.sortPaths(flist.items);
    const files = flist.items;
    try Io.Dir.cwd().createDirPath(io, o.scratch);
    const secret_path = try std.fs.path.join(arena, &.{ o.scratch, "nodetest-jwt.hex" });
    var hex: [64]u8 = undefined;
    _ = std.fmt.bufPrint(&hex, "{x}", .{&secret}) catch unreachable;
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = secret_path, .data = &hex });

    var tot: Totals = .{};
    var prng = std.Random.DefaultPrng.init(o.seed);
    files: for (files) |path| {
        if (tot.cases >= o.cases) break;
        var fa = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
        defer fa.deinit();
        const ar = fa.allocator();
        const src = Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(1 << 30)) catch continue;
        const root = json.parseFromSliceLeaky(json.Value, ar, src, .{}) catch continue;
        var it = root.object.iterator();
        while (it.next()) |kv| {
            const t = kv.value_ptr.object;
            switch (try fx.caseSpec(ar, t, o.fork, fork_id)) {
                .run => {},
                else => continue,
            }
            if (!allV4(t)) continue;
            var valid: usize = 0;
            for (t.get("engineNewPayloads").?.array.items) |p| {
                if (p.object.get("errorCode") == null and p.object.get("validationError") == null) valid += 1;
            }
            if (valid < 2) continue;
            tot.cases += 1;
            const why = runCase(io, ar, &o, &tot, &prng, secret_path, path, kv.key_ptr.*, t) catch |e| try std.fmt.allocPrint(ar, "error {t}", .{e});
            if (why) |w| {
                std.debug.print("FAIL {s}\n     {s}\n     {s}\n", .{ path, kv.key_ptr.*, w });
            } else tot.ok += 1;
            continue :files;
        }
    }
    std.debug.print("TOTAL: {d} / {d} cases pass ({s}; {d} restarts, {d} HTTP requests, {d} accounts + {d} slots checked after restarts, {d} eth_getProof verified on disk; reopened one commit behind {d}, killed between newPayload and forkchoiceUpdated {d})\n", .{ tot.ok, tot.cases, if (o.kill == .term) "SIGTERM mid-replay" else "SIGKILL at a random request", tot.restarts, tot.requests, tot.accounts, tot.slots, tot.proofs, tot.behind, tot.killed_between });
    return if (tot.ok == tot.cases and tot.cases > 0) 0 else 1;
}

fn allV4(t: json.ObjectMap) bool {
    for (t.get("engineNewPayloads").?.array.items) |p| {
        const nv = p.object.get("newPayloadVersion") orelse return false;
        if (!std.mem.eql(u8, nv.string, "4")) return false;
        const fv = p.object.get("forkchoiceUpdatedVersion") orelse return false;
        if (!std.mem.eql(u8, fv.string, "3")) return false;
    }
    return true;
}

fn nowSecs(io: Io) i64 {
    return @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
}

/// One running `zest` child.
const Child = struct {
    child: std.process.Child,
    log_path: []const u8,
    waited: bool = false,

    fn signal(c: *Child, sig: std.posix.SIG) void {
        if (c.child.id) |pid| std.posix.kill(pid, sig) catch {};
    }

    fn wait(c: *Child, io: Io) !std.process.Child.Term {
        const t = try c.child.wait(io);
        c.waited = true;
        return t;
    }

    fn cleanup(c: *Child, io: Io) void {
        if (!c.waited) {
            c.signal(.KILL);
            _ = c.child.wait(io) catch {};
            c.waited = true;
        }
    }
};

const Run = struct {
    io: Io,
    o: *const Opts,
    tot: *Totals,
    ar: Allocator,
    secret_path: []const u8,
    fixture: []const u8,
    case: []const u8,
    datadir: []const u8,
    starts: usize = 0,

    fn start(r: *Run) !Child {
        const io = r.io;
        var pb: [3][8]u8 = undefined;
        const ports = [3][]const u8{
            try std.fmt.bufPrint(&pb[0], "{d}", .{r.o.port_base}),
            try std.fmt.bufPrint(&pb[1], "{d}", .{r.o.port_base + 1}),
            try std.fmt.bufPrint(&pb[2], "{d}", .{r.o.port_base + 2}),
        };
        r.starts += 1;
        const log_path = try std.fmt.allocPrint(r.ar, "{s}/zest-{d}.log", .{ r.datadir, r.starts });
        const lf = try Io.Dir.cwd().createFile(io, log_path, .{});
        defer lf.close(io);
        const child = try std.process.spawn(io, .{
            .argv = &.{ r.o.zest, "--fixture", r.fixture, "--case", r.case, "--datadir", r.datadir, "--authrpc.port", ports[0], "--authrpc.jwtsecret", r.secret_path, "--http.port", ports[1], "--metrics.port", ports[2], "--p2p", "off", "--db.map-gb", "1", "--status-secs", "0", "--db.sync", r.o.db_sync },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .{ .file = lf },
        });
        return .{ .child = child, .log_path = log_path };
    }

    fn connect(r: *Run, c: *Child) !*srv.Client {
        const addr: Io.net.IpAddress = .{ .ip4 = Io.net.Ip4Address.loopback(r.o.port_base) };
        for (0..1500) |_| {
            if (srv.Client.connect(std.heap.smp_allocator, r.io, addr)) |cl| return cl else |_| {}
            r.io.sleep(.fromMilliseconds(20), .awake) catch {};
            if (c.child.id == null) break;
        }
        return error.NodeDidNotListen;
    }

    fn log(r: *Run, c: *const Child) []const u8 {
        return Io.Dir.cwd().readFileAlloc(r.io, c.log_path, r.ar, .limited(1 << 20)) catch "";
    }

    /// SIGTERM → exit 0 with "stopped cleanly" in the log.
    fn term(r: *Run, c: *Child) !?[]const u8 {
        c.signal(.TERM);
        const t = try c.wait(r.io);
        switch (t) {
            .exited => |code| if (code != 0) return try std.fmt.allocPrint(r.ar, "zest exited with {d} after SIGTERM; log:\n{s}", .{ code, tail(r.log(c)) }),
            else => return try std.fmt.allocPrint(r.ar, "zest did not exit normally after SIGTERM ({any}); log:\n{s}", .{ t, tail(r.log(c)) }),
        }
        if (std.mem.indexOf(u8, r.log(c), "stopped cleanly") == null) return "no \"stopped cleanly\" in the log after SIGTERM";
        return null;
    }
};

fn tail(s: []const u8) []const u8 {
    return if (s.len > 3000) s[s.len - 3000 ..] else s;
}

const Rpc = struct {
    io: Io,
    client: *srv.Client,
    ar: Allocator,
    tot: *Totals,
    id: usize = 0,
    /// The user RPC port (Engine API port + 1): every non-`engine_` method goes there; the
    /// Engine API port only serves the spec's small eth_ subset.
    user_port: u16 = 0,
    user: ?*srv.Client = null,

    fn closeUser(r: *Rpc) void {
        if (r.user) |u| u.close();
        r.user = null;
    }

    fn call(r: *Rpc, method: []const u8, params: []const u8) !json.Value {
        r.id += 1;
        r.tot.requests += 1;
        var buf: [256]u8 = undefined;
        const tok = try jwt.sign(&buf, &secret, nowSecs(r.io));
        const auth = try std.fmt.allocPrint(r.ar, "Bearer {s}", .{tok});
        const body = try std.fmt.allocPrint(r.ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ r.id, method, params });
        const cl = if (std.mem.startsWith(u8, method, "engine_")) r.client else blk: {
            if (r.user == null) r.user = try srv.Client.connect(std.heap.smp_allocator, r.io, .{ .ip4 = Io.net.Ip4Address.loopback(r.user_port) });
            break :blk r.user.?;
        };
        const resp = try cl.post(r.ar, auth, body);
        if (resp.status != 200) return error.HttpStatusNot200;
        return json.parseFromSliceLeaky(json.Value, r.ar, resp.body, .{});
    }

    fn result(r: *Rpc, method: []const u8, params: []const u8) !json.Value {
        const v = try r.call(method, params);
        return v.object.get("result") orelse error.RpcError;
    }
};

fn str(v: ?json.Value) ?[]const u8 {
    const x = v orelse return null;
    return if (x == .string) x.string else null;
}

fn eqlHex(a: ?[]const u8, b: []const u8) bool {
    return if (a) |x| std.ascii.eqlIgnoreCase(x, b) else false;
}

/// One step of the replay: newPayload i, or the forkchoiceUpdated after VALID payload i.
const Step = struct { payload: usize, fcu: bool };

fn runCase(io: Io, ar: Allocator, o: *const Opts, tot: *Totals, prng: *std.Random.DefaultPrng, secret_path: []const u8, path: []const u8, name: []const u8, t: json.ObjectMap) !?[]const u8 {
    const datadir = try std.fmt.allocPrint(ar, "{s}/nt-{d}", .{ o.scratch, tot.cases });
    Io.Dir.cwd().deleteTree(io, datadir) catch {};
    try Io.Dir.cwd().createDirPath(io, datadir);
    defer Io.Dir.cwd().deleteTree(io, datadir) catch {};
    var run: Run = .{ .io = io, .o = o, .tot = tot, .ar = ar, .secret_path = secret_path, .fixture = path, .case = name, .datadir = datadir };

    const genesis = try fx.genesisHeader(ar, t.get("genesisBlockHeader").?.object);
    const genesis_hex = try std.fmt.allocPrint(ar, "0x{x}", .{&genesis.hash});
    const payloads = t.get("engineNewPayloads").?.array.items;
    // The script: every payload, and a forkchoiceUpdated after each VALID one.
    var steps: std.ArrayList(Step) = .empty;
    var heads: std.ArrayList([]const u8) = .empty; // fcU heads in order (genesis first)
    try heads.append(ar, genesis_hex);
    var n_valid: usize = 0;
    for (payloads, 0..) |p, pi| {
        try steps.append(ar, .{ .payload = pi, .fcu = false });
        if (p.object.get("errorCode") == null and p.object.get("validationError") == null) {
            try steps.append(ar, .{ .payload = pi, .fcu = true });
            try heads.append(ar, str(p.object.get("params").?.array.items[0].object.get("blockHash")).?);
            n_valid += 1;
        }
    }
    // Where to stop the first run.
    const stop_after: usize = switch (o.kill) {
        .term => blk: {
            var seen: usize = 0;
            for (steps.items, 0..) |s, k| if (s.fcu) {
                seen += 1;
                if (seen == n_valid / 2) break :blk k + 1;
            };
            break :blk steps.items.len / 2;
        },
        .kill => 1 + prng.random().uintLessThan(usize, steps.items.len),
    };

    var c1 = try run.start();
    defer c1.cleanup(io);
    var acked: usize = 0; // fcU heads acknowledged VALID (index into `heads`)
    {
        const cl = try run.connect(&c1);
        defer cl.close();
        var r: Rpc = .{ .io = io, .client = cl, .ar = ar, .tot = tot, .user_port = o.port_base + 1 };
        defer r.closeUser();
        for (steps.items[0..stop_after]) |s| {
            if (try doStep(&r, payloads, s, genesis_hex)) |why| return why;
            if (s.fcu) acked += 1;
        }
    }
    const last_step = steps.items[stop_after - 1];
    switch (o.kill) {
        .term => if (try run.term(&c1)) |why| return why,
        .kill => {
            c1.signal(.KILL);
            _ = try c1.wait(io);
            if (!last_step.fcu and stop_after < steps.items.len and steps.items[stop_after].fcu) tot.killed_between += 1;
        },
    }

    // Restart: same head (SIGTERM) / a head at most one behind (SIGKILL).
    var c2 = try run.start();
    defer c2.cleanup(io);
    tot.restarts += 1;
    const cl2 = try run.connect(&c2);
    var cl2_open = true;
    defer if (cl2_open) cl2.close();
    var r2: Rpc = .{ .io = io, .client = cl2, .ar = ar, .tot = tot, .user_port = o.port_base + 1 };
    defer r2.closeUser();
    const log2 = run.log(&c2);
    if (o.kill == .term and std.mem.indexOf(u8, log2, "clean=true") == null) return try std.fmt.allocPrint(ar, "reopen after SIGTERM was not clean (store needed repair); log:\n{s}", .{tail(log2)});
    const head = str((try r2.result("eth_getBlockByNumber", "[\"latest\",false]")).object.get("hash")) orelse return "no head after restart";
    var hidx: ?usize = null;
    for (heads.items, 0..) |hh, k| if (eqlHex(head, hh)) {
        hidx = k;
    };
    const k = hidx orelse return try std.fmt.allocPrint(ar, "head after restart {s} is none of the forkchoice heads", .{head});
    switch (o.kill) {
        .term => if (k != acked) return try std.fmt.allocPrint(ar, "head after SIGTERM restart is fcU #{d}, expected #{d}", .{ k, acked }),
        .kill => {
            // Overlap mode: one acknowledged fcU may still be in memory (lazy persistence) and an
            // unclean reopen steps back one commit → at most two behind. Other modes: at most one.
            const slack: usize = if (std.mem.eql(u8, o.db_sync, "overlap")) 2 else 1;
            if (k + slack < acked or k > acked) return try std.fmt.allocPrint(ar, "head after SIGKILL restart is fcU #{d}, last acknowledged #{d} (killed after step {d} of {d})\n--- first run log:\n{s}\n--- restart log:\n{s}", .{ k, acked, stop_after, steps.items.len, tail(run.log(&c1)), tail(log2) });
            if (k + 1 == acked) tot.behind += 1;
        },
    }
    // Continue from the step after the reopened head's forkchoiceUpdated.
    var from: usize = 0;
    if (k > 0) {
        var seen: usize = 0;
        for (steps.items, 0..) |s, si| if (s.fcu) {
            seen += 1;
            if (seen == k) {
                from = si + 1;
                break;
            }
        };
    }
    for (steps.items[from..]) |s| if (try doStep(&r2, payloads, s, genesis_hex)) |why| return why;
    const last = t.get("lastblockhash").?.string;
    const latest = try r2.result("eth_getBlockByNumber", "[\"latest\",true]");
    if (!eqlHex(str(latest.object.get("hash")), last)) return try std.fmt.allocPrint(ar, "final head {s} != lastblockhash {s}", .{ str(latest.object.get("hash")) orelse "?", last });
    const before = try json.Stringify.valueAlloc(ar, latest, .{});
    if (try checkPost(&r2, ar, tot, t.get("postState").?.object)) |why| return why;
    cl2.close();
    cl2_open = false;
    if (try run.term(&c2)) |why| return why;

    // Once more: the same answers after a clean restart.
    var c3 = try run.start();
    defer c3.cleanup(io);
    tot.restarts += 1;
    const cl3 = try run.connect(&c3);
    var cl3_open = true;
    defer if (cl3_open) cl3.close();
    var r3: Rpc = .{ .io = io, .client = cl3, .ar = ar, .tot = tot, .user_port = o.port_base + 1 };
    defer r3.closeUser();
    if (std.mem.indexOf(u8, run.log(&c3), "clean=true") == null) return "second reopen not clean";
    const after = try json.Stringify.valueAlloc(ar, try r3.result("eth_getBlockByNumber", "[\"latest\",true]"), .{});
    if (!std.mem.eql(u8, before, after)) return "eth_getBlockByNumber(latest, true) differs after the restart";
    if (try checkPost(&r3, ar, tot, t.get("postState").?.object)) |why| return why;
    cl3.close();
    cl3_open = false;
    if (try run.term(&c3)) |why| return why;
    return null;
}

fn doStep(r: *Rpc, payloads: []const json.Value, s: Step, genesis_hex: []const u8) !?[]const u8 {
    const p = payloads[s.payload].object;
    const bh = str(p.get("params").?.array.items[0].object.get("blockHash")).?;
    if (s.fcu) {
        const v = try r.call("engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(r.ar, "[{{\"headBlockHash\":\"{s}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ bh, genesis_hex, genesis_hex }));
        const res = v.object.get("result") orelse return try std.fmt.allocPrint(r.ar, "payload {d}: forkchoiceUpdated error {s}", .{ s.payload, try json.Stringify.valueAlloc(r.ar, v, .{}) });
        const st = str(res.object.get("payloadStatus").?.object.get("status"));
        if (!eqlHex(st, "VALID")) return try std.fmt.allocPrint(r.ar, "payload {d}: forkchoiceUpdated {s}", .{ s.payload, st orelse "?" });
        return null;
    }
    const v = try r.call("engine_newPayloadV4", try json.Stringify.valueAlloc(r.ar, p.get("params").?, .{}));
    if (p.get("errorCode")) |c| {
        const want = try std.fmt.parseInt(i64, c.string, 10);
        const e = v.object.get("error") orelse return try std.fmt.allocPrint(r.ar, "payload {d}: expected error {d}", .{ s.payload, want });
        if (e.object.get("code").?.integer != want) return try std.fmt.allocPrint(r.ar, "payload {d}: error {d}, expected {d}", .{ s.payload, e.object.get("code").?.integer, want });
        return null;
    }
    const res = v.object.get("result") orelse return try std.fmt.allocPrint(r.ar, "payload {d}: error {s}", .{ s.payload, try json.Stringify.valueAlloc(r.ar, v, .{}) });
    const st = str(res.object.get("status"));
    const want: []const u8 = if (p.get("validationError") != null) "INVALID" else "VALID";
    if (!eqlHex(st, want)) return try std.fmt.allocPrint(r.ar, "payload {d}: {s}, expected {s} ({s})", .{ s.payload, st orelse "?", want, try json.Stringify.valueAlloc(r.ar, res, .{}) });
    return null;
}

fn hexList(ar: Allocator, v: json.Value) ![]const []const u8 {
    const out = try ar.alloc([]const u8, v.array.items.len);
    for (v.array.items, out) |x, *o| o.* = try fx.hexBytes(ar, x.string);
    return out;
}

fn hexInt(s: []const u8) !u256 {
    const h = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    if (h.len == 0) return 0;
    return std.fmt.parseInt(u256, h, 16);
}

/// Every postState account over `eth_*` at `latest`, and its `eth_getProof`
/// (the disk store's proof, all listed slots) verified against the latest
/// block's state root; a proof at `earliest` (not the store's block) must be
/// refused with "historical state not available".
fn checkPost(r: *Rpc, ar: Allocator, tot: *Totals, post: json.ObjectMap) !?[]const u8 {
    const latest = try r.result("eth_getBlockByNumber", "[\"latest\",false]");
    const root = try fx.hexHash(str(latest.object.get("stateRoot")).?);
    var it = post.iterator();
    var first = true;
    while (it.next()) |kv| {
        const addr = kv.key_ptr.*;
        const a = kv.value_ptr.object;
        if (first and !eqlHex(str(latest.object.get("number")), "0x0")) {
            first = false;
            const v = try r.call("eth_getProof", try std.fmt.allocPrint(ar, "[\"{s}\",[],\"earliest\"]", .{addr}));
            const e = v.object.get("error") orelse return "eth_getProof at earliest answered on disk (expected: historical state not available)";
            if (std.mem.indexOf(u8, str(e.object.get("message")) orelse "", "historical state not available") == null) return "eth_getProof at earliest: wrong error";
        }
        {
            var keys: std.ArrayList(u8) = .empty;
            try keys.append(ar, '[');
            if (a.get("storage")) |sv| {
                var sit = sv.object.iterator();
                var k: usize = 0;
                while (sit.next()) |skv| : (k += 1) try keys.print(ar, "{s}\"{s}\"", .{ if (k == 0) "" else ",", skv.key_ptr.* });
            }
            try keys.append(ar, ']');
            const pv = try r.result("eth_getProof", try std.fmt.allocPrint(ar, "[\"{s}\",{s},\"latest\"]", .{ addr, keys.items }));
            const po = pv.object;
            var pr: zest.proof.AccountProof = .{
                .address = try fx.hexAddr(addr),
                .account_proof = try hexList(ar, po.get("accountProof").?),
                .balance = try hexInt(str(po.get("balance")).?),
                .code_hash = try fx.hexHash(str(po.get("codeHash")).?),
                .nonce = @intCast(try hexInt(str(po.get("nonce")).?)),
                .storage_hash = try fx.hexHash(str(po.get("storageHash")).?),
            };
            const spv = po.get("storageProof").?.array.items;
            const sps = try ar.alloc(zest.proof.StorageProof, spv.len);
            for (spv, sps) |x, *d| d.* = .{ .key = P.u256ToBytes(try hexInt(str(x.object.get("key")).?)), .value = try hexInt(str(x.object.get("value")).?), .proof = try hexList(ar, x.object.get("proof").?) };
            pr.storage_proof = sps;
            zest.proof.verifyAccount(root, &pr) catch |e| return try std.fmt.allocPrint(ar, "eth_getProof {s} on disk: {t}", .{ addr, e });
            if (pr.balance != try hexInt(str(a.get("balance")) orelse "0x0")) return try std.fmt.allocPrint(ar, "eth_getProof {s}: balance != fixture", .{addr});
            tot.proofs += 1;
        }
        const fields = [_]struct { m: []const u8, f: []const u8 }{ .{ .m = "eth_getBalance", .f = "balance" }, .{ .m = "eth_getTransactionCount", .f = "nonce" } };
        for (fields) |x| {
            const got = try hexInt(str(try r.result(x.m, try std.fmt.allocPrint(ar, "[\"{s}\",\"latest\"]", .{addr}))) orelse "");
            const want = try hexInt(str(a.get(x.f)) orelse "0x0");
            if (got != want) return try std.fmt.allocPrint(ar, "{s} {s}: {d}, fixture {d}", .{ x.m, addr, got, want });
        }
        const code = str(try r.result("eth_getCode", try std.fmt.allocPrint(ar, "[\"{s}\",\"latest\"]", .{addr}))) orelse "";
        const want_code = str(a.get("code")) orelse "0x";
        if (!std.ascii.eqlIgnoreCase(code, want_code)) return try std.fmt.allocPrint(ar, "eth_getCode {s} differs", .{addr});
        if (a.get("storage")) |sv| {
            var sit = sv.object.iterator();
            while (sit.next()) |skv| {
                const got = try hexInt(str(try r.result("eth_getStorageAt", try std.fmt.allocPrint(ar, "[\"{s}\",\"{s}\",\"latest\"]", .{ addr, skv.key_ptr.* }))) orelse "");
                const want = try hexInt(str(skv.value_ptr.*) orelse "0x0");
                if (got != want) return try std.fmt.allocPrint(ar, "eth_getStorageAt {s} {s}: {x}, fixture {x}", .{ addr, skv.key_ptr.*, got, want });
                tot.slots += 1;
            }
        }
        tot.accounts += 1;
    }
    return null;
}
