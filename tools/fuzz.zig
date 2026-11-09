//! zest-fuzz: deterministic, seeded differential fuzzer for zest components.
//! (Zig 0.17.1's built-in `zig build test --fuzz` fails on this host with
//! "corrupted coverage file: pcs_len was zero", so this is a plain driver.)
//!
//!   zest-fuzz list
//!   zest-fuzz <target> [--seconds N] [--iters N] [--seed S] [--out DIR] [--corpus DIR] [--max-fail N] [--timeout S]
//!   zest-fuzz <target> --repro FILE...        run saved inputs in-process (stack trace on a crash)
//!   zest-fuzz <target> --minimize FILE        shrink a failing input (each try in a forked child)
//!
//! Targets live in `test/fuzz/targets.zig`. Each input is an opaque byte string
//! the target parses into structured choices, so a saved file reproduces a
//! case exactly. Mismatches and leaks are saved to `--out` as
//! `<target>-mismatch-<seed>-<iter>.bin`; a panic saves `<target>-crash-...bin`
//! from the panic handler before the default handler prints the trace.
//! Built in ReleaseSafe (`zig build fuzz`): bounds/overflow/unreachable checks on.

const std = @import("std");
const linux = std.os.linux;
const targets = @import("fuzz_targets");
const Allocator = std.mem.Allocator;

// ---------------------------------------------------------------------------
// Crash capture
// ---------------------------------------------------------------------------

var cur_input: []const u8 = "";
var crash_path_buf: [4096]u8 = undefined;
var crash_path: ?[:0]const u8 = null;

pub const panic = std.debug.FullPanic(onPanic);

fn onPanic(msg: []const u8, ret: ?usize) noreturn {
    if (crash_path) |p| {
        const rc = linux.open(p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o644);
        if (linux.errno(rc) == .SUCCESS) {
            const fd: i32 = @intCast(rc);
            var off: usize = 0;
            while (off < cur_input.len) {
                const w = linux.write(fd, cur_input.ptr + off, cur_input.len - off);
                if (linux.errno(w) != .SUCCESS or w == 0) break;
                off += w;
            }
            _ = linux.close(fd);
            std.debug.print("\n*** crash input saved to {s} ({d} bytes)\n", .{ p, cur_input.len });
        }
    }
    std.debug.defaultPanic(msg, ret);
}

// Hang detection: a watchdog thread signals the fuzzing thread when one input
// runs longer than `timeout_s`; the handler panics there (saving the input and
// printing that thread's stack).
var progress = std.atomic.Value(u64).init(0);
var timeout_s: u64 = 20;
var main_tid: linux.pid_t = 0;

fn onTimeout(_: std.posix.SIG) callconv(.c) void {
    @panic("input exceeded the per-iteration timeout (hang?)");
}

fn watchdog() void {
    var last = progress.load(.monotonic);
    var still: u64 = 0;
    while (true) {
        const ts: linux.timespec = .{ .sec = 1, .nsec = 0 };
        _ = linux.nanosleep(&ts, null);
        const p = progress.load(.monotonic);
        if (p != last) {
            last = p;
            still = 0;
            continue;
        }
        still += 1;
        if (still >= timeout_s) {
            _ = linux.tgkill(linux.getpid(), main_tid, .USR1);
            still = 0;
        }
    }
}

fn startWatchdog() !void {
    main_tid = linux.gettid();
    var act: std.posix.Sigaction = .{ .handler = .{ .handler = onTimeout }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.USR1, &act, null);
    const th = try std.Thread.spawn(.{}, watchdog, .{});
    th.detach();
}

// ---------------------------------------------------------------------------
// Leak-counting allocator
// ---------------------------------------------------------------------------

const Counting = struct {
    child: Allocator,
    live: isize = 0,
    /// Bytes currently allocated, and the cap for one input (0 = none). An allocation that
    /// would exceed the cap fails (OutOfMemory) and marks the input `overalloc`: decoders must
    /// not size buffers from attacker-controlled lengths beyond what the input can back.
    bytes: usize = 0,
    cap: usize = 0,
    over: bool = false,

    fn allocator(c: *Counting) Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn admit(c: *Counting, old: usize, new: usize) bool {
        if (c.cap == 0 or new <= old or c.bytes - old + new <= c.cap) return true;
        c.over = true;
        return false;
    }
    fn alloc(p: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(p));
        if (!c.admit(0, len)) return null;
        const r = c.child.vtable.alloc(c.child.ptr, len, a, ra);
        if (r != null) {
            c.live += 1;
            c.bytes += len;
        }
        return r;
    }
    fn resize(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(p));
        if (!c.admit(m.len, n)) return false;
        const ok = c.child.vtable.resize(c.child.ptr, m, a, n, ra);
        if (ok) c.bytes = c.bytes - m.len + n;
        return ok;
    }
    fn remap(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(p));
        if (!c.admit(m.len, n)) return null;
        const r = c.child.vtable.remap(c.child.ptr, m, a, n, ra);
        if (r != null) c.bytes = c.bytes - m.len + n;
        return r;
    }
    fn free(p: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(p));
        c.live -= 1;
        c.bytes -|= m.len;
        c.child.vtable.free(c.child.ptr, m, a, ra);
    }
};

// ---------------------------------------------------------------------------
// Input generation
// ---------------------------------------------------------------------------

fn genInput(rng: std.Random, buf: []u8, max_len: usize, corpus: []const []const u8) []u8 {
    const mode = rng.uintLessThan(u8, 16);
    if (corpus.len > 0 and mode < 3) {
        const src = corpus[rng.uintLessThan(usize, corpus.len)];
        var len = @min(src.len, buf.len);
        @memcpy(buf[0..len], src[0..len]);
        const n = 1 + rng.uintLessThan(usize, 8);
        for (0..n) |_| {
            switch (rng.uintLessThan(u8, 5)) {
                0 => if (len > 0) {
                    buf[rng.uintLessThan(usize, len)] ^= @as(u8, 1) << rng.int(u3);
                },
                1 => if (len > 0) {
                    buf[rng.uintLessThan(usize, len)] = rng.int(u8);
                },
                2 => if (len < max_len) { // append random tail
                    const add = @min(max_len - len, 1 + rng.uintLessThan(usize, 64));
                    rng.bytes(buf[len..][0..add]);
                    len += add;
                },
                3 => if (len > 0) {
                    len = rng.uintLessThan(usize, len);
                },
                else => if (len > 8) { // overwrite a run
                    const s = rng.uintLessThan(usize, len - 4);
                    const l = @min(len - s, 1 + rng.uintLessThan(usize, 16));
                    @memset(buf[s..][0..l], if (rng.boolean()) 0 else 0xff);
                },
            }
        }
        return buf[0..len];
    }
    const len = if (mode < 10) rng.uintAtMost(usize, max_len) else rng.uintAtMost(usize, @min(max_len, 64));
    var i: usize = 0;
    while (i < len) {
        const run = @min(len - i, 1 + rng.uintLessThan(usize, 48));
        switch (rng.uintLessThan(u8, 10)) {
            0 => @memset(buf[i..][0..run], 0),
            1 => @memset(buf[i..][0..run], 0xff),
            2 => for (buf[i..][0..run]) |*b| {
                b.* = rng.uintLessThan(u8, 4);
            },
            else => rng.bytes(buf[i..][0..run]),
        }
        i += run;
    }
    return buf[0..len];
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

const Verdict = enum { pass, mismatch, leak, overalloc };

fn runOne(t: *const targets.Target, counting: *Counting, input: []const u8, verbose: bool) Verdict {
    cur_input = input;
    _ = progress.fetchAdd(1, .monotonic);
    var ctx: targets.Ctx = .{ .gpa = counting.allocator(), .verbose = verbose };
    counting.live = 0;
    counting.bytes = 0;
    counting.over = false;
    counting.cap = if (t.alloc_ratio == 0) 0 else t.alloc_base + t.alloc_ratio * input.len;
    defer counting.cap = 0;
    t.run(&ctx, input) catch |e| {
        if (counting.over) {
            if (verbose) std.debug.print("OVERALLOC: an allocation would exceed {d} bytes for a {d}-byte input\n", .{ counting.cap, input.len });
            counting.live = 0;
            return .overalloc;
        }
        if (verbose and e != error.Mismatch) std.debug.print("target returned error.{t}\n", .{e});
        counting.live = 0;
        return .mismatch;
    };
    if (counting.over) {
        if (verbose) std.debug.print("OVERALLOC: an allocation would exceed {d} bytes for a {d}-byte input (error swallowed)\n", .{ counting.cap, input.len });
        counting.live = 0;
        return .overalloc;
    }
    if (counting.live != 0) {
        if (verbose) std.debug.print("LEAK: {d} allocations outstanding\n", .{counting.live});
        counting.live = 0;
        return .leak;
    }
    return .pass;
}

fn usage() noreturn {
    std.debug.print("usage: zest-fuzz list | <target> [--seconds N] [--iters N] [--seed S] [--out DIR] [--corpus DIR] [--max-fail N] | <target> --repro FILE... | <target> --minimize FILE\n", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    targets.global_io = io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2) usage();
    if (std.mem.eql(u8, args[1], "list")) {
        for (targets.all) |t| std.debug.print("{s:<8} {s}\n", .{ t.name, t.help });
        return;
    }
    const t = targets.find(args[1]) orelse {
        std.debug.print("unknown target '{s}'\n", .{args[1]});
        usage();
    };
    var seconds: u64 = 60;
    var iters: u64 = std.math.maxInt(u64);
    var seed: u64 = 1;
    var out_dir: []const u8 = ".";
    var corpus_dir: ?[]const u8 = null;
    var max_fail: usize = 20;
    var repro: std.ArrayList([]const u8) = .empty;
    var minimize: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const next = struct {
            fn f(as: []const [:0]const u8, j: *usize) []const u8 {
                j.* += 1;
                if (j.* >= as.len) usage();
                return as[j.*];
            }
        }.f;
        if (std.mem.eql(u8, a, "--seconds")) {
            seconds = try std.fmt.parseInt(u64, next(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--iters")) {
            iters = try std.fmt.parseInt(u64, next(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--seed")) {
            seed = try std.fmt.parseInt(u64, next(args, &i), 0);
        } else if (std.mem.eql(u8, a, "--out")) {
            out_dir = next(args, &i);
        } else if (std.mem.eql(u8, a, "--corpus")) {
            corpus_dir = next(args, &i);
        } else if (std.mem.eql(u8, a, "--timeout")) {
            timeout_s = try std.fmt.parseInt(u64, next(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--max-fail")) {
            max_fail = try std.fmt.parseInt(usize, next(args, &i), 10);
        } else if (std.mem.eql(u8, a, "--repro")) {
            while (i + 1 < args.len) {
                i += 1;
                try repro.append(arena, args[i]);
            }
        } else if (std.mem.eql(u8, a, "--minimize")) {
            minimize = next(args, &i);
        } else usage();
    }

    var counting: Counting = .{ .child = std.heap.c_allocator };
    const cwd = std.Io.Dir.cwd();

    if (minimize == null) try startWatchdog();
    if (repro.items.len > 0) {
        var bad: usize = 0;
        for (repro.items) |path| {
            const data = try cwd.readFileAlloc(io, path, arena, .limited(1 << 24));
            const v = runOne(t, &counting, data, true);
            std.debug.print("{s}: {t}\n", .{ path, v });
            if (v != .pass) bad += 1;
        }
        if (bad != 0) std.process.exit(1);
        return;
    }
    if (minimize) |path| return minimizeFile(io, arena, t, &counting, path);

    // Corpus: every file in --corpus (seeds, earlier finds).
    var corpus: std.ArrayList([]const u8) = .empty;
    if (corpus_dir) |d| {
        if (cwd.openDir(io, d, .{ .iterate = true })) |dir_| {
            var dir = dir_;
            defer dir.close(io);
            var it = dir.iterate();
            while (try it.next(io)) |e| {
                if (e.kind != .file) continue;
                try corpus.append(arena, try dir.readFileAlloc(io, e.name, arena, .limited(1 << 20)));
            }
        } else |_| {}
    }
    try cwd.createDirPath(io, out_dir);

    const buf = try arena.alloc(u8, t.max_len);
    const start = std.Io.Timestamp.now(io, .awake);
    var last_report = start;
    var n: u64 = 0;
    var fails: usize = 0;
    std.debug.print("zest-fuzz {s}: seed {d}, {d} s, corpus {d}, max_len {d}\n", .{ t.name, seed, seconds, corpus.items.len, t.max_len });
    while (n < iters) : (n += 1) {
        if (n % 64 == 0) {
            const now = std.Io.Timestamp.now(io, .awake);
            const el: u64 = @intCast(start.durationTo(now).nanoseconds);
            if (el >= seconds * std.time.ns_per_s) break;
            if (last_report.durationTo(now).nanoseconds >= 30 * std.time.ns_per_s) {
                last_report = now;
                std.debug.print("  {d} iters, {d} s, {d}/s, {d} failures\n", .{ n, el / std.time.ns_per_s, n * std.time.ns_per_s / @max(el, 1), fails });
            }
        }
        // Each input is a function of (seed, n) alone.
        var prng = std.Random.DefaultPrng.init(seed *% 0x9e3779b97f4a7c15 +% n);
        const input = genInput(prng.random(), buf, t.max_len, corpus.items);
        crash_path = try std.fmt.bufPrintSentinel(&crash_path_buf, "{s}/{s}-crash-{d}-{d}.bin", .{ out_dir, t.name, seed, n }, 0);
        const v = runOne(t, &counting, input, fails < max_fail);
        if (v == .pass) continue;
        fails += 1;
        const name = try std.fmt.allocPrint(arena, "{s}/{s}-{t}-{d}-{d}.bin", .{ out_dir, t.name, v, seed, n });
        try cwd.writeFile(io, .{ .sub_path = name, .data = input });
        std.debug.print("  -> saved {s}\n", .{name});
        try corpus.append(arena, try arena.dupe(u8, input));
        if (fails >= max_fail) {
            std.debug.print("stopping: {d} failures\n", .{fails});
            break;
        }
    }
    const el: u64 = @intCast(start.durationTo(std.Io.Timestamp.now(io, .awake)).nanoseconds);
    std.debug.print("TOTAL {s}: {d} iterations in {d} s ({d}/s), {d} failures\n", .{ t.name, n, el / std.time.ns_per_s, n * std.time.ns_per_s / @max(el, 1), fails });
    for (targets.stats, targets.stat_names) |c, name| if (c != 0) std.debug.print("  {s}: {d}\n", .{ name, c });
    if (fails != 0) std.process.exit(1);
}

// ---------------------------------------------------------------------------
// Minimizer: greedy chunk removal, then byte zeroing; each candidate runs in a
// forked child so panics are survivable. "Still failing" = same outcome class.
// ---------------------------------------------------------------------------

const Outcome = enum { pass, fail_exit, crash };

fn tryInChild(t: *const targets.Target, counting: *Counting, input: []const u8) Outcome {
    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) @panic("fork failed");
    if (rc == 0) {
        const devnull = linux.open("/dev/null", .{ .ACCMODE = .WRONLY }, 0);
        if (linux.errno(devnull) == .SUCCESS) _ = linux.dup2(@intCast(devnull), 2);
        crash_path = null;
        startWatchdog() catch {};
        const v = runOne(t, counting, input, false);
        linux.exit(if (v == .pass) 0 else 1);
    }
    var status: i32 = 0;
    _ = linux.waitpid(@intCast(rc), &status, 0);
    if (linux.W.IFSIGNALED(@bitCast(status))) return .crash;
    return if (linux.W.EXITSTATUS(@bitCast(status)) == 0) .pass else .fail_exit;
}

fn minimizeFile(io: std.Io, arena: Allocator, t: *const targets.Target, counting: *Counting, path: []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    var cur: std.ArrayList(u8) = .empty;
    try cur.appendSlice(arena, try cwd.readFileAlloc(io, path, arena, .limited(1 << 24)));
    const want = tryInChild(t, counting, cur.items);
    if (want == .pass) {
        std.debug.print("{s} does not fail\n", .{path});
        std.process.exit(1);
    }
    std.debug.print("minimizing {s} ({d} bytes, {t})\n", .{ path, cur.items.len, want });
    var chunk = cur.items.len / 2;
    while (chunk >= 1) : (chunk /= 2) {
        var off: usize = 0;
        while (off < cur.items.len) {
            const end = @min(cur.items.len, off + chunk);
            var cand: std.ArrayList(u8) = .empty;
            try cand.appendSlice(arena, cur.items[0..off]);
            try cand.appendSlice(arena, cur.items[end..]);
            if (tryInChild(t, counting, cand.items) == want) {
                cur = cand;
            } else off += chunk;
        }
    }
    // Zero (then shrink) individual bytes: simpler values read more easily.
    for (0..cur.items.len) |k| {
        if (cur.items[k] == 0) continue;
        const old = cur.items[k];
        cur.items[k] = 0;
        if (tryInChild(t, counting, cur.items) == want) continue;
        cur.items[k] = old / 2;
        if (old / 2 != 0 and tryInChild(t, counting, cur.items) == want) continue;
        cur.items[k] = old;
    }
    while (cur.items.len > 0 and cur.items[cur.items.len - 1] == 0) {
        const last = cur.pop().?;
        if (tryInChild(t, counting, cur.items) != want) {
            try cur.append(arena, last);
            break;
        }
    }
    const name = try std.fmt.allocPrint(arena, "{s}.min", .{path});
    try cwd.writeFile(io, .{ .sub_path = name, .data = cur.items });
    std.debug.print("minimized to {d} bytes -> {s}\nhex: {x}\n", .{ cur.items.len, name, cur.items });
}
