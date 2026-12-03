//! Counting allocators, one per node subsystem, to see which one grows (the soak's memory hunt).
//! Relaxed atomics only, no locks. `live` is signed: memory one subsystem allocates and another
//! frees moves bytes between their counters (one goes negative) while the sum stays right.
//! Not seen here: LMDB, blst and c-kzg (libc), thread stacks, and the jumpdest caches
//! (`smp_allocator`; `zest_jumpdest_cache_bytes`). They and allocator slack are `unaccounted`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Alignment = std.mem.Alignment;

pub const Snapshot = struct {
    live: i64,
    peak: i64,
    allocs: u64,
    frees: u64,
    /// Bytes handed out since start (growth in place counts, shrinking doesn't reduce it).
    bytes_total: u64,
};

pub const CountingAllocator = struct {
    child: Allocator align(64),
    live: std.atomic.Value(i64) = .init(0),
    peak: std.atomic.Value(i64) = .init(0),
    allocs: std.atomic.Value(u64) = .init(0),
    frees: std.atomic.Value(u64) = .init(0),
    bytes_total: std.atomic.Value(u64) = .init(0),

    pub fn init(child: Allocator) CountingAllocator {
        return .{ .child = child };
    }

    pub fn allocator(self: *CountingAllocator) Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn snapshot(self: *const CountingAllocator) Snapshot {
        return .{
            .live = self.live.load(.monotonic),
            .peak = self.peak.load(.monotonic),
            .allocs = self.allocs.load(.monotonic),
            .frees = self.frees.load(.monotonic),
            .bytes_total = self.bytes_total.load(.monotonic),
        };
    }

    fn grow(self: *CountingAllocator, n: usize) void {
        if (n == 0) return;
        _ = self.bytes_total.fetchAdd(n, .monotonic);
        const d: i64 = @intCast(n);
        const cur = self.live.fetchAdd(d, .monotonic) + d;
        var prev = self.peak.load(.monotonic);
        while (cur > prev) prev = self.peak.cmpxchgWeak(prev, cur, .monotonic, .monotonic) orelse break;
    }

    fn shrink(self: *CountingAllocator, n: usize) void {
        if (n > 0) _ = self.live.fetchSub(@intCast(n), .monotonic);
    }

    fn change(self: *CountingAllocator, old: usize, new: usize) void {
        if (new >= old) self.grow(new - old) else self.shrink(old - new);
    }

    const vtable: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(ctx: *anyopaque, len: usize, al: Alignment, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, al, ra) orelse return null;
        _ = self.allocs.fetchAdd(1, .monotonic);
        self.grow(len);
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, al: Alignment, new_len: usize, ra: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(m, al, new_len, ra)) return false;
        self.change(m.len, new_len);
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, al: Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawRemap(m, al, new_len, ra) orelse return null;
        self.change(m.len, new_len);
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, al: Alignment, ra: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(m, al, ra);
        _ = self.frees.fetchAdd(1, .monotonic);
        self.shrink(m.len);
    }
};

pub const Subsystems = struct {
    db: CountingAllocator,
    state: CountingAllocator,
    engine: CountingAllocator,
    pipeline: CountingAllocator,
    rpc: CountingAllocator,
    p2p: CountingAllocator,
    pool: CountingAllocator,
    other: CountingAllocator,

    pub const names = @typeInfo(Subsystems).@"struct".field_names;

    pub fn init(child: Allocator) Subsystems {
        var s: Subsystems = undefined;
        inline for (names) |nm| @field(s, nm) = .init(child);
        return s;
    }

    /// Tracked live bytes over all subsystems.
    pub fn totalLive(s: *const Subsystems) i64 {
        var t: i64 = 0;
        inline for (names) |nm| t += @field(s, nm).snapshot().live;
        return t;
    }
};

pub const ProcRss = struct { anon_bytes: u64 = 0, file_bytes: u64 = 0, vm_rss_bytes: u64 = 0, swap_bytes: u64 = 0 };

/// `RssAnon`, `RssFile`, `VmRSS`, `VmSwap` of `/proc/self/status` (zeros when unreadable). Stack buffer
/// only: a scrape must not disturb the counters.
pub fn readProcRss(io: std.Io) ProcRss {
    var buf: [16384]u8 = undefined;
    // Streaming: `readFileAlloc` trusts the stat size, which procfs reports as 0 → 0 bytes read.
    var f = std.Io.Dir.cwd().openFile(io, "/proc/self/status", .{}) catch return .{};
    defer f.close(io);
    var rd = f.readerStreaming(io, &.{});
    const n = rd.interface.readSliceShort(&buf) catch return .{};
    return parseStatus(buf[0..n]);
}

fn parseStatus(text: []const u8) ProcRss {
    var out: ProcRss = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (parseKb(line, "RssAnon:")) |b| {
            out.anon_bytes = b;
        } else if (parseKb(line, "RssFile:")) |b| {
            out.file_bytes = b;
        } else if (parseKb(line, "VmRSS:")) |b| {
            out.vm_rss_bytes = b;
        } else if (parseKb(line, "VmSwap:")) |b| out.swap_bytes = b;
    }
    return out;
}

fn parseKb(line: []const u8, prefix: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, line, prefix)) return null;
    const rest = std.mem.trim(u8, line[prefix.len..], " \t\r");
    const end = std.mem.indexOfAny(u8, rest, " \t") orelse rest.len;
    const kb = std.fmt.parseInt(u64, rest[0..end], 10) catch return null;
    return kb *| 1024;
}

test "counting allocator: live, peak, totals" {
    var ca = CountingAllocator.init(std.testing.allocator);
    const a = ca.allocator();
    var b = try a.alloc(u8, 128);
    try std.testing.expectEqual(@as(i64, 128), ca.snapshot().live);
    b = try a.realloc(b, 512);
    try std.testing.expectEqual(@as(i64, 512), ca.snapshot().live);
    // realloc may allocate before it frees (no in-place growth): the peak may include both.
    try std.testing.expect(ca.snapshot().peak >= 512 and ca.snapshot().peak <= 640);
    b = try a.realloc(b, 64);
    try std.testing.expectEqual(@as(i64, 64), ca.snapshot().live);
    a.free(b);
    const s = ca.snapshot();
    try std.testing.expectEqual(@as(i64, 0), s.live);
    try std.testing.expectEqual(s.allocs, s.frees);
    try std.testing.expect(s.bytes_total >= 512);
}

test "counting allocator: a free through another subsystem keeps the sum right" {
    var s: Subsystems = .init(std.testing.allocator);
    const b = try s.state.allocator().alloc(u8, 100);
    s.engine.allocator().free(b);
    try std.testing.expectEqual(@as(i64, 100), s.state.snapshot().live);
    try std.testing.expectEqual(@as(i64, -100), s.engine.snapshot().live);
    try std.testing.expectEqual(@as(i64, 0), s.totalLive());
}

test "proc status" {
    const r = parseStatus("VmRSS:\t  300 kB\nRssAnon:\t     200 kB\nRssFile:\t 100 kB\nRssShmem: x\nVmSwap:\t 40 kB\n");
    try std.testing.expectEqual(ProcRss{ .anon_bytes = 200 * 1024, .file_bytes = 100 * 1024, .vm_rss_bytes = 300 * 1024, .swap_bytes = 40 * 1024 }, r);
    if (@import("builtin").os.tag == .linux) {
        const live = readProcRss(std.testing.io);
        try std.testing.expect(live.anon_bytes > 0 and live.vm_rss_bytes >= live.anon_bytes);
    }
}
