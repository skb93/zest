//! Structured logs for the `zest` node: one line per event on stderr,
//!
//!   2026-11-08T14:03:12.481Z INFO  sync     imported number=102801 hash=0x1a7a… txs=3 mgas=1.2
//!
//! = UTC time (ms), level, component, message, then `key=value` pairs from an anonymous
//! struct (`.{ .number = n, .hash = h }`): integers in decimal, `[32]u8` / `[20]u8` as 0x-hex,
//! byte strings as text (quoted when they hold spaces), errors and enums by name, floats with
//! 3 decimals, optionals as their value or `null`. Lines below the global level are dropped
//! before anything is formatted. Thread-safe (stderr is locked per line).

const std = @import("std");

pub const Level = enum(u8) {
    err,
    warn,
    info,
    debug,
    trace,

    pub fn label(l: Level) []const u8 {
        return switch (l) {
            .err => "ERROR",
            .warn => "WARN ",
            .info => "INFO ",
            .debug => "DEBUG",
            .trace => "TRACE",
        };
    }

    pub fn parse(s: []const u8) ?Level {
        if (std.mem.eql(u8, s, "error")) return .err;
        return std.meta.stringToEnum(Level, s);
    }
};

var level_raw: std.atomic.Value(u8) = .init(@intFromEnum(Level.info));
/// Lines written per level (for `/metrics`).
pub var counts: [5]std.atomic.Value(u64) = @splat(.init(0));
/// Wall clock for timestamps (set by `init`; null → no timestamps, e.g. in tests).
var clock_io: ?std.Io = null;

pub fn init(io: std.Io, l: Level) void {
    clock_io = io;
    setLevel(l);
}

pub fn setLevel(l: Level) void {
    level_raw.store(@intFromEnum(l), .monotonic);
}

pub fn enabled(l: Level) bool {
    return @intFromEnum(l) <= level_raw.load(.monotonic);
}

/// A logger for one component (`Logger("sync")`).
pub fn scoped(comptime component: []const u8) type {
    return struct {
        pub fn err(comptime msg: []const u8, kv: anytype) void {
            write(.err, component, msg, kv);
        }
        pub fn warn(comptime msg: []const u8, kv: anytype) void {
            write(.warn, component, msg, kv);
        }
        pub fn info(comptime msg: []const u8, kv: anytype) void {
            write(.info, component, msg, kv);
        }
        pub fn debug(comptime msg: []const u8, kv: anytype) void {
            write(.debug, component, msg, kv);
        }
        pub fn trace(comptime msg: []const u8, kv: anytype) void {
            write(.trace, component, msg, kv);
        }
    };
}

pub fn write(l: Level, comptime component: []const u8, comptime msg: []const u8, kv: anytype) void {
    if (!enabled(l)) return;
    _ = counts[@intFromEnum(l)].fetchAdd(1, .monotonic);
    var line: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&line);
    format(&w, l, component, msg, kv) catch {}; // a too-long line is cut
    var buf: [64]u8 = undefined;
    const ls = std.debug.lockStderr(&buf);
    defer std.debug.unlockStderr();
    const out = &ls.file_writer.interface;
    out.writeAll(w.buffered()) catch {};
    out.writeByte('\n') catch {};
    out.flush() catch {};
}

pub fn format(w: *std.Io.Writer, l: Level, comptime component: []const u8, comptime msg: []const u8, kv: anytype) !void {
    if (clock_io) |io| {
        const ms: i64 = @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
        try timestamp(w, ms);
        try w.writeByte(' ');
    }
    try w.print("{s} {s:<8} {s}", .{ l.label(), component, msg });
    inline for (@typeInfo(@TypeOf(kv)).@"struct".field_names) |name| {
        try w.print(" {s}=", .{name});
        try value(w, @field(kv, name));
    }
}

fn timestamp(w: *std.Io.Writer, ms: i64) !void {
    const secs: u64 = @intCast(@divFloor(ms, 1000));
    const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
    const day = es.getEpochDay();
    const yd = day.calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{ yd.year, md.month.numeric(), md.day_index + 1, ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(), @as(u64, @intCast(@mod(ms, 1000))) });
}

fn value(w: *std.Io.Writer, v: anytype) !void {
    const T = @TypeOf(v);
    switch (@typeInfo(T)) {
        .int, .comptime_int => try w.print("{d}", .{v}),
        .float, .comptime_float => try w.print("{d:.3}", .{v}),
        .bool => try w.writeAll(if (v) "true" else "false"),
        .error_set => try w.writeAll(@errorName(v)),
        .@"enum", .enum_literal => try w.writeAll(@tagName(v)),
        .optional => if (v) |x| try value(w, x) else try w.writeAll("null"),
        .array => |a| {
            if (a.child == u8) try w.print("0x{x}", .{&v}) else try w.print("{any}", .{v});
        },
        .pointer => |p| {
            if (p.size == .slice and p.child == u8) return text(w, v);
            if (p.size == .one) switch (@typeInfo(p.child)) {
                .array => |a| if (a.child == u8) {
                    // String literal (`*const [N:0]u8`) or a pointer to bytes.
                    if (a.sentinel_ptr != null) return text(w, v);
                    return w.print("0x{x}", .{v});
                },
                else => {},
            };
            try w.print("{any}", .{v});
        },
        .@"struct", .@"union" => if (@hasDecl(T, "format")) try w.print("{f}", .{v}) else try w.print("{any}", .{v}),
        else => try w.print("{any}", .{v}),
    }
}

fn text(w: *std.Io.Writer, s: []const u8) !void {
    if (std.mem.indexOfAny(u8, s, " \t\"=") != null or s.len == 0) {
        try w.writeByte('"');
        for (s) |c| {
            if (c == '"' or c == '\\') try w.writeByte('\\');
            try w.writeByte(if (c == '\n') ' ' else c);
        }
        try w.writeByte('"');
    } else try w.writeAll(s);
}

test "log: key=value line format" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    const h: [32]u8 = @splat(0xab);
    const e: anyerror = error.ReorgTooDeep;
    try format(&w, .info, "sync", "imported", .{ .number = @as(u64, 7), .hash = h, .peer = "Geth/v1.17", .why = e, .note = "two words", .rate = @as(f64, 1.5), .missing = @as(?u64, null), .mode = Level.debug });
    try std.testing.expectEqualStrings("INFO  sync     imported number=7 hash=0xabababababababababababababababababababababababababababababababab peer=Geth/v1.17 why=ReorgTooDeep note=\"two words\" rate=1.500 missing=null mode=debug", w.buffered());
    var b2: [64]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&b2);
    try timestamp(&w2, 1_762_610_592_481);
    try std.testing.expectEqualStrings("2025-11-08T14:03:12.481Z", w2.buffered());
    try std.testing.expectEqual(Level.err, Level.parse("error").?);
    try std.testing.expectEqual(Level.debug, Level.parse("debug").?);
    try std.testing.expect(Level.parse("loud") == null);
}
