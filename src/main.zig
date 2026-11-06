const std = @import("std");
const zest = @import("zest");

pub const version = "0.0.1";

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buf: [256]u8 = undefined;
    var w: std.Io.File.Writer = .init(.stdout(), init.io, &buf);
    const out = &w.interface;
    if (args.len > 1 and std.mem.eql(u8, args[1], "version")) {
        try out.print("zest {s}\n", .{version});
    } else {
        try out.print("zest {s} — combined EL/CL (work in progress)\nusage: zest version\n", .{version});
    }
    try out.flush();
}
