const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Official ethereum/tests checkout (sparse: RLPTests, TrieTests, ...).
    const vectors = b.option([]const u8, "vectors", "Path to an ethereum/tests checkout") orelse
        "../zest-vectors/ethereum-tests";

    const zest = b.addModule("zest", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const exe = b.addExecutable(.{
        .name = "zest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(exe);

    const statetest = b.addExecutable(.{
        .name = "zest-statetest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/statetest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(statetest);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run zest").dependOn(&run_cmd.step);

    // Unit tests embedded in the library sources.
    const unit = b.addRunArtifact(b.addTest(.{ .root_module = zest }));

    // Conformance tests against the official vectors.
    const opts = b.addOptions();
    opts.addOptionPathUntracked("vectors", b.path(vectors));
    const conf = b.addRunArtifact(b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/vectors.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zest", .module = zest },
                .{ .name = "build_options", .module = opts.createModule() },
            },
        }),
    }));

    const test_step = b.step("test", "Run unit + conformance tests");
    test_step.dependOn(&unit.step);
    test_step.dependOn(&conf.step);
}
