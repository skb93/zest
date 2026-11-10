const std = @import("std");

pub fn build(b: *std.Build) void {
    // Native CPU minus every AVX-512 feature, for ALL zest code: AVX-512 licence downclock on this
    // host's Xeon 6246 (shared with live validators). Was native-with-AVX-512 before 11-07 (1,489 zmm).
    const target = noAvx512(b, b.standardTargetOptions(.{}));
    const optimize = b.standardOptimizeOption(.{});

    // Official ethereum/tests checkout (sparse: RLPTests, TrieTests, ...).
    const vectors = b.option([]const u8, "vectors", "Path to an ethereum/tests checkout") orelse
        "../zest-vectors/ethereum-tests";

    const setup = trustedSetupModule(b, "vendor/c-kzg-4844/src/trusted_setup.txt");
    const zest = zestModule(b, target, optimize, setup);
    b.modules.put(b.graph.arena, "zest", zest) catch @panic("OOM");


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

    const txtest = b.addExecutable(.{
        .name = "zest-txtest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/txtest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(txtest);

    const tracetest = b.addExecutable(.{
        .name = "zest-tracetest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/tracetest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(tracetest);
    b.step("tracetest", "Build only zig-out/bin/zest-tracetest").dependOn(&b.addInstallArtifact(tracetest, .{}).step);

    const bench = b.addExecutable(.{
        .name = "zest-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/bench.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(bench);

    const blocktest = b.addExecutable(.{
        .name = "zest-blocktest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/blocktest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(blocktest);

    const crashtest = b.addExecutable(.{
        .name = "zest-crashtest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/crashtest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(crashtest);
    // Single-tool steps (each tool compiles the whole library: ~3 min in ReleaseFast on 2 cores).
    b.step("crashtest", "Build only zig-out/bin/zest-crashtest").dependOn(&b.addInstallArtifact(crashtest, .{}).step);
    b.step("blocktest", "Build only zig-out/bin/zest-blocktest").dependOn(&b.addInstallArtifact(blocktest, .{}).step);

    const enginetest = b.addExecutable(.{
        .name = "zest-enginetest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/enginetest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(enginetest);

    const buildtest = b.addExecutable(.{
        .name = "zest-buildtest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/buildtest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(buildtest);

    const kzgtest = b.addExecutable(.{
        .name = "zest-kzgtest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/kzgtest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(kzgtest);
    b.step("kzgtest", "Build only zig-out/bin/zest-kzgtest").dependOn(&b.addInstallArtifact(kzgtest, .{}).step);

    const import_tool = b.addExecutable(.{
        .name = "zest-import",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/import.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(import_tool);
    b.step("import", "Build only zig-out/bin/zest-import").dependOn(&b.addInstallArtifact(import_tool, .{}).step);

    const p2p_probe = b.addExecutable(.{
        .name = "zest-p2p-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/p2p_probe.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(p2p_probe);

    const p2p_crawl = b.addExecutable(.{
        .name = "zest-p2p-crawl",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/p2p_crawl.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(p2p_crawl);
    const p2p_sync = b.addExecutable(.{
        .name = "zest-p2p-sync",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/p2p_sync.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(p2p_sync);
    const snap_sync = b.addExecutable(.{
        .name = "zest-snap-sync",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/snap_sync.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(snap_sync);
    const p2p_step = b.step("p2p", "Build only zest-p2p-probe, zest-p2p-crawl and zest-p2p-sync");
    p2p_step.dependOn(&b.addInstallArtifact(p2p_probe, .{}).step);
    p2p_step.dependOn(&b.addInstallArtifact(p2p_crawl, .{}).step);
    p2p_step.dependOn(&b.addInstallArtifact(p2p_sync, .{}).step);
    p2p_step.dependOn(&b.addInstallArtifact(snap_sync, .{}).step);
    b.step("sync", "Build only zig-out/bin/zest-p2p-sync").dependOn(&b.addInstallArtifact(p2p_sync, .{}).step);

    // Engine API server + its HTTP replay driver.
    const commit = b.option([]const u8, "commit", "8 hex digits reported by engine_getClientVersionV1") orelse "00000000";
    if (commit.len != 8) @panic("-Dcommit wants 8 hex digits");
    const engine_opts = b.addOptions();
    engine_opts.addOption([]const u8, "commit", commit);
    const engine_server = b.addExecutable(.{
        .name = "zest-engine",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/engine.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zest", .module = zest },
                .{ .name = "build_options", .module = engine_opts.createModule() },
            },
        }),
    });
    b.installArtifact(engine_server);
    b.step("engine", "Build only zig-out/bin/zest-engine").dependOn(&b.addInstallArtifact(engine_server, .{}).step);

    // The node binary (src/node) and its restart / kill test driver.
    const exe = b.addExecutable(.{
        .name = "zest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/zest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zest", .module = zest },
                .{ .name = "build_options", .module = engine_opts.createModule() },
            },
        }),
    });
    b.installArtifact(exe);
    const nodetest = b.addExecutable(.{
        .name = "zest-nodetest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/nodetest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(nodetest);
    const node_step = b.step("node", "Build only zig-out/bin/zest and zest-nodetest");
    node_step.dependOn(&b.addInstallArtifact(exe, .{}).step);
    node_step.dependOn(&b.addInstallArtifact(nodetest, .{}).step);

    const rpcreplay = b.addExecutable(.{
        .name = "zest-rpcreplay",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/rpcreplay.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(rpcreplay);

    // Execute a chain from genesis with blocks from a public JSON-RPC endpoint (Hoodi).
    const sync_rpc = b.addExecutable(.{
        .name = "zest-sync-rpc",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/syncrpc.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(sync_rpc);

    const rpctest = b.addExecutable(.{
        .name = "zest-rpctest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/rpctest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(rpctest);

    const subtest = b.addExecutable(.{
        .name = "zest-subtest",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/subtest.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    });
    b.installArtifact(subtest);
    b.step("subtest", "Build only zig-out/bin/zest-subtest").dependOn(&b.addInstallArtifact(subtest, .{}).step);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    b.step("run", "Run zest").dependOn(&run_cmd.step);

    // Unit tests embedded in the library sources.
    const test_filters = b.option([]const []const u8, "test-filter", "Run only unit tests whose name contains this") orelse &.{};
    const unit = b.addRunArtifact(b.addTest(.{ .root_module = zest, .filters = test_filters }));
    b.step("unit", "Run only the unit tests (with -Dtest-filter=…)").dependOn(&unit.step);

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

    // Hoodi genesis (test/hoodi/genesis.json, eth-clients/hoodi): state root + genesis hash.
    const hoodi_test = b.addRunArtifact(b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/hoodi.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
    }));

    // Security review PoCs (SECURITY-REVIEW-2026-11.md): demonstrations of the open findings over
    // loopback / in-process, not a commit gate (`zig build secpoc`).
    const secpoc = b.addRunArtifact(b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/security.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "zest", .module = zest }},
        }),
        .filters = test_filters,
    }));
    b.step("secpoc", "Run the security-review proof-of-concept tests (open findings; not part of `test`)").dependOn(&secpoc.step);

    // Differential fuzz targets (test/fuzz/): regression inputs + a short smoke run in
    // `zig build test`; the zest-fuzz driver via `zig build fuzz`: ReleaseSafe (safety checks on) unless
    // -Dfuzz-optimize=Debug (full stack traces for a crash repro).
    const fuzz_opt = b.option(std.builtin.OptimizeMode, "fuzz-optimize", "Optimize mode of zest-fuzz (default ReleaseSafe)") orelse .safe;
    const fuzz_regress = b.addRunArtifact(b.addTest(.{ .root_module = fuzzModule(b, target, optimize, zest, "test/fuzz/regress.zig") }));
    const safe_zest = zestModule(b, target, fuzz_opt, setup);
    const fuzz_exe = b.addExecutable(.{
        .name = "zest-fuzz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/fuzz.zig"),
            .target = target,
            .optimize = fuzz_opt,
            .imports = &.{.{ .name = "fuzz_targets", .module = fuzzModule(b, target, fuzz_opt, safe_zest, "test/fuzz/targets.zig") }},
        }),
    });
    b.step("fuzz", "Build zig-out/bin/zest-fuzz (ReleaseSafe differential fuzzer)").dependOn(&b.addInstallArtifact(fuzz_exe, .{}).step);

    const test_step = b.step("test", "Run unit + conformance tests");
    test_step.dependOn(&unit.step);
    test_step.dependOn(&conf.step);
    test_step.dependOn(&hoodi_test.step);
    test_step.dependOn(&fuzz_regress.step);
}

/// The zest library: Zig sources + vendored C crypto and LMDB, for one optimize mode.
fn zestModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, setup: *std.Build.Module) *std.Build.Module {
    const zest = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    // --- vendored C crypto: one blst (v0.3.17) shared by BLS precompiles and c-kzg ---
    const blst = b.dependency("blst", .{});
    const c_flags: []const []const u8 = &.{ "-O2", "-fno-builtin", "-D__BLST_PORTABLE__" };
    zest.addCSourceFiles(.{ .root = blst.path("."), .files = &.{ "src/server.c", "build/assembly.S" }, .flags = c_flags });
    zest.addIncludePath(b.path("vendor/blst-include"));
    zest.addIncludePath(b.path("vendor/c-kzg-4844/src"));
    zest.addCSourceFiles(.{ .files = &.{"vendor/c-kzg-4844/src/ckzg.c"}, .flags = c_flags });
    zest.addCSourceFiles(.{ .files = &.{"src/c/kzg_shim.c"}, .flags = c_flags });
    // --- libsecp256k1 v0.6.0 (ecrecover); portable C, no AVX-512 (downclocks this host's Xeon) ---
    zest.addCSourceFiles(.{
        .root = b.path("vendor/libsecp256k1/src"),
        .files = &.{ "secp256k1.c", "precomputed_ecmult.c", "precomputed_ecmult_gen.c" },
        .flags = &.{ "-O2", "-DENABLE_MODULE_RECOVERY=1", "-DENABLE_MODULE_ECDH=1", "-mno-avx512f", "-fno-sanitize=undefined" },
    });
    // --- LMDB 0.9.33 (state store) ---
    const lmdb = b.dependency("lmdb", .{});
    zest.addCSourceFiles(.{
        .root = lmdb.path("libraries/liblmdb"),
        .files = &.{ "mdb.c", "midl.c" },
        .flags = &.{ "-O2", "-fno-sanitize=undefined", "-w" },
    });
    zest.addImport("trusted_setup", setup);
    // 4-way Keccak (src/keccak_simd.zig) as its own module, compiled without any AVX-512
    // feature (licence downclock on this Xeon; see README).
    zest.addImport("keccak_simd", b.createModule(.{
        .root_source_file = b.path("src/keccak_simd.zig"),
        .target = noAvx512(b, target),
        .optimize = optimize,
    }));
    return zest;
}

fn fuzzModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, zest: *std.Build.Module, root: []const u8) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(root),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "zest", .module = zest }},
    });
}

/// Convert c-kzg's trusted_setup.txt into embedded binary blobs at build time.
/// Adapted from c-kzg-4844's build.zig (Apache-2.0).
fn trustedSetupModule(b: *std.Build, path: []const u8) *std.Build.Module {
    const full = b.root.joinString(b.allocator, path) catch @panic("OOM");
    const text = std.Io.Dir.cwd().readFileAlloc(b.graph.io, full, b.allocator, .unlimited) catch |e|
        std.debug.panic("cannot read trusted setup '{s}': {s}", .{ path, @errorName(e) });
    var it = std.mem.tokenizeAny(u8, text, " \t\r\n");
    const n_g1 = std.fmt.parseUnsigned(usize, it.next().?, 10) catch @panic("bad g1 count");
    const n_g2 = std.fmt.parseUnsigned(usize, it.next().?, 10) catch @panic("bad g2 count");

    const wf = b.addWriteFiles();
    _ = wf.add("g1_lagrange.bin", hexPoints(b.allocator, &it, n_g1, 48));
    _ = wf.add("g2_monomial.bin", hexPoints(b.allocator, &it, n_g2, 96));
    _ = wf.add("g1_monomial.bin", hexPoints(b.allocator, &it, n_g1, 48));
    const src = wf.add("trusted_setup.zig", b.fmt(
        \\pub const g1_lagrange_bytes: []const u8 = @embedFile("g1_lagrange.bin")[0 .. {d} * 48];
        \\pub const g2_monomial_bytes: []const u8 = @embedFile("g2_monomial.bin")[0 .. {d} * 96];
        \\pub const g1_monomial_bytes: []const u8 = @embedFile("g1_monomial.bin")[0 .. {d} * 48];
        \\
    , .{ n_g1, n_g2, n_g1 }));
    return b.createModule(.{ .root_source_file = src });
}

fn hexPoints(gpa: std.mem.Allocator, it: anytype, count: usize, comptime size: usize) []const u8 {
    const out = gpa.alloc(u8, count * size) catch @panic("OOM");
    for (0..count) |i| {
        const hex = it.next() orelse @panic("trusted setup truncated");
        _ = std.fmt.hexToBytes(out[i * size ..][0..size], hex) catch @panic("bad hex in trusted setup");
    }
    return out;
}

/// `target` with every AVX-512 feature removed (x86 only; other targets unchanged).
fn noAvx512(b: *std.Build, target: std.Build.ResolvedTarget) std.Build.ResolvedTarget {
    if (!target.result.cpu.arch.isX86()) return target;
    var q = target.query;
    // The default query's CPU model is serialized to the compiler as "baseline"
    // once features are subtracted (SSE2 only: the kernel was then no faster than scalar).
    if (q.cpu_arch == null and q.cpu_model == .determined_by_arch_os) q.cpu_model = .native;
    const F = std.Target.x86.Feature;
    // All of them explicitly: a feature left enabled (e.g. avx512vl) would re-enable avx512f.
    for ([_]F{
        .avx512f,         .avx512bw,   .avx512cd,     .avx512dq,    .avx512vl,
        .avx512vnni,      .avx512bf16, .avx512bitalg, .avx512er,    .avx512fp16,
        .avx512ifma,      .avx512pf,   .avx512vbmi,   .avx512vbmi2, .avx512vp2intersect,
        .avx512vpopcntdq, .amx_avx512, .avx10_1,      .avx10_2,
    }) |f| q.cpu_features_sub.addFeature(@backingInt(f));
    return b.resolveTargetQuery(q);
}
