//! zest-kzgtest: c-kzg-4844 / consensus-specs KZG test vectors (`data.yaml`).
//!
//!   zest-kzgtest [--verbose] <tests-dir>...
//!
//! `<tests-dir>` is the `tests/` tree of the c-kzg-4844 release (the same files as
//! consensus-specs `general/{deneb,fulu}/kzg`): `<function>/kzg-mainnet/<case>/data.yaml`.
//! Runs, through `zest.crypto.kzg` (the functions the blob pool and the 0x0a
//! precompile call):
//!   verify_blob_kzg_proof_batch, verify_blob_kzg_proof, blob_to_kzg_commitment,
//!   compute_blob_kzg_proof            (EIP-4844, full settings)
//!   verify_cell_kzg_proof_batch, compute_cells_and_kzg_proofs, compute_cells (EIP-7594)
//!   verify_kzg_proof                  (the precompile's verifier-only settings)
//! Other functions are counted as skipped. `output: null` means the call must fail
//! (malformed input: wrong length, non-canonical field element, point not on the
//! curve / not in G1, cell index ≥ 128, array lengths that differ).

const std = @import("std");
const zest = @import("zest");
const kzg = zest.crypto.kzg;
const Allocator = std.mem.Allocator;

/// The YAML subset these files use: maps, block lists (`- x`, `- - x`), inline
/// lists (`[0, 1]`, `[]`), scalars (quoted hex, true/false/null, integers).
const Value = union(enum) {
    scalar: []const u8,
    list: []const Value,
    map: []const Field,
    const Field = struct { key: []const u8, value: Value };

    fn get(v: Value, key: []const u8) ?Value {
        if (v != .map) return null;
        for (v.map) |f| if (std.mem.eql(u8, f.key, key)) return f.value;
        return null;
    }
};

const Line = struct { indent: usize, text: []const u8 };

const Parser = struct {
    ar: Allocator,
    lines: []Line,
    i: usize = 0,

    fn block(p: *Parser, indent: usize) error{ OutOfMemory, BadYaml }!Value {
        if (p.i >= p.lines.len) return error.BadYaml;
        const first = p.lines[p.i];
        if (first.indent != indent) return error.BadYaml;
        if (std.mem.startsWith(u8, first.text, "- ") or std.mem.eql(u8, first.text, "-")) {
            var items: std.ArrayList(Value) = .empty;
            while (p.i < p.lines.len and p.lines[p.i].indent == indent and p.lines[p.i].text[0] == '-') {
                const l = p.lines[p.i];
                const rest = std.mem.trimStart(u8, l.text[1..], " ");
                // The item starts two columns in: re-read this line there.
                p.lines[p.i] = .{ .indent = indent + 2, .text = rest };
                if (std.mem.startsWith(u8, rest, "- ") or std.mem.indexOfScalar(u8, rest, ':') != null and !isQuoted(rest)) {
                    try items.append(p.ar, try p.block(indent + 2));
                } else {
                    try items.append(p.ar, try scalarOrInline(p.ar, rest));
                    p.i += 1;
                }
            }
            return .{ .list = items.items };
        }
        var fields: std.ArrayList(Value.Field) = .empty;
        while (p.i < p.lines.len and p.lines[p.i].indent == indent and p.lines[p.i].text[0] != '-') {
            const l = p.lines[p.i];
            const colon = std.mem.indexOfScalar(u8, l.text, ':') orelse return error.BadYaml;
            const key = l.text[0..colon];
            const rest = std.mem.trim(u8, l.text[colon + 1 ..], " ");
            p.i += 1;
            if (rest.len != 0) {
                try fields.append(p.ar, .{ .key = key, .value = try scalarOrInline(p.ar, rest) });
            } else {
                if (p.i >= p.lines.len) return error.BadYaml;
                const nxt = p.lines[p.i];
                if (nxt.indent < indent or (nxt.indent == indent and nxt.text[0] != '-')) return error.BadYaml;
                try fields.append(p.ar, .{ .key = key, .value = try p.block(nxt.indent) });
            }
        }
        return .{ .map = fields.items };
    }
};

fn isQuoted(s: []const u8) bool {
    return s.len > 0 and (s[0] == '\'' or s[0] == '"');
}

fn scalarOrInline(ar: Allocator, s: []const u8) !Value {
    if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
        var items: std.ArrayList(Value) = .empty;
        var it = std.mem.tokenizeAny(u8, s[1 .. s.len - 1], ", ");
        while (it.next()) |x| try items.append(ar, .{ .scalar = unquote(x) });
        return .{ .list = items.items };
    }
    return .{ .scalar = unquote(s) };
}

fn unquote(s: []const u8) []const u8 {
    if (s.len >= 2 and isQuoted(s) and s[s.len - 1] == s[0]) return s[1 .. s.len - 1];
    return s;
}

fn parseYaml(ar: Allocator, src: []const u8) !Value {
    var lines: std.ArrayList(Line) = .empty;
    var it = std.mem.splitScalar(u8, src, '\n');
    while (it.next()) |raw| {
        const l = std.mem.trimEnd(u8, raw, " \r");
        const t = std.mem.trimStart(u8, l, " ");
        if (t.len == 0 or t[0] == '#') continue;
        // A flow list wrapped over several lines (`key: [0, 1,\n    2]`): join it.
        if (std.mem.indexOfScalar(u8, t, '[')) |open| if (std.mem.indexOfScalarPos(u8, t, open, ']') == null) {
            var joined: std.ArrayList(u8) = .empty;
            try joined.appendSlice(ar, t);
            while (it.next()) |more| {
                const m = std.mem.trim(u8, more, " \r");
                try joined.append(ar, ' ');
                try joined.appendSlice(ar, m);
                if (std.mem.indexOfScalar(u8, m, ']') != null) break;
            }
            try lines.append(ar, .{ .indent = l.len - t.len, .text = joined.items });
            continue;
        };
        try lines.append(ar, .{ .indent = l.len - t.len, .text = t });
    }
    var p: Parser = .{ .ar = ar, .lines = lines.items };
    const v = try p.block(0);
    if (p.i != lines.items.len) return error.BadYaml;
    return v;
}

// --- typed decoding (a decode failure = malformed input = the call errors) ---

const Malformed = error{Malformed};

fn fixed(comptime n: usize, v: Value) Malformed![n]u8 {
    if (v != .scalar) return error.Malformed;
    const s = v.scalar;
    if (!std.mem.startsWith(u8, s, "0x") or s.len != 2 + 2 * n) return error.Malformed;
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s[2..]) catch return error.Malformed;
    return out;
}

fn fixedList(comptime n: usize, ar: Allocator, v: Value) (Malformed || Allocator.Error)![][n]u8 {
    if (v != .list) return error.Malformed;
    const out = try ar.alloc([n]u8, v.list.len);
    for (out, v.list) |*o, x| o.* = try fixed(n, x);
    return out;
}

fn hexEq(want: Value, got: []const u8) bool {
    if (want != .scalar or !std.mem.startsWith(u8, want.scalar, "0x")) return false;
    const s = want.scalar[2..];
    if (s.len != 2 * got.len) return false;
    var buf: [2]u8 = undefined;
    for (got, 0..) |b, i| {
        _ = std.fmt.bufPrint(&buf, "{x:0>2}", .{b}) catch unreachable;
        if (!std.ascii.eqlIgnoreCase(&buf, s[2 * i ..][0..2])) return false;
    }
    return true;
}

const Outcome = enum { pass, fail, skip };

/// One case: compare the call's result with `output`.
fn runCase(ar: Allocator, func: []const u8, doc: Value) !Outcome {
    const in = doc.get("input") orelse return error.BadYaml;
    const out = doc.get("output") orelse return error.BadYaml;
    const want_null = out == .scalar and std.mem.eql(u8, out.scalar, "null");
    const want_bool: ?bool = if (out == .scalar and std.mem.eql(u8, out.scalar, "true")) true else if (out == .scalar and std.mem.eql(u8, out.scalar, "false")) false else null;

    if (std.mem.eql(u8, func, "verify_blob_kzg_proof_batch") or std.mem.eql(u8, func, "verify_blob_kzg_proof") or
        std.mem.eql(u8, func, "verify_cell_kzg_proof_batch") or std.mem.eql(u8, func, "verify_kzg_proof"))
    {
        const v: kzg.Verdict = verifyCase(ar, func, in) catch |e| switch (e) {
            error.Malformed => .malformed,
            else => |x| return x,
        };
        return switch (v) {
            .malformed => if (want_null) .pass else .fail,
            .valid => if (want_bool == true) .pass else .fail,
            .invalid => if (want_bool == false) .pass else .fail,
        };
    }
    if (std.mem.eql(u8, func, "blob_to_kzg_commitment") or std.mem.eql(u8, func, "compute_blob_kzg_proof")) {
        const blob = try ar.create(kzg.Blob);
        blob.* = fixed(kzg.bytes_per_blob, in.get("blob").?) catch return if (want_null) .pass else .fail;
        const r = if (std.mem.eql(u8, func, "blob_to_kzg_commitment"))
            kzg.blobToCommitment(blob)
        else b: {
            const c = fixed(48, in.get("commitment").?) catch return if (want_null) .pass else .fail;
            break :b kzg.computeBlobProof(blob, &c);
        };
        const got = r catch |e| switch (e) {
            error.MalformedBlob => return if (want_null) .pass else .fail,
            else => |x| return x,
        };
        return if (!want_null and hexEq(out, &got)) .pass else .fail;
    }
    if (std.mem.eql(u8, func, "compute_cells_and_kzg_proofs") or std.mem.eql(u8, func, "compute_cells")) {
        const blob = try ar.create(kzg.Blob);
        blob.* = fixed(kzg.bytes_per_blob, in.get("blob").?) catch return if (want_null) .pass else .fail;
        const cells = try ar.create([kzg.cells_per_ext_blob]kzg.Cell);
        var proofs: [kzg.cells_per_ext_blob]kzg.Bytes48 = undefined;
        kzg.computeCellsAndProofs(blob, cells, &proofs) catch |e| switch (e) {
            error.MalformedBlob => return if (want_null) .pass else .fail,
            else => |x| return x,
        };
        if (want_null) return .fail;
        const want_cells, const want_proofs = if (std.mem.eql(u8, func, "compute_cells"))
            .{ out, null }
        else b: {
            if (out != .list or out.list.len != 2) return .fail;
            break :b .{ out.list[0], out.list[1] };
        };
        if (want_cells != .list or want_cells.list.len != kzg.cells_per_ext_blob) return .fail;
        for (want_cells.list, cells) |w, *c| if (!hexEq(w, c)) return .fail;
        if (want_proofs) |wp| {
            if (wp != .list or wp.list.len != kzg.cells_per_ext_blob) return .fail;
            for (wp.list, &proofs) |w, *pf| if (!hexEq(w, pf)) return .fail;
        }
        return .pass;
    }
    return .skip;
}

fn verifyCase(ar: Allocator, func: []const u8, in: Value) !kzg.Verdict {
    if (std.mem.eql(u8, func, "verify_kzg_proof")) {
        const c = try fixed(48, in.get("commitment").?);
        const z = try fixed(32, in.get("z").?);
        const y = try fixed(32, in.get("y").?);
        const pf = try fixed(48, in.get("proof").?);
        return kzg.verifyProof(&c, &z, &y, &pf);
    }
    if (std.mem.eql(u8, func, "verify_blob_kzg_proof")) {
        const blob = try ar.create(kzg.Blob);
        blob.* = try fixed(kzg.bytes_per_blob, in.get("blob").?);
        const c = try fixed(48, in.get("commitment").?);
        const pf = try fixed(48, in.get("proof").?);
        return kzg.verifyBlobProof(blob, &c, &pf);
    }
    if (std.mem.eql(u8, func, "verify_blob_kzg_proof_batch")) {
        const blobs = try fixedList(kzg.bytes_per_blob, ar, in.get("blobs").?);
        const cs = try fixedList(48, ar, in.get("commitments").?);
        const ps = try fixedList(48, ar, in.get("proofs").?);
        return kzg.verifyBlobProofBatch(blobs, cs, ps);
    }
    // verify_cell_kzg_proof_batch
    const cs = try fixedList(48, ar, in.get("commitments").?);
    const cells = try fixedList(kzg.bytes_per_cell, ar, in.get("cells").?);
    const ps = try fixedList(48, ar, in.get("proofs").?);
    const iv = in.get("cell_indices").?;
    if (iv != .list) return error.Malformed;
    const idx = try ar.alloc(u64, iv.list.len);
    for (idx, iv.list) |*x, s| x.* = std.fmt.parseInt(u64, s.scalar, 10) catch return error.Malformed;
    return kzg.verifyCellProofBatch(cs, idx, cells, ps);
}

const Tally = struct { pass: usize = 0, fail: usize = 0, skip: usize = 0 };

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    var verbose = false;
    var files: std.ArrayList([]const u8) = .empty;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--verbose")) {
            verbose = true;
            continue;
        }
        var dir = try std.Io.Dir.cwd().openDir(io, a, .{ .iterate = true });
        defer dir.close(io);
        var walker = try dir.walk(arena);
        while (try walker.next(io)) |e| {
            if (e.kind == .file and std.mem.endsWith(u8, e.path, "data.yaml"))
                try files.append(arena, try std.fs.path.join(arena, &.{ a, e.path }));
        }
    }
    std.sort.pdq([]const u8, files.items, {}, struct {
        fn f(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.f);

    var by_func: std.StringArrayHashMapUnmanaged(Tally) = .empty;
    var total: Tally = .{};
    for (files.items) |path| {
        var case_arena = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
        defer case_arena.deinit();
        const ar = case_arena.allocator();
        // <...>/<function>/kzg-mainnet/<case>/data.yaml
        var parts = std.mem.splitBackwardsScalar(u8, path, '/');
        _ = parts.next();
        const case_name = parts.next() orelse "";
        _ = parts.next();
        const func = try arena.dupe(u8, parts.next() orelse "");
        const src = try std.Io.Dir.cwd().readFileAlloc(io, path, ar, .limited(64 << 20));
        const doc = parseYaml(ar, src) catch |e| {
            std.debug.print("ERROR {s}: {t}\n", .{ path, e });
            total.fail += 1;
            continue;
        };
        const o = runCase(ar, func, doc) catch |e| blk: {
            std.debug.print("ERROR {s}: {t}\n", .{ path, e });
            break :blk Outcome.fail;
        };
        const gop = try by_func.getOrPut(arena, func);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        switch (o) {
            .pass => {
                gop.value_ptr.pass += 1;
                total.pass += 1;
            },
            .fail => {
                gop.value_ptr.fail += 1;
                total.fail += 1;
                std.debug.print("FAIL {s}/{s}\n", .{ func, case_name });
            },
            .skip => {
                gop.value_ptr.skip += 1;
                total.skip += 1;
            },
        }
        if (verbose and o != .skip) std.debug.print("{t} {s}/{s}\n", .{ o, func, case_name });
    }
    for (by_func.keys(), by_func.values()) |k, v| {
        if (v.skip != 0 and v.pass == 0 and v.fail == 0)
            std.debug.print("  {s}: skipped {d}\n", .{ k, v.skip })
        else
            std.debug.print("  {s}: {d} / {d}\n", .{ k, v.pass, v.pass + v.fail });
    }
    std.debug.print("TOTAL {d} / {d} passed ({d} failed, {d} skipped: functions the pool does not call)\n", .{ total.pass, total.pass + total.fail, total.fail, total.skip });
    if (total.fail != 0) std.process.exit(1);
}
