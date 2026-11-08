//! JSON-RPC 2.0 framing: one request object or a batch (array), dispatched to
//! a method handler, answered with one response object or an array of them.
//!
//! Error codes (JSON-RPC 2.0, used unchanged by the Engine API, `common.md`):
//!   -32700 parse error: the body is not JSON (one response, `id: null`);
//!   -32600 invalid request: not a request object (missing/incorrect
//!          `jsonrpc`, non-string `method`, `params` not an array/object, an `id`
//!          that is not a string/number/null), or an empty batch;
//!   -32601 method not found; -32602 invalid params; -32603 internal error.
//! A request without `id` is a notification: it is executed but not answered;
//! a batch of only notifications yields no body at all. Engine API methods take
//! positional params only: by-name params (an object) are -32602.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;

pub const parse_error: i32 = -32700;
pub const invalid_request: i32 = -32600;
pub const method_not_found: i32 = -32601;
pub const invalid_params: i32 = -32602;
pub const internal_error: i32 = -32603;
pub const server_error: i32 = -32000;
// Engine API (common.md).
pub const unknown_payload: i32 = -38001;
pub const invalid_forkchoice_state: i32 = -38002;
pub const invalid_payload_attributes: i32 = -38003;
pub const too_large_request: i32 = -38004;
pub const unsupported_fork: i32 = -38005;
pub const too_deep_reorg: i32 = -38006;
// User-facing `eth_` (execution-apis, EIP-1474/1898).
pub const execution_reverted: i32 = 3;
pub const resource_not_found: i32 = -32001;
pub const limit_exceeded: i32 = -32005;

/// Spec message for a code.
pub fn message(code: i32) []const u8 {
    return switch (code) {
        parse_error => "Parse error",
        invalid_request => "Invalid Request",
        method_not_found => "Method not found",
        invalid_params => "Invalid params",
        internal_error => "Internal error",
        server_error => "Server error",
        unknown_payload => "Unknown payload",
        invalid_forkchoice_state => "Invalid forkchoice state",
        invalid_payload_attributes => "Invalid payload attributes",
        too_large_request => "Too large request",
        unsupported_fork => "Unsupported fork",
        too_deep_reorg => "Too deep reorg",
        execution_reverted => "execution reverted",
        resource_not_found => "Resource not found",
        limit_exceeded => "Limit exceeded",
        else => "Error",
    };
}

pub const RpcError = struct {
    code: i32,
    /// -32000 only: `data: {"err": ...}` (common.md); other codes carry `data: null`.
    detail: ?[]const u8 = null,
    /// Replaces the spec message of `code` (user-facing methods: e.g.
    /// "execution reverted: …", "nonce too low").
    message: ?[]const u8 = null,
    /// Raw JSON for `data` (e.g. the hex revert output of code 3); ignored if `detail` is set.
    data: ?[]const u8 = null,
};

pub const Outcome = union(enum) {
    /// Raw JSON text of `result`.
    result: []const u8,
    err: RpcError,

    pub fn fail(code: i32) Outcome {
        return .{ .err = .{ .code = code } };
    }
};

/// A method table: `call(ctx, ar, method, params)`; `ar` lives until the
/// response has been written.
pub const Handler = struct {
    ctx: *anyopaque,
    call: *const fn (ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) Outcome,
};

/// Handle one HTTP body. Returns the response body, or null when nothing is
/// to be sent (notifications only).
/// Request-shape limits (checked before any method runs). Default: none
/// (`handle`, the fuzz oracle's semantics); the servers set them:
/// `engine_limits` on the Engine API port, `eth.user_limits` on the user port.
pub const Limits = struct {
    /// Requests per batch; a larger batch is refused as a whole (-32600).
    max_batch: usize = std.math.maxInt(usize),
    /// Nesting depth of arrays/objects in the body (-32600 above it).
    max_depth: usize = std.math.maxInt(usize),
    /// JSON values in the body (counted before parsing: commas + containers + 1). std.json
    /// turns a body of small values into ~200x its size (a 5 MiB `[0,0,…]` → ~1 GiB) before any
    /// check can run (security review S10).
    max_values: usize = std.math.maxInt(usize),
};

/// Engine API port (authenticated, a CL): generous but finite.
pub const engine_limits: Limits = .{ .max_batch = 1024, .max_depth = 128 };

/// Is the JSON nesting depth of `body` at most `max`? (Bytes inside strings
/// are skipped; malformed JSON is left to the parser.)
pub fn depthWithin(body: []const u8, max: usize) bool {
    return shapeWithin(body, max, std.math.maxInt(usize));
}

/// `depthWithin` and at most `max_values` JSON values (an upper bound: every value but the
/// first of a container follows a comma, every container is one value).
pub fn shapeWithin(body: []const u8, max: usize, max_values: usize) bool {
    var depth: usize = 0;
    var values: usize = 1;
    var in_str = false;
    var i: usize = 0;
    while (i < body.len) : (i += 1) {
        const c = body[i];
        if (in_str) {
            if (c == '\\') i += 1 else if (c == '"') in_str = false;
            continue;
        }
        switch (c) {
            '"' => in_str = true,
            '[', '{' => {
                depth += 1;
                if (depth > max) return false;
                values += 1;
            },
            ']', '}' => depth -|= 1,
            ',' => values += 1,
            else => {},
        }
        if (values > max_values) return false;
    }
    return true;
}

pub fn handle(ar: Allocator, body: []const u8, h: Handler) Allocator.Error!?[]const u8 {
    return handleLimited(ar, body, h, .{});
}

/// `handle` with explicit `Limits`.
pub fn handleLimited(ar: Allocator, body: []const u8, h: Handler, lim: Limits) Allocator.Error!?[]const u8 {
    if (!depthWithin(body, lim.max_depth)) return try errorResponse(ar, .null, .{ .code = invalid_request, .message = "nesting too deep" });
    if (!shapeWithin(body, std.math.maxInt(usize), lim.max_values)) return try errorResponse(ar, .null, .{ .code = invalid_request, .message = "too many values" });
    const v = json.parseFromSliceLeaky(json.Value, ar, body, .{ .duplicate_field_behavior = .use_last }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return try errorResponse(ar, .null, .{ .code = parse_error }),
    };
    var out: std.Io.Writer.Allocating = .init(ar);
    const w = &out.writer;
    switch (v) {
        .array => |a| {
            if (a.items.len == 0) return try errorResponse(ar, .null, .{ .code = invalid_request });
            if (a.items.len > lim.max_batch) return try errorResponse(ar, .null, .{ .code = invalid_request, .message = "batch too large" });
            var n: usize = 0;
            w.writeByte('[') catch return error.OutOfMemory;
            for (a.items) |req| {
                const resp = try one(ar, req, h) orelse continue;
                if (n > 0) w.writeByte(',') catch return error.OutOfMemory;
                w.writeAll(resp) catch return error.OutOfMemory;
                n += 1;
            }
            if (n == 0) return null;
            w.writeByte(']') catch return error.OutOfMemory;
            return out.written();
        },
        else => return try one(ar, v, h),
    }
}

/// One request object → its response (null for a notification).
fn one(ar: Allocator, req: json.Value, h: Handler) Allocator.Error!?[]const u8 {
    if (req != .object) return try errorResponse(ar, .null, .{ .code = invalid_request });
    const o = req.object;
    // A malformed id cannot be echoed: answer with id null.
    const id: ?json.Value = if (o.get("id")) |x| switch (x) {
        .string, .integer, .null, .number_string => x,
        .float => x,
        else => return try errorResponse(ar, .null, .{ .code = invalid_request }),
    } else null;
    const id_or_null = id orelse .null;
    const ver = o.get("jsonrpc") orelse return try errorResponse(ar, id_or_null, .{ .code = invalid_request });
    if (ver != .string or !std.mem.eql(u8, ver.string, "2.0")) return try errorResponse(ar, id_or_null, .{ .code = invalid_request });
    const method = o.get("method") orelse return try errorResponse(ar, id_or_null, .{ .code = invalid_request });
    if (method != .string) return try errorResponse(ar, id_or_null, .{ .code = invalid_request });
    const params: []const json.Value = if (o.get("params")) |p| switch (p) {
        .array => |a| a.items,
        .object => return if (id == null) null else try errorResponse(ar, id_or_null, .{ .code = invalid_params }),
        else => return try errorResponse(ar, id_or_null, .{ .code = invalid_request }),
    } else &.{};

    const outcome = h.call(h.ctx, ar, method.string, params);
    if (id == null) return null; // notification
    return switch (outcome) {
        .result => |r| try resultResponse(ar, id_or_null, r),
        .err => |e| try errorResponse(ar, id_or_null, e),
    };
}

fn writeId(w: *std.Io.Writer, id: json.Value) std.Io.Writer.Error!void {
    try json.Stringify.value(id, .{}, w);
}

fn resultResponse(ar: Allocator, id: json.Value, result: []const u8) Allocator.Error![]const u8 {
    var out: std.Io.Writer.Allocating = .init(ar);
    const w = &out.writer;
    (struct {
        fn f(w_: *std.Io.Writer, id_: json.Value, r: []const u8) std.Io.Writer.Error!void {
            try w_.writeAll("{\"jsonrpc\":\"2.0\",\"id\":");
            try writeId(w_, id_);
            try w_.writeAll(",\"result\":");
            try w_.writeAll(r);
            try w_.writeByte('}');
        }
    }).f(w, id, result) catch return error.OutOfMemory;
    return out.written();
}

pub fn errorResponse(ar: Allocator, id: json.Value, e: RpcError) Allocator.Error![]const u8 {
    var out: std.Io.Writer.Allocating = .init(ar);
    const w = &out.writer;
    (struct {
        fn f(w_: *std.Io.Writer, id_: json.Value, e_: RpcError) std.Io.Writer.Error!void {
            try w_.writeAll("{\"jsonrpc\":\"2.0\",\"id\":");
            try writeId(w_, id_);
            try w_.print(",\"error\":{{\"code\":{d},\"message\":", .{e_.code});
            try json.Stringify.value(e_.message orelse message(e_.code), .{}, w_);
            if (e_.detail) |d| {
                try w_.writeAll(",\"data\":{\"err\":");
                try json.Stringify.value(d, .{}, w_);
                try w_.writeAll("}}}");
            } else if (e_.data) |d| {
                try w_.print(",\"data\":{s}}}}}", .{d});
            } else try w_.writeAll(",\"data\":null}}");
        }
    }).f(w, id, e) catch return error.OutOfMemory;
    return out.written();
}

// ---------------------------------------------------------------------------

const testing = std.testing;

const Echo = struct {
    calls: usize = 0,
    fn call(ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) Outcome {
        const self: *Echo = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        if (std.mem.eql(u8, method, "test_count")) {
            return .{ .result = std.fmt.allocPrint(ar, "{d}", .{params.len}) catch return .fail(internal_error) };
        }
        if (std.mem.eql(u8, method, "test_fail")) return .{ .err = .{ .code = server_error, .detail = "boom \"x\"" } };
        return .fail(method_not_found);
    }
    fn handler(self: *Echo) Handler {
        return .{ .ctx = self, .call = call };
    }
};

fn expectBody(body: []const u8, want: ?[]const u8) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var e: Echo = .{};
    const got = try handle(arena.allocator(), body, e.handler());
    if (want) |w| try testing.expectEqualStrings(w, got orelse return error.TestExpectedResponse) else try testing.expect(got == null);
}

test "jsonrpc: single requests and routing" {
    try expectBody(
        \\{"jsonrpc":"2.0","id":1,"method":"test_count","params":[1,2,3]}
    , "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":3}");
    try expectBody(
        \\{"jsonrpc":"2.0","id":"abc","method":"test_count"}
    , "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":0}");
    try expectBody(
        \\{"jsonrpc":"2.0","id":7,"method":"nope_nope","params":[]}
    , "{\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":-32601,\"message\":\"Method not found\",\"data\":null}}");
    try expectBody(
        \\{"jsonrpc":"2.0","id":null,"method":"test_fail","params":[]}
    , "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Server error\",\"data\":{\"err\":\"boom \\\"x\\\"\"}}}");
    // By-name params are not supported by the Engine API.
    try expectBody(
        \\{"jsonrpc":"2.0","id":2,"method":"test_count","params":{"a":1}}
    , "{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32602,\"message\":\"Invalid params\",\"data\":null}}");
    // Notification: executed, not answered.
    try expectBody(
        \\{"jsonrpc":"2.0","method":"test_count","params":[]}
    , null);
}

test "jsonrpc: malformed → -32700 / -32600" {
    const pe = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Parse error\",\"data\":null}}";
    const ir = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\",\"data\":null}}";
    try expectBody("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\"", pe);
    try expectBody("", pe);
    try expectBody("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\"},", pe);
    try expectBody("not json", pe);
    try expectBody("[]", ir);
    try expectBody("1", ir);
    try expectBody("\"x\"", ir);
    try expectBody("{\"id\":1,\"method\":\"test_count\"}", "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\",\"data\":null}}");
    try expectBody("{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"test_count\"}", "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\",\"data\":null}}");
    try expectBody("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":5}", "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\",\"data\":null}}");
    try expectBody("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\",\"params\":3}", "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\",\"data\":null}}");
    try expectBody("{\"jsonrpc\":\"2.0\",\"id\":[1],\"method\":\"test_count\"}", ir);
}

test "jsonrpc: batches" {
    try expectBody(
        \\[{"jsonrpc":"2.0","id":1,"method":"test_count","params":[1]},
        \\ {"jsonrpc":"2.0","method":"test_count","params":[]},
        \\ 5,
        \\ {"jsonrpc":"2.0","id":2,"method":"missing"},
        \\ {"jsonrpc":"2.0","id":3,"method":"test_count","params":[1,2]}]
    , "[{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1}," ++
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Invalid Request\",\"data\":null}}," ++
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":{\"code\":-32601,\"message\":\"Method not found\",\"data\":null}}," ++
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":2}]");
    // Only notifications: no body.
    try expectBody(
        \\[{"jsonrpc":"2.0","method":"test_count"},{"jsonrpc":"2.0","method":"test_fail"}]
    , null);
    // A batch of one is still an array.
    try expectBody(
        \\[{"jsonrpc":"2.0","id":9,"method":"test_count"}]
    , "[{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":0}]");
}

test "jsonrpc: limits (batch size, nesting depth)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var e: Echo = .{};
    const lim: Limits = .{ .max_batch = 2, .max_depth = 4 };
    const req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\"}";
    try testing.expect(std.mem.indexOf(u8, (try handleLimited(ar, "[" ++ req ++ "," ++ req ++ "]", e.handler(), lim)).?, "\"result\":0") != null);
    e.calls = 0;
    const r3 = (try handleLimited(ar, "[" ++ req ++ "," ++ req ++ "," ++ req ++ "]", e.handler(), lim)).?;
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"batch too large\",\"data\":null}}", r3);
    try testing.expectEqual(@as(usize, 0), e.calls); // nothing ran
    // Depth: params [[[1]]] inside the request object = 4 levels: fine; one more: refused.
    try testing.expect(std.mem.indexOf(u8, (try handleLimited(ar, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\",\"params\":[[[1]]]}", e.handler(), lim)).?, "\"result\":1") != null);
    try testing.expect(std.mem.indexOf(u8, (try handleLimited(ar, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\",\"params\":[[[[1]]]]}", e.handler(), lim)).?, "nesting too deep") != null);
    // Brackets inside strings (and escaped quotes) do not count.
    try testing.expect(std.mem.indexOf(u8, (try handleLimited(ar, "{\"jsonrpc\":\"2.0\",\"id\":\"[[[[[\\\"{{{{\",\"method\":\"test_count\",\"params\":[1]}", e.handler(), lim)).?, "\"result\":1") != null);
    try testing.expect(!depthWithin("[[[[[[[[[[", 9));
    try testing.expect(depthWithin("[[[[[[[[[]]]]]]]]]", 9));
    // Defaults (`handle`): no limit.
    try testing.expect(std.mem.indexOf(u8, (try handle(ar, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"test_count\",\"params\":[[[[[[1]]]]]]}", e.handler())).?, "\"result\":1") != null);
}

test "jsonrpc: value-count limit before parsing (security review S10)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    try std.testing.expect(shapeWithin("[1,2,3]", 8, 4));
    try std.testing.expect(!shapeWithin("[1,2,3,4]", 8, 4));
    try std.testing.expect(shapeWithin("[\",,,,\"]", 8, 2)); // commas inside strings do not count
    try std.testing.expect(shapeWithin("{\"a\":[1]}", 8, 3));
    try std.testing.expect(!shapeWithin("{\"a\":[1,2]}", 8, 3));
    const h: Handler = .{ .ctx = undefined, .call = struct {
        fn f(_: *anyopaque, _: Allocator, _: []const u8, _: []const json.Value) Outcome {
            return .{ .result = "1" };
        }
    }.f };
    const ok = (try handleLimited(ar, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":[1,2]}", h, .{ .max_values = 7 })).?;
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1}", ok);
    const no = (try handleLimited(ar, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\",\"params\":[1,2,3]}", h, .{ .max_values = 7 })).?;
    try std.testing.expect(std.mem.indexOf(u8, no, "too many values") != null);
}
