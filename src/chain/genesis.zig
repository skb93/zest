//! geth-format `genesis.json`: chain config (chain id, fork times, blob
//! schedule) → `spec.ChainSpec`, `alloc` (balance / nonce / code / storage)
//! → state, and the genesis block header.
//!
//! Header rules follow go-ethereum `Genesis.toBlock` for a post-merge
//! genesis: base fee = `baseFeePerGas` or 1 gwei (EIP-1559 initial base fee;
//! London is at genesis), withdrawals root = empty trie (Shanghai at genesis),
//! blob gas used / excess blob gas = the JSON values or 0 and a zero parent
//! beacon root (Cancun at genesis), requests hash = sha256("") (Prague at
//! genesis). zest's header supports the Shanghai (17 fields), Cancun (20) and
//! Prague+ (21) layouts, so Shanghai or later must be active at the genesis
//! timestamp; the blob fields and beacon root exist only from Cancun.
//!
//! Numbers may be JSON numbers, decimal strings or 0x-hex strings (geth's
//! HexOrDecimal). The file is untrusted input: every field is checked, nothing
//! is assumed present except `config` and `alloc`.

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const P = @import("../primitives.zig");
const trie = @import("../trie.zig");
const blk = @import("block.zig");
const spec_mod = @import("spec.zig");
const State = @import("../evm/state.zig").State;
const Hash = P.Hash;
const Address = P.Address;

pub const Error = error{
    InvalidGenesis,
    /// No Shanghai-or-later fork is active at the genesis timestamp (zest has no pre-Shanghai header layout).
    UnsupportedGenesis,
    Overflow,
};

pub const Genesis = struct {
    spec: spec_mod.ChainSpec,
    /// The `alloc` object (accounts keyed by address).
    alloc: json.ObjectMap,
    /// Header with every field but `state_root` and `hash` (see `header`).
    template: blk.Header,
};

/// Parse `src` (genesis.json). JSON values and the result live in `ar`.
pub fn parse(ar: Allocator, src: []const u8) !Genesis {
    const root = try json.parseFromSliceLeaky(json.Value, ar, src, .{ .duplicate_field_behavior = .@"error" });
    const g = try object(root);
    const config = try object(g.get("config") orelse return error.InvalidGenesis);
    const spec = try spec_mod.fromGenesis(ar, config);

    var h: blk.Header = std.mem.zeroes(blk.Header);
    h.parent_hash = try optFixed(32, g.get("parentHash"));
    h.ommers_hash = blk.empty_ommers_hash;
    h.coinbase = try optFixed(20, g.get("coinbase"));
    h.transactions_root = trie.empty_root;
    h.receipts_root = trie.empty_root;
    h.difficulty = try optNum(u256, g.get("difficulty"), 0);
    h.number = try optNum(u64, g.get("number"), 0);
    h.gas_limit = try optNum(u64, g.get("gasLimit"), 0);
    if (h.gas_limit == 0) h.gas_limit = 4_712_388; // geth params.GenesisGasLimit
    h.gas_used = try optNum(u64, g.get("gasUsed"), 0);
    h.timestamp = try optNum(u64, g.get("timestamp"), 0);
    h.extra_data = if (g.get("extraData")) |v| try hexData(ar, try string(v)) else "";
    // No 32-byte limit on the genesis block (geth `ToBlock` has none; clique-era genesis files,
    // e.g. hive's engine simulator, carry 97 bytes): only blocks after it are checked.
    h.prev_randao = try optFixed(32, g.get("mixHash") orelse g.get("mixhash"));
    std.mem.writeInt(u64, &h.nonce, try optNum(u64, g.get("nonce"), 0), .big);
    h.base_fee = try optNum(u256, g.get("baseFeePerGas"), 1_000_000_000);

    const cfg = spec.configAt(h.timestamp) orelse return error.UnsupportedGenesis;
    h.withdrawals_root = trie.empty_root;
    h.blob_gas_used = try optNum(u64, g.get("blobGasUsed"), 0);
    h.excess_blob_gas = try optNum(u64, g.get("excessBlobGas"), 0);
    h.parent_beacon_block_root = @splat(0);
    h.no_requests_hash = !cfg.fork.atLeast(.prague);
    h.no_blob_fields = !cfg.fork.atLeast(.cancun);
    if (h.no_blob_fields) {
        h.blob_gas_used = 0;
        h.excess_blob_gas = 0;
    }
    if (!h.no_requests_hash) std.crypto.hash.sha2.Sha256.hash("", &h.requests_hash, .{});

    return .{ .spec = spec, .alloc = try object(g.get("alloc") orelse return error.InvalidGenesis), .template = h };
}

/// Write every `alloc` account into `st` (an empty State, in memory or
/// attached to a store). Code and storage-slot memory comes from `ar`.
pub fn loadAlloc(gpa: Allocator, ar: Allocator, st: *State, alloc: json.ObjectMap) !void {
    var it = alloc.iterator();
    while (it.next()) |kv| {
        const addr = try fixedHex(20, kv.key_ptr.*);
        const a = try object(kv.value_ptr.*);
        const acct = try st.getOrCreate(addr);
        acct.balance = try optNum(u256, a.get("balance"), 0);
        acct.nonce = try optNum(u64, a.get("nonce"), 0);
        if (a.get("code")) |c| {
            const code = try hexData(ar, try string(c));
            if (code.len > 0) {
                acct.code = code;
                acct.code_hash = P.keccak(code);
            }
        }
        if (a.get("storage")) |sv| {
            var sit = (try object(sv)).iterator();
            while (sit.next()) |s| {
                const key = try hexNum(u256, s.key_ptr.*);
                const val = try hexNum(u256, try string(s.value_ptr.*));
                if (val != 0) try acct.storage.put(gpa, key, val);
            }
        }
    }
    st.endTx();
}

/// The genesis header for a given state root (of the loaded `alloc`), with its hash.
pub fn header(ar: Allocator, g: *const Genesis, state_root: Hash) !blk.Header {
    var h = g.template;
    h.state_root = state_root;
    h.hash = P.keccak(try blk.encodeHeader(ar, &h));
    return h;
}

// --- JSON helpers --------------------------------------------------------------

fn object(v: json.Value) !json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => error.InvalidGenesis,
    };
}

fn string(v: json.Value) ![]const u8 {
    return switch (v) {
        .string => |s| s,
        else => error.InvalidGenesis,
    };
}

fn strip0x(s: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X")) s[2..] else s;
}

fn hexData(ar: Allocator, s: []const u8) ![]u8 {
    const h = strip0x(s);
    if (h.len % 2 != 0) return error.InvalidGenesis;
    const out = try ar.alloc(u8, h.len / 2);
    _ = std.fmt.hexToBytes(out, h) catch return error.InvalidGenesis;
    return out;
}

fn fixedHex(comptime n: usize, s: []const u8) ![n]u8 {
    const h = strip0x(s);
    if (h.len != 2 * n) return error.InvalidGenesis;
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch return error.InvalidGenesis;
    return out;
}

fn optFixed(comptime n: usize, v: ?json.Value) ![n]u8 {
    return if (v) |x| fixedHex(n, try string(x)) else @splat(0);
}

/// 0x-hex (any length up to the type, storage keys/values may be zero-padded).
fn hexNum(comptime T: type, s: []const u8) !T {
    const h = strip0x(s);
    if (h.len == 0) return 0;
    return std.fmt.parseInt(T, h, 16) catch |e| switch (e) {
        error.Overflow => error.Overflow,
        else => error.InvalidGenesis,
    };
}

/// geth HexOrDecimal: a JSON number, a decimal string, or a 0x-hex string.
fn num(comptime T: type, v: json.Value) !T {
    return switch (v) {
        .integer => |i| std.math.cast(T, i) orelse error.Overflow,
        .number_string => |s| std.fmt.parseInt(T, s, 10) catch error.InvalidGenesis,
        .string => |s| if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X"))
            hexNum(T, s)
        else if (s.len == 0) 0 else std.fmt.parseInt(T, s, 10) catch error.InvalidGenesis,
        else => error.InvalidGenesis,
    };
}

fn optNum(comptime T: type, v: ?json.Value, default: T) !T {
    return if (v) |x| switch (x) {
        .null => default,
        else => num(T, x),
    } else default;
}

// --- tests -----------------------------------------------------------------------

const testing = std.testing;

test "genesis: header fields per fork at genesis, numbers in every geth form" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const cancun_src =
        \\{"config":{"chainId":7,"shanghaiTime":0,"cancunTime":0,"pragueTime":100,
        \\  "blobSchedule":{"cancun":{"target":3,"max":6,"baseFeeUpdateFraction":3338477},
        \\                  "prague":{"target":6,"max":9,"baseFeeUpdateFraction":5007716}}},
        \\ "nonce":"0x1234","timestamp":"50","gasLimit":"0x1c9c380","difficulty":"0x01","extraData":"0xab",
        \\ "alloc":{"0x00000000000000000000000000000000000000aa":{"balance":"1000","nonce":2,"code":"0x6000",
        \\   "storage":{"0x01":"0x0000000000000000000000000000000000000000000000000000000000000005","0x02":"0x00"}},
        \\  "00000000000000000000000000000000000000bb":{"balance":"0x10"}}}
    ;
    const g = try parse(ar, cancun_src);
    try testing.expectEqual(@as(u256, 7), g.spec.chain_id);
    const t = g.template;
    try testing.expect(t.no_requests_hash);
    try testing.expectEqual(@as(u64, 50), t.timestamp);
    try testing.expectEqual(@as(u64, 30_000_000), t.gas_limit);
    try testing.expectEqual(@as(u256, 1), t.difficulty);
    try testing.expectEqual(@as(u256, 1_000_000_000), t.base_fee);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0x12, 0x34 }, &t.nonce);
    try testing.expectEqualSlices(u8, &trie.empty_root, &t.withdrawals_root);
    try testing.expectEqualSlices(u8, "\xab", t.extra_data);
    // A long (clique-style, > 32 bytes) genesis extraData is accepted.
    const long_src =
        \\{"config":{"chainId":7,"shanghaiTime":0},"alloc":{},"extraData":"0x0000000000000000000000000000000000000000000000000000000000000000658bdf435d810c91414ec09147daa6db624063790000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"}
    ;
    try testing.expectEqual(@as(usize, 117), (try parse(ar, long_src)).template.extra_data.len);

    var st = State.init(testing.allocator);
    defer st.deinit();
    try loadAlloc(testing.allocator, ar, &st, g.alloc);
    const a: Address = P.hexBytes(20, "00000000000000000000000000000000000000aa");
    try testing.expectEqual(@as(u256, 1000), st.balance(a));
    try testing.expectEqual(@as(u64, 2), st.nonce(a));
    try testing.expectEqual(@as(u256, 5), st.sload(a, 1));
    try testing.expectEqual(@as(u256, 0x10), st.balance(P.hexBytes(20, "00000000000000000000000000000000000000bb")));
    const h = try header(ar, &g, try st.stateRoot(testing.allocator));
    const d = try blk.decodeHeader(try @import("../rlp.zig").validate(try blk.encodeHeader(ar, &h)));
    try testing.expect(d.no_requests_hash);
    try testing.expectEqualSlices(u8, &h.hash, &d.hash);

    // Prague at genesis: requests hash = sha256("").
    const prague = try parse(ar,
        \\{"config":{"chainId":7,"cancunTime":0,"pragueTime":0,"blobSchedule":{"prague":{"target":6,"max":9,"baseFeeUpdateFraction":5007716}}},"alloc":{}}
    );
    try testing.expect(!prague.template.no_requests_hash);
    try testing.expectEqualSlices(u8, &P.hexBytes(32, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), &prague.template.requests_hash);
    // Shanghai at genesis: 17-field header (no blob fields, no beacon root).
    const sh = try parse(ar,
        \\{"config":{"chainId":7,"shanghaiTime":0,"cancunTime":10,"blobSchedule":{"cancun":{"target":3,"max":6,"baseFeeUpdateFraction":3338477}}},"alloc":{}}
    );
    try testing.expect(sh.template.no_blob_fields and sh.template.no_requests_hash);
    const shh = try header(ar, &sh, trie.empty_root);
    try testing.expect((try blk.decodeHeader(try @import("../rlp.zig").validate(try blk.encodeHeader(ar, &shh)))).no_blob_fields);
    try testing.expectEqual(@as(usize, 2), sh.spec.forks.len);
    // Pre-Shanghai genesis: no header layout for it.
    try testing.expectError(error.UnsupportedGenesis, parse(ar,
        \\{"config":{"chainId":7,"cancunTime":10,"blobSchedule":{"cancun":{"target":3,"max":6,"baseFeeUpdateFraction":3338477}}},"alloc":{}}
    ));
    // A short address is refused.
    const bad = try parse(ar,
        \\{"config":{"chainId":7,"cancunTime":0,"blobSchedule":{"cancun":{"target":3,"max":6,"baseFeeUpdateFraction":3338477}}},"alloc":{"0x01":{}}}
    );
    var st2 = State.init(testing.allocator);
    defer st2.deinit();
    try testing.expectError(error.InvalidGenesis, loadAlloc(testing.allocator, ar, &st2, bad.alloc));
}
