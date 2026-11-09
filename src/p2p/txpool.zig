//! Glue between `chain/pool.zig` and the gossip's `txgossip.TxPool` interface: which pool
//! rejections are the sender's fault, the wire form of a pooled tx, the pool's hashes for a
//! new peer, and `Locked` — a pool + head environment behind a mutex (tests and tools; the
//! node has its own adapter over `engine.Node`, `src/node/node.zig`).

const std = @import("std");
const Allocator = std.mem.Allocator;
const pool_mod = @import("../chain/pool.zig");
const blobtx = @import("../chain/blobtx.zig");
const blk = @import("../chain/block.zig");
const State = @import("../evm/state.zig").State;
const txgossip = @import("txgossip.zig");
const Io = std.Io;
const Hash = [32]u8;

/// Is a pool rejection the fault of whoever sent the tx (a well-behaved peer never relays it:
/// bad encoding, signature, chain id, blob sidecar / KZG proofs)? State-dependent rejections
/// (nonce, fees, balance, pool limits, already known) are not.
pub fn isFault(e: pool_mod.AddError) bool {
    return switch (e) {
        error.Truncated, error.NonCanonical, error.LeadingZeroLength, error.LengthOverflow, error.TrailingBytes, error.ExpectedBytes, error.ExpectedList, error.InvalidInteger => true,
        error.InvalidTxType, error.InvalidFieldCount, error.InvalidAddress, error.InvalidHashLength, error.InvalidSignature, error.WrongChainId => true,
        error.NotNetworkForm, error.InvalidSidecarItem, error.MalformedBlob, error.UnsupportedWrapperVersion, error.BlobSidecarMissing => true,
        error.SidecarCountMismatch, error.VersionedHashMismatch, error.InvalidBlobProof, error.BlobTxNoBlobs, error.InvalidVersionedHash => true,
        else => false,
    };
}

/// A blob tx whose sidecar is missing, malformed or does not verify (geth disconnects the
/// peer that delivered it and fetches the tx elsewhere). A sidecar of the other version for the
/// fork (`SidecarVersionNotActive`) is not counted: around Osaka an honest peer may still send
/// the old one (geth calls it a format error; on its post-Osaka-only pool that never differs).
pub fn isSidecarFault(e: pool_mod.AddError) bool {
    return switch (e) {
        error.BlobSidecarMissing, error.NotNetworkForm, error.InvalidSidecarItem, error.MalformedBlob, error.UnsupportedWrapperVersion => true,
        error.SidecarCountMismatch, error.VersionedHashMismatch, error.InvalidBlobProof, error.BlobTxNoBlobs, error.InvalidVersionedHash => true,
        else => false,
    };
}

pub fn outcome(r: pool_mod.AddError!Hash) txgossip.AddOutcome {
    const h = r catch |e| return switch (e) {
        error.AlreadyKnown => .{ .result = .known, .reason = pool_mod.reason(e) },
        else => .{ .result = .rejected, .fault = isFault(e), .breach = isSidecarFault(e), .reason = @errorName(e) },
    };
    return .{ .result = .added, .hash = h };
}

/// The pooled tx in wire form: the canonical encoding, or the network form for a blob tx.
pub fn wireForm(ar: Allocator, e: *const pool_mod.Entry) ?[]const u8 {
    if (e.sidecar) |*sc| return blobtx.encode(ar, e.d.encoding, sc) catch null;
    return ar.dupe(u8, e.d.encoding) catch null;
}

/// What an announcement says about a pooled tx: hash, type, wire-form size.
pub fn infoOf(hash: Hash, e: *const pool_mod.Entry) txgossip.TxInfo {
    return .{ .hash = hash, .ty = e.d.tx_type, .size = wireSize(e) };
}

fn wireSize(e: *const pool_mod.Entry) u32 {
    const n = if (e.sidecar) |*sc| networkLen(e.d.encoding.len, sc) else e.d.encoding.len;
    return @intCast(@min(n, std.math.maxInt(u32)));
}

/// Length of `blobtx.encode(envelope, sc)` without encoding it.
fn networkLen(envelope_len: usize, sc: *const blobtx.Sidecar) usize {
    var payload: usize = envelope_len - 1; // the body list, as is
    if (sc.version != 0) payload += 1; // version 1 (a single byte < 0x80)
    inline for (.{ "blobs", "commitments", "proofs" }) |field| {
        var inner: usize = 0;
        for (@field(sc, field)) |*x| inner += strLen(x.len);
        payload += listLen(inner);
    }
    return 1 + listLen(payload);
}

fn hdrLen(n: usize) usize {
    if (n < 56) return 1;
    var k: usize = 0;
    var x = n;
    while (x > 0) : (x >>= 8) k += 1;
    return 1 + k;
}
fn strLen(n: usize) usize {
    return hdrLen(n) + n; // items here are ≥ 48 bytes: never the 1-byte form
}
fn listLen(n: usize) usize {
    return hdrLen(n) + n;
}

/// Up to `out.len` pooled txs (plain first, then blob txs).
pub fn pendingInfos(p: *const pool_mod.Pool, out: []txgossip.TxInfo) usize {
    var n: usize = 0;
    var it = p.by_hash.iterator();
    while (it.next()) |kv| {
        if (n == out.len) return n;
        const e = kv.value_ptr.*;
        out[n] = .{ .hash = kv.key_ptr.*, .ty = e.d.tx_type, .size = wireSize(e) };
        n += 1;
    }
    var bit = p.blobs.by_hash.iterator();
    while (bit.next()) |kv| {
        if (n == out.len) return n;
        const e = kv.value_ptr.*;
        out[n] = .{ .hash = kv.key_ptr.*, .ty = e.d.tx_type, .size = wireSize(e) };
        n += 1;
    }
    return n;
}

/// A pool validated against a fixed head (tests, tools): `pool.add(&st, &cfg, &head, raw)`
/// under one mutex.
pub const Locked = struct {
    io: Io,
    mu: Io.Mutex = .init,
    pool: pool_mod.Pool,
    st: *State,
    cfg: blk.Config,
    head: blk.Header,
    adds: u32 = 0,

    pub fn iface(self: *Locked) txgossip.TxPool {
        return .{ .ptr = self, .vt = &.{ .has = has, .add = add, .get = get, .pending = pending } };
    }

    fn lock(self: *Locked) void {
        self.mu.lockUncancelable(self.io);
    }

    fn has(ptr: *anyopaque, h: *const Hash) bool {
        const self: *Locked = @ptrCast(@alignCast(ptr));
        self.lock();
        defer self.mu.unlock(self.io);
        return self.pool.get(h.*) != null;
    }

    fn add(ptr: *anyopaque, raw: []const u8) txgossip.AddOutcome {
        const self: *Locked = @ptrCast(@alignCast(ptr));
        self.lock();
        defer self.mu.unlock(self.io);
        self.adds += 1;
        return outcome(self.pool.add(self.st, &self.cfg, &self.head, raw));
    }

    fn get(ptr: *anyopaque, ar: Allocator, h: *const Hash) ?[]const u8 {
        const self: *Locked = @ptrCast(@alignCast(ptr));
        self.lock();
        defer self.mu.unlock(self.io);
        const e = self.pool.get(h.*) orelse return null;
        return wireForm(ar, e);
    }

    fn pending(ptr: *anyopaque, out: []txgossip.TxInfo) usize {
        const self: *Locked = @ptrCast(@alignCast(ptr));
        self.lock();
        defer self.mu.unlock(self.io);
        return pendingInfos(&self.pool, out);
    }

    /// Pool a tx directly (as if from the local RPC); returns its hash.
    pub fn addLocal(self: *Locked, raw: []const u8) !Hash {
        self.lock();
        defer self.mu.unlock(self.io);
        return self.pool.add(self.st, &self.cfg, &self.head, raw);
    }

    pub fn contains(self: *Locked, h: *const Hash) bool {
        return has(self, h);
    }

    pub fn count(self: *Locked) usize {
        self.lock();
        defer self.mu.unlock(self.io);
        return self.pool.count + self.pool.blobs.by_hash.count();
    }
};

test "txpool: network-form length matches the encoder" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const ar = arena.allocator();
    const sk: [32]u8 = @splat(0x41);
    for ([_]u8{ 0, 1 }) |ver| {
        const t = try blobtx.makeNetworkTx(ar, &sk, 1, 0, 1, 1000, 1000, 2, 7, ver);
        try std.testing.expectEqual(t.raw.len, networkLen(t.envelope.len, &t.sidecar));
    }
}
