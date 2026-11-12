//! Chain events for the user RPC: `eth_subscribe` / `eth_unsubscribe` (WebSocket
//! only) and the polling filters (`eth_newFilter`, `eth_newBlockFilter`,
//! `eth_newPendingTransactionFilter`, `eth_getFilterChanges`,
//! `eth_getFilterLogs`, `eth_uninstallFilter`; any transport).
//!
//! Where events come from: `Hub.onLeave`, run by `engine.Node.leave` (every
//! Engine API call, user RPC call, sync-driver step: the node lock is held and
//! the tree is consistent). It compares the canonical head with the last one
//! it saw; if it moved, it finds the fork point (walking both heads back by
//! number, ≤ `max_walk` steps) and emits, oldest block first:
//!   1. for every block that left the canonical chain: its logs with
//!      `removed: true` (geth's RemovedLogsEvent, oldest block first, logs in
//!      block order) to `logs` subscriptions and log filters;
//!   2. for every block that became canonical: its header to `newHeads`
//!      subscriptions, its hash to block filters, and its logs (`removed:
//!      false`) to `logs` subscriptions and log filters.
//! At most `max_event_blocks` new blocks (the newest) and as many removed ones
//! are emitted per head change: a sync batch that jumps thousands of blocks
//! notifies only its last ones; a fork point not found within `max_walk`
//! steps (or a previous head no longer known) emits no removals. Pending txs:
//! `eth_sendRawTransaction` (`engine.Node.sendRawTransaction`) records the
//! hash; the next `onLeave` notifies `newPendingTransactions` subscriptions
//! (hash, or the full tx object with `[…, true]`) and pending filters.
//! `syncing`: `{"syncing":true,"status":{startingBlock, currentBlock,
//! highestBlock}}` when the node starts being behind its sync target, `false`
//! when it caught up (on change only). Without any subscription or filter,
//! `onLeave` only records the head (no block is read).
//!
//! Subscriptions: `eth_subscribe(kind, arg?)` with kind `newHeads`, `logs`
//! (arg: `{address?, topics?}` as eth_getLogs; `fromBlock` / `toBlock` /
//! `blockHash` → -32602), `newPendingTransactions` (arg: `true` = full txs),
//! `syncing` → the id (geth's: "0x" + 16 random bytes in hex, leading zeros
//! trimmed); unknown kind → -32602; over HTTP → -32601 "notifications not
//! supported". ≤ `max_subs_per_conn` per connection (-32005). Notifications:
//! `{"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":
//! id,"result":…}}`, queued on the connection's `ws.Sink` without waiting:
//! a full queue drops the connection with close 1008 (see `ws.Sink`).
//! `eth_unsubscribe(id)` → true; unknown or another connection's → -32000
//! "subscription not found". A closed connection's subscriptions are removed
//! (`Session.close`, under the node lock).
//!
//! Filters (geth semantics): `eth_newFilter({fromBlock?, toBlock?, address?,
//! topics?})` (criteria as eth_getLogs; `blockHash` → -32602), `eth_newBlockFilter()`,
//! `eth_newPendingTransactionFilter()` → id. `eth_getFilterChanges(id)`: what
//! arrived since the last poll (block hashes / tx hashes / log objects incl.
//! removed ones; a log filter applies numeric `fromBlock` / `toBlock` bounds
//! to the logs' block numbers), then the buffer is cleared.
//! `eth_getFilterLogs(id)`: eth_getLogs with the filter's criteria (log
//! filters only, else -32000 "filter not found"). `eth_uninstallFilter(id)` →
//! true / false. A filter not polled for `filter_timeout_ms` (5 min, geth's
//! deadline) is removed; at most `max_filters` (else -32005); a filter's
//! buffer holds ≤ `max_filter_items` entries and ≤ `max_filter_bytes`: past
//! that it is removed and its next poll answers -32005 "filter overflowed"
//! once (then "filter not found"). Unknown id → -32000 "filter not found".

const std = @import("std");
const json = std.json;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const P = @import("../primitives.zig");
const blk = @import("../chain/block.zig");
const engine = @import("engine.zig");
const eth = @import("eth.zig");
const rpc = @import("jsonrpc.zig");
const ws = @import("ws.zig");
const Node = engine.Node;
const Hash = P.Hash;
const Outcome = rpc.Outcome;

const zero_hash: Hash = @splat(0);

pub const Options = struct {
    max_subs_per_conn: usize = 128,
    max_filters: usize = 1024,
    /// geth: 5 minutes without a poll.
    filter_timeout_ms: u64 = 5 * 60 * 1000,
    max_filter_items: usize = 10_000,
    max_filter_bytes: usize = 16 << 20,
    /// New (and removed) blocks notified per head change: the newest ones.
    max_event_blocks: usize = 256,
    /// Steps looking for the fork point of a head change.
    max_walk: usize = 4096,
    /// Pending tx hashes kept between two `onLeave` calls.
    max_pending: usize = 4096,
};

pub const Kind = enum { new_heads, logs, pending, syncing };

pub const Id = struct {
    buf: [34]u8 = undefined,
    len: u8 = 0,

    pub fn slice(id: *const Id) []const u8 {
        return id.buf[0..id.len];
    }
};

/// Log criteria of a `logs` subscription / log filter (own arena).
const LogSpec = struct {
    arena: std.heap.ArenaAllocator,
    filter: eth.Filter,
    from: ?u64 = null,
    to: ?u64 = null,
    /// The criteria object as given (eth_getFilterLogs re-runs eth_getLogs on it).
    criteria: []const u8 = "{}",

    fn inRange(s: *const LogSpec, number: u64) bool {
        if (s.from) |f| if (number < f) return false;
        if (s.to) |t| if (number > t) return false;
        return true;
    }
};

const Sub = struct {
    id: Id,
    kind: Kind,
    session: *Session,
    spec: ?*LogSpec = null,
    full_tx: bool = false,
};

const Filter = struct {
    id: Id,
    kind: Kind,
    spec: ?*LogSpec = null,
    /// JSON values (hash strings / log objects), owned by the hub's gpa.
    items: std.ArrayList([]u8) = .empty,
    bytes: usize = 0,
    last_poll: i96,
    /// Buffer overflowed: removed at the next `expire`.
    dead: bool = false,
};

/// One WebSocket connection's view (its handler's ctx).
pub const Session = struct {
    hub: *Hub,
    node: *Node,
    sink: *ws.Sink,
    apis: eth.Apis,
    subs: usize = 0,

    pub fn handler(s: *Session) rpc.Handler {
        return .{ .ctx = s, .call = sessionCall };
    }
};

pub const Stats = struct {
    heads: usize = 0,
    logs: usize = 0,
    removed_logs: usize = 0,
    pending: usize = 0,
    dropped: usize = 0,
    reorgs: usize = 0,
    expired: usize = 0,
};

pub const Hub = struct {
    gpa: Allocator,
    opts: Options = .{},
    subs: std.ArrayList(*Sub) = .empty,
    filters: std.ArrayList(*Filter) = .empty,
    /// Ids of filters removed by an overflow (answered -32005 once).
    overflowed: std.ArrayList(Id) = .empty,
    last_head: Hash = zero_hash,
    started: bool = false,
    pending_txs: std.ArrayList(Hash) = .empty,
    was_syncing: bool = false,
    stats: Stats = .{},
    /// Test hook: the clock (ns, monotonic); null = the real one.
    now_fn: ?*const fn () i96 = null,

    pub fn init(gpa: Allocator) Hub {
        return .{ .gpa = gpa };
    }

    pub fn deinit(h: *Hub) void {
        for (h.subs.items) |s| h.freeSub(s);
        h.subs.deinit(h.gpa);
        for (h.filters.items) |f| h.freeFilter(f);
        h.filters.deinit(h.gpa);
        h.overflowed.deinit(h.gpa);
        h.pending_txs.deinit(h.gpa);
    }

    fn freeSpec(h: *Hub, spec: ?*LogSpec) void {
        const s = spec orelse return;
        s.arena.deinit();
        h.gpa.destroy(s);
    }

    fn freeSub(h: *Hub, s: *Sub) void {
        h.freeSpec(s.spec);
        h.gpa.destroy(s);
    }

    fn freeFilter(h: *Hub, f: *Filter) void {
        h.freeSpec(f.spec);
        for (f.items.items) |x| h.gpa.free(x);
        f.items.deinit(h.gpa);
        h.gpa.destroy(f);
    }

    fn now(h: *const Hub, n: *Node) i96 {
        if (h.now_fn) |f| return f();
        return std.Io.Clock.awake.now(n.io).nanoseconds;
    }

    pub fn active(h: *const Hub) bool {
        return h.subs.items.len > 0 or h.filters.items.len > 0;
    }

    pub fn subscriptionCount(h: *const Hub) usize {
        return h.subs.items.len;
    }

    pub fn filterCount(h: *const Hub) usize {
        return h.filters.items.len;
    }

    fn newId(n: *Node) Id {
        var raw: [16]u8 = undefined;
        n.io.random(&raw);
        var hex: [32]u8 = undefined;
        _ = std.fmt.bufPrint(&hex, "{x}", .{&raw}) catch unreachable;
        var start: usize = 0;
        while (start < 31 and hex[start] == '0') start += 1;
        var id: Id = .{};
        id.buf[0] = '0';
        id.buf[1] = 'x';
        @memcpy(id.buf[2..][0 .. 32 - start], hex[start..]);
        id.len = @intCast(2 + 32 - start);
        return id;
    }

    // --- events -----------------------------------------------------------------------

    /// `engine.Node.leave` (lock held).
    pub fn onLeave(h: *Hub, n: *Node) void {
        const head = n.tree.head;
        if (!h.started) {
            h.started = true;
            h.last_head = head;
            h.was_syncing = isSyncing(n);
        }
        if (!h.active()) {
            h.last_head = head;
            h.pending_txs.clearRetainingCapacity();
            h.was_syncing = isSyncing(n);
            return;
        }
        h.expire(n);
        var arena = std.heap.ArenaAllocator.init(h.gpa);
        defer arena.deinit();
        if (!eth.eql(head, h.last_head)) {
            h.headChanged(n, arena.allocator(), h.last_head, head) catch |e| std.log.warn("subscriptions: head change: {t}", .{e});
            h.last_head = head;
        }
        if (h.pending_txs.items.len > 0) {
            h.flushPending(n, arena.allocator()) catch |e| std.log.warn("subscriptions: pending txs: {t}", .{e});
            h.pending_txs.clearRetainingCapacity();
        }
        const sy = isSyncing(n);
        if (sy != h.was_syncing) {
            h.was_syncing = sy;
            h.syncChanged(n, arena.allocator(), sy) catch {};
        }
    }

    /// `eth_sendRawTransaction` accepted `hash` (lock held).
    pub fn pendingTx(h: *Hub, hash: Hash) void {
        if (!h.active()) return;
        if (h.pending_txs.items.len >= h.opts.max_pending) return;
        h.pending_txs.append(h.gpa, hash) catch {};
    }

    fn isSyncing(n: *Node) bool {
        const head = n.headerOf(n.tree.head) orelse return false;
        return n.sync_highest.load(.monotonic) > head.number;
    }

    fn headChanged(h: *Hub, n: *Node, ar: Allocator, old: Hash, new: Hash) !void {
        var added: std.ArrayList(Hash) = .empty; // newest first
        var removed: std.ArrayList(Hash) = .empty; // newest first
        const max = h.opts.max_event_blocks;
        var a = new;
        var ha = n.headerOf(a) orelse return;
        const hb0 = n.headerOf(old);
        var found = false;
        if (hb0) |hb_init| {
            var b = old;
            var hb = hb_init;
            var steps: usize = 0;
            while (steps < h.opts.max_walk) : (steps += 1) {
                if (ha.number == hb.number and eth.eql(a, b)) {
                    found = true;
                    break;
                }
                if (ha.number >= hb.number) {
                    if (added.items.len < max) try added.append(ar, a);
                    a = ha.parent_hash;
                    ha = n.headerOf(a) orelse break;
                } else {
                    if (removed.items.len < max) try removed.append(ar, b);
                    b = hb.parent_hash;
                    hb = n.headerOf(b) orelse break;
                }
            }
        }
        if (!found) {
            // Previous head unknown / too far: the newest blocks of the new chain only.
            added.clearRetainingCapacity();
            removed.clearRetainingCapacity();
            var c = new;
            while (added.items.len < max) {
                const hc = n.headerOf(c) orelse break;
                try added.append(ar, c);
                if (hc.number == 0) break;
                c = hc.parent_hash;
            }
        }
        if (removed.items.len > 0) h.stats.reorgs += 1;
        // 1. Removed logs, oldest block first.
        var i = removed.items.len;
        while (i > 0) {
            i -= 1;
            try h.blockLogs(n, ar, removed.items[i], true);
        }
        // 2. New canonical blocks, oldest first: header, then logs.
        i = added.items.len;
        while (i > 0) {
            i -= 1;
            const hash = added.items[i];
            const hdr = n.headerOf(hash) orelse continue;
            try h.blockHead(n, ar, hdr);
            try h.blockLogs(n, ar, hash, false);
        }
    }

    fn blockHead(h: *Hub, n: *Node, ar: Allocator, hdr: *const blk.Header) !void {
        _ = n;
        var obj: ?[]const u8 = null;
        for (h.subs.items) |s| {
            if (s.kind != .new_heads) continue;
            if (obj == null) obj = try renderAlloc(ar, eth.writeHeaderObject, .{hdr});
            h.notify(ar, s, obj.?);
            h.stats.heads += 1;
        }
        var hash_json: ?[]const u8 = null;
        for (h.filters.items) |f| {
            if (f.kind != .new_heads) continue;
            if (hash_json == null) hash_json = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{&hdr.hash});
            h.addItem(f, hash_json.?);
        }
    }

    fn wantsLogs(h: *const Hub) bool {
        for (h.subs.items) |s| if (s.kind == .logs) return true;
        for (h.filters.items) |f| if (f.kind == .logs) return true;
        return false;
    }

    fn blockLogs(h: *Hub, n: *Node, ar: Allocator, hash: Hash, removed: bool) !void {
        if (!h.wantsLogs()) return;
        const node = n.blockNode(hash) orelse return;
        const b = node.block orelse return;
        const hdr = &node.header;
        // Any criteria that may match the block's bloom?
        var any = false;
        for (h.subs.items) |s| if (s.kind == .logs and s.spec.?.inRange(hdr.number) and s.spec.?.filter.mayMatch(&hdr.logs_bloom)) {
            any = true;
        };
        for (h.filters.items) |f| if (f.kind == .logs and f.spec.?.inRange(hdr.number) and f.spec.?.filter.mayMatch(&hdr.logs_bloom)) {
            any = true;
        };
        if (!any) return;
        const rs = (eth.blockReceipts(n, ar, node) catch return) orelse return;
        var log_i: usize = 0;
        for (rs, 0..) |r, ti| {
            for (r.logs) |*l| {
                defer log_i += 1;
                var obj: ?[]const u8 = null;
                for (h.subs.items) |s| {
                    if (s.kind != .logs or !s.spec.?.inRange(hdr.number) or !s.spec.?.filter.matches(l)) continue;
                    if (obj == null) obj = try renderAlloc(ar, eth.writeLogR, .{ l, hdr, &b.txs[ti].hash, ti, log_i, removed });
                    h.notify(ar, s, obj.?);
                    if (removed) h.stats.removed_logs += 1 else h.stats.logs += 1;
                }
                for (h.filters.items) |f| {
                    if (f.kind != .logs or !f.spec.?.inRange(hdr.number) or !f.spec.?.filter.matches(l)) continue;
                    if (obj == null) obj = try renderAlloc(ar, eth.writeLogR, .{ l, hdr, &b.txs[ti].hash, ti, log_i, removed });
                    h.addItem(f, obj.?);
                }
            }
        }
    }

    fn flushPending(h: *Hub, n: *Node, ar: Allocator) !void {
        for (h.pending_txs.items) |hash| {
            const hash_json = try std.fmt.allocPrint(ar, "\"0x{x}\"", .{&hash});
            var full: ?[]const u8 = null;
            for (h.subs.items) |s| {
                if (s.kind != .pending) continue;
                if (s.full_tx) {
                    if (full == null) {
                        const e = n.pool.get(hash) orelse continue;
                        full = try renderAlloc(ar, eth.writeTx, .{ n, &e.d, @as(?eth.TxPos, null) });
                    }
                    h.notify(ar, s, full.?);
                } else h.notify(ar, s, hash_json);
                h.stats.pending += 1;
            }
            for (h.filters.items) |f| if (f.kind == .pending) h.addItem(f, hash_json);
        }
    }

    fn syncChanged(h: *Hub, n: *Node, ar: Allocator, syncing: bool) !void {
        var obj: []const u8 = "false";
        if (syncing) {
            const head = n.headerOf(n.tree.head).?.number;
            obj = try std.fmt.allocPrint(ar, "{{\"syncing\":true,\"status\":{{\"startingBlock\":\"0x{x}\",\"currentBlock\":\"0x{x}\",\"highestBlock\":\"0x{x}\"}}}}", .{ @min(n.sync_start.load(.monotonic), head), head, n.sync_highest.load(.monotonic) });
        }
        for (h.subs.items) |s| if (s.kind == .syncing) h.notify(ar, s, obj);
    }

    fn notify(h: *Hub, ar: Allocator, s: *Sub, result: []const u8) void {
        if (s.session.sink.closing) return;
        const msg = std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"method\":\"eth_subscription\",\"params\":{{\"subscription\":\"{s}\",\"result\":{s}}}}}", .{ s.id.slice(), result }) catch return;
        if (!s.session.sink.pushNotify(msg)) {
            if (s.session.sink.overflowed) h.stats.dropped += 1;
        }
    }

    fn addItem(h: *Hub, f: *Filter, item: []const u8) void {
        if (f.dead) return;
        if (f.items.items.len + 1 > h.opts.max_filter_items or f.bytes + item.len > h.opts.max_filter_bytes) {
            // Removed at the next `expire` (indices stay valid while iterating).
            f.dead = true;
            return;
        }
        const copy = h.gpa.dupe(u8, item) catch return;
        f.items.append(h.gpa, copy) catch {
            h.gpa.free(copy);
            return;
        };
        f.bytes += item.len;
    }

    /// Remove idle and overflowed filters.
    fn expire(h: *Hub, n: *Node) void {
        const t = h.now(n);
        const limit: i96 = @as(i96, h.opts.filter_timeout_ms) * std.time.ns_per_ms;
        var i: usize = 0;
        while (i < h.filters.items.len) {
            const f = h.filters.items[i];
            if (f.dead) {
                h.overflowed.append(h.gpa, f.id) catch {};
                if (h.overflowed.items.len > 64) _ = h.overflowed.orderedRemove(0);
                h.freeFilter(f);
                _ = h.filters.swapRemove(i);
            } else if (t - f.last_poll > limit) {
                h.stats.expired += 1;
                h.freeFilter(f);
                _ = h.filters.swapRemove(i);
            } else i += 1;
        }
    }

    // --- methods ----------------------------------------------------------------------

    fn parseSpec(h: *Hub, n: *Node, v: ?json.Value, allow_range: bool, err: *?Outcome) !?*LogSpec {
        const s = try h.gpa.create(LogSpec);
        s.* = .{ .arena = .init(h.gpa), .filter = .{ .addresses = &.{}, .topics = &.{} } };
        errdefer {
            s.arena.deinit();
            h.gpa.destroy(s);
        }
        const x = v orelse return s;
        if (x == .null) return s;
        if (x != .object) {
            err.* = eth.bad();
            s.arena.deinit();
            h.gpa.destroy(s);
            return null;
        }
        const o = x.object;
        const fail = struct {
            fn f(hh: *Hub, ss: *LogSpec, e: *?Outcome, out: Outcome) ?*LogSpec {
                e.* = out;
                ss.arena.deinit();
                hh.gpa.destroy(ss);
                return null;
            }
        }.f;
        if (o.get("blockHash") != null) return fail(h, s, err, eth.badMsg("blockHash is not supported here"));
        if (!allow_range and (o.get("fromBlock") != null or o.get("toBlock") != null)) return fail(h, s, err, eth.badMsg("fromBlock / toBlock are not supported for subscriptions"));
        const ar = s.arena.allocator();
        s.filter = try eth.parseFilter(ar, o) orelse return fail(h, s, err, eth.bad());
        if (allow_range) {
            inline for (.{ "fromBlock", "toBlock" }, 0..) |key, k| if (o.get(key)) |bv| if (bv == .string and !isTag(bv.string)) {
                const num = eth.qty(u64, bv) orelse return fail(h, s, err, eth.bad());
                if (k == 0) s.from = num else s.to = num;
            } else if (bv != .null and bv != .string) return fail(h, s, err, eth.bad());
            if (s.from != null and s.to != null and s.from.? > s.to.?) return fail(h, s, err, eth.badMsg("invalid block range params"));
            var cw: Writer.Allocating = .init(ar);
            json.Stringify.value(x, .{}, &cw.writer) catch return error.OutOfMemory;
            s.criteria = cw.written();
        }
        _ = n;
        return s;
    }

    fn isTag(s: []const u8) bool {
        inline for (.{ "latest", "pending", "safe", "finalized", "earliest" }) |t| if (std.mem.eql(u8, s, t)) return true;
        return false;
    }

    pub fn subscribe(h: *Hub, sess: *Session, ar: Allocator, params: []const json.Value) !Outcome {
        const n = sess.node;
        if (params.len < 1 or params.len > 2 or params[0] != .string) return eth.bad();
        const kinds = .{ .{ "newHeads", Kind.new_heads }, .{ "logs", Kind.logs }, .{ "newPendingTransactions", Kind.pending }, .{ "syncing", Kind.syncing } };
        const kind: Kind = inline for (kinds) |k| {
            if (std.mem.eql(u8, params[0].string, k[0])) break k[1];
        } else return eth.badMsg(try std.fmt.allocPrint(ar, "no \"{s}\" subscription in eth namespace", .{params[0].string}));
        if (sess.subs >= h.opts.max_subs_per_conn) return .{ .err = .{ .code = rpc.limit_exceeded, .message = "too many subscriptions on this connection" } };
        const arg: ?json.Value = if (params.len == 2) params[1] else null;
        var spec: ?*LogSpec = null;
        var full = false;
        switch (kind) {
            .logs => {
                var err: ?Outcome = null;
                spec = try h.parseSpec(n, arg, false, &err) orelse return err.?;
            },
            .pending => if (arg) |a| switch (a) {
                .bool => |b| full = b,
                .null => {},
                else => return eth.bad(),
            },
            .new_heads, .syncing => if (arg != null and arg.? != .null) return eth.bad(),
        }
        errdefer h.freeSpec(spec);
        const s = try h.gpa.create(Sub);
        errdefer h.gpa.destroy(s);
        s.* = .{ .id = newId(n), .kind = kind, .session = sess, .spec = spec, .full_tx = full };
        try h.subs.append(h.gpa, s);
        sess.subs += 1;
        if (!h.started) {
            h.started = true;
            h.last_head = n.tree.head;
        }
        return .{ .result = try std.fmt.allocPrint(ar, "\"{s}\"", .{s.id.slice()}) };
    }

    pub fn unsubscribe(h: *Hub, sess: *Session, params: []const json.Value) Outcome {
        if (params.len != 1 or params[0] != .string) return eth.bad();
        for (h.subs.items, 0..) |s, i| {
            if (s.session != sess or !std.mem.eql(u8, s.id.slice(), params[0].string)) continue;
            h.freeSub(s);
            _ = h.subs.orderedRemove(i);
            sess.subs -= 1;
            return .{ .result = "true" };
        }
        return eth.serverError("subscription not found");
    }

    /// A connection closed: drop its subscriptions (lock held).
    pub fn dropSession(h: *Hub, sess: *Session) void {
        var i: usize = 0;
        while (i < h.subs.items.len) {
            const s = h.subs.items[i];
            if (s.session == sess) {
                h.freeSub(s);
                _ = h.subs.orderedRemove(i);
            } else i += 1;
        }
        sess.subs = 0;
    }

    fn findFilter(h: *Hub, id: json.Value) ?usize {
        if (id != .string) return null;
        for (h.filters.items, 0..) |f, i| if (std.mem.eql(u8, f.id.slice(), id.string)) return i;
        return null;
    }

    fn notFound(h: *Hub, id: json.Value) Outcome {
        if (id == .string) for (h.overflowed.items, 0..) |o, i| if (std.mem.eql(u8, o.slice(), id.string)) {
            _ = h.overflowed.orderedRemove(i);
            return .{ .err = .{ .code = rpc.limit_exceeded, .message = "filter overflowed (too many changes since the last poll); install a new one" } };
        };
        return eth.serverError("filter not found");
    }

    /// The filter methods (eth.dispatch; lock held). Null: not one of them.
    pub fn filterMethod(h: *Hub, n: *Node, ar: Allocator, method: []const u8, params: []const json.Value) !?Outcome {
        const M = enum { eth_newFilter, eth_newBlockFilter, eth_newPendingTransactionFilter, eth_getFilterChanges, eth_getFilterLogs, eth_uninstallFilter };
        const m = std.meta.stringToEnum(M, method) orelse return null;
        if (!h.started) {
            h.started = true;
            h.last_head = n.tree.head;
        }
        h.expire(n);
        switch (m) {
            .eth_newFilter, .eth_newBlockFilter, .eth_newPendingTransactionFilter => {
                const kind: Kind = switch (m) {
                    .eth_newFilter => .logs,
                    .eth_newBlockFilter => .new_heads,
                    else => .pending,
                };
                if (kind == .logs) {
                    if (params.len != 1) return eth.bad();
                } else if (params.len != 0) return eth.bad();
                if (h.filters.items.len >= h.opts.max_filters) return .{ .err = .{ .code = rpc.limit_exceeded, .message = "too many filters" } };
                var spec: ?*LogSpec = null;
                if (kind == .logs) {
                    var err: ?Outcome = null;
                    if (params[0] != .object) return eth.bad();
                    spec = try h.parseSpec(n, params[0], true, &err) orelse return err.?;
                }
                errdefer h.freeSpec(spec);
                const f = try h.gpa.create(Filter);
                errdefer h.gpa.destroy(f);
                f.* = .{ .id = newId(n), .kind = kind, .spec = spec, .last_poll = h.now(n) };
                try h.filters.append(h.gpa, f);
                return .{ .result = try std.fmt.allocPrint(ar, "\"{s}\"", .{f.id.slice()}) };
            },
            .eth_getFilterChanges => {
                if (params.len != 1) return eth.bad();
                const i = h.findFilter(params[0]) orelse return h.notFound(params[0]);
                const f = h.filters.items[i];
                f.last_poll = h.now(n);
                var out: Writer.Allocating = .init(ar);
                const w = &out.writer;
                // Free the items exactly once, whatever the writer does (an early OutOfMemory used
                // to leave already-freed slices in `f.items`: a double free later; review #6).
                defer {
                    for (f.items.items) |x| h.gpa.free(x);
                    f.items.clearRetainingCapacity();
                    f.bytes = 0;
                }
                w.writeByte('[') catch return error.OutOfMemory;
                for (f.items.items, 0..) |x, k| {
                    if (k > 0) w.writeByte(',') catch return error.OutOfMemory;
                    w.writeAll(x) catch return error.OutOfMemory;
                }
                w.writeByte(']') catch return error.OutOfMemory;
                return .{ .result = out.written() };
            },
            .eth_getFilterLogs => {
                if (params.len != 1) return eth.bad();
                const i = h.findFilter(params[0]) orelse return h.notFound(params[0]);
                const f = h.filters.items[i];
                if (f.kind != .logs) return eth.serverError("filter not found");
                f.last_poll = h.now(n);
                const crit = try json.parseFromSliceLeaky(json.Value, ar, f.spec.?.criteria, .{});
                return try eth.getLogs(n, ar, &.{crit});
            },
            .eth_uninstallFilter => {
                if (params.len != 1) return eth.bad();
                const i = h.findFilter(params[0]) orelse return .{ .result = "false" };
                h.freeFilter(h.filters.items[i]);
                _ = h.filters.swapRemove(i);
                return .{ .result = "true" };
            },
        }
    }
};

fn renderAlloc(ar: Allocator, comptime f: anytype, args: anytype) ![]const u8 {
    var out: Writer.Allocating = .init(ar);
    @call(.auto, f, .{&out.writer} ++ args) catch return error.OutOfMemory;
    return out.written();
}

fn sessionCall(ctx: *anyopaque, ar: Allocator, method: []const u8, params: []const json.Value) Outcome {
    const s: *Session = @ptrCast(@alignCast(ctx));
    const n = s.node;
    const is_sub = std.mem.eql(u8, method, "eth_subscribe");
    if (is_sub or std.mem.eql(u8, method, "eth_unsubscribe")) {
        if (!s.apis.eth) return .fail(rpc.method_not_found);
        const t0 = eth.nowNs(n.io);
        n.enter();
        defer n.leave();
        const o = if (is_sub) s.hub.subscribe(s, ar, params) catch |e| eth.internal(e) else s.hub.unsubscribe(s, params);
        n.recordCall(method, t0, o == .err);
        return o;
    }
    return eth.userCallApis(n, s.apis, ar, method, params);
}

/// The WebSocket listener's sessions (`server.Options.ws`): one `Session` per connection.
pub const Sessions = struct {
    node: *Node,
    apis: eth.Apis,
    gpa: Allocator,

    pub fn iface(self: *Sessions) @import("server.zig").Sessions {
        return .{ .ctx = self, .open = open, .close = close };
    }

    fn open(ctx: *anyopaque, sink: *ws.Sink) ?rpc.Handler {
        const self: *Sessions = @ptrCast(@alignCast(ctx));
        const s = self.gpa.create(Session) catch return null;
        s.* = .{ .hub = &self.node.subs, .node = self.node, .sink = sink, .apis = self.apis };
        return s.handler();
    }

    fn close(ctx: *anyopaque, h: rpc.Handler) void {
        const self: *Sessions = @ptrCast(@alignCast(ctx));
        const s: *Session = @ptrCast(@alignCast(h.ctx));
        self.node.enter();
        self.node.subs.dropSession(s);
        self.node.leave();
        self.gpa.destroy(s);
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const server = @import("server.zig");
const pl = @import("../chain/payload.zig");

fn wsCall(c: *ws.Client, ar: Allocator, id: u32, method: []const u8, params: []const u8, notes: *std.ArrayList(json.Value)) !json.Value {
    try c.sendText(try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":{d},\"method\":\"{s}\",\"params\":{s}}}", .{ id, method, params }));
    while (true) {
        const m = try c.readMessage(ar);
        const v = try json.parseFromSliceLeaky(json.Value, ar, m, .{});
        if (v.object.get("id")) |x| if (x == .integer and x.integer == id) return v;
        try notes.append(ar, v);
    }
}

fn wsResult(c: *ws.Client, ar: Allocator, id: u32, method: []const u8, params: []const u8, notes: *std.ArrayList(json.Value)) !json.Value {
    const v = try wsCall(c, ar, id, method, params, notes);
    return v.object.get("result") orelse {
        std.debug.print("{s}{s} → {f}\n", .{ method, params, json.fmt(v, .{}) });
        return error.RpcError;
    };
}

fn httpCall(hc: *server.Client, ar: Allocator, method: []const u8, params: []const u8) !json.Value {
    const r = try hc.post(ar, null, try std.fmt.allocPrint(ar, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params }));
    return try json.parseFromSliceLeaky(json.Value, ar, r.body, .{});
}

fn httpResult(hc: *server.Client, ar: Allocator, method: []const u8, params: []const u8) !json.Value {
    const v = try httpCall(hc, ar, method, params);
    return v.object.get("result") orelse {
        std.debug.print("{s}{s} → {f}\n", .{ method, params, json.fmt(v, .{}) });
        return error.RpcError;
    };
}

fn errCode(v: json.Value) i64 {
    const e = v.object.get("error") orelse return 0;
    return e.object.get("code").?.integer;
}

fn fcu(ar: Allocator, eh: rpc.Handler, head: Hash) !void {
    const z = "0x0000000000000000000000000000000000000000000000000000000000000000";
    const r = try eth.rpcResult(ar, eh, "engine_forkchoiceUpdatedV3", try std.fmt.allocPrint(ar, "[{{\"headBlockHash\":\"0x{x}\",\"safeBlockHash\":\"{s}\",\"finalizedBlockHash\":\"{s}\"}},null]", .{ &head, z, z }));
    try testing.expectEqualStrings("VALID", r.object.get("payloadStatus").?.object.get("status").?.string);
}

fn hashOf(v: json.Value) !Hash {
    return pl.fixedData(32, v);
}

fn filterParam(ar: Allocator, id: []const u8) ![]const u8 {
    return std.fmt.allocPrint(ar, "[\"{s}\"]", .{id});
}

test "subs: WebSocket newHeads / logs (removed on reorgs) / pending txs = polling filters over HTTP; limits" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    var t: eth.TestChain = undefined;
    try eth.testChain(&t, ar);
    defer t.deinit();
    const n = t.n;
    const eh = n.handler();
    var sess: Sessions = .{ .node = n, .apis = .{}, .gpa = testing.allocator };
    const lo = std.Io.net.Ip4Address.loopback;
    const s = try server.Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = lo(0) }, .secret = null, .max_body = eth.user_max_body, .limits = eth.user_limits, .ws = .{ .sessions = sess.iface(), .max_message = 4096 } }, eth.handler(n));
    defer s.stop();
    const addr: std.Io.net.IpAddress = .{ .ip4 = lo(s.port) };
    const c = try ws.Client.connect(testing.allocator, testing.io, addr, 16 << 20);
    defer c.close();
    var notes: std.ArrayList(json.Value) = .empty;
    const contract = try std.fmt.allocPrint(ar, "0x{x}", .{&t.contract});

    const id_heads = (try wsResult(c, ar, 1, "eth_subscribe", "[\"newHeads\"]", &notes)).string;
    const id_logs = (try wsResult(c, ar, 2, "eth_subscribe", try std.fmt.allocPrint(ar, "[\"logs\",{{\"address\":\"{s}\"}}]", .{contract}), &notes)).string;
    const id_pend = (try wsResult(c, ar, 3, "eth_subscribe", "[\"newPendingTransactions\"]", &notes)).string;
    const id_full = (try wsResult(c, ar, 4, "eth_subscribe", "[\"newPendingTransactions\",true]", &notes)).string;
    const id_all = (try wsResult(c, ar, 5, "eth_subscribe", "[\"logs\",{\"topics\":[]}]", &notes)).string;
    try testing.expect(std.mem.startsWith(u8, id_heads, "0x") and !std.mem.eql(u8, id_heads, id_logs));
    try testing.expectEqual(@as(i64, rpc.invalid_params), errCode(try wsCall(c, ar, 6, "eth_subscribe", "[\"nope\"]", &notes)));
    try testing.expectEqual(@as(i64, rpc.invalid_params), errCode(try wsCall(c, ar, 7, "eth_subscribe", "[\"logs\",{\"fromBlock\":\"0x1\"}]", &notes)));
    // Ordinary methods over the socket.
    try testing.expectEqualStrings("0x3", (try wsResult(c, ar, 8, "eth_blockNumber", "[]", &notes)).string);

    const hc = try server.Client.connect(testing.allocator, testing.io, addr);
    defer hc.close();
    try testing.expectEqual(@as(i64, rpc.method_not_found), errCode(try httpCall(hc, ar, "eth_subscribe", "[\"newHeads\"]")));
    const f_blocks = (try httpResult(hc, ar, "eth_newBlockFilter", "[]")).string;
    const f_logs = (try httpResult(hc, ar, "eth_newFilter", try std.fmt.allocPrint(ar, "[{{\"address\":[\"{s}\"]}}]", .{contract}))).string;
    const f_pend = (try httpResult(hc, ar, "eth_newPendingTransactionFilter", "[]")).string;
    try testing.expectEqual(@as(i64, rpc.server_error), errCode(try httpCall(hc, ar, "eth_getFilterChanges", "[\"0x1234\"]")));
    try testing.expectEqual(@as(i64, rpc.invalid_params), errCode(try httpCall(hc, ar, "eth_newFilter", "[{\"blockHash\":\"0x00\"}]")));

    // Chain: g ← b1 ← b2 (the LOG1 of tx2) ← b3 = head. Reorgs:
    //  (a) mine b2', b3', b4' on b1 (fcU(b1) first: b2's log removed), tx2 again → b5' (its log)
    //  (b) fcU(b3): b5'..b2' leave (b5' log removed), b2, b3 come back (b2 log)
    //  (c) fcU(b5'): b3, b2 leave (b2 log removed), b2'..b5' come back (b5' log)
    const b1 = (try eth.canonicalHash(n, 1)).?;
    const b2 = (try eth.canonicalHash(n, 2)).?;
    const b3 = n.tree.head;
    const x2 = try eth.mine(ar, eh, b1, 1025);
    const x3 = try eth.mine(ar, eh, x2, 1037);
    const x4 = try eth.mine(ar, eh, x3, 1049);
    const tx = try eth.sendTx(ar, eh, &t, 2, t.contract, 0, &.{ 1, 2, 3 }, 100_000);
    const x5 = try eth.mine(ar, eh, x4, 1061);
    try fcu(ar, eh, b3);
    try fcu(ar, eh, x5);
    try testing.expect(eth.eql(n.tree.head, x5));
    // Barrier: everything above was queued before this response.
    try testing.expectEqualStrings("0x5", (try wsResult(c, ar, 99, "eth_blockNumber", "[]", &notes)).string);

    var heads: std.ArrayList(Hash) = .empty;
    var logs: std.ArrayList(json.Value) = .empty;
    var all_logs: usize = 0;
    var pend: std.ArrayList(json.Value) = .empty;
    var full: std.ArrayList(json.Value) = .empty;
    for (notes.items) |v| {
        try testing.expectEqualStrings("eth_subscription", v.object.get("method").?.string);
        const p = v.object.get("params").?.object;
        const sid = p.get("subscription").?.string;
        const r = p.get("result").?;
        if (std.mem.eql(u8, sid, id_heads)) {
            try heads.append(ar, try hashOf(r.object.get("hash").?));
        } else if (std.mem.eql(u8, sid, id_logs)) {
            try logs.append(ar, r);
        } else if (std.mem.eql(u8, sid, id_pend)) {
            try pend.append(ar, r);
        } else if (std.mem.eql(u8, sid, id_full)) {
            try full.append(ar, r);
        } else if (std.mem.eql(u8, sid, id_all)) {
            all_logs += 1;
        } else return error.UnknownSubscription;
    }
    const want_heads = [_]Hash{ x2, x3, x4, x5, b2, b3, x2, x3, x4, x5 };
    try testing.expectEqual(want_heads.len, heads.items.len);
    for (want_heads, heads.items) |a, b| try testing.expect(eth.eql(a, b));
    // Logs: (removed, block) in order.
    const want_logs = [_]struct { bool, Hash }{ .{ true, b2 }, .{ false, x5 }, .{ true, x5 }, .{ false, b2 }, .{ true, b2 }, .{ false, x5 } };
    try testing.expectEqual(want_logs.len, logs.items.len);
    for (want_logs, logs.items) |wl, l| {
        try testing.expectEqual(wl[0], l.object.get("removed").?.bool);
        try testing.expect(eth.eql(wl[1], try hashOf(l.object.get("blockHash").?)));
        try testing.expectEqualStrings(contract, l.object.get("address").?.string);
    }
    try testing.expectEqual(want_logs.len, all_logs);
    try testing.expectEqual(@as(usize, 1), pend.items.len);
    try testing.expect(eth.eql(tx, try hashOf(pend.items[0])));
    try testing.expectEqual(@as(usize, 1), full.items.len);
    try testing.expect(eth.eql(tx, try hashOf(full.items[0].object.get("hash").?)));
    try testing.expectEqualStrings(contract, full.items[0].object.get("to").?.string);

    // The polling filters saw exactly the same events.
    const fb = (try httpResult(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_blocks))).array.items;
    try testing.expectEqual(want_heads.len, fb.len);
    for (want_heads, fb) |a, b| try testing.expect(eth.eql(a, try hashOf(b)));
    const fl = (try httpResult(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_logs))).array.items;
    try testing.expectEqual(logs.items.len, fl.len);
    for (logs.items, fl) |a, b| try testing.expectEqualStrings(try std.fmt.allocPrint(ar, "{f}", .{json.fmt(a, .{})}), try std.fmt.allocPrint(ar, "{f}", .{json.fmt(b, .{})}));
    const fp = (try httpResult(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_pend))).array.items;
    try testing.expectEqual(@as(usize, 1), fp.len);
    // Drained: a second poll is empty; getFilterLogs = eth_getLogs (the canonical log of b5').
    try testing.expectEqual(@as(usize, 0), (try httpResult(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_logs))).array.items.len);
    const gl = (try httpResult(hc, ar, "eth_getFilterLogs", try filterParam(ar, f_logs))).array.items;
    try testing.expectEqual(@as(usize, 1), gl.len);
    try testing.expect(eth.eql(x5, try hashOf(gl[0].object.get("blockHash").?)));
    try testing.expectEqual(@as(i64, rpc.server_error), errCode(try httpCall(hc, ar, "eth_getFilterLogs", try filterParam(ar, f_blocks))));

    // syncing: notified when the node starts / stops being behind its sync target.
    {
        var sn: std.ArrayList(json.Value) = .empty;
        const id_sync = (try wsResult(c, ar, 30, "eth_subscribe", "[\"syncing\"]", &sn)).string;
        n.enter();
        n.sync_highest.store(1000, .monotonic);
        n.leave();
        n.enter();
        n.sync_highest.store(0, .monotonic);
        n.leave();
        _ = try wsResult(c, ar, 31, "eth_blockNumber", "[]", &sn);
        var got: std.ArrayList(json.Value) = .empty;
        for (sn.items) |v| {
            const p = v.object.get("params").?.object;
            if (std.mem.eql(u8, p.get("subscription").?.string, id_sync)) try got.append(ar, p.get("result").?);
        }
        try testing.expectEqual(@as(usize, 2), got.items.len);
        try testing.expect(got.items[0].object.get("syncing").?.bool);
        try testing.expectEqualStrings("0x3e8", got.items[0].object.get("status").?.object.get("highestBlock").?.string);
        try testing.expect(got.items[1] == .bool and !got.items[1].bool);
        try testing.expect((try wsResult(c, ar, 32, "eth_unsubscribe", try filterParam(ar, id_sync), &sn)).bool);
    }

    // Unsubscribe; unknown → -32000.
    try testing.expect((try wsResult(c, ar, 20, "eth_unsubscribe", try filterParam(ar, id_heads), &notes)).bool);
    try testing.expectEqual(@as(i64, rpc.server_error), errCode(try wsCall(c, ar, 21, "eth_unsubscribe", try filterParam(ar, id_heads), &notes)));
    try testing.expectEqual(@as(usize, 4), n.subs.subscriptionCount());

    // Filter cap, buffer overflow, expiry.
    n.subs.opts.max_filters = n.subs.filterCount();
    try testing.expectEqual(@as(i64, rpc.limit_exceeded), errCode(try httpCall(hc, ar, "eth_newBlockFilter", "[]")));
    n.subs.opts.max_filters = 1024;
    n.subs.opts.max_filter_items = 1;
    try fcu(ar, eh, b3); // 2 new blocks > 1 → the block filter overflows
    try testing.expectEqual(@as(i64, rpc.limit_exceeded), errCode(try httpCall(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_blocks))));
    try testing.expectEqual(@as(i64, rpc.server_error), errCode(try httpCall(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_blocks))));
    // (the log filter too: 2 logs, b5''s removed and b2's)
    try testing.expectEqual(@as(i64, rpc.limit_exceeded), errCode(try httpCall(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_logs))));
    n.subs.opts.max_filter_items = 10_000;
    n.subs.opts.filter_timeout_ms = 0;
    try testing.expectEqual(@as(i64, rpc.server_error), errCode(try httpCall(hc, ar, "eth_getFilterChanges", try filterParam(ar, f_pend))));
    try testing.expectEqual(@as(usize, 0), n.subs.filterCount());
    n.subs.opts.filter_timeout_ms = 5 * 60 * 1000;
    try testing.expect(!(try httpResult(hc, ar, "eth_uninstallFilter", "[\"0x99\"]")).bool);

    // WebSocket protocol: ping → pong, a too-big message → 1009, an unmasked frame → 1002.
    {
        const c2 = try ws.Client.connect(testing.allocator, testing.io, addr, 1 << 20);
        defer c2.close();
        try c2.sendFrame(.ping, true, "hi");
        try testing.expect(try c2.next() == .pong);
        try c2.sendText(&@as([5000]u8, @splat('x')));
        try testing.expectError(error.Closed, c2.readMessage(ar));
        try testing.expectEqual(ws.close_too_big, c2.last_close);
    }
    {
        const c3 = try ws.Client.connect(testing.allocator, testing.io, addr, 1 << 20);
        defer c3.close();
        try c3.sendRaw(&.{ 0x81, 0x01, 'x' });
        try testing.expectError(error.Closed, c3.readMessage(ar));
        try testing.expectEqual(ws.close_protocol, c3.last_close);
    }
    // A slow consumer: queue of 200 bytes, one header notification overflows it → close 1008.
    {
        const s2 = try server.Server.start(testing.allocator, testing.io, .{ .address = .{ .ip4 = lo(0) }, .secret = null, .limits = eth.user_limits, .ws = .{ .sessions = sess.iface(), .queue_bytes = 200 } }, eth.handler(n));
        defer s2.stop();
        const c4 = try ws.Client.connect(testing.allocator, testing.io, .{ .ip4 = lo(s2.port) }, 1 << 20);
        defer c4.close();
        var notes4: std.ArrayList(json.Value) = .empty;
        _ = try wsResult(c4, ar, 1, "eth_subscribe", "[\"newHeads\"]", &notes4);
        const dropped0 = n.subs.stats.dropped;
        try fcu(ar, eh, x5);
        try testing.expectError(error.Closed, c4.readMessage(ar));
        try testing.expectEqual(ws.close_policy, c4.last_close);
        try testing.expectEqual(dropped0 + 1, n.subs.stats.dropped);
    }
}
