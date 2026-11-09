//! WebSocket (RFC 6455) for the user JSON-RPC: the opening handshake, a frame
//! decoder for client frames (server side), a frame encoder, an outbound
//! message queue per connection (`Sink`) and a small client (tests, tools).
//!
//! Server-side rules (each violation ends the connection with a close frame
//! carrying the code; RFC 6455 §5, §7.4):
//!  * every client frame must be masked; RSV1–3 must be 0 (no extension is
//!    negotiated); opcodes 3–7 / 11–15 are unknown → 1002;
//!  * payload lengths must use the minimal encoding and the 64-bit form must
//!    have its top bit clear → 1002;
//!  * control frames (close / ping / pong) must have FIN set and ≤ 125 bytes,
//!    and may come between the fragments of a message → else 1002;
//!  * a continuation frame without a message in progress, or a new text /
//!    binary frame while one is in progress → 1002;
//!  * a message (all its fragments) larger than `Decoder.max_message` → 1009,
//!    checked against the frame header before any byte is buffered (nothing
//!    is allocated from an attacker's length beyond the cap);
//!  * text messages and close reasons must be valid UTF-8 → 1007; a close
//!    payload of 1 byte or with a code that may not be sent → 1002.
//! Pings are answered with a pong carrying the same payload; pongs are
//! ignored; a close is answered with a close (the client's code echoed) and
//! the connection ends.
//!
//! Handshake (`checkUpgrade` on the raw request head, never through
//! std.http's HeaderIterator, see `server.authorizationHeader`): GET,
//! `Upgrade: websocket`, `Connection` listing `upgrade`, `Sec-WebSocket-Version:
//! 13` (else HTTP 426 with `Sec-WebSocket-Version: 13`), `Sec-WebSocket-Key` =
//! base64 of 16 bytes (else 400). The answer is 101 with
//! `Sec-WebSocket-Accept` = base64(SHA-1(key ‖ GUID)). No subprotocols or
//! extensions are negotiated (permessage-deflate offers are ignored).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

pub const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const Opcode = enum(u4) {
    continuation = 0,
    text = 1,
    binary = 2,
    close = 8,
    ping = 9,
    pong = 10,
    _,

    pub fn isControl(o: Opcode) bool {
        return @intFromEnum(o) >= 8;
    }
    pub fn isKnown(o: Opcode) bool {
        return switch (o) {
            .continuation, .text, .binary, .close, .ping, .pong => true,
            _ => false,
        };
    }
};

/// Close status codes (RFC 6455 §7.4.1).
pub const close_normal: u16 = 1000;
pub const close_going_away: u16 = 1001;
pub const close_protocol: u16 = 1002;
pub const close_unsupported: u16 = 1003;
pub const close_invalid_payload: u16 = 1007;
pub const close_policy: u16 = 1008;
pub const close_too_big: u16 = 1009;
pub const close_internal: u16 = 1011;
pub const close_try_later: u16 = 1013;

// ---------------------------------------------------------------------------
// Handshake

pub const Upgrade = union(enum) {
    /// Not a WebSocket upgrade request (plain HTTP).
    none,
    /// An upgrade request that cannot be accepted: HTTP status + reason.
    bad: struct { status: u16, reason: []const u8 },
    /// Accept with this `Sec-WebSocket-Key`.
    ok: []const u8,
};

fn headerValue(head: []const u8, name: []const u8) ?[]const u8 {
    var val: ?[]const u8 = null;
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    _ = lines.next(); // request line
    while (lines.next()) |line| {
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), name)) val = std.mem.trim(u8, line[colon + 1 ..], " \t");
    }
    return val;
}

/// Does the comma-separated header value list `token` (case-insensitive)?
fn hasToken(list: []const u8, token: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, list, ',');
    while (it.next()) |t| if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, t, " \t"), token)) return true;
    return false;
}

/// Classify a request head (`is_get`: the method is GET; HTTP/1.1 is the
/// caller's check: std.http parses the version).
pub fn checkUpgrade(head: []const u8, is_get: bool) Upgrade {
    const up = headerValue(head, "upgrade") orelse return .none;
    if (!hasToken(up, "websocket")) return .none;
    if (!is_get) return .{ .bad = .{ .status = 400, .reason = "websocket upgrade needs GET" } };
    const conn = headerValue(head, "connection") orelse return .{ .bad = .{ .status = 400, .reason = "missing Connection: upgrade" } };
    if (!hasToken(conn, "upgrade")) return .{ .bad = .{ .status = 400, .reason = "missing Connection: upgrade" } };
    const ver = headerValue(head, "sec-websocket-version") orelse return .{ .bad = .{ .status = 426, .reason = "unsupported websocket version" } };
    if (!std.mem.eql(u8, ver, "13")) return .{ .bad = .{ .status = 426, .reason = "unsupported websocket version" } };
    const key = headerValue(head, "sec-websocket-key") orelse return .{ .bad = .{ .status = 400, .reason = "missing Sec-WebSocket-Key" } };
    var raw: [18]u8 = undefined;
    const n = std.base64.standard.Decoder.calcSizeForSlice(key) catch return .{ .bad = .{ .status = 400, .reason = "bad Sec-WebSocket-Key" } };
    if (n != 16 or key.len != 24) return .{ .bad = .{ .status = 400, .reason = "bad Sec-WebSocket-Key" } };
    std.base64.standard.Decoder.decode(raw[0..16], key) catch return .{ .bad = .{ .status = 400, .reason = "bad Sec-WebSocket-Key" } };
    return .{ .ok = key };
}

/// `Sec-WebSocket-Accept` for a key.
pub fn acceptValue(key: []const u8) [28]u8 {
    var sha1 = std.crypto.hash.Sha1.init(.{});
    sha1.update(key);
    sha1.update(guid);
    var digest: [20]u8 = undefined;
    sha1.final(&digest);
    var out: [28]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&out, &digest);
    return out;
}

pub fn writeHandshake(w: *Writer, key: []const u8) Writer.Error!void {
    const acc = acceptValue(key);
    try w.print("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {s}\r\n\r\n", .{&acc});
}

pub fn writeRefusal(w: *Writer, status: u16, reason: []const u8) Writer.Error!void {
    const phrase = switch (status) {
        426 => "Upgrade Required",
        403 => "Forbidden",
        503 => "Service Unavailable",
        else => "Bad Request",
    };
    try w.print("HTTP/1.1 {d} {s}\r\nconnection: close\r\ncontent-type: text/plain\r\n", .{ status, phrase });
    if (status == 426) try w.writeAll("sec-websocket-version: 13\r\n");
    try w.print("content-length: {d}\r\n\r\n{s}", .{ reason.len, reason });
}

// ---------------------------------------------------------------------------
// Frames

pub const FrameHeader = struct {
    fin: bool,
    rsv: u3,
    opcode: Opcode,
    masked: bool,
    len: u64,
    mask: [4]u8,
};

pub const ProtocolError = error{
    /// Close with `Decoder.close_code`.
    Protocol,
};

pub const ReadError = ProtocolError || Reader.Error || Allocator.Error;

/// Parse a frame header (RFC 6455 §5.2) from `r`; the payload is not read.
/// Length encoding: non-minimal forms and a 64-bit length with the top bit
/// set are errors (code in `code`).
pub fn readHeader(r: *Reader, code: *u16) (ProtocolError || Reader.Error)!FrameHeader {
    const h = try r.takeArray(2);
    const b0 = h[0];
    const b1 = h[1];
    var fh: FrameHeader = .{
        .fin = b0 & 0x80 != 0,
        .rsv = @intCast((b0 >> 4) & 7),
        .opcode = @enumFromInt(@as(u4, @intCast(b0 & 0x0f))),
        .masked = b1 & 0x80 != 0,
        .len = b1 & 0x7f,
        .mask = .{ 0, 0, 0, 0 },
    };
    switch (fh.len) {
        126 => {
            fh.len = try r.takeInt(u16, .big);
            if (fh.len < 126) return protocol(code, close_protocol);
        },
        127 => {
            fh.len = try r.takeInt(u64, .big);
            if (fh.len >> 63 != 0 or fh.len <= 0xffff) return protocol(code, close_protocol);
        },
        else => {},
    }
    if (fh.masked) fh.mask = (try r.takeArray(4)).*;
    return fh;
}

fn protocol(code: *u16, c: u16) ProtocolError {
    code.* = c;
    return error.Protocol;
}

pub fn unmask(data: []u8, mask: [4]u8, offset: usize) void {
    for (data, 0..) |*b, i| b.* ^= mask[(offset + i) & 3];
}

/// Write one server frame (unmasked).
pub fn writeFrame(w: *Writer, op: Opcode, fin: bool, payload: []const u8) Writer.Error!void {
    try writeFrameHeader(w, op, fin, payload.len, null);
    try w.writeAll(payload);
}

fn writeFrameHeader(w: *Writer, op: Opcode, fin: bool, len: usize, mask: ?[4]u8) Writer.Error!void {
    try w.writeByte(@as(u8, if (fin) 0x80 else 0) | @as(u8, @intFromEnum(op)));
    const m: u8 = if (mask != null) 0x80 else 0;
    if (len < 126) {
        try w.writeByte(m | @as(u8, @intCast(len)));
    } else if (len <= 0xffff) {
        try w.writeByte(m | 126);
        try w.writeInt(u16, @intCast(len), .big);
    } else {
        try w.writeByte(m | 127);
        try w.writeInt(u64, len, .big);
    }
    if (mask) |k| try w.writeAll(&k);
}

/// Write one masked frame (client side: tests, tools).
pub fn writeMaskedFrame(w: *Writer, op: Opcode, fin: bool, payload: []const u8, mask: [4]u8) Writer.Error!void {
    try writeFrameHeader(w, op, fin, payload.len, mask);
    var buf: [256]u8 = undefined;
    var off: usize = 0;
    while (off < payload.len) {
        const n = @min(buf.len, payload.len - off);
        @memcpy(buf[0..n], payload[off..][0..n]);
        unmask(buf[0..n], mask, off);
        try w.writeAll(buf[0..n]);
        off += n;
    }
}

/// A close frame's payload: code (big endian) + reason (≤ 123 bytes).
pub fn closePayload(buf: *[125]u8, code: u16, reason: []const u8) []const u8 {
    std.mem.writeInt(u16, buf[0..2], code, .big);
    const n = @min(reason.len, 123);
    @memcpy(buf[2..][0..n], reason[0..n]);
    return buf[0 .. 2 + n];
}

/// May a peer send this close code (RFC 6455 §7.4)?
pub fn validCloseCode(c: u16) bool {
    return switch (c) {
        1000...1003, 1007...1014 => true,
        3000...4999 => true,
        else => false,
    };
}

pub const Event = union(enum) {
    /// A complete text or binary message (valid UTF-8 if text); points into the
    /// decoder's buffer until the next call.
    message: struct { text: bool, data: []const u8 },
    ping: []const u8,
    pong,
    /// The peer's close (code 1005 = none given).
    close: struct { code: u16, reason: []const u8 },
};

/// Client-frame decoder (server side) with fragmentation and a message cap.
pub const Decoder = struct {
    gpa: Allocator,
    max_message: usize,
    msg: std.ArrayList(u8) = .empty,
    /// A fragmented message is in progress (its first frame's type).
    in_progress: ?bool = null,
    /// Control frame payloads (≤ 125 bytes).
    ctrl: [125]u8 = undefined,
    /// After `error.Protocol`: the close code to send.
    close_code: u16 = close_protocol,
    /// Require masked frames (server side); clients reading server frames set false.
    require_mask: bool = true,
    /// Reject masked frames (client side: server frames are never masked).
    forbid_mask: bool = false,
    /// A large message buffer handed out by `next`, freed on the next call.
    held: std.ArrayList(u8) = .empty,

    pub fn init(gpa: Allocator, max_message: usize) Decoder {
        return .{ .gpa = gpa, .max_message = max_message };
    }

    pub fn deinit(d: *Decoder) void {
        d.msg.deinit(d.gpa);
        d.release();
    }

    /// Read frames from `r` until one complete event.
    pub fn next(d: *Decoder, r: *Reader) ReadError!Event {
        d.release();
        while (true) {
            const fh = try readHeader(r, &d.close_code);
            if (fh.rsv != 0 or !fh.opcode.isKnown()) return protocol(&d.close_code, close_protocol);
            if (d.require_mask and !fh.masked) return protocol(&d.close_code, close_protocol);
            if (d.forbid_mask and fh.masked) return protocol(&d.close_code, close_protocol);
            if (fh.opcode.isControl()) {
                if (!fh.fin or fh.len > 125) return protocol(&d.close_code, close_protocol);
                const p = d.ctrl[0..@intCast(fh.len)];
                try r.readSliceAll(p);
                if (fh.masked) unmask(p, fh.mask, 0);
                switch (fh.opcode) {
                    .ping => return .{ .ping = p },
                    .pong => return .pong,
                    .close => {
                        if (p.len == 0) return .{ .close = .{ .code = 1005, .reason = "" } };
                        if (p.len == 1) return protocol(&d.close_code, close_protocol);
                        const code = std.mem.readInt(u16, p[0..2], .big);
                        if (!validCloseCode(code)) return protocol(&d.close_code, close_protocol);
                        if (!std.unicode.utf8ValidateSlice(p[2..])) return protocol(&d.close_code, close_invalid_payload);
                        return .{ .close = .{ .code = code, .reason = p[2..] } };
                    },
                    else => unreachable,
                }
            }
            // Data frames.
            switch (fh.opcode) {
                .continuation => if (d.in_progress == null) return protocol(&d.close_code, close_protocol),
                .text, .binary => {
                    if (d.in_progress != null) return protocol(&d.close_code, close_protocol);
                    d.msg.clearRetainingCapacity();
                    d.in_progress = fh.opcode == .text;
                },
                else => unreachable,
            }
            const have = d.msg.items.len;
            if (fh.len > d.max_message - have) return protocol(&d.close_code, close_too_big);
            const len: usize = @intCast(fh.len);
            try d.msg.ensureTotalCapacity(d.gpa, have + len);
            d.msg.items.len = have + len;
            const dst = d.msg.items[have..];
            try r.readSliceAll(dst);
            if (fh.masked) unmask(dst, fh.mask, 0);
            if (!fh.fin) continue;
            const text = d.in_progress.?;
            d.in_progress = null;
            if (text and !std.unicode.utf8ValidateSlice(d.msg.items)) return protocol(&d.close_code, close_invalid_payload);
            const out = d.msg.items;
            // Do not keep a large buffer alive between messages.
            if (d.msg.capacity > 1 << 20) {
                const copy = d.msg;
                d.msg = .empty;
                d.held = copy;
                return .{ .message = .{ .text = text, .data = copy.items } };
            }
            return .{ .message = .{ .text = text, .data = out } };
        }
    }

    pub fn release(d: *Decoder) void {
        d.held.deinit(d.gpa);
        d.held = .empty;
    }
};

// ---------------------------------------------------------------------------
// Outbound queue

/// Messages waiting to be written to one connection (filled by the RPC
/// thread and by event producers, drained by the connection's writer
/// thread). Bounded: responses wait for room (`pushWait`: backpressure on the
/// client's own requests); notifications never wait (`pushNotify`): when the
/// queue is over `max_items` / `max_bytes` the connection is marked
/// `overflowed`, its queue dropped, and it is closed with 1008 — a slow
/// consumer cannot make the node buffer without bound or block the producer.
pub const Sink = struct {
    pub const Msg = struct { op: Opcode, bytes: []u8 };

    gpa: Allocator,
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    queue: std.ArrayList(Msg) = .empty,
    head: usize = 0,
    bytes: usize = 0,
    max_items: usize,
    max_bytes: usize,
    /// No more messages are accepted; the writer sends `close_code` and stops.
    closing: bool = false,
    close_code: u16 = close_normal,
    close_reason: []const u8 = "",
    overflowed: bool = false,
    /// The writer finished (its thread may be joined).
    done: bool = false,
    /// Notifications accepted / dropped (counted for tests and metrics).
    sent: usize = 0,
    /// Monotonic clock (ns) of the overflow: a writer still blocked in a write
    /// long after it is shut down by the next producer (`kick`).
    overflow_at: i96 = 0,
    kick_fn: ?*const fn (ctx: *anyopaque) void = null,
    kick_ctx: *anyopaque = undefined,

    pub fn init(gpa: Allocator, io: std.Io, max_items: usize, max_bytes: usize) Sink {
        return .{ .gpa = gpa, .io = io, .max_items = max_items, .max_bytes = max_bytes };
    }

    pub fn deinit(s: *Sink) void {
        for (s.queue.items[s.head..]) |m| s.gpa.free(m.bytes);
        s.queue.deinit(s.gpa);
    }

    fn len(s: *const Sink) usize {
        return s.queue.items.len - s.head;
    }

    /// Messages not yet taken by the writer.
    pub fn pendingCount(s: *Sink) usize {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        return s.len();
    }

    fn appendLocked(s: *Sink, op: Opcode, msg: []u8) Allocator.Error!void {
        if (s.head > 0 and s.head == s.queue.items.len) {
            s.queue.clearRetainingCapacity();
            s.head = 0;
        }
        try s.queue.append(s.gpa, .{ .op = op, .bytes = msg });
        s.bytes += msg.len;
        s.cond.broadcast(s.io);
    }

    /// A notification (copied). False: not queued (closing, or this overflowed it).
    pub fn pushNotify(s: *Sink, msg: []const u8) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (s.closing) {
            // Still blocked writing after an overflow: force the socket shut.
            if (s.overflowed and !s.done and s.kick_fn != null and std.Io.Clock.awake.now(s.io).nanoseconds - s.overflow_at > 2 * std.time.ns_per_s) s.kick_fn.?(s.kick_ctx);
            return false;
        }
        if (s.len() + 1 > s.max_items or s.bytes + msg.len > s.max_bytes) {
            s.overflowed = true;
            s.overflow_at = std.Io.Clock.awake.now(s.io).nanoseconds;
            s.closeLocked(close_policy, "subscription queue overflow (slow consumer)");
            return false;
        }
        const copy = s.gpa.dupe(u8, msg) catch return false;
        s.appendLocked(.text, copy) catch {
            s.gpa.free(copy);
            return false;
        };
        s.sent += 1;
        return true;
    }

    /// A response (copied): waits while the queue is full. False: closing.
    pub fn pushWait(s: *Sink, op: Opcode, msg: []const u8) bool {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        while (!s.closing and s.len() > 0 and (s.len() + 1 > s.max_items or s.bytes + msg.len > s.max_bytes)) s.cond.waitUncancelable(s.io, &s.mutex);
        if (s.closing) return false;
        const copy = s.gpa.dupe(u8, msg) catch return false;
        s.appendLocked(op, copy) catch {
            s.gpa.free(copy);
            return false;
        };
        return true;
    }

    fn closeLocked(s: *Sink, code: u16, reason: []const u8) void {
        if (s.closing) return;
        s.closing = true;
        s.close_code = code;
        s.close_reason = reason;
        if (s.overflowed) {
            for (s.queue.items[s.head..]) |m| s.gpa.free(m.bytes);
            s.queue.clearRetainingCapacity();
            s.head = 0;
            s.bytes = 0;
        }
        s.cond.broadcast(s.io);
    }

    /// Stop accepting; the writer flushes what is queued, sends a close frame
    /// (`code`, unless 0: none) and ends.
    pub fn close(s: *Sink, code: u16, reason: []const u8) void {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        s.closeLocked(code, reason);
    }

    pub const Next = union(enum) { msg: Msg, close: struct { code: u16, reason: []const u8 } };

    /// Writer side: the next message (caller frees with `gpa`), or the close.
    pub fn pop(s: *Sink) Next {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        while (s.len() == 0 and !s.closing) s.cond.waitUncancelable(s.io, &s.mutex);
        if (s.len() > 0) {
            const m = s.queue.items[s.head];
            s.head += 1;
            s.bytes -= m.bytes.len;
            s.cond.broadcast(s.io);
            return .{ .msg = m };
        }
        return .{ .close = .{ .code = s.close_code, .reason = s.close_reason } };
    }

    pub fn finish(s: *Sink) void {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        s.done = true;
        s.closing = true;
        s.cond.broadcast(s.io);
    }
};

// ---------------------------------------------------------------------------
// Client (tests, tools): connect, handshake, masked text frames, read messages.

pub const Client = struct {
    gpa: Allocator,
    io: std.Io,
    stream: std.Io.net.Stream,
    in_buf: []u8,
    out_buf: []u8,
    reader: std.Io.net.Stream.Reader,
    writer: std.Io.net.Stream.Writer,
    dec: Decoder,
    mask_ctr: u32 = 0x5a17c3e1,
    last_close: u16 = 0,

    pub fn connect(gpa: Allocator, io: std.Io, address: std.Io.net.IpAddress, max_message: usize) !*Client {
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        const stream = try address.connect(io, .{ .mode = .stream });
        errdefer stream.close(io);
        c.* = .{ .gpa = gpa, .io = io, .stream = stream, .in_buf = try gpa.alloc(u8, 64 << 10), .out_buf = try gpa.alloc(u8, 64 << 10), .reader = undefined, .writer = undefined, .dec = .init(gpa, max_message) };
        c.dec.require_mask = false;
        c.dec.forbid_mask = true;
        c.reader = stream.reader(io, c.in_buf);
        c.writer = stream.writer(io, c.out_buf);
        errdefer c.free();
        const key = "dGhlIHNhbXBsZSBub25jZQ==";
        const w = &c.writer.interface;
        try w.print("GET / HTTP/1.1\r\nhost: 127.0.0.1\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-key: {s}\r\nsec-websocket-version: 13\r\n\r\n", .{key});
        try w.flush();
        const r = &c.reader.interface;
        const status = try r.takeDelimiterInclusive('\n');
        if (!std.mem.startsWith(u8, status, "HTTP/1.1 101")) return error.HandshakeRefused;
        var accepted = false;
        const want = acceptValue(key);
        while (true) {
            const line = std.mem.trimEnd(u8, try r.takeDelimiterInclusive('\n'), "\r\n");
            if (line.len == 0) break;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(line[0..colon], "sec-websocket-accept") and std.mem.eql(u8, std.mem.trim(u8, line[colon + 1 ..], " "), &want)) accepted = true;
        }
        if (!accepted) return error.BadAccept;
        return c;
    }

    fn free(c: *Client) void {
        c.dec.deinit();
        c.gpa.free(c.in_buf);
        c.gpa.free(c.out_buf);
    }

    pub fn close(c: *Client) void {
        c.stream.close(c.io);
        c.free();
        c.gpa.destroy(c);
    }

    fn nextMask(c: *Client) [4]u8 {
        c.mask_ctr = c.mask_ctr *% 1103515245 +% 12345;
        var m: [4]u8 = undefined;
        std.mem.writeInt(u32, &m, c.mask_ctr, .little);
        return m;
    }

    pub fn sendFrame(c: *Client, op: Opcode, fin: bool, payload: []const u8) !void {
        try writeMaskedFrame(&c.writer.interface, op, fin, payload, c.nextMask());
        try c.writer.interface.flush();
    }

    pub fn sendText(c: *Client, text: []const u8) !void {
        return c.sendFrame(.text, true, text);
    }

    /// Raw bytes (tests: malformed frames).
    pub fn sendRaw(c: *Client, bytes: []const u8) !void {
        try c.writer.interface.writeAll(bytes);
        try c.writer.interface.flush();
    }

    /// The next event from the server (pings answered automatically are not
    /// hidden: the caller sees them).
    pub fn next(c: *Client) !Event {
        return c.dec.next(&c.reader.interface);
    }

    /// The next data message (pings answered, pongs skipped); error.Closed on a close frame.
    pub fn readMessage(c: *Client, ar: Allocator) ![]u8 {
        while (true) switch (try c.next()) {
            .message => |m| return ar.dupe(u8, m.data),
            .ping => |p| try c.sendFrame(.pong, true, p),
            .pong => {},
            .close => |cl| {
                c.last_close = cl.code;
                return error.Closed;
            },
        };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "ws: handshake checks and accept value (RFC 6455 §1.3 example)" {
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &acceptValue("dGhlIHNhbXBsZSBub25jZQ=="));
    const good = "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    try testing.expectEqualStrings("dGhlIHNhbXBsZSBub25jZQ==", checkUpgrade(good, true).ok);
    try testing.expect(checkUpgrade(good, false) == .bad);
    try testing.expect(checkUpgrade("POST / HTTP/1.1\r\nHost: x\r\n\r\n", false) == .none);
    try testing.expectEqual(@as(u16, 426), checkUpgrade("GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n", true).bad.status);
    try testing.expectEqual(@as(u16, 400), checkUpgrade("GET / HTTP/1.1\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Key: abc\r\nSec-WebSocket-Version: 13\r\n\r\n", true).bad.status);
    try testing.expectEqual(@as(u16, 400), checkUpgrade("GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", true).bad.status);
    // A head cut short never panics.
    try testing.expect(checkUpgrade("GET / HTTP/1.1\r\nupgrade", true) == .none);
}

fn decodeAll(ar: Allocator, bytes: []const u8, max: usize, out: *std.ArrayList(Event), code: *u16) !void {
    var r: Reader = .fixed(bytes);
    var d: Decoder = .init(ar, max);
    while (true) {
        const ev = d.next(&r) catch |e| switch (e) {
            error.EndOfStream => return,
            error.Protocol => {
                code.* = d.close_code;
                return e;
            },
            else => return e,
        };
        try out.append(ar, switch (ev) {
            .message => |m| .{ .message = .{ .text = m.text, .data = try ar.dupe(u8, m.data) } },
            .ping => |p| .{ .ping = try ar.dupe(u8, p) },
            else => ev,
        });
    }
}

test "ws: frames: masking, fragmentation with interleaved ping, caps, protocol errors" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const ar = arena.allocator();
    const mask: [4]u8 = .{ 0x37, 0xfa, 0x21, 0x3d };
    var buf: Writer.Allocating = .init(ar);
    const w = &buf.writer;
    // RFC 6455 §5.7: a masked "Hello".
    try w.writeAll(&.{ 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 });
    // Fragmented "Hel" + ping + "lo", 300-byte binary (16-bit length), empty close.
    try writeMaskedFrame(w, .text, false, "Hel", mask);
    try writeMaskedFrame(w, .ping, true, "p!", mask);
    try writeMaskedFrame(w, .continuation, true, "lo", mask);
    try writeMaskedFrame(w, .binary, true, &@as([300]u8, @splat(7)), mask);
    var cp: [125]u8 = undefined;
    try writeMaskedFrame(w, .close, true, closePayload(&cp, 1000, "bye"), mask);
    var evs: std.ArrayList(Event) = .empty;
    var code: u16 = 0;
    try decodeAll(ar, buf.written(), 1 << 20, &evs, &code);
    try testing.expectEqual(@as(usize, 5), evs.items.len);
    try testing.expectEqualStrings("Hello", evs.items[0].message.data);
    try testing.expectEqualStrings("p!", evs.items[1].ping);
    try testing.expectEqualStrings("Hello", evs.items[2].message.data);
    try testing.expectEqual(@as(usize, 300), evs.items[3].message.data.len);
    try testing.expect(!evs.items[3].message.text);
    try testing.expectEqual(@as(u16, 1000), evs.items[4].close.code);
    try testing.expectEqualStrings("bye", evs.items[4].close.reason);

    const Case = struct { bytes: []const u8, code: u16 };
    var cases: std.ArrayList(Case) = .empty;
    const mk = struct {
        fn f(a: Allocator, op: Opcode, fin: bool, p: []const u8, masked: bool) ![]const u8 {
            var o: Writer.Allocating = .init(a);
            if (masked) try writeMaskedFrame(&o.writer, op, fin, p, .{ 1, 2, 3, 4 }) else try writeFrame(&o.writer, op, fin, p);
            return o.written();
        }
    }.f;
    try cases.append(ar, .{ .bytes = try mk(ar, .text, true, "x", false), .code = close_protocol }); // unmasked
    try cases.append(ar, .{ .bytes = &.{ 0xc1, 0x80, 0, 0, 0, 0 }, .code = close_protocol }); // RSV1
    try cases.append(ar, .{ .bytes = &.{ 0x83, 0x80, 0, 0, 0, 0 }, .code = close_protocol }); // opcode 3
    try cases.append(ar, .{ .bytes = try mk(ar, .continuation, true, "x", true), .code = close_protocol });
    try cases.append(ar, .{ .bytes = try std.mem.concat(ar, u8, &.{ try mk(ar, .text, false, "a", true), try mk(ar, .text, true, "b", true) }), .code = close_protocol });
    try cases.append(ar, .{ .bytes = try mk(ar, .ping, false, "x", true), .code = close_protocol }); // fragmented control
    try cases.append(ar, .{ .bytes = &.{ 0x89, 0xfe, 0, 126, 1, 2, 3, 4 }, .code = close_protocol }); // control > 125
    try cases.append(ar, .{ .bytes = &.{ 0x81, 0xfe, 0, 5, 1, 2, 3, 4 }, .code = close_protocol }); // non-minimal 16-bit
    try cases.append(ar, .{ .bytes = &.{ 0x81, 0xff, 0, 0, 0, 0, 0, 0, 0x10, 0 }, .code = close_protocol }); // non-minimal 64-bit
    try cases.append(ar, .{ .bytes = &.{ 0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0 }, .code = close_protocol }); // top bit
    try cases.append(ar, .{ .bytes = &.{ 0x81, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4 }, .code = close_too_big }); // 2^63−1, nothing allocated
    try cases.append(ar, .{ .bytes = try mk(ar, .text, true, "\xff\xfe", true), .code = close_invalid_payload });
    try cases.append(ar, .{ .bytes = try mk(ar, .close, true, "\x03", true), .code = close_protocol }); // 1-byte close
    try cases.append(ar, .{ .bytes = try mk(ar, .close, true, "\x03\xed", true), .code = close_protocol }); // code 1005 may not be sent
    try cases.append(ar, .{ .bytes = try std.mem.concat(ar, u8, &.{ try mk(ar, .text, false, "0123456789", true), try mk(ar, .continuation, true, "0123456789", true) }), .code = close_too_big }); // fragments past the cap
    for (cases.items, 0..) |c, ci| {
        evs.clearRetainingCapacity();
        code = 0;
        errdefer std.debug.print("case {d}\n", .{ci});
        try testing.expectError(error.Protocol, decodeAll(ar, c.bytes, 16, &evs, &code));
        try testing.expectEqual(c.code, code);
    }
}

test "ws: sink bounds: notifications overflow → close 1008, queue dropped" {
    var s: Sink = .init(testing.allocator, testing.io, 3, 1 << 20);
    defer s.deinit();
    try testing.expect(s.pushNotify("a"));
    try testing.expect(s.pushNotify("b"));
    try testing.expect(s.pushWait(.text, "r"));
    try testing.expect(!s.pushNotify("c")); // 4 > 3
    try testing.expect(s.overflowed and s.closing);
    try testing.expect(!s.pushWait(.text, "r2"));
    const nx = s.pop();
    try testing.expectEqual(close_policy, nx.close.code);
    var s2: Sink = .init(testing.allocator, testing.io, 100, 10);
    defer s2.deinit();
    try testing.expect(s2.pushNotify("12345"));
    try testing.expect(!s2.pushNotify("123456")); // bytes 11 > 10
    try testing.expect(s2.overflowed);
}
