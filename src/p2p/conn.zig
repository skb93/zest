//! An RLPx connection over any `std.Io.Reader`/`std.Io.Writer` pair: the handshake on the
//! stream, then framed messages (`msg-id ‖ payload`, payload Snappy-compressed once both sides
//! have exchanged p2p v5 Hellos).

const std = @import("std");
const rlp = @import("../rlp.zig");
const secp = @import("secp.zig");
const rlpx = @import("rlpx.zig");
const snappy = @import("snappy.zig");
const proto = @import("proto.zig");
const Allocator = std.mem.Allocator;

/// Messages whose payload inflates beyond this are rejected (rlpx.md: 16 MiB).
pub const max_payload = 16 << 20;

pub const Msg = struct {
    code: u64,
    /// Decompressed payload; valid until the next `read`.
    payload: []const u8,
};

pub const Conn = struct {
    gpa: Allocator,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    session: rlpx.KeccakSession,
    remote_pub: secp.PublicKey,
    /// Snappy on payloads (set after the Hello exchange when both sides speak p2p ≥ 5).
    compress: bool = false,
    frame: std.ArrayList(u8) = .empty,
    plain: std.ArrayList(u8) = .empty,
    /// Bytes written to `w` (handshake + frames), for traffic accounting.
    bytes_out: u64 = 0,

    pub fn deinit(self: *Conn) void {
        self.frame.deinit(self.gpa);
        self.plain.deinit(self.gpa);
    }

    pub fn fromHandshake(gpa: Allocator, r: *std.Io.Reader, w: *std.Io.Writer, hs: *const rlpx.Handshake) !Conn {
        return .{ .gpa = gpa, .r = r, .w = w, .session = rlpx.sessionFromSecrets(try hs.secrets()), .remote_pub = hs.remote_pub };
    }

    /// Dial side: send auth, read ack, derive the session.
    pub fn initiate(gpa: Allocator, io: std.Io, r: *std.Io.Reader, w: *std.Io.Writer, static_sk: secp.SecretKey, remote: secp.PublicKey) !Conn {
        var hs = try rlpx.Handshake.initRandom(io, true, static_sk);
        hs.remote_pub = remote;
        const auth = try hs.makeAuth(io, gpa);
        try w.writeAll(auth);
        try w.flush();
        var pkt: [rlpx.max_handshake_len]u8 = undefined;
        try r.readSliceAll(pkt[0..2]);
        const n = try rlpx.packetLen(pkt[0..2].*, rlpx.legacy_ack_len);
        try r.readSliceAll(pkt[2..n]);
        try hs.handleAck(pkt[0..n]);
        var c = try fromHandshake(gpa, r, w, &hs);
        c.bytes_out = auth.len;
        return c;
    }

    /// Listen side: read auth, send ack, derive the session.
    pub fn accept(gpa: Allocator, io: std.Io, r: *std.Io.Reader, w: *std.Io.Writer, static_sk: secp.SecretKey) !Conn {
        var hs = try rlpx.Handshake.initRandom(io, false, static_sk);
        var pkt: [rlpx.max_handshake_len]u8 = undefined;
        try r.readSliceAll(pkt[0..2]);
        const n = try rlpx.packetLen(pkt[0..2].*, rlpx.legacy_auth_len);
        try r.readSliceAll(pkt[2..n]);
        try hs.handleAuth(pkt[0..n]);
        try w.writeAll(try hs.makeAck(io, gpa));
        try w.flush();
        return fromHandshake(gpa, r, w, &hs);
    }

    /// Send one message (`payload` is the RLP msg-data; compressed here if enabled).
    pub fn write(self: *Conn, code: u64, payload: []const u8) !void {
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(self.gpa);
        try rlp.appendUint(&data, self.gpa, code);
        if (self.compress) {
            const at = data.items.len;
            try data.resize(self.gpa, at + snappy.maxCompressedLen(payload.len));
            const n = snappy.encode(data.items[at..], payload).len;
            data.shrinkRetainingCapacity(at + n);
        } else {
            try data.appendSlice(self.gpa, payload);
        }
        try self.frame.resize(self.gpa, rlpx.frameLen(data.items.len));
        try self.session.seal(data.items, self.frame.items);
        try self.w.writeAll(self.frame.items);
        self.bytes_out += self.frame.items.len;
        try self.w.flush();
    }

    /// Read one message.
    pub fn read(self: *Conn) !Msg {
        var hdr: [32]u8 = undefined;
        try self.r.readSliceAll(&hdr);
        const size = try self.session.openHeader(&hdr);
        if (size == 0) return error.BadFrame;
        try self.frame.resize(self.gpa, rlpx.KeccakSession.bodyLen(size));
        try self.r.readSliceAll(self.frame.items);
        const data = try self.session.openBody(self.frame.items, size);
        const pre = rlp.decodePrefix(data) catch return error.BadFrame;
        const code = pre.item.uint(u64) catch return error.BadFrame;
        if (!self.compress) return .{ .code = code, .payload = pre.rest };
        const n = try snappy.decodedLen(pre.rest);
        if (n > max_payload) return error.TooLarge;
        try self.plain.resize(self.gpa, n);
        try snappy.decodeInto(self.plain.items, pre.rest);
        return .{ .code = code, .payload = self.plain.items };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;
const hex = @import("hex.zig");

test "Conn: handshake over in-memory streams, Hello, then compressed messages" {
    const gpa = testing.allocator;
    const io = testing.io;
    const ka = hex.bytes(32, "49a7b37aa6f6645917e7b807e9d1c00d4fa71f18343b0d4122a4d2df64dd6fee");
    const kb = hex.bytes(32, "b71c71a67e1177ad4e901695e1b4b9ee17ae16c6668d313eac2f96dbcda3f291");

    // Handshake packets exchanged through buffers (one direction at a time).
    var a_hs = try rlpx.Handshake.initRandom(io, true, ka);
    a_hs.remote_pub = try secp.publicKey(&kb);
    const auth = try a_hs.makeAuth(io, gpa);
    var auth_r: std.Io.Reader = .fixed(auth);
    var ack_w: std.Io.Writer.Allocating = .init(gpa);
    defer ack_w.deinit();
    var b = try Conn.accept(gpa, io, &auth_r, &ack_w.writer, kb);
    defer b.deinit();
    try testing.expectEqual(try secp.publicKey(&ka), b.remote_pub);
    try a_hs.handleAck(ack_w.written());

    // A → B messages through one buffer.
    var a_out: std.Io.Writer.Allocating = .init(gpa);
    defer a_out.deinit();
    var dummy_r: std.Io.Reader = .fixed("");
    var a = try Conn.fromHandshake(gpa, &dummy_r, &a_out.writer, &a_hs);
    defer a.deinit();
    const caps = [_]proto.Cap{.{ .name = "eth", .version = 69 }};
    const hello = try proto.encodeHello(gpa, .{ .version = 5, .client_id = "zest", .caps = &caps, .listen_port = 0, .id = try secp.publicKey(&ka) });
    defer gpa.free(hello);
    try a.write(proto.MsgId.hello, hello);
    a.compress = true;
    var big: [5000]u8 = undefined;
    for (&big, 0..) |*x, i| x.* = @truncate(i / 10);
    try a.write(0x10, &big);
    try a.write(proto.MsgId.disconnect, &proto.encodeDisconnect(.client_quitting));

    var b_in: std.Io.Reader = .fixed(a_out.written());
    b.r = &b_in;
    const m1 = try b.read();
    try testing.expectEqual(@as(u64, 0), m1.code);
    try testing.expectEqualSlices(u8, hello, m1.payload);
    b.compress = true;
    const m2 = try b.read();
    try testing.expectEqual(@as(u64, 0x10), m2.code);
    try testing.expectEqualSlices(u8, &big, m2.payload);
    const m3 = try b.read();
    try testing.expectEqual(@as(u64, 1), m3.code);
    try testing.expectEqual(proto.DisconnectReason.client_quitting, (try proto.decodeDisconnect(m3.payload)).?);
    // Compressed frames are smaller than the payload.
    try testing.expect(a_out.written().len < hello.len + big.len);
}
