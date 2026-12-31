//! Canonical single-byte-tag definite-length DER TLV reader.
//!
//! Shared across cryptographic key decoders and X.509 parsers so DER framing
//! rules (rejecting indefinite lengths, high-tag-number forms, non-canonical
//! leading zeroes, and long-form encodings below 128 bytes) live in one place.

const std = @import("std");

pub const Tlv = struct {
    tag: u8,
    start: usize = 0,
    value_start: usize = 0,
    end: usize = 0,
    encoded: []const u8 = &.{},
    value: []const u8,
};

pub fn Reader(comptime invalid_error: anytype) type {
    return struct {
        const Self = @This();
        pub const Error = @TypeOf(invalid_error);

        bytes: []const u8,
        pos: usize = 0,

        pub fn done(self: Self) bool {
            return self.pos == self.bytes.len;
        }

        pub fn peekTag(self: Self) ?u8 {
            if (self.pos >= self.bytes.len) return null;
            return self.bytes[self.pos];
        }

        pub fn next(self: *Self) Error!?Tlv {
            if (self.pos == self.bytes.len) return null;
            if (self.pos > self.bytes.len) return invalid_error;
            if (self.bytes.len - self.pos < 2) return invalid_error;

            const start = self.pos;
            const tag = self.bytes[self.pos];
            self.pos += 1;
            if ((tag & 0x1f) == 0x1f) return invalid_error;

            const len = try self.readLength();
            if (len > self.bytes.len - self.pos) return invalid_error;

            const value_start = self.pos;
            const end = value_start + len;
            self.pos = end;
            return .{
                .tag = tag,
                .start = start,
                .value_start = value_start,
                .end = end,
                .encoded = self.bytes[start..end],
                .value = self.bytes[value_start..end],
            };
        }

        pub fn require(self: *Self, tag: u8) Error!Tlv {
            const tlv = (try self.next()) orelse return invalid_error;
            if (tlv.tag != tag) return invalid_error;
            return tlv;
        }

        pub fn requireValue(self: *Self, tag: u8) Error![]const u8 {
            return (try self.require(tag)).value;
        }

        fn readLength(self: *Self) Error!usize {
            if (self.pos >= self.bytes.len) return invalid_error;
            const first = self.bytes[self.pos];
            self.pos += 1;
            if (first < 0x80) return first;

            const count: usize = first & 0x7f;
            if (count == 0 or
                count > @sizeOf(usize) or
                count > self.bytes.len - self.pos or
                self.bytes[self.pos] == 0)
            {
                return invalid_error;
            }

            var len: usize = 0;
            for (self.bytes[self.pos .. self.pos + count]) |byte| {
                len = std.math.mul(usize, len, 256) catch return invalid_error;
                len = std.math.add(usize, len, byte) catch return invalid_error;
            }
            self.pos += count;
            if (len < 128) return invalid_error;
            return len;
        }
    };
}

test "DER reader decodes canonical short and long definite lengths" {
    const DerReader = Reader(error.InvalidDer);

    var buf: [4 + 130]u8 = undefined;
    buf[0] = 0x04;
    buf[1] = 0x81;
    buf[2] = 0x82;
    @memset(buf[3 .. 3 + 130], 0xab);
    buf[133] = 0x05;

    var reader = DerReader{ .bytes = buf[0..133] };
    try std.testing.expectEqual(@as(?u8, 0x04), reader.peekTag());
    const tlv = try reader.require(0x04);
    try std.testing.expectEqual(@as(usize, 0), tlv.start);
    try std.testing.expectEqual(@as(usize, 3), tlv.value_start);
    try std.testing.expectEqual(@as(usize, 133), tlv.end);
    try std.testing.expectEqual(@as(usize, 130), tlv.value.len);
    try std.testing.expectEqualSlices(u8, buf[0..133], tlv.encoded);
    try std.testing.expect(reader.done());
    try std.testing.expectEqual(@as(?u8, null), reader.peekTag());
    try std.testing.expectEqual(@as(?Tlv, null), try reader.next());

    var short = DerReader{ .bytes = "\x02\x01\x05" };
    const val = try short.requireValue(0x02);
    try std.testing.expectEqualSlices(u8, "\x05", val);
    try std.testing.expect(short.done());
}

test "DER reader rejects malformed and non-canonical encodings" {
    const DerReader = Reader(error.InvalidDer);

    const invalid_cases = [_][]const u8{
        "\x30", // truncated tag-only
        "\x1f\x01\x00", // high-tag-number form
        "\x30\x80\x00\x00", // indefinite length
        "\x04\x81\x7f" ++ ("\x00" ** 0x7f), // non-canonical long form < 128
        "\x04\x82\x00\x80" ++ ("\x00" ** 0x80), // leading zero in length
        "\x04\x89\x01\x00\x00\x00\x00\x00\x00\x00\x00", // length > @sizeOf(usize)
        "\x04\x05abc", // truncated payload
        "\x04\x82\x01", // truncated length bytes
    };
    for (invalid_cases) |case| {
        var reader = DerReader{ .bytes = case };
        try std.testing.expectError(error.InvalidDer, reader.next());
    }

    var wrong_tag = DerReader{ .bytes = "\x02\x01\x00" };
    try std.testing.expectError(error.InvalidDer, wrong_tag.require(0x04));
}
