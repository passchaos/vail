//! Canonical DER TLV reader for X.509 certificate extension parsing.

const std = @import("std");
const crypto_der = @import("../../crypto/der.zig");

pub const Error = error{
    InvalidCertificateExtension,
};

pub const Tlv = crypto_der.Tlv;

pub const DerReader = crypto_der.Reader(error.InvalidCertificateExtension);

test "trust DER reader rejects indefinite and non-canonical lengths" {
    var indefinite = DerReader{ .bytes = "\x30\x80\x00\x00" };
    try std.testing.expectError(
        error.InvalidCertificateExtension,
        indefinite.next(),
    );

    var short_long_form = DerReader{ .bytes = "\x04\x81\x7f" ++ ("\x00" ** 0x7f) };
    try std.testing.expectError(
        error.InvalidCertificateExtension,
        short_long_form.next(),
    );
}
