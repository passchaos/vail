//! Precomputed NIST P-521 fixed-base tables loaded from `p521_tables.bin`.
//!
//! Regenerate with `zig build generate-p521-tables`.

const std = @import("std");
const builtin = @import("builtin");

pub const BaseAffinePoint = extern struct {
    x: [9]u64,
    y: [9]u64,
};

pub const SecretBaseTable = extern struct {
    x: [9][64]u64,
    y: [9][64]u64,
};

pub const Layout = extern struct {
    secret_base_tables: [4]SecretBaseTable,
    base_throughput_wnaf_multiples: [4096]BaseAffinePoint,
};

comptime {
    std.debug.assert(@sizeOf(SecretBaseTable) == 2 * 9 * 64 * @sizeOf(u64));
    std.debug.assert(@sizeOf(BaseAffinePoint) == 2 * 9 * @sizeOf(u64));
    std.debug.assert(@sizeOf(Layout) == 4 * @sizeOf(SecretBaseTable) + 4096 * @sizeOf(BaseAffinePoint));
    std.debug.assert(@offsetOf(Layout, "base_throughput_wnaf_multiples") == 4 * @sizeOf(SecretBaseTable));
}

const raw_bytes: [@sizeOf(Layout)]u8 align(64) = @embedFile("p521_tables.bin").*;

fn decodeBigEndian() Layout {
    @setEvalBranchQuota(1_000_000);
    var words: [@sizeOf(Layout) / 8]u64 = undefined;
    for (&words, 0..) |*word, index| {
        word.* = std.mem.readInt(u64, raw_bytes[index * 8 ..][0..8], .little);
    }
    return @bitCast(words);
}

const data: *const Layout = if (builtin.cpu.arch.endian() == .little)
    @ptrCast(&raw_bytes)
else blk: {
    const decoded = decodeBigEndian();
    break :blk &decoded;
};

pub const secret_base_tables: *const [4]SecretBaseTable =
    &data.secret_base_tables;
pub const base_throughput_wnaf_multiples: *const [4096]BaseAffinePoint =
    &data.base_throughput_wnaf_multiples;
pub const base_prepared_wnaf_multiples: *const [1024]BaseAffinePoint =
    data.base_throughput_wnaf_multiples[0..1024];
