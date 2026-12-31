//! Precomputed NIST P-384 fixed-generator tables loaded from `p384_tables.bin`.
//!
//! Regenerate with `zig run tools/generate_p384_tables.zig`.

const std = @import("std");
const builtin = @import("builtin");

pub const SecretBaseTable = extern struct {
    x: [6][64]u64,
    y: [6][64]u64,
};

pub const Layout = extern struct {
    base_wnaf_10: [256][2][6]u64,
    base_comb_4x6: [4]SecretBaseTable,
};

comptime {
    std.debug.assert(@sizeOf(SecretBaseTable) == 2 * 6 * 64 * @sizeOf(u64));
    std.debug.assert(
        @sizeOf(Layout) == (256 * 2 * 6 + 4 * 2 * 6 * 64) * @sizeOf(u64),
    );
}

const raw_bytes: [@sizeOf(Layout)]u8 align(64) = @embedFile("p384_tables.bin").*;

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

pub const base_wnaf_10: *const [256][2][6]u64 = &data.base_wnaf_10;
pub const base_comb_4x6: *const [4]SecretBaseTable = &data.base_comb_4x6;
