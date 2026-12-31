//! Precomputed NIST P-256 fixed-generator tables loaded from `p256_tables.bin`.
//!
//! Regenerate with `zig run tools/generate_p256_tables.zig`.

const std = @import("std");
const builtin = @import("builtin");

pub const SecretBaseTable = extern struct {
    x: [4][64]u64,
    y: [4][64]u64,
};

pub const Layout = extern struct {
    base_wnaf_10: [256][2][4]u64,
    base_comb_4x8: [4][256][2][4]u64,
    base_comb_4x6: [4]SecretBaseTable,
    base_scalarmul_4: [520][8]u64,
    base_ecdh_block6: [1376][8]u64 align(64),
};

comptime {
    std.debug.assert(@sizeOf(SecretBaseTable) == 2 * 4 * 64 * @sizeOf(u64));
    std.debug.assert(@offsetOf(Layout, "base_ecdh_block6") % 64 == 0);
    std.debug.assert(
        @sizeOf(Layout) ==
            (256 * 2 * 4 + 4 * 256 * 2 * 4 + 4 * 2 * 4 * 64 + 520 * 8 + 1376 * 8) *
                @sizeOf(u64),
    );
}

const raw_bytes: [@sizeOf(Layout)]u8 align(64) = @embedFile("p256_tables.bin").*;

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

pub const base_wnaf_10: *const [256][2][4]u64 = &data.base_wnaf_10;
pub const base_comb_4x8: *const [4][256][2][4]u64 = &data.base_comb_4x8;
pub const base_comb_4x6: *const [4]SecretBaseTable = &data.base_comb_4x6;
pub const base_scalarmul_4: *const [520][8]u64 = &data.base_scalarmul_4;
pub const base_ecdh_block6: *align(64) const [1376][8]u64 = &data.base_ecdh_block6;
