//! Precomputed Ed25519 fixed-base comb table loaded from `ed25519_tables.bin`.
//!
//! Regenerate with `zig run tools/generate_ed25519_tables.zig`.

const std = @import("std");
const builtin = @import("builtin");

const Layout = extern struct {
    cached: [4][3][5][32]u64,
    initial: [3][5][32]u64,
};

comptime {
    std.debug.assert(
        @sizeOf(Layout) == (4 * 3 * 5 * 32 + 3 * 5 * 32) * @sizeOf(u64),
    );
}

const raw_bytes: [@sizeOf(Layout)]u8 align(64) =
    @embedFile("ed25519_tables.bin").*;

fn decodeBigEndian() Layout {
    @setEvalBranchQuota(100_000);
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

pub const cached: *const [4][3][5][32]u64 = &data.cached;
pub const initial: *const [3][5][32]u64 = &data.initial;
