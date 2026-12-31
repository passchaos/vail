//! Precomputed Ed25519 verification table loaded from
//! `ed25519_verify_table.bin`.
//!
//! Regenerate with `zig run tools/generate_ed25519_verify_table.zig`.

const std = @import("std");
const builtin = @import("builtin");

const Layout = [1024][12]u64;

const raw_bytes: [@sizeOf(Layout)]u8 align(64) =
    @embedFile("ed25519_verify_table.bin").*;

fn decodeBigEndian() Layout {
    @setEvalBranchQuota(1_000_000);
    var words: [@sizeOf(Layout) / 8]u64 = undefined;
    for (&words, 0..) |*word, index| {
        word.* = std.mem.readInt(u64, raw_bytes[index * 8 ..][0..8], .little);
    }
    return @bitCast(words);
}

pub const base_wnaf_12: *const Layout = if (builtin.cpu.arch.endian() == .little)
    @ptrCast(&raw_bytes)
else blk: {
    const decoded = decodeBigEndian();
    break :blk &decoded;
};
