//! Regenerates the binary fixed-generator tables loaded by
//! `src/crypto/ec/p256_tables.zig`.

const std = @import("std");

const P256 = std.crypto.ecc.P256;
const table_entries = 256;
const comb_groups = 4;
const comb_width = 8;
const comb_entries = 1 << comb_width;
const comb_windows = 8;
const secret_comb_width = 6;
const secret_comb_entries = 1 << secret_comb_width;
const secret_comb_windows = 11;
const ecdh_block_size = 6;
// Signed radix-64 recoding covers bit 256 as well as the 256 scalar bits.
const ecdh_blocks = (257 + ecdh_block_size - 1) / ecdh_block_size;
const ecdh_entries_per_block = 1 << (ecdh_block_size - 1);
const ecdh_entries = ecdh_blocks * ecdh_entries_per_block;

const SecretBaseTable = extern struct {
    x: [4][secret_comb_entries]u64,
    y: [4][secret_comb_entries]u64,
};

const Layout = extern struct {
    base_wnaf_10: [table_entries][2][4]u64,
    base_comb_4x8: [comb_groups][comb_entries][2][4]u64,
    base_comb_4x6: [comb_groups]SecretBaseTable,
    base_scalarmul_4: [520][8]u64,
    base_ecdh_block6: [ecdh_entries][8]u64 align(64),
};

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;
    const layout = try allocator.create(Layout);
    defer allocator.destroy(layout);

    for (0..table_entries) |index| {
        var scalar = [_]u8{0} ** 32;
        std.mem.writeInt(u16, scalar[0..2], @intCast(2 * index + 1), .little);
        const point = try P256.basePoint.mulPublic(scalar, .little);
        const affine = point.affineCoordinates();
        layout.base_wnaf_10[index][0] = affine.x.limbs;
        layout.base_wnaf_10[index][1] = affine.y.limbs;
    }

    for (0..comb_groups) |group| {
        layout.base_comb_4x8[group][0][0] = P256.Fe.zero.limbs;
        layout.base_comb_4x8[group][0][1] = P256.Fe.one.limbs;
        for (1..comb_entries) |index| {
            var scalar = [_]u8{0} ** 32;
            for (0..comb_width) |column| {
                if ((index & (@as(usize, 1) << @intCast(column))) == 0) {
                    continue;
                }
                const bit_index =
                    (group * comb_width + column) * comb_windows;
                scalar[bit_index / 8] |=
                    @as(u8, 1) << @intCast(bit_index % 8);
            }
            const point = try P256.basePoint.mulPublic(scalar, .little);
            const affine = point.affineCoordinates();
            layout.base_comb_4x8[group][index][0] = affine.x.limbs;
            layout.base_comb_4x8[group][index][1] = affine.y.limbs;
        }
    }

    for (0..comb_groups) |group| {
        for (0..secret_comb_entries) |index| {
            // Entry zero is the same harmless dummy as entry one; the secret
            // multiplier discards it with a conditional move.
            const effective_index = if (index == 0) 1 else index;
            var scalar = [_]u8{0} ** 32;
            for (0..secret_comb_width) |column| {
                if ((effective_index &
                    (@as(usize, 1) << @intCast(column))) == 0)
                {
                    continue;
                }
                const bit_index =
                    (group * secret_comb_width + column) *
                    secret_comb_windows;
                scalar[bit_index / 8] |=
                    @as(u8, 1) << @intCast(bit_index % 8);
            }
            const point = try P256.basePoint.mulPublic(scalar, .little);
            const affine = point.affineCoordinates();
            for (0..4) |limb| {
                layout.base_comb_4x6[group].x[limb][index] = affine.x.limbs[limb];
                layout.base_comb_4x6[group].y[limb][index] = affine.y.limbs[limb];
            }
        }
    }

    for (0..64) |block| {
        for (1..9) |multiple| {
            const value: u256 = @as(u256, multiple) << @intCast(4 * block);
            var scalar = [_]u8{0} ** 32;
            std.mem.writeInt(u256, &scalar, value, .little);
            const point = try P256.basePoint.mulPublic(scalar, .little);
            const affine = point.affineCoordinates();
            const entry = 8 * block + (multiple - 1);
            layout.base_scalarmul_4[entry][0..4].* = affine.x.limbs;
            layout.base_scalarmul_4[entry][4..8].* = affine.y.limbs;
        }
    }
    // The kernel's loop covers blocksize * block <= 256, so the 65th block
    // holds 2^256 * multiple * P. Its scalar digits are always zero, but the
    // table entries are still read by the constant-time scan.
    var base256 = P256.basePoint;
    for (0..256) |_| base256 = base256.dbl();
    for (1..9) |multiple| {
        var scalar = [_]u8{0} ** 32;
        scalar[0] = @intCast(multiple);
        const point = try base256.mulPublic(scalar, .little);
        const affine = point.affineCoordinates();
        const entry = 512 + (multiple - 1);
        layout.base_scalarmul_4[entry][0..4].* = affine.x.limbs;
        layout.base_scalarmul_4[entry][4..8].* = affine.y.limbs;
    }

    var block_point = P256.basePoint;
    for (0..ecdh_blocks) |block| {
        for (0..ecdh_entries_per_block) |entry| {
            var scalar = [_]u8{0} ** 32;
            scalar[0] = @intCast(entry + 1);
            const point = try block_point.mulPublic(scalar, .little);
            const affine = point.affineCoordinates();
            const index = block * ecdh_entries_per_block + entry;
            layout.base_ecdh_block6[index][0..4].* = affine.x.limbs;
            layout.base_ecdh_block6[index][4..8].* = affine.y.limbs;
        }
        if (block + 1 != ecdh_blocks) {
            for (0..ecdh_block_size) |_| block_point = block_point.dbl();
        }
    }

    try writeLittleEndianWords(init.io, "src/crypto/ec/p256_tables.bin", layout);
}

fn writeLittleEndianWords(io: std.Io, path: []const u8, layout: *const Layout) !void {
    const file = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer file.close(io);
    var buffer: [16 * 1024]u8 = undefined;
    var file_writer = file.writer(io, &buffer);
    const writer = &file_writer.interface;

    const words: [*]const u64 = @ptrCast(@alignCast(layout));
    const word_count = @sizeOf(Layout) / @sizeOf(u64);
    for (0..word_count) |index| {
        var encoded: [8]u8 = undefined;
        std.mem.writeInt(u64, &encoded, words[index], .little);
        try writer.writeAll(&encoded);
    }
    try writer.flush();
}
