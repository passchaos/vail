//! Regenerates the binary fixed-generator tables loaded by
//! `src/crypto/ec/p384_tables.zig`.

const std = @import("std");

const P384 = std.crypto.ecc.P384;
const wnaf_entries = 256;
const comb_groups = 4;
const comb_width = 6;
const comb_entries = 1 << comb_width;
const comb_windows = 16;

const SecretBaseTable = extern struct {
    x: [6][comb_entries]u64,
    y: [6][comb_entries]u64,
};

const Layout = extern struct {
    base_wnaf_10: [wnaf_entries][2][6]u64,
    base_comb_4x6: [comb_groups]SecretBaseTable,
};

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;
    const layout = try allocator.create(Layout);
    defer allocator.destroy(layout);

    for (0..wnaf_entries) |index| {
        var scalar = [_]u8{0} ** 48;
        std.mem.writeInt(u16, scalar[0..2], @intCast(2 * index + 1), .little);
        const point = try P384.basePoint.mulPublic(scalar, .little);
        const affine = point.affineCoordinates();
        layout.base_wnaf_10[index][0] = affine.x.limbs;
        layout.base_wnaf_10[index][1] = affine.y.limbs;
    }

    for (0..comb_groups) |group| {
        for (0..comb_entries) |index| {
            // Entry zero is the same harmless dummy as entry one. The secret
            // multiplier discards it with a conditional move.
            const effective_index = if (index == 0) 1 else index;
            var scalar = [_]u8{0} ** 48;
            for (0..comb_width) |column| {
                if ((effective_index &
                    (@as(usize, 1) << @as(u6, @intCast(column)))) == 0)
                {
                    continue;
                }
                const bit_index =
                    (group * comb_width + column) * comb_windows;
                scalar[bit_index / 8] |=
                    @as(u8, 1) << @intCast(bit_index % 8);
            }
            const point = try P384.basePoint.mulPublic(scalar, .little);
            const affine = point.affineCoordinates();
            inline for (0..6) |limb| {
                layout.base_comb_4x6[group].x[limb][index] = affine.x.limbs[limb];
                layout.base_comb_4x6[group].y[limb][index] = affine.y.limbs[limb];
            }
        }
    }

    const file = try std.Io.Dir.cwd().createFile(
        init.io,
        "src/crypto/ec/p384_tables.bin",
        .{},
    );
    defer file.close(init.io);
    var buffer: [16 * 1024]u8 = undefined;
    var file_writer = file.writer(init.io, &buffer);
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
