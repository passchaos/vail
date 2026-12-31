//! Regenerates the binary fixed-base comb tables loaded by
//! `src/crypto/kex/x25519_public_tables.zig`.

const std = @import("std");

const Edwards25519 = std.crypto.ecc.Edwards25519;
const Fe = Edwards25519.Fe;
const comb_groups = 5;
const comb_width = 4;
const comb_entries = 1 << comb_width;
const comb_windows = 13;
const point_count = comb_groups * comb_entries;

const Layout = extern struct {
    cached: [comb_groups][3][5][comb_entries]u64,
    initial: [3][5][comb_entries]u64,
};

pub fn main(init: std.process.Init) !void {
    const layout = buildTables();
    const file = try std.Io.Dir.cwd().createFile(
        init.io,
        "src/crypto/kex/x25519_public_tables.bin",
        .{},
    );
    defer file.close(init.io);

    var buffer: [16 * 1024]u8 = undefined;
    var file_writer = file.writer(init.io, &buffer);
    const writer = &file_writer.interface;
    const words: [*]const u64 = @ptrCast(&layout);
    const word_count = @sizeOf(Layout) / @sizeOf(u64);
    for (0..word_count) |index| {
        var encoded: [8]u8 = undefined;
        std.mem.writeInt(u64, &encoded, words[index], .little);
        try writer.writeAll(&encoded);
    }
    try writer.flush();
}

fn buildTables() Layout {
    const column_count = comb_groups * comb_width;
    var columns: [column_count]Edwards25519 = undefined;
    columns[0] = Edwards25519.basePoint;
    for (1..column_count) |column| {
        var point = columns[column - 1];
        for (0..comb_windows) |_| point = point.dbl();
        columns[column] = point;
    }

    var points: [comb_groups][comb_entries]Edwards25519 = undefined;
    for (0..comb_groups) |group| {
        points[group][0] = Edwards25519.identityElement;
        points[group][1] = columns[group * comb_width];
        for (2..comb_entries) |index| {
            const column: std.math.Log2Int(usize) = @intCast(@ctz(index));
            points[group][index] = points[group][
                index ^
                    (@as(usize, 1) << column)
            ].add(
                columns[group * comb_width + column],
            );
        }
    }

    var prefixes: [point_count]Fe = undefined;
    var product = Fe.one;
    for (0..point_count) |flat_index| {
        prefixes[flat_index] = product;
        const group = flat_index / comb_entries;
        const index = flat_index % comb_entries;
        product = product.mul(points[group][index].z);
    }

    var layout: Layout = undefined;
    var inverse_product = product.invert();
    var flat_index: usize = point_count;
    while (flat_index != 0) {
        flat_index -= 1;
        const group = flat_index / comb_entries;
        const index = flat_index % comb_entries;
        const point = points[group][index];
        const inverse = inverse_product.mul(prefixes[flat_index]);
        inverse_product = inverse_product.mul(point.z);
        const x = point.x.mul(inverse);
        const y = point.y.mul(inverse);
        const t = point.t.mul(inverse);
        const cached = [3]Fe{
            y.add(x),
            y.sub(x),
            t.mul(Fe.edwards25519d2),
        };
        inline for (0..5) |limb| {
            inline for (0..3) |coordinate| {
                layout.cached[group][coordinate][limb][index] =
                    cached[coordinate].limbs[limb];
            }
            if (group == 0) {
                layout.initial[0][limb][index] = x.limbs[limb];
                layout.initial[1][limb][index] = y.limbs[limb];
                layout.initial[2][limb][index] = t.limbs[limb];
            }
        }
    }
    return layout;
}
