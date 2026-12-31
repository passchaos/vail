//! Regenerates the precomputed binary base-point tables loaded by
//! `src/crypto/ec/p521_tables.zig`.
//!
//! Run through `zig build generate-p521-tables`.

const std = @import("std");
const vail = @import("vail");

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.page_allocator;
    const layout = try allocator.create(vail.crypto.p521.TableLayout);
    defer allocator.destroy(layout);
    vail.crypto.p521.generateTablesForTool(layout);

    const file = try std.Io.Dir.cwd().createFile(
        init.io,
        "src/crypto/ec/p521_tables.bin",
        .{},
    );
    defer file.close(init.io);

    var buffer: [16 * 1024]u8 = undefined;
    var file_writer = file.writer(init.io, &buffer);
    const writer = &file_writer.interface;

    // Emit canonical little-endian 64-bit words regardless of host endianness.
    const words: [*]const u64 = @ptrCast(@alignCast(layout));
    const word_count = @sizeOf(vail.crypto.p521.TableLayout) / @sizeOf(u64);
    for (0..word_count) |index| {
        var encoded: [8]u8 = undefined;
        std.mem.writeInt(u64, &encoded, words[index], .little);
        try writer.writeAll(&encoded);
    }
    try writer.flush();
}
