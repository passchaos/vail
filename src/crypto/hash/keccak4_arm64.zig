//! ARM64 four-way Keccak-f1600 permutation using two-way ARMv8.2 SHA3 pairs.
//!
//! Dispatches the `[4][25]u64` layout used by `keccak4.zig` as two back-to-back
//! `keccak2_sha3_arm64` permutations on CPUs with the ARMv8.2 SHA3 extension.

const sha3_two_way = @import("keccak2_sha3_arm64.zig");

pub const enabled = sha3_two_way.enabled;

pub fn permute(states: *[4][25]u64, constants: *const [24]u64) void {
    if (comptime !enabled) @compileError("ARM64 four-way Keccak is unavailable");
    sha3_two_way.permute2(@ptrCast(&states[0]), constants);
    sha3_two_way.permute2(@ptrCast(&states[2]), constants);
}

pub fn permute2(states: *[2][25]u64, constants: *const [24]u64) void {
    if (comptime !enabled) @compileError("ARM64 two-way Keccak is unavailable");
    sha3_two_way.permute2(@ptrCast(&states[0]), constants);
}
