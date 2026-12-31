//! Target gating for Vail's ARM64 assembly snapshots.
//!
//! `build.zig` assembles the checked-in ARM64 snapshots as separate objects on
//! both `aarch64-linux` (native ELF) and `aarch64-macos` (build-time
//! ELF-to-Mach-O via `build_support/macho_asm.zig`), so kernel wrappers only
//! declare `extern fn` bindings.

const builtin = @import("builtin");

/// True when the target can execute the checked-in ARM64 kernels.
pub const arm64_native = builtin.cpu.arch == .aarch64 and
    (builtin.os.tag == .linux or builtin.os.tag == .macos);
