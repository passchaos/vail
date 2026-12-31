const std = @import("std");
const builtin = @import("builtin");
const benches = @import("build_support/benches.zig");
const interop = @import("build_support/interop.zig");
const macho_asm = @import("build_support/macho_asm.zig");

const required_zig_version = "0.16";

pub fn build(b: *std.Build) void {
    comptime {
        if (!std.mem.startsWith(
            u8,
            builtin.zig_version_string,
            required_zig_version ++ ".",
        )) {
            @compileError(
                "vail requires Zig " ++ required_zig_version ++ ".x; found " ++
                    builtin.zig_version_string,
            );
        }
    }

    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const enable_bench = b.option(
        bool,
        "bench",
        "Register benchmark steps",
    ) orelse true;
    const enable_interop = b.option(
        bool,
        "interop",
        "Register interoperability steps",
    ) orelse true;
    const enable_archive = b.option(
        bool,
        "archive",
        "Include archive_crypto tests in test-all",
    ) orelse true;
    const enable_examples = b.option(
        bool,
        "examples",
        "Build example programs",
    ) orelse true;
    const vort_dep = b.dependency("vort", .{
        .target = target,
        .optimize = optimize,
    });
    const vort = vort_dep.module("vort");

    const vail = b.addModule("vail", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "vort", .module = vort }},
    });
    configurePlatformLinking(vail, target);
    addArm64Asm(b, vail, target, optimize);
    _ = b.addModule("vail_sm", .{
        .root_source_file = b.path("src/crypto/sm.zig"),
        .target = target,
        .optimize = optimize,
    });
    const signature_primitives = b.addModule("vail_signature_primitives", .{
        .root_source_file = b.path("src/signature_primitives.zig"),
        .target = target,
        .optimize = optimize,
    });
    const library = b.addLibrary(.{
        .name = "vail",
        .root_module = vail,
        .linkage = .static,
    });
    b.installArtifact(library);

    const tests = b.addTest(.{ .root_module = vail });
    const run_tests = b.addRunArtifact(tests);
    const package_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("test/package_test.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "vail", .module = vail }},
        }),
    });
    const run_package_tests = b.addRunArtifact(package_tests);
    const test_step = b.step("test", "Run all Vail tests");
    test_step.dependOn(&run_tests.step);
    test_step.dependOn(&run_package_tests.step);
    const test_compile_step = b.step(
        "test-compile",
        "Compile all Vail tests without running them",
    );
    test_compile_step.dependOn(&tests.step);
    test_compile_step.dependOn(&package_tests.step);
    const signature_primitives_tests = b.addTest(.{
        .root_module = signature_primitives,
    });
    const run_signature_primitives_tests = b.addRunArtifact(
        signature_primitives_tests,
    );
    const signature_primitives_test_step = b.step(
        "test-signature-primitives",
        "Run dependency-light P-521/SM2/SM3 signature primitive tests",
    );
    signature_primitives_test_step.dependOn(
        &run_signature_primitives_tests.step,
    );

    const test_all_step = b.step(
        "test-all",
        "Run Vail, signature-primitive, package, and archive test suites",
    );
    test_all_step.dependOn(&run_tests.step);
    test_all_step.dependOn(&run_package_tests.step);
    test_all_step.dependOn(&run_signature_primitives_tests.step);
    if (enable_archive) {
        const archive_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("archive_crypto/src/root.zig"),
                .target = target,
                .optimize = optimize,
            }),
        });
        const run_archive_tests = b.addRunArtifact(archive_tests);
        test_all_step.dependOn(&run_archive_tests.step);
    }

    const test_layers_step = b.step(
        "test-layers",
        "Run crypto, X.509, TLS, and QUIC test suites independently",
    );
    const layer_tests = [_]struct {
        name: []const u8,
        path: []const u8,
    }{
        .{ .name = "crypto", .path = "src/test_layer_crypto.zig" },
        .{ .name = "x509", .path = "src/test_layer_x509.zig" },
        .{ .name = "tls", .path = "src/test_layer_tls.zig" },
        .{ .name = "quic", .path = "src/test_layer_quic.zig" },
    };
    for (layer_tests) |layer| {
        const layer_module = b.createModule(.{
            .root_source_file = b.path(layer.path),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "vort", .module = vort }},
        });
        configurePlatformLinking(layer_module, target);
        addArm64Asm(b, layer_module, target, optimize);
        const layer_tests_artifact = b.addTest(.{
            .root_module = layer_module,
        });
        const run_layer_tests = b.addRunArtifact(layer_tests_artifact);
        const layer_step = b.step(
            b.fmt("test-{s}", .{layer.name}),
            b.fmt("Run the {s} test suite", .{layer.name}),
        );
        layer_step.dependOn(&run_layer_tests.step);
        test_layers_step.dependOn(&run_layer_tests.step);
    }

    if (enable_bench) benches.add(b, vail, target, optimize);
    if (enable_interop) interop.add(b, vail, target, optimize);

    // Deterministic parser mutation fuzzing is opt-in. The harness starts
    // from valid X.509/TLS/QUIC seeds and mutates them before exercising every
    // parser; Zig 0.16.0's built-in `-ffuzz` test runner does not compile.
    const fuzz_iterations = b.option(
        usize,
        "fuzz-iterations",
        "Parser fuzz iterations",
    ) orelse 10_000;
    const fuzz_seed = b.option(
        []const u8,
        "fuzz-seed",
        "Parser fuzz PRNG seed (decimal)",
    );
    const fuzz_exe = b.addExecutable(.{
        .name = "vail-fuzz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/fuzz.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "vail", .module = vail }},
        }),
    });
    const run_fuzz = b.addRunArtifact(fuzz_exe);
    run_fuzz.addArg(b.fmt("--iterations={d}", .{fuzz_iterations}));
    if (fuzz_seed) |seed| {
        run_fuzz.addArg(b.fmt("--seed={s}", .{seed}));
    }
    const fuzz_step = b.step(
        "fuzz",
        "Run deterministic parser mutation fuzzing",
    );
    fuzz_step.dependOn(&run_fuzz.step);
    const fuzz_compile_step = b.step(
        "fuzz-compile",
        "Compile the parser fuzz harness without running it",
    );
    fuzz_compile_step.dependOn(&fuzz_exe.step);

    var bench_deps: std.ArrayList(*std.Build.Step) = .empty;
    var interop_deps: std.ArrayList(*std.Build.Step) = .empty;
    var top_level_it = b.top_level_steps.iterator();
    while (top_level_it.next()) |entry| {
        const name = entry.key_ptr.*;
        if (std.mem.startsWith(u8, name, "bench-")) {
            bench_deps.append(b.allocator, &entry.value_ptr.*.step) catch
                @panic("OOM");
        } else if (std.mem.startsWith(u8, name, "interop-")) {
            interop_deps.append(b.allocator, &entry.value_ptr.*.step) catch
                @panic("OOM");
        }
    }
    const bench_all_step = b.step("bench", "Run all Vail benchmarks");
    for (bench_deps.items) |dep| bench_all_step.dependOn(dep);
    const interop_all_step = b.step(
        "interop",
        "Run all Vail interoperability checks",
    );
    for (interop_deps.items) |dep| interop_all_step.dependOn(dep);

    // Compile every local benchmark executable without running it. This keeps
    // benchmark source paths and imports covered by a fast gate; the `bench`
    // aggregate step above also runs reference-implementation system commands
    // that may not be available in every environment.
    const bench_compile_step = b.step(
        "bench-compile",
        "Compile local benchmark executables without running them",
    );
    for (bench_deps.items) |top| {
        for (top.dependencies.items) |dependency| {
            for (dependency.dependencies.items) |inner| {
                if (inner.cast(std.Build.Step.Compile)) |compile| {
                    bench_compile_step.dependOn(&compile.step);
                }
            }
        }
    }

    const fmt_paths = &.{
        "build.zig",
        "src",
        "bench",
        "build_support",
        "test",
        "tools",
        "archive_crypto",
        "examples",
    };
    const fmt_excludes = &.{
        "bench/rustls_client_hello/target",
        "bench/rustls_min_client/target",
        "bench/rustls_min_server/target",
        "archive_crypto/.zig-cache",
        "src/x509/stringprep_data.zig",
    };
    const fmt = b.addFmt(.{
        .paths = fmt_paths,
        .exclude_paths = fmt_excludes,
    });
    const fmt_step = b.step("fmt", "Format Zig sources");
    fmt_step.dependOn(&fmt.step);
    const fmt_check = b.addFmt(.{
        .paths = fmt_paths,
        .exclude_paths = fmt_excludes,
        .check = true,
    });
    const check_step = b.step(
        "check",
        "Check formatting and run all test suites",
    );
    check_step.dependOn(&fmt_check.step);
    check_step.dependOn(test_all_step);

    const check_generated = b.addExecutable(.{
        .name = "vail-check-generated",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/check_generated_tables.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_check_generated = b.addRunArtifact(check_generated);
    run_check_generated.setCwd(b.path("."));
    const check_generated_step = b.step(
        "check-generated",
        "Verify checked-in generated files against their manifest",
    );
    check_generated_step.dependOn(&run_check_generated.step);
    check_step.dependOn(check_generated_step);

    const generate_p521_tables = b.addExecutable(.{
        .name = "vail-generate-p521-tables",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/generate_p521_tables.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "vail", .module = vail }},
        }),
    });
    const run_generate_p521_tables = b.addRunArtifact(generate_p521_tables);
    run_generate_p521_tables.setCwd(b.path("."));
    const generate_p521_step = b.step(
        "generate-p521-tables",
        "Regenerate src/crypto/ec/p521_tables.bin",
    );
    generate_p521_step.dependOn(&run_generate_p521_tables.step);

    const check_docs = b.addExecutable(.{
        .name = "vail-check-docs",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/check_docs_links.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_check_docs = b.addRunArtifact(check_docs);
    run_check_docs.setCwd(b.path("."));
    const check_docs_step = b.step(
        "check-docs",
        "Verify relative links in Markdown documentation",
    );
    check_docs_step.dependOn(&run_check_docs.step);
    check_step.dependOn(check_docs_step);

    const example_names = [_][]const u8{ "sha256", "aes_gcm", "mac" };
    const examples_step = b.step("examples", "Build example programs");
    if (enable_examples) {
        for (example_names) |name| {
            const example = b.addExecutable(.{
                .name = b.fmt("vail-example-{s}", .{name}),
                .root_module = b.createModule(.{
                    .root_source_file = b.path(
                        b.fmt("examples/{s}.zig", .{name}),
                    ),
                    .target = target,
                    .optimize = optimize,
                    .imports = &.{.{ .name = "vail", .module = vail }},
                }),
            });
            examples_step.dependOn(&example.step);
        }
    }
    check_step.dependOn(examples_step);
}

fn configurePlatformLinking(
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
) void {
    switch (target.result.os.tag) {
        .macos => {
            module.link_libc = true;
            module.linkFramework("Security", .{});
            module.linkFramework("CoreFoundation", .{});
        },
        .windows => {
            module.link_libc = true;
            module.linkSystemLibrary("crypt32", .{});
        },
        else => {},
    }
}

/// ARM64 assembly snapshots assembled as separate object files on Linux and
/// macOS when ReleaseSafe/ReleaseFast builds enable ARM64 kernels.
const arm64_asm_paths = [_][]const u8{
    "src/crypto/ec/p256_field_mul_alt_arm64.S",
    "src/crypto/ec/p256_field_square_alt_arm64.S",
    "src/crypto/ec/p256_point_double_alt_arm64.S",
    "src/crypto/ec/p256_point_mixed_add_alt_arm64.S",
    "src/crypto/ec/p256_scalar_inv_arm64.S",
    "src/crypto/ec/p256_scalar_mont_arm64.S",
    "src/crypto/ec/p256_scalarmulbase_alt_arm64.S",
    "src/crypto/ec/p256_montjscalarmul_alt_arm64.S",
    "src/crypto/ec/p384_montinv_arm64.S",
    "src/crypto/ec/p384_montjadd_arm64.S",
    "src/crypto/ec/p384_montjdouble_arm64.S",
    "src/crypto/ec/p384_montjmixadd_arm64.S",
    "src/crypto/ec/p384_scalarmul_arm64.S",
    "src/crypto/hash/keccak2_sha3_arm64.S",
    "src/crypto/hash/keccak_sha3_arm64.S",
    "src/crypto/aead/aes_gcm_8x_arm64.S",
    "src/crypto/aead/aes_gcm_4x_arm64.S",
    "src/crypto/aead/ghash_v8_arm64.S",
    "src/crypto/aead/chacha20_poly1305_arm64.S",
    "src/crypto/hash/keccak_arm64.S",
    "src/crypto/hash/sha512/arm64.S",
    "src/crypto/kex/ed25519_scalarmulbase_alt_arm64.S",
    "src/crypto/kex/x25519_arm64.S",
    "src/crypto/kex/x25519_base_arm64.S",
    "src/crypto/pq/mldsa/chknorm_arm64.S",
    "src/crypto/pq/mldsa/decompose_32_arm64.S",
    "src/crypto/pq/mldsa/decompose_88_arm64.S",
    "src/crypto/pq/mldsa/intt_arm64.S",
    "src/crypto/pq/mldsa/ntt_arm64.S",
    "src/crypto/pq/mldsa/pointwise_acc_l4_arm64.S",
    "src/crypto/pq/mldsa/pointwise_acc_l5_arm64.S",
    "src/crypto/pq/mldsa/pointwise_acc_l7_arm64.S",
    "src/crypto/pq/mldsa/pointwise_arm64.S",
    "src/crypto/pq/mldsa/rej_uniform_arm64.S",
    "src/crypto/pq/mldsa/rej_uniform_eta2_arm64.S",
    "src/crypto/pq/mldsa/rej_uniform_eta4_arm64.S",
    "src/crypto/pq/mldsa/unpack_z17_arm64.S",
    "src/crypto/pq/mldsa/unpack_z19_arm64.S",
    "src/crypto/pq/mldsa/use_hint_32_arm64.S",
    "src/crypto/pq/mldsa/use_hint_88_arm64.S",
    "src/crypto/pq/mlkem/intt_arm64.S",
    "src/crypto/pq/mlkem/ntt_arm64.S",
    "src/crypto/pq/mlkem/poly_mulcache_compute_arm64.S",
    "src/crypto/pq/mlkem/poly_reduce_arm64.S",
    "src/crypto/pq/mlkem/poly_tobytes_arm64.S",
    "src/crypto/pq/mlkem/poly_tomont_arm64.S",
    "src/crypto/pq/mlkem/polyvec_basemul_acc_montgomery_cached_k2_arm64.S",
    "src/crypto/pq/mlkem/polyvec_basemul_acc_montgomery_cached_k3_arm64.S",
    "src/crypto/pq/mlkem/polyvec_basemul_acc_montgomery_cached_k4_arm64.S",
    "src/crypto/pq/mlkem/rej_uniform_arm64.S",
    "src/crypto/sign/armv8_mont_arm64.S",
    "src/crypto/sign/bignum_madd_n25519_arm64.S",
    "src/crypto/sign/bignum_mod_n25519_arm64.S",
    "src/crypto/sign/ed25519_epdouble_arm64.S",
    "src/crypto/sign/ed25519_scalarmuldouble_alt_arm64.S",
    "src/crypto/sign/ed25519_verify_arm64.S",
};

/// Assemble the ARM64 snapshots as separate objects on aarch64-linux and
/// aarch64-macos when optimized ARM64 kernels are active. Keeping them out of
/// Zig inline `asm()` avoids comptime buffer copies and ensures both platforms
/// link the exact same symbol set.
fn addArm64Asm(
    b: *std.Build,
    module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
) void {
    if (target.result.cpu.arch != .aarch64) return;
    if (optimize != .ReleaseFast and optimize != .ReleaseSafe) return;

    switch (target.result.os.tag) {
        .linux => {
            for (arm64_asm_paths) |path| {
                module.addAssemblyFile(b.path(path));
            }
        },
        .macos => {
            const generated = b.addWriteFiles();
            for (arm64_asm_paths, 0..) |path, index| {
                // Resolve against the Vail package root, not the dependent
                // project's working directory. Path dependencies build with the
                // consumer's cwd.
                const source = b.build_root.handle.readFileAlloc(
                    b.graph.io,
                    path,
                    b.allocator,
                    .limited(8 * 1024 * 1024),
                ) catch @panic("failed to read ARM64 assembly snapshot");
                const transformed = macho_asm.transform(b.allocator, source) catch
                    @panic("failed to adapt ARM64 assembly snapshot");
                var name_buffer: [256]u8 = undefined;
                const name = std.fmt.bufPrint(
                    &name_buffer,
                    "macho_{d}_{s}",
                    .{ index, std.fs.path.basename(path) },
                ) catch @panic("ARM64 assembly name too long");
                module.addAssemblyFile(generated.add(name, transformed));
            }
        },
        else => {},
    }
}
