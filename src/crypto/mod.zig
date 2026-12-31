//! Reusable authenticated cryptographic primitives.

pub const aes = @import("block/aes.zig");
pub const aes_gcm = @import("aead/aes_gcm.zig");
pub const aes_ccm = @import("aead/aes_ccm.zig");
pub const aes_cbc = @import("block/aes_cbc.zig");
pub const aes_ctr = @import("block/aes_ctr.zig");
pub const key_wrap = @import("key_wrap.zig");
pub const srtp_kdf = @import("kdf/srtp.zig");
pub const blake2s = @import("hash/blake2s.zig");
pub const chacha20_poly1305 = @import("aead/chacha20_poly1305.zig");
pub const der = @import("der.zig");
pub const ed25519 = @import("sign/ed25519.zig");
pub const hpke = @import("kex/hpke.zig");
pub const mac = @import("mac.zig");
pub const memory = @import("memory.zig");
pub const mldsa = @import("pq/mldsa.zig");
pub const mlkem = @import("pq/mlkem.zig");
pub const p256 = @import("ec/p256.zig");
pub const p384 = @import("ec/p384.zig");
pub const p521 = @import("ec/p521.zig");
pub const rsa = @import("sign/rsa.zig");
pub const sha256 = @import("hash/sha256.zig");
pub const sha512 = @import("hash/sha512.zig");
pub const sm2 = @import("sign/sm2.zig");
pub const sm3 = @import("hash/sm3.zig");
pub const sm4 = @import("block/sm4.zig");
pub const x25519 = @import("kex/x25519.zig");
pub const xchacha20_poly1305 = @import("aead/xchacha20_poly1305.zig");

/// Test-only fixtures retained for cross-package tests. Not a stable API.
pub const testing = @import("../testdata.zig").crypto;

test {
    _ = @import("tests.zig");
    _ = @import("pq/mldsa_tests.zig");
    _ = aes;
    _ = aes_gcm;
    _ = aes_ccm;
    _ = key_wrap;
    _ = srtp_kdf;
    _ = aes_cbc;
    _ = aes_ctr;
    _ = blake2s;
    _ = chacha20_poly1305;
    _ = der;
    _ = ed25519;
    _ = hpke;
    _ = mac;
    _ = mldsa;
    _ = memory;
    _ = mlkem;
    _ = p256;
    _ = p384;
    _ = p521;
    _ = rsa;
    _ = sha256;
    _ = sha512;
    _ = @import("signature_primitives.zig");
    _ = sm2;
    _ = sm3;
    _ = sm4;
    _ = x25519;
    _ = xchacha20_poly1305;
}
