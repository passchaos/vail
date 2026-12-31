//! QUIC traffic-secret packet cryptography for TLS 1.3 cipher suites.
//!
//! Header construction, packet-number reconstruction, and key-phase state are
//! transport concerns. This module owns key derivation, nonce construction,
//! AEAD payload protection, and header-protection masks.

const std = @import("std");

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const fast_sha2 = @import("../crypto/hash/sha512.zig");
const HmacSha384 = std.crypto.auth.hmac.Hmac(fast_sha2.Sha384);
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(HmacSha384);
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const ChaCha20IETF = std.crypto.stream.chacha.ChaCha20IETF;
const aes_ccm = @import("../crypto/aead/aes_ccm.zig");
const prepared_aes_gcm = @import("../crypto/aead/aes_gcm.zig");
const prepared_chacha = @import("../crypto/aead/chacha20_poly1305.zig");
const sha256 = @import("../crypto/hash/sha256.zig");
const sm3 = @import("../crypto/hash/sm3.zig");
const sm4 = @import("../crypto/block/sm4.zig");
const cipher_suite = @import("../tls/crypto/cipher_suite.zig");
const common = @import("traffic_crypto/common.zig");
const tls_secret = @import("../tls/crypto/secret.zig");

/// SHA-384 traffic protection is exposed separately until the higher-level TLS
/// key schedule can carry both 32-byte and 48-byte traffic secrets.
pub const aes256_sha384 =
    @import("traffic_crypto/aes256_sha384.zig");

const HmacSm3 = std.crypto.auth.hmac.Hmac(sm3.Hash);
const HkdfSm3 = std.crypto.kdf.hkdf.Hkdf(HmacSm3);

pub const secret_len = HkdfSha256.prk_length;
pub const max_key_len = common.max_key_len;
pub const iv_len = common.iv_len;
pub const tag_len = common.tag_len;
pub const sample_len = common.sample_len;
pub const mask_len = common.mask_len;

comptime {
    std.debug.assert(ChaCha20Poly1305.key_length == max_key_len);
    std.debug.assert(Aes128Gcm.nonce_length == iv_len);
    std.debug.assert(Aes128Gcm.tag_length == tag_len);
    std.debug.assert(aes_ccm.Aes128Ccm.key_length <= max_key_len);
    std.debug.assert(aes_ccm.Aes128Ccm.nonce_length == iv_len);
    std.debug.assert(aes_ccm.Aes128Ccm.tag_length == tag_len);
    std.debug.assert(sm4.Gcm.key_length <= max_key_len);
    std.debug.assert(sm4.Gcm.nonce_length == iv_len);
    std.debug.assert(sm4.Gcm.tag_length == tag_len);
}

/// QUIC uses the TLS-negotiated suite identity directly.  Keeping one enum in
/// the TLS layer prevents adapters from translating or accidentally assigning
/// different limits to the same wire value.
pub const Suite = cipher_suite.Suite;

pub const Labels = common.Labels;
pub const labels_v1 = common.labels_v1;
pub const labels_v2 = common.labels_v2;
pub const DeriveError = error{
    HashMismatch,
    UnsupportedCipherSuite,
};

pub const Keys = struct {
    suite: Suite,
    /// Source-compatible SHA-256 secret view.
    secret: [secret_len]u8,
    traffic_secret: tls_secret.Secret =
        .fromSha256([_]u8{0} ** secret_len),
    key: [max_key_len]u8,
    iv: [iv_len]u8,
    hp: [max_key_len]u8,

    pub fn deinit(self: *Keys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }

    pub fn derive(
        suite: Suite,
        secret: [secret_len]u8,
        labels: Labels,
    ) DeriveError!Keys {
        return deriveChecked(
            suite,
            .fromSha256(secret),
            labels,
        );
    }

    pub fn deriveChecked(
        suite: Suite,
        traffic_secret: tls_secret.Secret,
        labels: Labels,
    ) DeriveError!Keys {
        if (!suite.quicCompatible()) return error.UnsupportedCipherSuite;
        if (traffic_secret.hash != suite.hash()) {
            return error.HashMismatch;
        }
        var compatibility_secret = [_]u8{0} ** secret_len;
        defer std.crypto.secureZero(u8, &compatibility_secret);
        if (traffic_secret.hash == .sha256) {
            compatibility_secret =
                traffic_secret.sha256() catch unreachable;
        }
        var keys = Keys{
            .suite = suite,
            .secret = compatibility_secret,
            .traffic_secret = traffic_secret,
            .key = [_]u8{0} ** max_key_len,
            .iv = undefined,
            .hp = [_]u8{0} ** max_key_len,
        };
        switch (suite) {
            .aes_128_gcm_sha256,
            .aes_128_ccm_sha256,
            => {
                var sha256_secret =
                    traffic_secret.sha256() catch unreachable;
                defer std.crypto.secureZero(u8, &sha256_secret);
                var expander: sha256.PreparedHmac = undefined;
                expander.initInto(&sha256_secret);
                defer expander.deinit();
                keys.iv = expander.expandLabel(
                    labels.iv,
                    "",
                    iv_len,
                );
                keys.key[0..Aes128Gcm.key_length].* =
                    expander.expandLabel(
                        labels.key,
                        "",
                        Aes128Gcm.key_length,
                    );
                keys.hp[0..Aes128Gcm.key_length].* =
                    expander.expandLabel(
                        labels.hp,
                        "",
                        Aes128Gcm.key_length,
                    );
            },
            .aes_256_gcm_sha384 => {
                var derived = aes256_sha384.Keys.derive(
                    traffic_secret.sha384() catch unreachable,
                    labels,
                );
                defer derived.deinit();
                keys.iv = derived.iv;
                keys.key = derived.key;
                keys.hp = derived.hp;
            },
            .sm4_gcm_sm3,
            .sm4_ccm_sm3,
            => {
                var sm3_secret =
                    traffic_secret.sm3() catch unreachable;
                defer std.crypto.secureZero(u8, &sm3_secret);
                keys.iv = std.crypto.tls.hkdfExpandLabel(
                    HkdfSm3,
                    sm3_secret,
                    labels.iv,
                    "",
                    iv_len,
                );
                keys.key[0..sm4.key_len].* =
                    std.crypto.tls.hkdfExpandLabel(
                        HkdfSm3,
                        sm3_secret,
                        labels.key,
                        "",
                        sm4.key_len,
                    );
                keys.hp[0..sm4.key_len].* =
                    std.crypto.tls.hkdfExpandLabel(
                        HkdfSm3,
                        sm3_secret,
                        labels.hp,
                        "",
                        sm4.key_len,
                    );
            },
            .chacha20_poly1305_sha256 => {
                var sha256_secret =
                    traffic_secret.sha256() catch unreachable;
                defer std.crypto.secureZero(u8, &sha256_secret);
                var expander: sha256.PreparedHmac = undefined;
                expander.initInto(&sha256_secret);
                defer expander.deinit();
                keys.iv = expander.expandLabel(
                    labels.iv,
                    "",
                    iv_len,
                );
                keys.key = expander.expandLabel(
                    labels.key,
                    "",
                    ChaCha20Poly1305.key_length,
                );
                keys.hp = expander.expandLabel(
                    labels.hp,
                    "",
                    ChaCha20Poly1305.key_length,
                );
            },
            .aes_128_ccm_8_sha256 => unreachable,
        }
        return keys;
    }

    /// Derive the next QUIC 1-RTT key phase.
    ///
    /// RFC 9001 updates the packet-protection secret, key, and IV, but keeps
    /// the header-protection key stable for the connection. Transport code
    /// should prefer this helper over a raw `deriveChecked(next_secret, ...)`
    /// during key updates so it cannot accidentally rotate `hp`.
    pub fn nextKeyPhase(
        self: Keys,
        labels: Labels,
    ) DeriveError!Keys {
        var next_secret = try nextTrafficSecret(
            self.suite,
            self.traffic_secret,
            labels,
        );
        defer next_secret.deinit();
        var next = try deriveChecked(self.suite, next_secret, labels);
        next.hp = self.hp;
        return next;
    }

    pub fn protect(
        self: *const Keys,
        packet_number: u64,
        associated_data: []const u8,
        plaintext: []const u8,
        ciphertext: []u8,
        tag: *[tag_len]u8,
    ) error{InvalidPayloadLength}!void {
        if (ciphertext.len != plaintext.len) {
            return error.InvalidPayloadLength;
        }
        const nonce = packetNonce(self.iv, packet_number);
        switch (self.suite) {
            .aes_128_gcm_sha256 => Aes128Gcm.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                nonce,
                self.key[0..Aes128Gcm.key_length].*,
            ),
            .aes_128_ccm_sha256 => aes_ccm.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                nonce,
                self.key[0..aes_ccm.Aes128Ccm.key_length].*,
            ),
            .aes_256_gcm_sha384 => Aes256Gcm.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                nonce,
                self.key,
            ),
            .sm4_gcm_sm3 => sm4.Gcm.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                nonce,
                self.key[0..sm4.key_len].*,
            ),
            .sm4_ccm_sm3 => sm4.Ccm.encryptOneShot(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                nonce,
                self.key[0..sm4.key_len].*,
            ),
            .chacha20_poly1305_sha256 => prepared_chacha.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                nonce,
                self.key,
            ),
            .aes_128_ccm_8_sha256 => unreachable,
        }
    }

    pub fn open(
        self: *const Keys,
        packet_number: u64,
        associated_data: []const u8,
        ciphertext: []const u8,
        tag: [tag_len]u8,
        plaintext: []u8,
    ) (error{InvalidPayloadLength} ||
        std.crypto.errors.AuthenticationError)!void {
        if (plaintext.len != ciphertext.len) {
            return error.InvalidPayloadLength;
        }
        const nonce = packetNonce(self.iv, packet_number);
        switch (self.suite) {
            .aes_128_gcm_sha256 => try Aes128Gcm.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                nonce,
                self.key[0..Aes128Gcm.key_length].*,
            ),
            .aes_128_ccm_sha256 => try aes_ccm.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                nonce,
                self.key[0..aes_ccm.Aes128Ccm.key_length].*,
            ),
            .aes_256_gcm_sha384 => try Aes256Gcm.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                nonce,
                self.key,
            ),
            .sm4_gcm_sm3 => try sm4.Gcm.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                nonce,
                self.key[0..sm4.key_len].*,
            ),
            .sm4_ccm_sm3 => try sm4.Ccm.decryptOneShot(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                nonce,
                self.key[0..sm4.key_len].*,
            ),
            .chacha20_poly1305_sha256 => try prepared_chacha.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                nonce,
                self.key,
            ),
            .aes_128_ccm_8_sha256 => unreachable,
        }
    }

    pub fn headerProtectionMask(
        self: *const Keys,
        sample: [sample_len]u8,
    ) [mask_len]u8 {
        switch (self.suite) {
            .aes_128_gcm_sha256,
            .aes_128_ccm_sha256,
            => {
                const aes = std.crypto.core.aes.Aes128.initEnc(
                    self.hp[0..Aes128Gcm.key_length].*,
                );
                var encrypted: [sample_len]u8 = undefined;
                aes.encrypt(&encrypted, &sample);
                return encrypted[0..mask_len].*;
            },
            .aes_256_gcm_sha384 => {
                const aes = std.crypto.core.aes.Aes256.initEnc(
                    self.hp,
                );
                var encrypted: [sample_len]u8 = undefined;
                aes.encrypt(&encrypted, &sample);
                return encrypted[0..mask_len].*;
            },
            .sm4_gcm_sm3 => {
                const schedule = sm4.KeySchedule.init(
                    self.hp[0..sm4.key_len].*,
                );
                const encrypted = schedule.encryptBlock(sample);
                return encrypted[0..mask_len].*;
            },
            .sm4_ccm_sm3 => {
                const schedule = sm4.KeySchedule.init(
                    self.hp[0..sm4.key_len].*,
                );
                const encrypted = schedule.encryptBlock(sample);
                return encrypted[0..mask_len].*;
            },
            .chacha20_poly1305_sha256 => {
                const counter = std.mem.readInt(
                    u32,
                    sample[0..4],
                    .little,
                );
                const nonce = sample[4..16].*;
                var mask: [mask_len]u8 = undefined;
                ChaCha20IETF.stream(&mask, counter, self.hp, nonce);
                return mask;
            },
            .aes_128_ccm_8_sha256 => unreachable,
        }
    }
};

/// RFC 9001 §6.1 QUIC key update secret derivation.
///
/// QUIC replaces TLS KeyUpdate with the packet-layer Key Phase bit. The
/// transport owns the phase transition rules and packet-number bookkeeping;
/// Vail owns only the version-specific HKDF label and hash-bound secret
/// derivation used to install the next 1-RTT packet-protection keys.
pub fn nextTrafficSecret(
    suite: Suite,
    traffic_secret: tls_secret.Secret,
    labels: Labels,
) DeriveError!tls_secret.Secret {
    if (!suite.quicCompatible()) return error.UnsupportedCipherSuite;
    if (traffic_secret.hash != suite.hash()) return error.HashMismatch;
    return switch (suite) {
        .aes_128_gcm_sha256,
        .aes_128_ccm_sha256,
        .chacha20_poly1305_sha256,
        => .fromSha256(std.crypto.tls.hkdfExpandLabel(
            HkdfSha256,
            traffic_secret.sha256() catch unreachable,
            labels.ku,
            "",
            tls_secret.Hash.sha256.len(),
        )),
        .aes_256_gcm_sha384 => .fromSha384(std.crypto.tls.hkdfExpandLabel(
            HkdfSha384,
            traffic_secret.sha384() catch unreachable,
            labels.ku,
            "",
            tls_secret.Hash.sha384.len(),
        )),
        .sm4_gcm_sm3,
        .sm4_ccm_sm3,
        => .fromSm3(std.crypto.tls.hkdfExpandLabel(
            HkdfSm3,
            traffic_secret.sm3() catch unreachable,
            labels.ku,
            "",
            tls_secret.Hash.sm3.len(),
        )),
        .aes_128_ccm_8_sha256 => unreachable,
    };
}

const PreparedAead = union(enum) {
    none,
    aes_gcm: prepared_aes_gcm.Context,
    aes_ccm: aes_ccm.Aes128Ccm,
    chacha: prepared_chacha.Context,
    sm4_gcm: sm4.GcmContext,
    sm4_ccm: sm4.Ccm,

    fn deinit(self: *PreparedAead) void {
        switch (self.*) {
            .none => {},
            .aes_gcm => |*context| context.deinit(),
            .aes_ccm => |*context| context.deinit(),
            .chacha => |*context| context.deinit(),
            .sm4_gcm => |*context| context.deinit(),
            .sm4_ccm => |*context| context.deinit(),
        }
        self.* = undefined;
    }
};

const PreparedHp = union(enum) {
    none,
    aes_128: std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes128),
    aes_256: std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes256),
    sm4: sm4.KeySchedule,
    chacha: [max_key_len]u8,

    fn init(keys: Keys) PreparedHp {
        return switch (keys.suite) {
            .aes_128_gcm_sha256,
            .aes_128_ccm_sha256,
            => .{ .aes_128 = std.crypto.core.aes.Aes128.initEnc(
                keys.hp[0..Aes128Gcm.key_length].*,
            ) },
            .aes_256_gcm_sha384 => .{
                .aes_256 = std.crypto.core.aes.Aes256.initEnc(keys.hp),
            },
            .sm4_gcm_sm3,
            .sm4_ccm_sm3,
            => .{ .sm4 = sm4.KeySchedule.init(keys.hp[0..sm4.key_len].*) },
            .chacha20_poly1305_sha256 => .{ .chacha = keys.hp },
            .aes_128_ccm_8_sha256 => unreachable,
        };
    }

    fn deinit(self: *PreparedHp) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }
};

pub const PreparedKeys = struct {
    keys: Keys,
    prepared: PreparedAead = .none,
    hp: PreparedHp = .none,

    /// Prepare packet-protection state for repeated operations with one key.
    /// AES, ChaCha20, and SM4 suites cache pure-Zig key schedules or parsed key
    /// words, header-protection schedules, and reusable MAC state so the hot
    /// packet path avoids repeating key-dependent initialization.
    pub fn init(keys: Keys) PreparedKeys {
        return .{
            .keys = keys,
            .prepared = switch (keys.suite) {
                .aes_128_gcm_sha256 => .{ .aes_gcm = prepared_aes_gcm.Context.init128(
                    keys.key[0..Aes128Gcm.key_length].*,
                ) },
                .aes_256_gcm_sha384 => .{ .aes_gcm = prepared_aes_gcm.Context.init256(keys.key) },
                .aes_128_ccm_sha256 => .{ .aes_ccm = aes_ccm.Aes128Ccm.init(
                    keys.key[0..aes_ccm.Aes128Ccm.key_length].*,
                ) },
                .chacha20_poly1305_sha256 => .{ .chacha = prepared_chacha.Context.init(
                    keys.key,
                ) },
                .sm4_gcm_sm3 => .{ .sm4_gcm = sm4.GcmContext.init(
                    keys.key[0..sm4.Gcm.key_length].*,
                ) },
                .sm4_ccm_sm3 => .{ .sm4_ccm = sm4.Ccm.init(
                    keys.key[0..sm4.Ccm.key_length].*,
                ) },
                .aes_128_ccm_8_sha256 => unreachable,
            },
            .hp = PreparedHp.init(keys),
        };
    }

    pub fn deinit(self: *PreparedKeys) void {
        self.hp.deinit();
        self.prepared.deinit();
        self.keys.deinit();
        self.* = undefined;
    }

    pub fn protect(
        self: *const PreparedKeys,
        packet_number: u64,
        associated_data: []const u8,
        plaintext: []const u8,
        ciphertext: []u8,
        tag: *[tag_len]u8,
    ) error{InvalidPayloadLength}!void {
        if (ciphertext.len != plaintext.len) {
            return error.InvalidPayloadLength;
        }
        switch (self.prepared) {
            .aes_gcm => |*context| context.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .aes_ccm => |*context| context.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .chacha => |*context| context.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .sm4_gcm => |*context| context.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .sm4_ccm => |*context| context.encrypt(
                ciphertext,
                tag,
                plaintext,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .none => try self.keys.protect(
                packet_number,
                associated_data,
                plaintext,
                ciphertext,
                tag,
            ),
        }
    }

    pub fn open(
        self: *const PreparedKeys,
        packet_number: u64,
        associated_data: []const u8,
        ciphertext: []const u8,
        tag: [tag_len]u8,
        plaintext: []u8,
    ) (error{InvalidPayloadLength} ||
        std.crypto.errors.AuthenticationError)!void {
        if (plaintext.len != ciphertext.len) {
            return error.InvalidPayloadLength;
        }
        switch (self.prepared) {
            .aes_gcm => |*context| try context.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .aes_ccm => |*context| try context.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .chacha => |*context| try context.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .sm4_gcm => |*context| try context.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .sm4_ccm => |*context| try context.decrypt(
                plaintext,
                ciphertext,
                tag,
                associated_data,
                packetNonce(self.keys.iv, packet_number),
            ),
            .none => try self.keys.open(
                packet_number,
                associated_data,
                ciphertext,
                tag,
                plaintext,
            ),
        }
    }

    pub fn headerProtectionMask(
        self: *const PreparedKeys,
        sample: [sample_len]u8,
    ) [mask_len]u8 {
        return switch (self.hp) {
            .aes_128 => |*aes| blk: {
                var encrypted: [sample_len]u8 = undefined;
                aes.encrypt(&encrypted, &sample);
                break :blk encrypted[0..mask_len].*;
            },
            .aes_256 => |*aes| blk: {
                var encrypted: [sample_len]u8 = undefined;
                aes.encrypt(&encrypted, &sample);
                break :blk encrypted[0..mask_len].*;
            },
            .sm4 => |*schedule| schedule.encryptBlock(sample)[0..mask_len].*,
            .chacha => |hp_key| blk: {
                const counter = std.mem.readInt(u32, sample[0..4], .little);
                const nonce = sample[4..16].*;
                var mask: [mask_len]u8 = undefined;
                ChaCha20IETF.stream(&mask, counter, hp_key, nonce);
                break :blk mask;
            },
            .none => self.keys.headerProtectionMask(sample),
        };
    }
};

pub fn packetNonce(iv: [iv_len]u8, packet_number: u64) [iv_len]u8 {
    return common.packetNonce(iv, packet_number);
}

test "QUIC PreparedKeys cached header protection matches one-shot Keys" {
    const sample = [_]u8{0x5a} ** sample_len;
    inline for (.{
        Suite.aes_128_gcm_sha256,
        Suite.aes_128_ccm_sha256,
        Suite.aes_256_gcm_sha384,
        Suite.chacha20_poly1305_sha256,
        Suite.sm4_gcm_sm3,
        Suite.sm4_ccm_sm3,
    }) |suite| {
        const s: tls_secret.Secret = switch (suite.hash()) {
            .sha256 => .fromSha256([_]u8{0x31} ** 32),
            .sha384 => .fromSha384([_]u8{0x32} ** 48),
            .sm3 => .fromSm3([_]u8{0x33} ** 32),
        };
        const keys = try Keys.deriveChecked(suite, s, labels_v1);
        var prepared = PreparedKeys.init(keys);
        defer prepared.deinit();
        try std.testing.expectEqual(
            keys.headerProtectionMask(sample),
            prepared.headerProtectionMask(sample),
        );
    }
}
