//! macOS platform certificate verification through Security.framework.
//!
//! The SDK headers are declared manually because Zig's C importer currently
//! cannot translate this host's macOS SDK headers. The called ABI is stable
//! CoreFoundation/Security C API.

const std = @import("std");
const x509_verifier = @import("../verifier.zig");

const CFAllocatorRef = ?*const anyopaque;
const CFTypeRef = *const anyopaque;
const CFDataRef = *const anyopaque;
const CFStringRef = *const anyopaque;
const CFArrayRef = *const anyopaque;
const CFErrorRef = *const anyopaque;
const SecCertificateRef = *const anyopaque;
const SecPolicyRef = *const anyopaque;
const SecTrustRef = *const anyopaque;
const CFIndex = isize;
const CFStringEncoding = u32;
const Boolean = u8;
const OSStatus = i32;
const CFArrayCallBacks = opaque {};

const kCFStringEncodingUTF8: CFStringEncoding = 0x08000100;
const errSecSuccess: OSStatus = 0;

extern const kCFTypeArrayCallBacks: CFArrayCallBacks;

extern fn CFDataCreate(
    allocator: CFAllocatorRef,
    bytes: [*c]const u8,
    length: CFIndex,
) ?CFDataRef;
extern fn CFStringCreateWithBytes(
    allocator: CFAllocatorRef,
    bytes: [*]const u8,
    num_bytes: CFIndex,
    encoding: CFStringEncoding,
    is_external_representation: Boolean,
) ?CFStringRef;
extern fn CFArrayCreate(
    allocator: CFAllocatorRef,
    values: [*c]const ?*const anyopaque,
    num_values: CFIndex,
    callbacks: *const CFArrayCallBacks,
) ?CFArrayRef;
extern fn CFRelease(cf: ?*const anyopaque) void;

extern fn SecCertificateCreateWithData(
    allocator: CFAllocatorRef,
    data: CFDataRef,
) ?SecCertificateRef;
extern fn SecPolicyCreateSSL(
    server: Boolean,
    hostname: ?CFStringRef,
) ?SecPolicyRef;
extern fn SecTrustCreateWithCertificates(
    certificates: CFTypeRef,
    policies: CFTypeRef,
    trust: *?SecTrustRef,
) OSStatus;
extern fn SecTrustSetOCSPResponse(
    trust: SecTrustRef,
    response_data: ?CFTypeRef,
) OSStatus;
extern fn SecTrustEvaluateWithError(
    trust: SecTrustRef,
    error_out: *?CFErrorRef,
) Boolean;

pub const Options = struct {
    verify_host: bool = true,
    /// Reserved for cross-platform `Options` parity; Security.framework applies
    /// the system trust and revocation policy (plus any stapled OCSP response).
    check_revocation: bool = false,
};

pub const Verifier = struct {
    allocator: std.mem.Allocator,
    verify_host: bool,

    pub fn init(
        allocator: std.mem.Allocator,
        options: Options,
    ) !Verifier {
        return .{
            .allocator = allocator,
            .verify_host = options.verify_host,
        };
    }

    pub fn deinit(self: *Verifier) void {
        _ = self;
    }

    pub fn clientVerifier(self: *const Verifier) x509_verifier.TrustVerifier {
        return .{
            .verify_trust = verifyCallback,
            .context = @ptrCast(@constCast(self)),
        };
    }

    fn verifyCallback(
        context: ?*anyopaque,
        trust: x509_verifier.TrustContext,
    ) anyerror!void {
        const self: *const Verifier = @ptrCast(@alignCast(
            context orelse return error.MissingTrustContext,
        ));
        try self.verify(trust);
    }

    fn verify(self: *const Verifier, trust: x509_verifier.TrustContext) !void {
        if (trust.chain.len == 0) return error.EmptyCertificateChain;
        if (trust.chain.len > 32) return error.CertificatePathTooManyCertificates;

        const server_name = if (self.verify_host)
            trust.server_name orelse return error.MissingServerName
        else
            null;
        if (server_name) |name| {
            if (name.len == 0 or std.mem.indexOfScalar(u8, name, 0) != null) {
                return error.InvalidServerName;
            }
        }

        var certificates: [32]?*const anyopaque = undefined;
        var certificate_count: usize = 0;
        defer {
            for (certificates[0..certificate_count]) |certificate| {
                CFRelease(certificate);
            }
        }

        for (trust.chain) |der| {
            const data = CFDataCreate(
                null,
                der.ptr,
                @intCast(der.len),
            ) orelse return error.OutOfMemory;
            defer CFRelease(data);
            const certificate = SecCertificateCreateWithData(
                null,
                data,
            ) orelse return error.InvalidCertificate;
            certificates[certificate_count] = certificate;
            certificate_count += 1;
        }

        const array = CFArrayCreate(
            null,
            @ptrCast(&certificates),
            @intCast(certificate_count),
            &kCFTypeArrayCallBacks,
        ) orelse return error.OutOfMemory;
        defer CFRelease(array);

        var cf_hostname: ?CFStringRef = null;
        defer if (cf_hostname) |value| CFRelease(value);

        if (server_name) |name| {
            cf_hostname = CFStringCreateWithBytes(
                null,
                name.ptr,
                @intCast(name.len),
                kCFStringEncodingUTF8,
                0,
            ) orelse return error.OutOfMemory;
        }

        // Always require serverAuth EKU (`server = 1`); passing `cf_hostname = null`
        // disables hostname matching when `verify_host == false` without switching
        // the policy to clientAuth.
        const policy = SecPolicyCreateSSL(
            1,
            cf_hostname,
        ) orelse return error.OutOfMemory;
        defer CFRelease(policy);

        var trust_ref: ?SecTrustRef = null;
        if (SecTrustCreateWithCertificates(
            array,
            policy,
            &trust_ref,
        ) != errSecSuccess) {
            return error.CertificateUntrusted;
        }
        defer CFRelease(trust_ref);

        const stapled_ocsp: ?[]const u8 = trust.ocsp_response orelse blk: {
            if (trust.ocsp_responses) |responses| {
                if (responses.len > 0) break :blk responses[0];
            }
            break :blk null;
        };
        if (stapled_ocsp) |ocsp_der| {
            if (ocsp_der.len > 0) {
                const ocsp_data = CFDataCreate(
                    null,
                    ocsp_der.ptr,
                    @intCast(ocsp_der.len),
                ) orelse return error.OutOfMemory;
                defer CFRelease(ocsp_data);
                if (SecTrustSetOCSPResponse(trust_ref.?, ocsp_data) != errSecSuccess) {
                    return error.CertificateUntrusted;
                }
            }
        }

        var error_ref: ?CFErrorRef = null;
        const trusted = SecTrustEvaluateWithError(trust_ref.?, &error_ref);
        if (error_ref) |value| CFRelease(value);
        if (trusted == 0) return error.CertificateUntrusted;
    }
};
