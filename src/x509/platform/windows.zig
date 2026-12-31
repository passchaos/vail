//! Windows platform certificate verification through CryptoAPI.
//!
//! `CertGetCertificateChain` uses the Windows certificate stores and AIA
//! retrieval; `CertVerifyCertificateChainPolicy` applies the system SSL policy,
//! including enterprise-installed roots. Online revocation checking is enabled
//! when `Options.check_revocation` is true.

const std = @import("std");
const x509_verifier = @import("../verifier.zig");

const c = struct {
    const BOOL = i32;
    const DWORD = u32;
    const LONG = i32;
    const WCHAR = u16;
    const PCCERT_CHAIN_CONTEXT = ?*anyopaque;

    const CTL_USAGE = extern struct {
        cUsageIdentifier: DWORD,
        rgpszUsageIdentifier: ?*?[*:0]u8,
    };
    const CERT_USAGE_MATCH = extern struct {
        dwType: DWORD,
        Usage: CTL_USAGE,
    };
    const CERT_CHAIN_PARA = extern struct {
        cbSize: DWORD,
        RequestedUsage: CERT_USAGE_MATCH,
    };
    const CERT_CHAIN_POLICY_PARA = extern struct {
        cbSize: DWORD,
        dwFlags: DWORD,
        pvExtraPolicyPara: ?*anyopaque,
    };
    const CERT_CHAIN_POLICY_STATUS = extern struct {
        cbSize: DWORD,
        dwError: DWORD,
        lChainIndex: LONG,
        lElementIndex: LONG,
        pvExtraPolicyStatus: ?*anyopaque,
    };
    const SSL_EXTRA_CERT_CHAIN_POLICY_PARA = extern struct {
        cbSize: DWORD,
        dwAuthType: DWORD,
        fdwChecks: DWORD,
        pwszServerName: ?[*:0]u16,
    };

    const CERT_STORE_PROV_MEMORY: ?*const anyopaque = @ptrFromInt(2);
    const CERT_CHAIN_POLICY_SSL: ?*const anyopaque = @ptrFromInt(4);
    const AUTHTYPE_SERVER: DWORD = 0x00000002;
    const SECURITY_FLAG_IGNORE_CERT_CN_INVALID: DWORD = 0x00001000;
    const X509_ASN_ENCODING: DWORD = 0x00000001;
    const PKCS_7_ASN_ENCODING: DWORD = 0x00010000;
    const CERT_STORE_CREATE_NEW_FLAG: DWORD = 0x00002000;
    const CERT_STORE_ADD_ALWAYS: DWORD = 4;
    const CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT: DWORD = 0x40000000;

    extern "crypt32" fn CertCreateCertificateContext(
        dwCertEncodingType: DWORD,
        pbCertEncoded: [*]const u8,
        cbCertEncoded: DWORD,
    ) callconv(.winapi) ?*anyopaque;
    extern "crypt32" fn CertFreeCertificateContext(
        pCertContext: ?*anyopaque,
    ) callconv(.winapi) BOOL;
    extern "crypt32" fn CertOpenStore(
        lpszStoreProvider: ?*const anyopaque,
        dwEncodingType: DWORD,
        hCryptProv: usize,
        dwFlags: DWORD,
        pvPara: ?*const anyopaque,
    ) callconv(.winapi) ?*anyopaque;
    extern "crypt32" fn CertCloseStore(
        hCertStore: ?*anyopaque,
        dwFlags: DWORD,
    ) callconv(.winapi) BOOL;
    extern "crypt32" fn CertAddCertificateContextToStore(
        hCertStore: ?*anyopaque,
        pCertContext: ?*anyopaque,
        dwAddDisposition: DWORD,
        ppStoreContext: ?*?*anyopaque,
    ) callconv(.winapi) BOOL;
    extern "crypt32" fn CertGetCertificateChain(
        hChainEngine: ?*anyopaque,
        pCertContext: ?*anyopaque,
        pTime: ?*const anyopaque,
        hAdditionalStore: ?*anyopaque,
        pChainPara: *const CERT_CHAIN_PARA,
        dwFlags: DWORD,
        pvReserved: ?*anyopaque,
        ppChainContext: *?*anyopaque,
    ) callconv(.winapi) BOOL;
    extern "crypt32" fn CertFreeCertificateChain(
        pChainContext: ?*anyopaque,
    ) callconv(.winapi) void;
    extern "crypt32" fn CertVerifyCertificateChainPolicy(
        pszPolicyOID: ?*const anyopaque,
        pChainContext: ?*anyopaque,
        pPolicyPara: *const CERT_CHAIN_POLICY_PARA,
        pPolicyStatus: *CERT_CHAIN_POLICY_STATUS,
    ) callconv(.winapi) BOOL;
};

const CERT_STORE_PROV_MEMORY = c.CERT_STORE_PROV_MEMORY;
const CERT_CHAIN_POLICY_SSL = c.CERT_CHAIN_POLICY_SSL;
const AUTHTYPE_SERVER = c.AUTHTYPE_SERVER;
const SECURITY_FLAG_IGNORE_CERT_CN_INVALID = c.SECURITY_FLAG_IGNORE_CERT_CN_INVALID;

pub const Options = struct {
    verify_host: bool = true,
    /// When true, pass `CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT` to
    /// `CertGetCertificateChain` so CryptoAPI enforces revocation checks.
    check_revocation: bool = false,
};

pub const Verifier = struct {
    allocator: std.mem.Allocator,
    verify_host: bool,
    check_revocation: bool,

    pub fn init(
        allocator: std.mem.Allocator,
        options: Options,
    ) !Verifier {
        return .{
            .allocator = allocator,
            .verify_host = options.verify_host,
            .check_revocation = options.check_revocation,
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

        var server_name: ?[:0]u16 = null;
        defer if (server_name) |name| self.allocator.free(name);
        if (self.verify_host) {
            const name = trust.server_name orelse
                return error.MissingServerName;
            if (name.len == 0 or std.mem.indexOfScalar(u8, name, 0) != null) {
                return error.InvalidServerName;
            }
            server_name = try std.unicode.utf8ToUtf16LeAllocZ(
                self.allocator,
                name,
            );
        }

        const leaf_der = trust.chain[0];
        const leaf = c.CertCreateCertificateContext(
            c.X509_ASN_ENCODING | c.PKCS_7_ASN_ENCODING,
            leaf_der.ptr,
            @intCast(leaf_der.len),
        ) orelse return error.InvalidCertificate;
        defer _ = c.CertFreeCertificateContext(leaf);

        const store = c.CertOpenStore(
            CERT_STORE_PROV_MEMORY,
            0,
            0,
            c.CERT_STORE_CREATE_NEW_FLAG,
            null,
        ) orelse return error.OutOfMemory;
        defer _ = c.CertCloseStore(store, 0);

        for (trust.chain[1..]) |der| {
            const certificate = c.CertCreateCertificateContext(
                c.X509_ASN_ENCODING | c.PKCS_7_ASN_ENCODING,
                der.ptr,
                @intCast(der.len),
            ) orelse return error.InvalidCertificate;
            defer _ = c.CertFreeCertificateContext(certificate);
            if (c.CertAddCertificateContextToStore(
                store,
                certificate,
                c.CERT_STORE_ADD_ALWAYS,
                null,
            ) == 0) {
                return error.CertificateUntrusted;
            }
        }

        var chain_para: c.CERT_CHAIN_PARA = std.mem.zeroes(c.CERT_CHAIN_PARA);
        chain_para.cbSize = @sizeOf(c.CERT_CHAIN_PARA);
        const chain_flags: c.DWORD = if (self.check_revocation)
            c.CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
        else
            0;
        var chain: c.PCCERT_CHAIN_CONTEXT = null;
        if (c.CertGetCertificateChain(
            null,
            leaf,
            null,
            store,
            &chain_para,
            chain_flags,
            null,
            &chain,
        ) == 0) {
            return error.CertificateUntrusted;
        }
        defer c.CertFreeCertificateChain(chain);

        var ssl_para: c.SSL_EXTRA_CERT_CHAIN_POLICY_PARA =
            std.mem.zeroes(c.SSL_EXTRA_CERT_CHAIN_POLICY_PARA);
        ssl_para.cbSize = @sizeOf(c.SSL_EXTRA_CERT_CHAIN_POLICY_PARA);
        ssl_para.dwAuthType = AUTHTYPE_SERVER;
        if (self.verify_host) {
            ssl_para.pwszServerName = server_name.?.ptr;
        } else {
            ssl_para.fdwChecks = SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
        }

        var policy_para: c.CERT_CHAIN_POLICY_PARA =
            std.mem.zeroes(c.CERT_CHAIN_POLICY_PARA);
        policy_para.cbSize = @sizeOf(c.CERT_CHAIN_POLICY_PARA);
        policy_para.pvExtraPolicyPara = @ptrCast(&ssl_para);

        var status: c.CERT_CHAIN_POLICY_STATUS =
            std.mem.zeroes(c.CERT_CHAIN_POLICY_STATUS);
        status.cbSize = @sizeOf(c.CERT_CHAIN_POLICY_STATUS);
        if (c.CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL,
            chain,
            &policy_para,
            &status,
        ) == 0) {
            return error.CertificateUntrusted;
        }
        if (status.dwError != 0) return error.CertificateUntrusted;
    }
};
