# Performance and implementation log

This file preserves the detailed implementation notes and benchmark results that used to live in the README. It is a historical engineering log, not a current API reference. See `docs/benchmarks.md` for methodology and `docs/compatibility.md` for supported features.

## Pure-Zig cryptography

Vail's cryptographic implementation is entirely Zig and does not require a C,
C++, or Rust crypto library. SHA-256 uses Zig's standard implementation, while
RFC 8879 Brotli uses the sibling pure-Zig Vort package. TLS and
QUIC AES-128-GCM/AES-256-GCM keys retain a reusable pure-Zig context that caches
the expanded AES key and GHASH table, avoiding per-record key-dependent setup.
SM2, SM3, and SM4 are implemented in Vail. P-384 ECDSA verification uses a
specialized public-input width-10/width-6 wNAF path with bounded sparse
entries read directly from six scalar limbs, a binary-GCD scalar inverse, and
a projective final `r`/`r+n` check. Positive affine and Jacobian wNAF table
entries are passed by pointer, materializing a temporary only when the Y
coordinate must be negated. Linux x86_64 BMI2/ADX builds embed
s2n-bignum-derived Montgomery-Jacobian add, mixed-add, and doubling schedules;
other targets use the corresponding pure-Zig formulas. P-384
signing uses a constant-schedule four-table 6-bit fixed-base comb with
full-table selection, fixed-work deterministic-nonce candidate handling, a
fixed-width scalar inverse, and explicit temporary/register wiping. The
x86_64 path embeds the formally verified s2n-bignum P-384 Montgomery field
inverse and generic six-limb modular inverse schedules; the portable fallback
uses fixed-window Fermat inversion and the same pure-Zig Montgomery scalar
kernel. SHA-384 uses the same in-tree AVX compressor as SHA-512 with its own IV
and 48-byte output, while RFC 6979 retains each derived HMAC ipad/opad state
across adjacent K/V operations. Fixed-width nonce, digest, private-key, and
affine-x conversion bypass the generic wide field decoder. With fresh secure
nonce noise inside both timed loops, a direct old/new comparison reduced the
Vail median from 43,894 ns to 38,420 ns, or 12.47%. Sixteen fixed-CPU,
order-balanced samples then measured 38,490 ns for Vail signing against
66,210 ns for AWS-LC, a 41.87% latency reduction or 1.72x throughput. A
six-quartet fixed-CPU-14 comparison reduced verification from 124,854.2 ns to
123,971.9 ns when dense digit arrays were replaced with sparse limb-window
recoding, a 0.707% improvement. Passing positive table entries by pointer then
reduced 123,988.2 ns to 123,251.6 ns, another 0.594%, with all six quartets
favoring each retained change. Six clean final A-B-B-A quartets measured
123,352.0 ns for Vail against 155,349.4 ns for AWS-LC with a parsed public key,
giving Vail 20.597% lower latency and about 1.2594x throughput.
`interop-openssl-p384-sign` independently verifies a Vail-generated signature
with OpenSSL. Run `zig build -Doptimize=ReleaseFast bench-p384-sign` and
`zig build bench-aws-lc-p384-sign` for the isolated signing comparison,
`zig build -Doptimize=ReleaseFast bench-p384-one-shot` for the isolated
verifier, or `bench-p384-verify` and `bench-aws-lc-p384` for the component
matrix.
P-384 ECDH reuses the signer comb for fixed-base public-key recovery and an
embedded, formally verified s2n-bignum Montgomery-Jacobian scalar multiplier
for arbitrary peer points. On AVX2/BMI2/ADX targets, each signed 5-bit window
still reads all 16 Jacobian table entries in order, while YMM equality masks and
`vpblendvb` select all 18 limbs; BMI2/ADX-only targets retain the scalar
`cmov` scan. Both paths remain constant-time in the private scalar and
explicitly clear secret temporaries, vector registers, and assembly stack
frames. A fair raw-private-key comparison includes canonical parsing inside
both implementations' timed public and shared operations. Sixteen fixed-CPU,
ABBA-order samples measured 28,957.8 ns for Vail public-key recovery versus
81,472.4 ns for AWS-LC, a 64.457% latency reduction. One-shot shared-secret
derivation measured 113,664.5 ns for Vail versus 196,926.2 ns for AWS-LC, a
42.281% latency reduction. The vector table selection itself reduced Vail's prior
116,275.5 ns median by 2.5%. A direct six-limb private-key decode candidate
regressed public-key recovery by 2.33% and was removed. Run `bench-p384-ecdh`
and `bench-aws-lc-p384-ecdh` for the isolated comparison.

On the 2026-11-14 Jetson AGX Thor ARM64 host, the P-384 Montgomery-Jacobian
point operations and secret field inverse were switched to the s2n-bignum
AArch64 schedules. Three repeated `bench-p384-verify` / `bench-aws-lc-p384`
runs produced these medians (single-run samples, not ABBA quartets):

| P-384 operation | Vail | AWS-LC | Result |
| --- | ---: | ---: | --- |
| Verify, SHA-384 | 187,737 ns | 240,796 ns | Vail 22.0% lower |
| Sign, SHA-384 | 85,664 ns | 93,550 ns | Vail 8.4% lower |
| Secret field inverse component | 2,522 ns | 50,711 ns (std portable) | 20.1x faster |

The field inverse change alone reduced the sign path from 132,592 ns to
85,664 ns. The point-kernel change reduced verification from 611,324 ns to
187,737 ns (3.26x). The portable formulas remain the Debug/ReleaseSmall
fallback and the differential oracle.

The same AArch64 scalar-multiplication schedule reduced P-384 ECDH
shared-secret derivation from 922,987 ns to 180,165 ns (5.12x), versus
AWS-LC 299,142 ns on the same host, a 39.8% reduction. Public-key recovery
remained 48,129 ns versus AWS-LC 119,766 ns, a 59.8% reduction.

A fixed-width, allocation-free
P-521 verifier fills the curve left unimplemented by Zig std 0.16: it uses
9×58-bit reduction modulo the `2^521-1` field prime, Montgomery arithmetic
modulo the subgroup order, and Jacobian joint scalar multiplication. The final
ECDSA x-coordinate check stays projective and uses the P-521 `n < p < 2n`
relation to avoid an otherwise mandatory field inversion; scalar loops update
their 216-byte projective accumulator in place. Field squaring evaluates its 45
unique products in output-coefficient order, keeping one `u128` accumulator
live at a time, and uses the proven 62-bit radix carry bound instead of
maintaining unnecessary wide carry words. The public square is shared across
point formulas to keep the hot verifier below the instruction-cache footprint
of fully inlined copies; the private square uses the same schedule with fixed
folding passes and no secret-dependent branches. Public scalar inversion batches
binary-GCD trailing-zero removal and divides its modular coefficients by up to
64 powers of two per pass. Verification stores only bounded non-zero wNAF
digits and reads each window directly from the nine scalar limbs, avoiding two
522-entry zero-filled arrays and whole-value shifts on every bit. One-shot
verification combines
the shared width-12 generator table with a 16-entry width-6 cached-Jacobian
table for the supplied public key; table construction reuses both the fixed
`2Q` point's and each preceding odd multiple's `Z²` and `Z³`, while the same
cached powers avoid recomputation during joint scalar multiplication. Signed
wNAF selection passes positive affine and cached table entries by reference and
materializes only a negated Y coordinate, avoiding whole-entry copies. The
recurrence adds `(2i-1)Q` to `2Q`; because a validated non-identity P-521 point
has prime order far above every table coefficient, these operands cannot be
identities, equal, or inverses. ReleaseFast therefore uses the incomplete
cached addition while ReleaseSafe asserts those public invariants. It accepts
compressed or uncompressed SEC1 keys and verifies SHA-224/256/384/512 ECDSA
signatures used by certificates, CRLs, OCSP responses, and TLS 1.2/1.3
CertificateVerify. A 216-byte `PublicKey` validates and decodes SEC1 once while
retaining one-shot table construction, providing a low-memory repeated-use
option. A caller-owned 38 KiB `PreparedVerifier` retains the public
key's width-10 wNAF odd multiples while sharing a compile-time fixed-generator
table for repeated verification and prepares in about 0.230 ms. An explicit
608 KiB `ThroughputPreparedVerifier` uses width-14 tables and about 3.88 ms of
preparation for maximum long-lived-key throughput. A 5.75 KiB
`CompactPreparedVerifier` retains a width-6 cached-Jacobian table, prepares in
about 0.0095 ms, and reduces setup cost for short batches.
Bundle path verification uses the compact form to share one P-521 table across
certificate and issuer-signed OCSP authentication without allocation.
The same validated point and constant-time full-table comb implementation now
provides P-521 public-key recovery and ECDH shared-secret derivation. TLS 1.2
and TLS 1.3 can negotiate the standard `secp521r1` (`0x0019`) named group in
either role;
`interop-openssl-p521-kx-server` and `interop-openssl-p521-kx-client` force
OpenSSL to use P-521 for TLS 1.3, while the corresponding
`interop-openssl-tls12-p521-kx-*` gates check both TLS 1.2 directions.
Public-key recovery reuses a compile-time generator table and measures about
70.0 us. One-shot ECDH uses a dedicated four-table 3-bit comb with only 32
precomputed public points and measures about 290.1 us, including construction
of that table, versus roughly 1.206 ms for this machine's OpenSSL
`speed ecdhp521`, or about a 4.16x lead. An earlier eleven-round 3-bit/4-bit
comparison selected the smaller table in ten rounds. Signing keys
retain a caller-owned 6-bit hot table because an eleven-round A/B showed that
forcing signing onto the shared read-only table regressed its hot path by about
3%.
Clients advertise `ecdsa_secp521r1_sha512`, and the built-in TLS signer now
supports caller-owned P-521 key pairs. Private operations use a four-table,
6-bit fixed-base comb, branchless Jacobian doubling and mixed addition under
the comb's disjoint-bit invariant, full-table masked selection, weakly reduced
Mersenne-field values with canonicalization only at the public boundary, and
constant-time scalar Montgomery arithmetic. TLS obtains a fresh 521-bit nonce
from the caller's `std.Io` for every signature. The direct allocation-free
signing API also accepts an explicit canonical nonce for deterministic vectors
and controlled callers. A single-use `PreparedNonce` can move `k·G` and
`k⁻¹` off the online signing path; `signPrepared` consumes and wipes it before
hashing the message and rejects every reuse attempt. A matching one-use TLS
Signer variant brings the same behavior to CertificateVerify; callers must
replace its consumed nonce before another handshake. Key pairs can be loaded
from strict RFC 5915
ECPrivateKey or PKCS#8 `id-ecPublicKey`/`secp521r1` DER, with any embedded
public point checked against the derived key. Public verification retains its
faster variable-time wNAF path.
The shared X.509-family verifier additionally accepts the parameter-free NIST
ECDSA-with-SHA3-224/256/384/512 AlgorithmIdentifiers for P-256, P-384, and
P-521 issuers. This covers certificate, CRL, and OCSP signatures through the
same strict compatibility parser; these algorithms are not advertised as TLS
CertificateVerify schemes because TLS defines no corresponding codepoints.
RSA-PSS with SHA3-224/256/384/512 is supported with matching MGF1 hashes and
digest-length salts. RSA PKCS#1 v1.5 supports the four corresponding NIST
signature OIDs and strictly validates the recovered EMSA padding and
DigestInfo; both the parameter-free standard form and OpenSSL's empty-NULL
DigestInfo/SignatureAlgorithm encoding are accepted.
RSA-PSS and PKCS#1 v1.5 additionally support SHA-512/224 and SHA-512/256 for
the direct RSA API and the shared X.509-family certificate, CRL, and OCSP
verifier. PSS requires matching MGF1 and digest-length salts, while PKCS#1
v1.5 uses the RFC 8017 DigestInfo OIDs. These algorithms are intentionally not
offered for TLS CertificateVerify because TLS defines no SignatureScheme
codepoints for them.
RFC 8692 RSA-PSS-SHAKE128/256 and ECDSA-SHAKE128/256 AlgorithmIdentifiers are
also supported with strictly absent parameters. RSA-PSS uses 32/64-byte
message digests and salts and applies SHAKE natively as its variable-length
MGF rather than wrapping it in MGF1. Dedicated SHAKE-constrained RSA public and
private keys retain that exact profile. These algorithms are X.509-family and
direct RSA API capabilities only; TLS defines no corresponding
SignatureScheme codepoints.
TLS_AES_128_CCM_SHA256, TLS_AES_128_CCM_8_SHA256, and TLS_SM4_CCM_SM3 use a
generic 12-byte-nonce pure-Zig CCM core. AES-CCM shares one expanded AES key
between CBC-MAC and counter-mode encryption, and its fused payload loop
evaluates one CBC-MAC block and one counter block together with Zig's
two-block AES primitive. On the same
1,200-byte QUIC workload, this reduced seal from 1,730 ns to 1,120 ns and
open+seal from 3,465 ns to 2,170 ns relative to separate MAC/CTR passes. TLS
enforces conservative key-usage limits, while QUIC accepts only full-tag CCM.
OpenSSL 3.6.3 exercises both AES-CCM suites in client and server directions.
rustls's AWS-LC provider does not instantiate either TLS suite, and AWS-LC's
public CCM AEADs are the Bluetooth/Matter `L=2`, 13-byte-nonce variants rather
than TLS's `L=3`, 12-byte-nonce construction, so no mismatched primitive timing
is presented as an AWS-LC comparison.

On x86_64 targets with AVX2, VAES, and VPCLMULQDQ, the prepared AES-GCM path
uses two-lane AES-CTR and 16-block aggregated GHASH. AArch64 targets with the
AES/PMULL extension use the same 16-block reduction schedule with independent
PMULL products; other targets retain the portable Zig standard-library path.
Clean, order-balanced ReleaseFast runs on an Intel Core i9-13900K pinned to
CPU 14 produced these medians over 1,200-byte QUIC payloads. The AWS-LC side
uses its out-of-place scatter/gather APIs, so neither implementation is charged
an extra plaintext, ciphertext, or tag copy:

| Operation | Pure Zig | AWS-LC | Speedup |
| --- | ---: | ---: | ---: |
| AES-128-GCM seal | 187.5 ns | 241 ns | 1.29x |
| AES-128-GCM open+seal | 378 ns | 480 ns | 1.27x |
| AES-256-GCM seal | 206.5 ns | 276 ns | 1.34x |
| AES-256-GCM open+seal | 418 ns | 545 ns | 1.30x |

On an ARM64 host, seven fixed-binary pairs over 85-byte short packets reduced
prepared AES-128 seal/open medians from 206/283 to 135/217 ns and AES-256 from
220/334 to 166/270 ns, with every pair faster. Nine fixed-binary 1,149-byte
QUIC DATAGRAM receive pairs reduced the median from 2,752 to 2,606 ns/packet
(5.31%, 9/9 wins). The compact runtime-loop implementation adds about 23 KiB
to the complete netz receive benchmark, rather than the roughly 301 KiB of the
rejected fully unrolled prototype.

A 2026-10-09 ARM64 follow-up groups four independent PMULL products before
folding them into the runtime-loop accumulator. Seven order-alternated,
CPU-0, fixed-binary pairs over 1,200-byte QUIC payloads reduced prepared
AES-128-GCM seal from 888 to 851 ns/op (4.17%, 6/7 wins) and combined open plus
seal from 1,780 to 1,700 ns/op (4.49%, 7/7 wins). Nine corresponding netz
in-place DATAGRAM receive pairs, each with 500 warmups and 10,000 batches of
54 1,149-byte packets, reduced the median from 2,689 to 2,646 ns/packet (1.60%,
9/9 wins). The complete receive benchmark's ELF `.text` grew by only 776 bytes;
tail widths remain in the compact runtime loop rather than instantiating every
width as in the rejected fully unrolled design. The fixed Vail binary hashes
were `5f31d6ccceed4ea5d0e167d911612df8f9290643411610b7277b6015dab9e2a1`
and `d4790dc20fb2824ec1ca0ef8bab4afda054f5d420db0593f78be5ba9b7e65428`;
the netz receive binaries were
`61ac4cd751b7bd8287ef21596919df76b3dc278097023e96914ffdb7c91cdb13`
and `270ea2e206430f27a53babf8ee6d590d720f5b1c2e5aacecb30ff000e0cdf687`.

A second ARM64 step keeps byte-reversed message blocks, cached GHASH powers,
and unreduced products in two-lane NEON values through PMULL accumulation,
eliminating scalar loads, reversals, and general/SIMD-register transfers from
the inner loop. Seven clean CPU-0 fixed-binary pairs reduced the same
1,200-byte AES-128-GCM seal median from 851 to 763 ns/op (10.34%) and combined
open plus seal from 1,699 to 1,527 ns/op (10.12%), with every pair faster.
Nine corresponding netz state-service pairs reduced 1,149-byte DATAGRAM receive
from 2,641 to 2,565 ns/packet (2.88%, 9/9 wins), while seven caller-buffer
delivery pairs moved from 2,681 to 2,618 ns/packet (2.35%, 7/7 wins). The netz
benchmark ELF `.text` increased by 252 bytes. The fixed Vail binary hashes were
`d4790dc20fb2824ec1ca0ef8bab4afda054f5d420db0593f78be5ba9b7e65428`
and `cc60e806dc7132be2630a834eef4cd9c68dcd490a23f10c3fa32bea857b201cc`;
the netz receive binaries were
`270ea2e206430f27a53babf8ee6d590d720f5b1c2e5aacecb30ff000e0cdf687`
and `cce686dfd90cbb5a31d05b97650398f356814f536319abf6c600f49999348f45`.

ChaCha20-Poly1305 uses a prepared pure-Zig core on x86_64 AVX2 and aarch64
NEON targets. It emits eight ChaCha blocks together on AVX2 and four on NEON,
derives the Poly1305 one-time key in the first wide batch, and uses a
word-transposed eight-lane state plus a vectorized output transpose that XORs
payload bytes without materializing a separate 512-byte keystream. It
authenticates up to eight 16-byte blocks at once with 26-bit limbs. The
Poly1305 front end decodes input through paired 64-bit Zig vectors, computes
`r^3`/`r^4` and `r^5` through `r^8` in parallel groups, combines short padded
TLS/QUIC headers with ciphertext, stores `r^1` through `r^4` directly in the
limb-major SIMD layout consumed by the four- and eight-block kernels, and
batches a final ciphertext block with the length block whenever that removes
serial tail multiplications. For the common 1,200-byte QUIC payload with a
17-to-32-byte header, it assembles the combined `r^1` through `r^8` eight-lane
vector once per packet. Message and power lanes retain AVX2's native
`0,2,1,3` unpack order within each four-block half, removing four `vpermq`
instructions from every eight-block batch. The 78 authenticated blocks are
scheduled as one six-block prefix and nine eight-block batches, all reusing
that combined power vector. The prefix and final batch load their two 64-byte
halves directly, avoiding 128 bytes of staging copies while performing the
minimum ten polynomial reductions. Both the four-block prefix core and
eight-block bulk core execute two ChaCha double rounds per loop iteration, and
prepared QUIC keys retain the parsed ChaCha key words across packets. Tag
finalization uses two native 64-bit carry chains. Exact in-place opening retains
the first three payload keystream blocks generated beside the one-time Poly1305
key and reuses them only after tag verification. Disjoint-buffer opening uses
the faster encryption traversal for tentative plaintext and securely clears
the complete output before reporting authentication failure. QUIC nonce
construction XORs the packet number as one native 64-bit word, and keeping
authentication in a separate call bounds register pressure in the ChaCha hot
path. Other targets retain Zig std. Current ReleaseFast measurements on the
same 1,200-byte QUIC workload pinned to one CPU are:

| Operation | Zig std | Prepared Zig | Speedup |
| --- | ---: | ---: | ---: |
| ChaCha20-Poly1305 seal | 1,906.0 ns | 609.8 ns | 3.13x |
| ChaCha20-Poly1305 open+seal | 3,822.5 ns | 1,222.5 ns | 3.13x |

Twelve measurements per implementation, grouped into six clean CPU14 A-B-B-A
quartets, measured means of 617.675 ns for Vail versus 620.179 ns for AWS-LC
seal, 618.384 ns versus 618.816 ns for open, and 1,235.397 ns versus 1,242.060
ns for open+seal. The pure-Zig seal and round-trip paths led by 0.404% and
0.536%; the 0.070% open-only difference is treated as noise rather than a
performance claim. Both harnesses perform the same warmup, keep nonce
construction outside the timed primitive, use identical key, nonce, AAD, and
payload bytes, and consume the same ciphertext, tag, and plaintext bytes inside
the timed loops. All inputs are hidden behind optimization barriers and the
complete-run checksums agree. The corrected AWS-LC benchmark uses
`seal_out_of_place_scatter` and `open_separate_gather`; older results that
included three extra AWS-side buffer copies or asymmetric nonce construction
are no longer used. The retained
Poly1305 batching reduced a clean 629/1,264 ns Vail baseline to about
620/1,241 ns. Reusing the combined eight-lane powers first reduced
621.2/1,242.8 to 619.8/1,241.6 ns; retaining the hardware-native lane order then
reduced that to 612.8/1,226.8 ns in a separate 12-sample old/new comparison.
A fixed 192 + 512 + 496 byte ChaCha traversal regressed seal by 4--6 ns, while
precomputing the scaled `5r` limbs changed seal by 0.000% and open+seal by only
0.081%. Splitting each eight-lane product into serial four-lane halves was about
2.7% slower, and a five-by-sixteen-block schedule nearly doubled the hot
function's code size and also regressed in paired trials; all four candidates
were removed. Constructing the final 48-byte ciphertext tail and length block
directly as eight 64-bit lanes added about 23 retired instructions per seal and
regressed a six-quartet mean from 615.333 ns to 615.667 ns. Splitting the
1,200-byte authenticator out of the generic function produced the same
hot-path instructions, while a two-batch Poly1305 loop unroll grew that
function by about 1.4 KiB and added about 14 instructions per seal. These
candidates were also removed. Full, five-double-round, and single-double-round
ChaCha unrolls, 64-byte function alignment, a 17-byte AAD special case, and a
larger context with pre-broadcast key lanes likewise failed paired gates and
were removed. Splitting disjoint and in-place opening, returning the computed
tag in a vector register, and marking authentication failure unlikely all
passed the correctness oracle but failed the paired performance gate and were
removed. AES-GCM medians and the 736-byte prepared-key footprint remain
unchanged by the ChaCha path.

X25519 public-key recovery uses an in-tree fixed-base kernel on Linux x86_64
AVX2/BMI2/ADX targets. Other targets use a dedicated five-group, four-column
Edwards25519 comb with 13 windows. Every secret digit in that portable path
scans all 16 entries in a limb-major vector layout, the first selected point
initializes the accumulator directly, and the final point is projected with
`u = (Z + Y) / (Z - Y)`. The 11.25 KiB affine/cached table is generated by a
checked-in pure-Zig tool and stored as constants so ordinary builds do not
evaluate curve inversions at compile time. The portable Ed25519 prepared
verifier retains its separate four-group, five-column base table; sharing the
smaller X25519 table regressed online verification and was removed. RFC 7748
key pairs, the 1,000-step iterated vector, Ed25519 signing/verification, and
deterministic differential cases are checked against Zig's implementations.

On the 2026-10-15 Jetson AGX Thor ARM64 host, eight CPU-0 fixed-binary ABBA arms
compared the former 4x5x13 X25519 table
(`1278dd8bcaf54744bc68f2561f3519177063548a5c28a22fec340f30843dd17c`)
with the retained 5x4x13 table
(`5a1744291e85d9f8293a0914e7dd88257f5857289f33b68be5c113a4e64ab5e3`).
The old medians were 26,091--26,105 ns and the new medians were
19,283--19,301 ns; midpoint medians fell from 26,096 to 19,287.5 ns (26.1%),
with every candidate arm faster. A separate eight-arm in-memory TLS client
handshake comparison used baseline/candidate SHA-256 values
`aa6138187c4133f1fff4b2adeeec9444f5a80bfd2aa5fdca3e9d36fdc12873dc`
and `2042448fef1db4d2be9a44453bebe7ba8deea1f8f194efb16a1cb6ffec327560`.
Its midpoint median fell from 109,244.5 to 101,980 ns (6.65%), with every
candidate arm faster and identical ClientHello/server-flight/Finished lengths
and checksum. The same-host AWS-LC reference measured about 9,915 ns for public
key recovery and 41,210 ns for arbitrary-point shared secret, versus about
19,290 and 49,460 ns for Vail, so ARM64 still has concrete fixed- and
variable-base optimization gaps. A cross-process Quinn handshake block run was
too scheduler-sensitive to attribute an end-to-end change and is not used for
the performance claim.

Linux ARM64 ReleaseFast/ReleaseSafe now also use an embedded constant-time
arbitrary-point ladder derived from the formally verified s2n-bignum schedule
(Apache-2.0 OR ISC OR MIT-0). The self-contained function masks the peer's high
bit, clamps the scalar, performs a fixed 251-step ladder plus three final
doublings and constant-schedule inversion, then clears its complete 320-byte
secret stack and caller-saved general-purpose registers. Debug and ReleaseSmall
retain the portable implementation as an independent oracle and size-oriented
fallback. Eight CPU-0 fixed-binary ABBA arms compared portable/candidate
SHA-256 values
`d54cccdc04cc230dcf09de401659232d48bf04c0215a87198f89cfa79b3b3920`
and `c908fc3c027b8c5b5bf77a8f7139e71017b49f255669c8fbac6f600a5b457e87`.
Under the same thermally throttled window, midpoint medians fell from 97,889 to
56,310 ns (42.5%), with every candidate arm faster; unthrottled samples moved
48,818 to about 28,100 ns with the same ratio. The isolated candidate is also
about 31.8% below the same-host AWS-LC 41,210 ns reference. A separate
5,000-iteration in-memory TLS client handshake comparison used baseline and
candidate SHA-256 values
`2042448fef1db4d2be9a44453bebe7ba8deea1f8f194efb16a1cb6ffec327560`
and `deab068fc9b6d087ca85cb1cd0ced073b32e61af2609a3203adaa97f285a9774`;
its midpoint median fell from 102,013 to 80,991.5 ns (20.6%), again with every
candidate arm faster and identical wire lengths/checksum. A 997-Hz profile
captured 2,828 samples with zero loss: 94.4% remained in the fixed ladder loop,
5.4% in inversion, and only 0.2% in the wrapper, all-zero check, and explicit
clearing. The primitive and TLS benchmark ELF `.text` grew by 4,152 and 9,428
bytes respectively. Cross-process Quinn blocks remained host-load-sensitive
and are retained as passing interoperability controls rather than causal
latency evidence.

The ARM64 fixed-base follow-up embeds the companion s2n-bignum schedule and its
48,576-byte affine table. It absorbs 63 signed four-bit windows through
constant-time table selection, converts the final Edwards point back to the
Montgomery X coordinate with constant-schedule inversion, and clears its full
448-byte secret stack plus caller-saved GPRs before returning. Debug and
ReleaseSmall continue to use the 11.25 KiB portable table. Eight CPU-0
fixed-binary ABBA arms compared portable/candidate SHA-256 values
`5a1744291e85d9f8293a0914e7dd88257f5857289f33b68be5c113a4e64ab5e3`
and `cd74d39efeb2688624706cf722e11bf884c12bb712de8da5fb45c9938413d6a6`.
Public-key recovery midpoint medians fell from 19,289.5 to 7,829 ns (59.4%),
with every candidate arm faster; the candidate is about 21.0% below the
same-host AWS-LC 9,915 ns reference. A 5,000-iteration in-memory TLS client
comparison used baseline/candidate SHA-256 values
`deab068fc9b6d087ca85cb1cd0ced073b32e61af2609a3203adaa97f285a9774`
and `6a646e1472fcb100c8d324be7aa2d64addefc3f41fcb7dde10086abd5e622a25`;
its midpoint median fell from 81,138 to 69,570.5 ns (14.3%), again with every
candidate arm faster and identical wire lengths/checksum. A zero-loss 997-Hz
profile attributed 81.9% of 800 samples to the fixed window loop and 18.1% to
inversion; wrapper and explicit clearing stayed below the reporting threshold.
The primitive and TLS benchmark ELF `.text` grew by 17,816 and 55,900 bytes.
Two mirrored fixed-Quinn-server blocks reduced complete netz-client P50 by
0.4% and 4.9% even though the Quinn controls were slower in both candidate
blocks. These are supporting same-host workload results, not a universal
cross-stack latency claim.

Fixed-CPU independent-binary measurements on the same i9-13900K produced these
representative x86_64 medians:

| X25519 operation | Zig std | Vail | AWS-LC |
| --- | ---: | ---: | ---: |
| Public-key recovery | 32,733 ns | 5,497 ns | 6,117 ns |
| Arbitrary-point shared secret | 35,965 ns | 18,712 ns | 18,960 ns |

The fixed-base path is about 5.95x faster than Zig std and has 10.14% lower
latency than AWS-LC at the median. Its signed radix-16 recoder derives each
carry-out directly from the current nibble's high bit, avoiding a comparison
dependency on the previous digit. The eight-entry table selection still scans
every entry, but combines each YMM equality mask with three memory-source
`vpand` operations and accumulates with `vpor`; the first entry initializes the
accumulators directly, and the vector one constant is hoisted out of the loop.
The complete secret stack, vector state, and secret-bearing caller-saved
registers are explicitly cleared. A fixed-CPU old/new binary comparison
measured 5,778.5 ns before these changes and 5,499 ns after, a 4.84%
reduction. Linux x86_64 AVX2/BMI2/ADX builds use this in-tree constant-time
four-limb implementation derived from the formally verified s2n-bignum
instruction schedule. An output-buffer API lets TLS, HPKE, and hybrid key
exchange avoid an intermediate result copy; other targets retain the Zig std
implementation.
Sixteen fixed-CPU-14 samples per implementation, grouped into eight A-B-B-A
quartets, put this arbitrary-point path about 1.31% ahead of AWS-LC at the
median while making it about 1.92x faster than the previous Zig std path.
Every retained run observed zero non-idle scheduler ticks on sibling CPU 15;
contaminated quartets were discarded. A separate old/new comparison measured
18,786.6 ns before replacing the public loop counter's load/subtract/store plus
reload/compare sequence and 18,714.3 ns after, a 0.385% reduction across six
clean quartets. The memory `decq`/`cmpq` pair removes about 752.5 retired
instructions per shared secret without changing the fixed iteration count or
secret-dependent instruction and address trace. An earlier hardening A/B
measured 18,755.5 ns before full-frame/register clearing and 18,746 ns after,
which is within run-to-run noise. Reusing one ladder-step body
instead of alternating between two identical expanded bodies reduced the
complete assembly routine from about 31.0 KiB to 25.8 KiB and improved its
instruction-cache locality without changing its fixed iteration count. Run
`zig build -Doptimize=ReleaseFast bench-x25519` and
`zig build bench-aws-lc-x25519` for the full comparison, or
`bench-x25519-shared` and `bench-aws-lc-x25519-shared` for isolated
arbitrary-point measurements.

Additional fixed-CPU experiments kept the scalar `cmov` schedule. Replacing
the eight per-step selections with fixed-address AVX2 XOR-mask selections
increased the median from 18,777 ns to 18,838.5 ns across eight clean A-B-B-A
quartets. Folding each explicit candidate load into a memory-source `cmov`
increased a four-quartet median from 18,781.5 ns to 18,863.5 ns. Precomputing
adjacent-bit equality and consuming it with a public-index memory `bt` passed
the X25519 differential oracles, but raised isolated latency to 21,099 ns.
These candidates and an earlier direct memory-`bt` bit extractor were removed;
the latter was also slightly slower in eight clean quartets. Biasing the loop
counter by pre-shifting the scalar retired another 246 instructions but
regressed latency by about 1.1%; retaining the counter in a register for the
loop comparison was about 1.3% slower. Replacing the reduction's fixed
multiplication by 19 with two dependent LEAs shortened the assembly core by 40
bytes but was roughly 1.6% slower. Aligning the main ladder loop to a 16-byte
boundary changed a 12-sample mean by only +0.004%. All of these candidates were
removed. The retained scalar schedule keeps every secret-path address fixed
and remains the fastest measured variant on the primary target.

ML-KEM-512/768/1024 are implemented in-tree from the Zig standard-library
construction; none links a C or Rust cryptographic runtime. On Linux x86_64
with AVX2, the hot paths use embedded, formally verified
s2n-bignum/mlkem-native instruction schedules for native-order NTT/INTT,
cached k=2/k=3/k=4 pointwise products, serialization, Montgomery
conversion, modular normalization, public-matrix rejection sampling, and
ciphertext d4/d5/d10/d11 compression and decompression. The compression ABI,
constant tables, and generated assembly schedules are isolated in their own
module; the portable Zig implementation remains both the non-AVX2 fallback and
the differential oracle. SHA3-256, SHA3-512, and the long-input SHAKE256 KDF
share the same in-tree, formally verified single-lane AVX2 Keccak permutation;
ML-KEM-512 encapsulation keeps Zig std's faster one-block SHA3-512 path. The
SHAKE128 matrix expansion and eta=2/eta=3 noise generation use the tuned
four-way Keccak-f1600 schedule, while the unavoidable single matrix lane for
k=3 uses the shared AVX2 sponge and centered-binomial decoding is vectorized.
ML-KEM-512 samples its contiguous secret and error polynomials in one four-lane
eta=3 batch. For a 3x3 matrix, two complete four-lane batches are followed by
one scalar Keccak lane with AVX2 rejection sampling instead of computing three
duplicate padding lanes; the 2x2 and 4x4 matrices map exactly to complete
batches. Public matrix-expansion states are not needlessly scrubbed; secret
Keccak states, noise buffers, point-product caches, and secret polynomials are
explicitly wiped. Public rejection sampling remains variable-time. Other
targets retain the portable Zig implementation.

Twelve measurements per implementation from six clean CPU14 A-B-B-A quartets
produced these means. Key generation and encapsulation obtain fresh operating-
system randomness inside both timed loops; decapsulation uses the same valid
fixed ciphertext throughout each process:

| Parameter set and operation | Vail | AWS-LC | Vail latency reduction |
| --- | ---: | ---: | ---: |
| ML-KEM-512 random key generation | 6,409.083 ns | 7,501.333 ns | 14.561% |
| ML-KEM-512 random encapsulation | 3,126.417 ns | 8,528.000 ns | 63.339% |
| ML-KEM-512 decapsulation | 5,120.083 ns | 8,690.917 ns | 41.087% |
| ML-KEM-768 random key generation | 9,400.833 ns | 11,089.167 ns | 15.225% |
| ML-KEM-768 random encapsulation | 2,989.833 ns | 12,148.667 ns | 75.390% |
| ML-KEM-768 decapsulation | 6,055.333 ns | 13,036.083 ns | 53.549% |
| ML-KEM-1024 random key generation | 13,459.750 ns | 15,132.750 ns | 11.055% |
| ML-KEM-1024 random encapsulation | 3,932.250 ns | 16,816.333 ns | 76.616% |
| ML-KEM-1024 decapsulation | 7,802.333 ns | 18,305.750 ns | 57.378% |

The compression change was also measured against an independent binary using
the portable codec. Six clean CPU14 A-B-B-A quartets reduced encapsulation by
6.647%, 12.993%, and 16.560%, and decapsulation by 11.367%, 15.224%, and
16.922% for ML-KEM-512, ML-KEM-768, and ML-KEM-1024 respectively. Both sides
of this isolation included the AVX2 normalization-path return fix. The sibling
CPU15 had zero non-idle scheduler ticks in every retained quartet; contaminated
or out-of-envelope quartets were discarded in full. Differential tests cover
every normalized field coefficient for all four compression widths,
independent arbitrary encoded inputs for decompression, and the full i16 input
domain for modular normalization.

Moving the formerly ML-DSA-local SHAKE256 state machine into the shared
Keccak module also enabled the single-lane ML-KEM hashes without duplicating
sponge code. Eight clean old/new quartets measured key-generation reductions
of 2.126%, 3.368%, and 2.292%; encapsulation reductions of 1.327%, 0.839%, and
0.525%; and decapsulation reductions of 2.138%, 3.887%, and 2.990% for the
512, 768, and 1024 parameter sets. An all-AVX2 SHA3-512 encapsulation candidate
was rejected for ML-KEM-512 because its one-block case was slower; the retained
hybrid dispatch is faster for every measured operation and parameter set.

The native encryption and decapsulation data flow now mutates aligned
polynomials and vectors in place instead of returning each 512--2,048-byte
intermediate through chained value APIs. Direct decompression writes into its
final `Poly`/`PolyVec` destination, and matrix/noise expansion can likewise
populate caller-owned storage. In a profile of the ML-KEM-768 benchmark this
reduced `memcpy` from about 6.2% to 1.9% of sampled cycles. Eight clean A-B-B-A
quartets reduced encapsulation by 1.096%, 1.923%, and 3.290%. Decapsulation
improved by 1.984% and 4.970% for the 768 and 1024 parameter sets; the 512
result changed by a noise-level +0.186%, while a follow-up clean quartet
favored the new path by 0.809%.

Encryption now fills the temporary `r`, `e1`, and `e2` polynomials from shared
four-lane SHAKE batches. ML-KEM-512 maps its two eta=3 `r` streams and two
eta=2 `e1` streams into one two-block batch; ML-KEM-768 maps its seven streams
into two batches. Eight clean old/new quartets reduced 512 encapsulation and
decapsulation by 20.986% and 15.326%, and reduced 768 encapsulation and
decapsulation by 8.368% and 2.650%. ML-KEM-1024 retains the previous schedule;
its generated `.text` is byte-identical across this change.

Ephemeral plaintext, hash/KDF, noise, point-product, and uncompressed
ciphertext-polynomial temporaries are explicitly erased after their last use.
Large aligned values use fixed-address volatile 32-byte vector stores instead
of the byte-at-a-time secure-zero fallback. Against otherwise identical
explicit-wipe binaries, eight clean quartets reduced keygen by 8.811%, 4.797%,
and 4.039%; encapsulation by 10.749%, 18.358%, and 18.642%; and decapsulation
by 8.138%, 10.673%, and 10.909% for the three parameter sets.

The Vail key-generation result is an expanded decapsulation key with its public
matrix cached; this is the representation consumed directly by its faster
decapsulation path. The same run measured 15,810.5 ns for the complete
X25519MLKEM768 client-start operation, including X25519 public-key recovery and
the encoded 1,216-byte TLS key share. Run
`zig build -Doptimize=ReleaseFast -Dcpu=native bench-mlkem512`,
`bench-mlkem768-random`, and `bench-mlkem1024` reproduce the pure-Zig
comparisons; the corresponding `bench-aws-lc-*-random` steps run the test-only
AWS-LC sides. `bench-mlkem768-keygen` retains the deterministic ML-KEM-768
key-generation microbenchmark.

On the 2026-11-14 Jetson AGX Thor ARM64 host, single- and four-way Keccak were
switched to the s2n-bignum/mlkem-native AArch64 schedules. Three repeated runs
measured ML-DSA-44 prepared verify 24,128 -> 23,278 ns (3.5%), raw verify
54,025 -> 52,435 ns (2.9%), and prepared sign 182,134 -> 179,485 ns (1.5%);
ML-KEM-768 results stayed within noise. The remaining PQ gap is dominated by
portable NTT/pointwise arithmetic, not hashing.

The ML-KEM follow-up moved that remaining arithmetic to the mlkem-native
AArch64 schedules: forward and inverse NTT, the cached k=2/k=3/k=4 pointwise
products, the multiplication cache, Barrett reduction, Montgomery conversion,
serialization, and public-matrix rejection sampling. The kernels use the standard coefficient order shared with
the portable implementation. Because mlkem-native leaves NTT output lazily
reduced (up to 8q), the accelerated forward and inverse transforms are followed
by the vectorized Barrett reduction, which restores the documented
postcondition of coefficients in [0, q) and keeps every downstream bound
unchanged. Differential tests compare the forward NTT, the inverse NTT, and the
pointwise product against the portable oracle for every coefficient over
randomized inputs, and all ML-KEM KATs pass in ReleaseSafe and ReleaseFast.

On the same 2026-11-14 Jetson AGX Thor ARM64 host, ReleaseFast runs of the
same benchmarks measured (three runs with the ARM64 kernels enabled, one
baseline run with them disabled):
The ML-DSA follow-up applied the same treatment to the mldsa-native AArch64
backend: forward and inverse NTT, single and cached l=4/l=5/l=7 pointwise
products, decomposition, use-hint, norm checks, z unpacking, and uniform/eta
rejection sampling. The AArch64 NTT emits the standard coefficient order, so
the AVX2-only `nttunpack` permutation is skipped; a differential test compares
both transforms against the scalar oracle for every coefficient, and the
remaining kernels are checked against their scalar counterparts. All ML-DSA
KATs, signature verification tests, and TLS handshakes pass in ReleaseSafe and
ReleaseFast with the accelerated path enabled.

On the same 2026-11-14 Jetson AGX Thor ARM64 host, ReleaseFast runs with the
ARM64 backend disabled and enabled measured:

| Operation | Portable | ARM64 kernels | Speedup |
| --- | ---: | ---: | ---: |
| ML-DSA-44 prepared verify | 23,213 ns | 12,070 ns | 1.92x |
| ML-DSA-44 raw verify | 52,197 ns | 28,249 ns | 1.85x |
| ML-DSA-44 prepared sign | 180,729 ns | 80,746 ns | 2.24x |
| ML-DSA-44 key generation | 68,515 ns | 28,153 ns | 2.43x |
| ML-DSA-65 prepared verify | 47,317 ns | 15,999 ns | 2.96x |
| ML-DSA-65 raw verify | 93,254 ns | 45,866 ns | 2.03x |
| ML-DSA-65 prepared sign | 285,047 ns | 134,045 ns | 2.13x |
| ML-DSA-65 key generation | 137,909 ns | 47,819 ns | 2.88x |
| ML-DSA-87 prepared verify | 70,633 ns | 20,867 ns | 3.38x |
| ML-DSA-87 raw verify | 154,091 ns | 71,616 ns | 2.15x |
| ML-DSA-87 prepared sign | 330,773 ns | 136,852 ns | 2.42x |
| ML-DSA-87 key generation | 211,391 ns | 73,672 ns | 2.87x |

The same host's AWS-LC reference measured 33,290/118,389/34,265 ns for
ML-DSA-44 prepared verify/sign/keygen, 54,861/178,668/58,713 ns for ML-DSA-65,
and 88,336/228,040/93,560 ns for ML-DSA-87. Vail is now lower on every
measured ML-DSA operation. The ML-DSA-44 prepared verifier keeps its cached
`NTT(2^13 * t1)` term, so its comparison is an end-to-end prepared-verifier
cost rather than identical work.

The Ed25519 ARM64 verify wrapper previously depended on an encode kernel
defined in the X25519 fixed-base assembly module, which left
`vailEd25519EncodeArm64` undefined for consumers that linked Ed25519 verify
without X25519. The encode kernel now lives in the verify module itself, and a
minimal ML-DSA benchmark binary links without pulling in the X25519 path.



| Parameter set and operation | Portable | ARM64 kernels | Speedup |
| --- | ---: | ---: | ---: |
| ML-KEM-512 key generation | 17,740 ns | 8,520 ns | 2.08x |
| ML-KEM-512 encapsulation | 14,901 ns | 6,327 ns | 2.36x |
| ML-KEM-512 decapsulation | 21,438 ns | 9,308 ns | 2.30x |
| ML-KEM-768 key generation | 29,523 ns | 11,627 ns | 2.54x |
| ML-KEM-768 encapsulation | 21,916 ns | 7,484 ns | 2.93x |
| ML-KEM-768 decapsulation | 31,133 ns | 11,708 ns | 2.66x |
| ML-KEM-1024 key generation | 47,775 ns | 17,743 ns | 2.69x |
| ML-KEM-1024 encapsulation | 33,617 ns | 11,955 ns | 2.81x |
| ML-KEM-1024 decapsulation | 45,288 ns | 17,223 ns | 2.63x |

The X25519MLKEM768 client-start operation in the same harness dropped from
37,531 ns to 19,631 ns (1.91x). The deterministic ML-KEM-768 encapsulation
checksum was identical before and after (2,261,458), so the speedup is
output-preserving. These were consecutive same-host runs rather than paired
A-B-B-A quartets; treat the third significant digit as noise. On this host the
AWS-LC reference harness measured 14,729/16,719/19,865 ns for ML-KEM-768
key generation, encapsulation, and decapsulation. Vail's `PublicKey` retains
the expanded public matrix, while the AWS-LC KEM benchmark re-expands it on
every encapsulation, so the encapsulation rows are end-to-end API costs rather
than identical work.

ML-DSA-44 provides an in-tree pure-Zig FIPS 204 fast path, retains Zig std as
the portable fallback, and interoperates in both RFC 7250 TLS client/server
directions with rustls/AWS-LC. Its in-tree
public-key decoder expands the 4x4 public matrix in four parallel SHAKE128
lanes on x86_64 AVX2, with Zig std retained as the portable fallback. Six clean
CPU14 A-B-B-A old/new quartets reduced public-key preparation from 26,307.917
ns to 17,110.333 ns, raw verification from 55,099.917 ns to 39,808.833 ns, and
the TLS raw-key verification boundary from 55,097.917 ns to 39,635.333 ns:
34.961%, 27.752%, and 28.064% reductions respectively. Before that comparison,
removing a redundant second public-matrix expansion had reduced the TLS path
from 84,808.333 ns to 54,713.917 ns. The signer also explicitly wipes its
SHAKE state and per-signature randomizer after producing CertificateVerify.

The x86_64 path now also embeds the formally verified s2n-bignum/mldsa-native
AVX2 NTT, inverse NTT, L=4 pointwise accumulation, pointwise multiplication,
NTT-order permutation, rejection sampling, `useHint`, `z` unpacking, norm
checking, eta=2 sampling, decomposition, and Keccak-f1600 schedules directly in
Zig source. It retains signed
custom NTT order between transforms and materializes a self-contained prepared
key directly from wire bytes. Portable targets continue through the auditable
scalar Zig implementation. A six-quartet old/new comparison before the final
packing refinements reduced
prepared verification from 19,674.500 ns to 7,759.500 ns, raw verification from
36,378.667 ns to 22,456.000 ns, and the TLS raw-key boundary from 36,325.167 ns
to 22,491.250 ns: 60.561%, 38.272%, and 38.084% respectively.

Independent ML-DSA-44 benchmarks use the same deterministic FIPS seed and a
shared 2,420-byte signature generated by pure Zig and accepted by AWS-LC. The
key-generation, signing, and raw-verification rows are means of twelve samples
per implementation from six CPU14 A-B-B-A quartets. The prepared-verification
row is a newer dedicated comparison with the same sample count and ordering:

| ML-DSA-44 operation | Vail | AWS-LC | Current gap |
| --- | ---: | ---: | ---: |
| Key generation from seed | 22,331.083 ns | 22,981.000 ns | Vail 2.828% faster |
| Prepared randomized sign | 56,029.000 ns | 80,120.333 ns | Vail 30.069% faster |
| Prepared-key verify | 7,696.500 ns | 22,480.583 ns | Vail 2.921x faster |
| Raw-key verify | 22,223.333 ns | 22,622.583 ns | Vail 1.765% faster |

The same accelerated design is parameterized for ML-DSA-65 and ML-DSA-87.
Their x86_64 kernels add L=5/L=7 pointwise accumulation, 19-bit `z` packing
and unpacking, gamma2=(q-1)/32 decomposition and `useHint`, four-way mask and
eta expansion, and compact standard-wire-format key generation while
retaining strict decoding and the portable fallback. Independent 3,309-byte
and 4,627-byte signatures generated by pure Zig are accepted by AWS-LC, and
full signature-byte mutation differential tests agree for both parameter
sets. Twelve samples per implementation from six clean CPU14 A-B-B-A quartets
measured:

| Parameter set and operation | Vail | AWS-LC | Current gap |
| --- | ---: | ---: | ---: |
| ML-DSA-65 key generation from seed | 37,877.667 ns | 39,356.417 ns | Vail 3.757% faster |
| ML-DSA-65 prepared randomized sign | 94,767.167 ns | 130,035.333 ns | Vail 27.122% faster |
| ML-DSA-65 prepared-key verify | 9,361.333 ns | 38,128.167 ns | Vail 4.073x faster |
| ML-DSA-65 raw-key verify | 36,519.083 ns | 38,305.167 ns | Vail 4.663% faster |
| ML-DSA-87 key generation from seed | 58,979.583 ns | 61,816.333 ns | Vail 4.589% faster |
| ML-DSA-87 prepared randomized sign | 92,881.750 ns | 159,880.167 ns | Vail 41.905% faster |
| ML-DSA-87 prepared-key verify | 12,574.333 ns | 59,167.750 ns | Vail 4.705x faster |
| ML-DSA-87 raw-key verify | 57,664.000 ns | 59,363.917 ns | Vail 2.864% faster |

Key-generation outputs and verification checksums match across implementations.
Both signing loops obtain fresh operating-system randomness inside the timed
region. Every retained ML-DSA-65 and ML-DSA-87 quartet observed zero non-idle
scheduler ticks on sibling CPU 15; contaminated or out-of-envelope quartets
were discarded in full. For ML-DSA-65 key generation, scanning both 136-byte
eta=4 SHAKE blocks through one capacity-bounded AVX2 call reduced a separate
six-quartet old/new mean from 38,696.667 ns to 38,325.167 ns, or 0.960%.

`PreparedVerifier44` caches the public-key-only `NTT(2^D * t1)` term and the
matrix in the AVX2 kernel's custom order. The initial fixed-term cache alone
reduced 24,792.750 ns to 20,130.667 ns; the complete arithmetic path accounts
for the final result above. `PreparedSignature44` preserves strict norm and
canonical Hint checks while decoding directly into the accelerated signed
representation. Every retained sample in the final prepared, raw, signing, and
key-generation comparisons observed zero non-idle scheduler ticks on CPU15;
contaminated or out-of-envelope quartets were discarded in full.

`PreparedSigner44` caches the secret NTT vectors and public matrix, accepts a
fresh 32-byte randomizer per signature, and erases all rejection-loop scratch
plus the copied randomizer. Its deterministic output matches Zig std byte for
byte, while signatures from several non-zero randomizers verify with Zig std.
The compact `KeyPair44` generator emits the standard 1,312-byte public key and
2,560-byte secret key without constructing unused Zig std caches, and can
prepare its signer directly from those bytes; all three tested seeds match Zig
std byte for byte. Six clean old/new quartets reduced compact keygen from
72,861.333 ns to 22,380.167 ns before the final packing refinements. Hint
generation computes and counts all 1,024 positions with fixed memory access,
only performing sparse encoding after all rejection checks have passed.

Random generation and signature encoding are included for both signing paths;
public-key setup is excluded from prepared verification and included in raw
verification. AWS-LC's nominal 177.250 ns public-key parse is lazy, whereas
Vail's preparation eagerly computes the complete public matrix, so those setup
figures are not treated as equivalent standalone operations.
Every retained quartet observed zero non-idle scheduler ticks on sibling CPU
15. Key generation, prepared randomized signing, prepared-key verification,
and raw-key verification now lead AWS-LC for all three parameter sets. Use
`bench-mldsa44` and `bench-aws-lc-mldsa44` to reproduce the full comparison;
`bench-mldsa44-prepared-cached` and `bench-aws-lc-mldsa44-prepared` isolate the
prepared paths, while `bench-mldsa44-prepared-std` preserves the old Zig std
baseline. `bench-mldsa44-raw` and `bench-aws-lc-mldsa44-raw` provide the
same-input raw-key comparison. `bench-mldsa44-sign-std`,
`bench-mldsa44-sign-prepared`, and `bench-aws-lc-mldsa44-sign` isolate
randomized signing; `bench-mldsa44-keygen-std`,
`bench-mldsa44-keygen-accelerated`, and `bench-aws-lc-mldsa44-keygen` isolate
deterministic key generation. `bench-mldsa65`, `bench-aws-lc-mldsa65`,
`bench-mldsa87`, and `bench-aws-lc-mldsa87` reproduce the corresponding
prepared-key and same-input raw-key verification comparisons. The
`bench-mldsa65-sign-prepared`, `bench-mldsa87-sign-prepared`,
`bench-aws-lc-mldsa65-sign`, and `bench-aws-lc-mldsa87-sign` steps isolate
randomized signing; the corresponding `*-keygen-*` steps isolate deterministic
key generation.

Ed25519 deterministic key derivation and signing use an in-tree fixed-base
kernel on Linux x86_64 AVX2/BMI2/ADX targets, together with an AVX SHA-512
compressor and formally verified ADX scalar reduction/multiply-add schedules;
one-shot verification on those targets uses formally verified Edwards point
decoding and add/double schedules with a public-input width-12/width-6 wNAF
double-scalar path. That public-input path starts at the highest occupied wNAF
column instead of doubling the identity through fixed-size leading padding.
It stores only the at-most-22/43 non-zero width-12/width-6 digits instead of
zero-filling and rescanning two 257-entry dense arrays. Recoding reads only the
affected 64-bit scalar limbs, tracks the one-bit carry explicitly, and skips a
whole window after emitting a digit instead of shifting a 256-bit integer once
per bit. Between non-zero columns, projective-only doublings omit the independent
T-coordinate field product; the full extended coordinate is generated only
when the next column requires an addition. The same projective-only form is
used for the five cofactor-clear doublings whose T output is never consumed,
and writes each odd public-key multiple directly from its preceding table entry
instead of staging a redundant 128-byte copy. Low-order rejection compares the
canonical ADX projective coordinates directly, while the final projective
equivalence check reuses the decoder's formally verified 4x64-bit p25519
multiplication kernel instead of converting through the portable radix-51
representation. The affine decoder supplies X and Y to an initial projective
doubling that only consumes X/Y/Z, so this path also avoids computing the two
otherwise-unused extended T coordinates.
Other targets reuse the portable implementations. The signing path preserves
Zig std's seed, optional-noise, and public-key mismatch semantics, explicitly
clears expanded secret, hash schedule, scalar, nonce, and fixed-base
intermediate state, and is now the default TLS 1.2/1.3 Ed25519 CertificateVerify
signer. RFC 8032,
randomized differential vectors, and independent OpenSSL verification cover
key derivation and signatures. The portable limb-major table scan still reads
all 32 entries for every secret digit. The Linux x86_64 path uses 51 signed
5-bit windows and scans all sixteen entries in each 64-byte-aligned table row.
YMM equality masks plus `vpblendvb` select all twelve cached-point limbs
without secret-indexed loads or branches. A 42-window signed 6-bit candidate
increased the scanned table to 129,024 bytes and regressed key generation by
3.94%, so it was removed. Fixed-CPU, order-balanced runs of independent
ReleaseFast binaries produced these medians:

| Ed25519 operation | Zig std | Vail fixed base | AWS-LC |
| --- | ---: | ---: | ---: |
| Deterministic key pair | 38,847 ns | 5,713 ns | 6,368 ns |
| Sign | 39,400 ns | 6,172.5 ns | 6,870.5 ns |
| Prepared sign | — | 5,976.5 ns | 6,870.5 ns |
| One-shot verify | 48,092 ns | 26,163.2 ns | 29,923.2 ns |
| Prepared online verify | — | 18,553 ns | 29,880 ns |

Against the previous signed 4-bit kernel, independent old/new A-B-B-A runs
reduced deterministic key generation from 6,089 ns to 5,712 ns (6.19%),
one-shot signing from 6,610.5 ns to 6,168.5 ns (6.69%), and prepared signing
from 6,386 ns to 5,976 ns (6.42%). Regenerate the checked-in radix-32 table
with `zig run tools/generate_ed25519_base_table.zig`.

The retained key-pair and one-shot signing paths are about 6.80x and 6.38x
faster than Zig std. Key generation and one-shot signing are about 10.3% and
10.2% faster than AWS-LC at the median, while the 320-byte
`ed25519.PreparedSigner` path is about 13.0% faster
and can be attached to the TLS Ed25519 signer for repeated handshakes. Twelve
clean fixed-CPU-14 measurements per implementation, grouped into six
order-balanced A-B-B-A quartets of isolated one-shot verification binaries,
put Vail at 26,163.2 ns and AWS-LC at 29,923.2 ns, a 12.57% latency reduction or
about 1.14x throughput. Removing the table-entry staging copies reduced the
previous Vail binary from 28,202.3 ns to 28,171.8 ns in one six-quartet
old/new comparison. Direct canonical-coordinate identity checks and the ADX
final field products then reduced 28,155.7 ns to 28,096.8 ns in another, with
all six quartets favoring the new path. Omitting the dead affine T coordinates
further reduced 28,109.6 ns to 28,030.2 ns (0.283%) across six clean quartets.
Replacing the dense wNAF digit arrays with bounded sparse entries then reduced
28,029.8 ns to 27,930.4 ns (0.354%) across six clean quartets.
Reading scalar windows directly from four limbs and skipping each emitted
window reduced that implementation from 27,920.2 ns to 27,426.0 ns (1.77%) in
another six clean quartets. Skipping the T-coordinate multiplication on
doublings not immediately followed by an addition then reduced 27,423.8 ns to
26,179.4 ns (4.54%) and retired about 13,993 fewer instructions per
verification. Extending that optimization to five dead T outputs in cofactor
clearing reduced 26,185.7 ns to 26,155.4 ns (0.116%) in six more clean
quartets.
A width-5 public wNAF candidate reduced table construction by eight additions
but added enough online additions to regress 28,175.0 ns to 28,216.3 ns across
three clean CPU14 quartets, so it was removed. Branching around positive wNAF
table copies changed latency by less than 0.04%, while moving the public-key
cofactor into its scalar changed it by only 0.054%; both noise-level candidates
were also removed. The
15,392-byte `ed25519.PreparedVerifier` costs 60,439 ns to build and makes the complete
online verification about 1.60x faster than AWS-LC; including preparation, it
overtakes repeated AWS-LC after six verifications under the same public key. TLS
exposes this as an opt-in reusable verifier so one-shot handshakes do not pay
the preparation cost. The optimized one-shot path preserves Zig std's
cofactored mixed-torsion semantics and is now used by ordinary TLS and X.509
verification. Run `zig build -Doptimize=ReleaseFast bench-ed25519-keygen`
and `zig build bench-aws-lc-ed25519-keygen` for the isolated key-generation
comparison, `zig build -Doptimize=ReleaseFast bench-ed25519-verify` and
`zig build bench-aws-lc-ed25519-verify` for the isolated comparison, or
`bench-ed25519` and `bench-aws-lc-ed25519` for the component matrix.

On the 2026-11-14 Jetson AGX Thor ARM64 host, the Ed25519 fixed-base
multiplication used by key generation and signing was switched to the
s2n-bignum `edwards25519_scalarmulbase` schedule, and scalar reduction/mul-add
to `bignum_mod_n25519`/`bignum_madd_n25519`. Three repeated `bench-ed25519` /
`bench-aws-lc-ed25519` runs measured deterministic key generation at 10,075 ns
for Vail versus 10,082 ns for AWS-LC, down from Vail's previous portable
19,726 ns (1.96x), and signing at 10,509 ns versus 10,494 ns, down from
19,916 ns (1.90x). One-shot verify fell from 68,052 ns to 57,727 ns using the
s2n-bignum decode/negate/double-scalar kernels, versus 53,014 ns for AWS-LC
(8.9% higher); the prepared verifier remains 22,532 ns online but costs
82,760 ns to build.

The one-shot ARM64 verifier no longer decompresses the signature's R point on
the success path. R does not participate in the verification equation; the
computed encoding is compared against the supplied bytes, so a successful
comparison already proves R was a valid point encoding. The decode now runs
only on mismatch, where it distinguishes `InvalidEncoding` from the cofactored
mixed-torsion fallback. Three repeated ReleaseFast runs moved one-shot verify
from 57,727 ns to 53,432 ns, matching the AWS-LC reference at 53,047-53,213 ns
while keeping the non-canonical-R, identity-key, weak-key, and mixed-torsion
semantics covered by the existing rejection tests.

`ed25519.PreparedVerifier.initInto` builds the public-key table directly in
caller-owned storage, including a heap cache entry. It validates encoding,
identity, and low-order keys before modifying that storage, so rejected keys
leave an existing verifier intact. `init` retains its value-returning API and
uses the same constructor; the table math and verification rules are shared.

P-256 ECDSA verification uses a variable-time public-input path with a
width-10 fixed-generator wNAF table, a width-6 cached-Jacobian public-key
table, bounded sparse recoding that reads four scalar limbs directly and
skips each emitted window, `a=-3` Jacobian formulas, binary-GCD inversion of
the public signature scalar, and a projective `r`/`r+n` final check. Linux
x86_64 AVX2/BMI2/ADX builds use fixed four-limb Montgomery field kernels and
whole-point Montgomery-Jacobian add/double instruction schedules derived from
formally verified s2n-bignum routines and embedded in the Zig source; other
targets retain pure-Zig portable formulas. A fixed-CPU-14 old/new comparison
over six clean A-B-B-A quartets reduced the one-shot mean from 41,670.9 ns to
41,148.8 ns, a 1.253% latency improvement, with all six quartets favoring the
sparse path and about 8,659 fewer retired instructions per verification. Six
more clean quartets over the same key, DER signature, and message measured
41,204.8 ns for Vail versus 47,367.8 ns for AWS-LC with a parsed public key.
Vail therefore has 13.011% lower latency and about 1.1496x its verification
throughput; it is also about 7.1x faster than Vail's previous 294 us
double-scalar path.

For repeated verification with one public key, the 64 KiB
`p256.PreparedVerifier` moves scalar doublings into a caller-retained 4x8-bit
comb table. Its seven-run medians were 388,923 ns to prepare and 23,087 ns per
complete SHA-256 verification, versus 730 ns and 47,443 ns for AWS-LC's parsed
key. Thus Vail's online prepared path is about 2.05x faster, while its total
cost overtakes repeated AWS-LC at approximately the 16th verification; the
prepared number is not an end-to-end one-shot claim. It continues to use the
comb path and is unaffected by the one-shot sparse recoder. TLS
`ClientVerifier` and the X.509 certificate API expose caller-retained
prepared-key paths without forcing one-shot validation to pay the setup cost.
Run `zig build -Doptimize=ReleaseFast bench-p256-one-shot`,
`zig build -Doptimize=ReleaseFast bench-p256-prepared`, and
`zig build bench-aws-lc-p256` to reproduce the comparison.

Linux ARM64 ReleaseFast/ReleaseSafe additionally use embedded Montgomery field
multiply and square kernels from the formally verified s2n-bignum ARMv8 P-256
implementation (Apache-2.0 OR ISC OR MIT-0, pinned at `4d1356a7`). The kernels
operate directly on Vail's existing four-limb Montgomery representation and
use only caller-saved GPR/vector registers with no stack workspace. Debug and
ReleaseSmall retain the portable Zig arithmetic as an independent oracle and
size-oriented fallback. The boundary set plus 4,096 deterministic field
multiply/square cases match Zig std in both accelerated optimization modes.
Eight CPU-0 fixed-binary mirrored pairs reduced prepared verification with one
retained public key from a 35,642 ns midpoint median to 29,458 ns (17.4%), with
all eight candidate arms faster; table preparation fell from 923,607.5 to
728,520.5 ns (21.1%). The same-host AWS-LC parsed-key verifier measured
49,135 ns, so the accelerated Vail online path is about 40.0% lower latency.
In a fixed-Quinn-server client matrix, retired instructions and post-trust
latency improved in all eight pairs by median ratios of 0.914 and 0.876; the
complete P50 pair median improved 2.25% with five of eight wins, so only the
primitive/instruction/post-trust results are treated as causal. The prepared
microbenchmark and complete Netz handshake ELF `.text` grew by 5,080 and 8,168
bytes respectively.

The next ARM64 step routes the public-input comb verifier's complete
Montgomery-Jacobian doubling and mixed-add formulas through the matching
formally verified s2n-bignum schedules from the same pinned revision. The
mixed-add kernel accepts an identity accumulator directly; Vail detects its
otherwise ambiguous equal-point identity result and dispatches that exceptional
public case to the dedicated doubling kernel, while inverse points retain the
correct identity result. Focused tests cover identity, equal, inverse, and 64
deterministic double-scalar comparisons against Zig std in ReleaseFast and
ReleaseSafe. Debug and ReleaseSmall keep the portable formulas as independent
fallbacks. The complete Debug and ReleaseFast Vail suites pass, as does the
x86_64 Linux ReleaseFast compile gate.

Eight CPU-0 fixed-binary mirrored pairs compared the published field-only ELF
(`9530cf58...`) with the final point-kernel ELF (`259cccb3...`). Prepared
verification improved in every pair: the midpoint median fell from 29,531 to
17,808.5 ns/verify (39.70%), with a 0.603439 median paired ratio. Caller-retained
table preparation, still outside the online verification timer, improved from
728,880.5 to 675,097 ns (7.38%, every pair faster). The online result is 63.75%
below the same-host 49,135 ns AWS-LC parsed-key reference, or about 2.76x its
throughput. Despite adding 13,840 bytes of point-kernel machine code, replacing
repeatedly inlined Zig formulas reduced the prepared benchmark's GNU `size`
text total from 645,864 to 554,200 bytes (-91,664).

Linux ARM64 ReleaseFast/ReleaseSafe now also use BoringSSL/AWS-LC's
four-limb variable-time BEEU schedule for the public ECDSA scalar inverse. The
embedded ISC-licensed source is pinned to BoringSSL `7eab8046`; it consumes and
returns canonical little-endian integers modulo the P-256 subgroup order, then
Vail converts the result back to its existing Montgomery scalar type. This
route is deliberately limited to signature-verification input: secret signing
inversion retains the constant-schedule implementation. Debug and ReleaseSmall
keep the portable binary-GCD path. The one, `n - 1`, and 256 deterministic
nonzero scalar cases match the fixed-time Zig inverse in both accelerated
optimization modes.

The component benchmark moved public inversion from 2,797 to 971 ns/op
(65.28%). Eight CPU-0 fixed-binary prepared-verifier pairs all improved from a
17,789.5 to 15,520.5 ns midpoint median (12.75%), with a 0.872092 median paired
ratio. Preparation stayed neutral at a 0.999954 ratio with four wins per side,
so the online gain was not shifted outside the verification timer. The final
online result is 68.41% below the same-host 49,135 ns AWS-LC parsed-key
reference, or about 3.17x its throughput. Replacing the inlined Zig binary-GCD
body also reduced the prepared benchmark's GNU `size` text total from 554,200
to 552,472 bytes (-1,728).

P-256 signing and ECDH now share a constant-schedule fixed-base path, while
ECDH arbitrary-peer multiplication uses a constant-schedule
Montgomery-Jacobian path on Linux x86_64 BMI2/ADX systems. These instruction
schedules are derived from formally verified s2n-bignum routines and embedded
in Zig. The fixed-base path uses a checked-in 86 KiB, 43-block radix-64 table
covering the signed-recoding carry bit. Signing adds fixed-work RFC 6979 nonce
derivation, constant-time subgroup-order inversion, and explicit secret
cleanup. It evaluates four RFC 6979 candidates without secret-dependent
control flow; the probability that all four are non-canonical is below
2^-128, and that case uses a nonzero 512-bit-reduced fallback instead of
looping on secret data. Candidate, digest, private-key, and wide-fallback
conversion reuse the fixed-schedule four-limb Montgomery kernel instead of
entering Zig std's generic 384-/512-bit field decoder. Every 256-bit half is
below twice the P-256 subgroup order, so a single final subtraction remains
sufficient. The SHA-256 RFC 6979 path also retains each derived HMAC ipad/opad
state across the adjacent K/V operations that share its key. Its 32- and
33-byte messages use the explicit single-block padding path; SHA-224, SHA-384,
SHA-512, and SHA3 retain the generic implementation. A direct old/new
comparison, with fresh secure nonce noise inside the timed loop on both sides,
reduced the Vail median from 15,689 ns to 12,650.5 ns, or 19.37%. Sixteen
fixed-CPU, order-balanced samples of independent binaries then measured
12,664 ns per Vail signature versus 16,037 ns for AWS-LC. Vail led every
retained round, with a 21.03% median latency reduction, while the original Zig
std path took about 249 us. `interop-openssl-p256-sign`
independently verifies a Vail-generated signature with OpenSSL.

The shared-secret path uses an embedded constant-time Montgomery field inverse,
and all assembly routines clear their secret stack workspaces and
caller-visible registers before returning. Other targets retain Zig std's
constant-time implementation. The accelerated public-key path decodes and
validates its ordinary big-endian scalar limbs directly instead of converting
to Montgomery form and immediately encoding them again; a fixed-CPU old/new
comparison reduced its median from 8,023.5 ns to 7,956.5 ns without changing
the shared-secret path. In a fair raw-private-key comparison that includes
canonical parsing on both sides, six clean CPU14 A-B-B-A quartets measured
8,098.8 ns for Vail public-key recovery versus 17,055.3 ns for AWS-LC, and
35,915.5 ns for Vail shared-secret derivation versus 52,475.2 ns for AWS-LC.
Vail therefore has 52.515% and 31.557% lower latency respectively. Run
`zig build -Doptimize=ReleaseFast -Dcpu=native bench-p256-sign` and
`zig build -Dcpu=native bench-aws-lc-p256-sign` for signing.
Run `zig build -Doptimize=ReleaseFast -Dcpu=native bench-p256-ecdh` and
`zig build -Dcpu=native bench-aws-lc-p256-ecdh` to reproduce the comparison.

The reusable AES-GCM context is checked against NIST AES-128-GCM and
AES-256-GCM vectors, Zig's one-shot implementations across block-boundary
message lengths, authentication-failure cases, TLS record round trips, and
QUIC packet vectors.
Run `zig build -Doptimize=ReleaseFast bench-quic-traffic-crypto` for the local
QUIC traffic-protection benchmark, or
`zig build -Doptimize=ReleaseFast bench-tls-record-crypto` for the stateful TLS
record benchmark with automatic nonce sequencing and AEAD usage limits.
`bench-chacha20-poly1305` isolates prepared 1,200-byte sealing,
`bench-chacha-components` separates stream, Poly1305, and complete AEAD costs
across payload sizes, and `bench-aws-lc-aead` runs the test-only AWS-LC
comparison.
`zig build -Doptimize=ReleaseFast bench-tls-server-handshake` measures managed
X25519/Ed25519 TLS 1.3 server flights, including key exchange, signing, and
record protection.
`zig build -Doptimize=ReleaseFast bench-tls-server-connection` includes the
high-level incremental server state, ClientHello framing, and default-disabled
diagnostic hooks in the same first-flight benchmark.
`zig build bench-rustls-tls-server-connection` runs the matching test-only
rustls 0.23.45/AWS-LC 1.18.1 in-process benchmark. Both sides reuse parsed
server configuration and signing-key preparation, consume the same fixed
172-byte ClientHello, create and destroy a fresh server connection, parse its
TLS record, perform X25519 and Ed25519, derive TLS 1.3 handshake keys, and drain
the encoded first flight on every timed iteration. The Vail measurement also
includes framing its cleartext ServerHello as a TLS record. rustls emits an
optional six-byte compatibility CCS, so its output is 295 bytes versus Vail's
289 bytes; both implementations emit the same 90-byte ServerHello record and
189-byte encrypted-handshake record.

Sixteen fixed-CPU-14, order-balanced A-B-B-A runs of independent ReleaseFast
binaries produced these medians:

| TLS 1.3 X25519/Ed25519/AES-128-GCM server first flight | Median |
| --- | ---: |
| Vail server connection | 37,182.5 ns |
| rustls/AWS-LC server connection | 50,493 ns |

Vail therefore has 26.36% lower first-flight latency, or about 1.358x the
throughput, under this connection-level boundary. Its lower-level managed
server-flight median is 35,099 ns. Coalescing EncryptedExtensions,
Certificate, CertificateVerify, and Finished into one encrypted record removes
three redundant TLSCiphertext overheads (66 wire bytes). Avoiding implicit
initialization and destruction of inactive, tens-of-KiB inline receive buffers,
while continuing to wipe live traffic and handshake secrets, reduced the
same-wire Vail connection median from 67,570 ns to 37,182.5 ns (45.0%).
`zig build -Doptimize=ReleaseFast -Dcpu=native bench-tls-client-connection`
and `zig build bench-rustls-tls-client-connection` measure the corresponding
client path through its encrypted Finished. Each benchmark constructs and
authenticates a complete RFC 7250 Ed25519 raw-public-key server flight once
outside the timer, then measures a fresh client connection generating its
ClientHello, parsing and decrypting the fixed server flight, checking the raw
key pin and CertificateVerify, deriving application secrets, sealing Finished,
and destroying the resulting states. Both fixtures use a 344-byte server
flight with X25519, Ed25519, AES-128-GCM, SNI, and `h2`; rustls's 64-byte
client response contains an optional six-byte compatibility CCS in addition to
the same 58-byte encrypted Finished emitted by Vail. The test-only rustls key
exchange adapter supplies fixed private bytes to AWS-LC so every newly-created
client has the same replayable transcript. Vail reuses its caller-owned
Ed25519 public-key table, just as both sides reuse their client configuration
and parsed trust material outside the timed loop.

Sixteen fixed-CPU-14, order-balanced A-B-B-A runs of independent ReleaseFast
binaries produced these medians:

| TLS 1.3 X25519/Ed25519/AES-128-GCM client through Finished | Median |
| --- | ---: |
| Vail client connection | 53,428 ns |
| rustls/AWS-LC client connection | 70,024 ns |

Vail has 23.70% lower client-handshake latency, or about 1.311x the throughput,
under this boundary. Caller-owned connection initialization and established
state transfer, lazy paged extension duplicate detection, inactive-state
initialization removal, and the reusable Ed25519 verifier reduced Vail's
independently measured median from 103,950 ns to 53,428 ns (48.6%). The latest
caller-owned receive path alone reduced the prior 62,622 ns median by 14.68%.

The `bench-tls-client-x509` and `bench-rustls-tls-client-x509` steps replace
the raw public key with the same RSA-2048 `localhost` certificate, matching
private key, and explicit trust anchor. The timed boundary additionally covers
X.509 parsing, validity, hostname, KeyUsage, EKU, trust-anchor policy, and an
RSA-PSS/SHA-256 CertificateVerify. Both clients consume a 1,326-byte server
flight; Vail emits a 184-byte ClientHello and 58-byte encrypted Finished, while
rustls emits 225 and 64 bytes respectively, the latter again including its
optional compatibility CCS. Sixteen fixed-CPU-14 A-B-B-A samples measured:

| TLS 1.3 X25519/RSA-PSS/AES-128-GCM client with X.509 | Median |
| --- | ---: |
| Vail client connection | 59,753 ns |
| rustls/AWS-LC client connection | 74,360.5 ns |

Vail has 19.64% lower latency, or about 1.244x the throughput. The reusable
`auth.PreparedRsaVerifier` caches the public RSA-2048/65537 Montgomery context
while still checking that each presented certificate contains the configured
key and permits the negotiated PSS scheme. Replacing per-handshake generic
4,096-bit finite-field construction and exponentiation reduced Vail's median
from 279,476 ns to 68,484 ns (75.5%); direct caller-owned established-state
transfer then reduced the prior 68,399.5 ns measured result by another 12.64%.

The matching `bench-tls-server-x509` and
`bench-rustls-tls-server-x509` steps measure a fresh server connection parsing
the same 152-byte ClientHello and producing an X25519/RSA-PSS/AES-128-GCM
first flight with that certificate. Vail emits 1,288 bytes and rustls emits
1,294 bytes; the difference is solely rustls's optional six-byte compatibility
CCS. Sixteen fixed-CPU-14 A-B-B-A samples measured 485,906.5 ns for Vail and
530,194 ns for rustls/AWS-LC. Vail therefore has 8.35% lower latency, or about
1.091x the throughput, for the RSA-authenticated server flight.

`bench-tls-x509-handshake` and `bench-rustls-tls-x509-handshake` extend the
same fixture through a complete in-process handshake: both fresh endpoints are
created, ClientHello and server flight are encoded and consumed, the client
performs full X.509 and CertificateVerify authentication, the client Finished
is protected, and the server verifies it before both application states are
destroyed. The Vail and rustls/AWS-LC wire sizes are respectively 184/225-byte
ClientHellos, identical 1,326-byte server flights, and identical 64-byte client
flights including compatibility CCS. Sixteen fixed-CPU-14 A-B-B-A samples
measured 565,360 ns for Vail and 620,251 ns for rustls/AWS-LC: 8.85% lower
latency and about 1.097x the throughput for Vail.

`bench-versioned-tls-handshake` and
`bench-rustls-versioned-tls-handshake` measure the corresponding full
X.509 handshake with TLS 1.2 and TLS 1.3 enabled at both endpoints. The timed
boundary includes construction and destruction of the version-selecting
states, parsing the shared dual-version ClientHello, discarding the unused TLS
1.2 state and key material, and completing the selected TLS 1.3 handshake.
Both sides negotiate X25519, RSA-PSS/SHA-256, AES-128-GCM, and `h2`; reusable
RSA and trust configuration remains outside the timer. Vail emits a 196-byte
ClientHello while rustls emits 237 bytes, followed by identical 1,326-byte
server and 64-byte client flights.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples measured 560,230.5 ns for
Vail and 620,123 ns for rustls/AWS-LC. Vail therefore has 9.66% lower
dual-version handshake latency, or about 1.107x the throughput. The wrapper
stores both negotiation engines in fixed slots behind a lightweight state tag;
selecting a protocol destroys the unused engine without moving the selected
one. A separate old/new binary A-B-B-A comparison measured 577,290.5 ns before
this layout change and 560,206 ns after it, a 2.96% reduction. Candidate
quartets were retained only when sibling CPU 15 stayed idle throughout and
both target processes stayed within the independently established
non-contended latency envelope.

`bench-quic-tls-handshake` and `bench-rustls-quic-tls-handshake` apply the
same complete-handshake boundary to plaintext QUIC CRYPTO streams. Every timed
iteration creates both endpoints, performs fixed-key X25519 with fixed
ClientRandom/ServerRandom values, authenticates the same RSA-2048 certificate
with RSA-PSS/SHA-256, derives both Handshake and 1-RTT packet-key generations,
exchanges and verifies the client Finished, and destroys both endpoint states.
Configuration, certificate/key parsing, trust anchors, and reusable RSA
private/public Montgomery state remain outside the timer. Both sides select
AES-128-GCM and `h3`, exchange the same fixed opaque transport parameters,
disable certificate compression, and validate completed client and server
states. Vail additionally checks that both endpoints derived identical
directional Handshake and 1-RTT keys. Vail emits 146/90/1,174/36
bytes across the client Initial, server Initial, server Handshake, and client
Handshake levels; rustls emits 195/90/1,178/36 bytes. The ClientHello difference
comes from the implementations' extension offers, not from a different
negotiated algorithm.

Prepared SHA-256 HKDF expansion retains the inner and outer HMAC states while
deriving several labels from the same PRK, and explicitly wipes those states
after the group. A fixed-CPU-14, independent-binary A-B-B-A benchmark of the
QUIC `key`/`iv`/`hp` label group measured 420 ns versus 600 ns for three
separate Zig std expansions, a 30.0% reduction. Use `bench-hkdf-sha256` and
`bench-hkdf-sha256-std` to reproduce that isolated comparison. A separate six-
quartet CPU14 comparison against three raw AWS-LC `HKDF_expand` calls measured
419.833 ns for Vail and 737.833 ns for AWS-LC, giving Vail 43.099% lower
latency and about 1.7574x throughput. Both benchmarks construct the same three
RFC 9001 HkdfLabel values inside the timed region and exclude erasure; their
full-run checksums and the three OpenSSL 3.6.3 fixed-vector outputs agree. Run
`bench-aws-lc-hkdf-sha256` for the test-only AWS-LC side. Each specialized
`Schedule(Hash)` also computes the fixed empty-transcript hash at compile time,
so handshake, application, binder, and exporter derivation do not hash an
empty message again at runtime.

On Linux x86_64 SHA-NI/AVX2 targets, Vail's SHA-256 wrapper retains the SIMD
working state across adjacent complete blocks instead of re-entering Zig std's
single-block compressor for every 64 bytes. One-shot inputs through 55 bytes
use a directly padded block, and larger one-shot inputs fold the final padding
block into the same multi-block loop when possible. The same streaming type is
used by TLS transcripts and the TLS 1.3 key schedule. Other targets and Debug
builds retain Zig std, and prepared HMAC continues to wipe copied keyed state
and intermediate blocks.

Six clean fixed-CPU-14 A-B-B-A old/new quartets measured 52.500 -> 45.500 ns
for a 32-byte digest, 671.250 -> 573.583 ns for a 1 KiB digest, and 738.667 ->
622.667 ns for a prepared 1 KiB HMAC: improvements of 13.333%, 14.550%, and
15.704%. The one-shot and prepared 32-byte HMAC paths were unchanged within
0.084% noise. A separate six-quartet comparison against AWS-LC measured:

| SHA-256 primitive | Vail | AWS-LC | Vail latency |
| --- | ---: | ---: | ---: |
| Digest, 32 B | 45.833 ns | 50.333 ns | 8.940% lower |
| Digest, 1 KiB | 573.667 ns | 581.833 ns | 1.404% lower |
| HMAC, one-shot 32 B | 186.917 ns | 234.917 ns | 20.433% lower |
| HMAC, prepared 32 B | 100.167 ns | 116.333 ns | 13.897% lower |
| HMAC, prepared 1 KiB | 621.500 ns | 648.250 ns | 4.126% lower |

Both independent binaries vary the first input byte on every iteration and
match complete-run checksums plus OpenSSL 3.6.3 fixed vectors. One-shot HMAC
includes key setup on both sides; prepared HMAC setup and destruction remain
outside the timer. Every retained quartet observed zero non-idle scheduler
ticks on sibling CPU 15, and all affected or out-of-envelope quartets were
discarded in full. Use `bench-sha256-primitives` and
`bench-aws-lc-sha256-primitives` to reproduce the comparison.

SHA-384 transcript hashing, TLS 1.2 PRF, TLS 1.3 HKDF, and TLS/QUIC AES-256
key derivation reuse the in-tree SHA-2x64 AVX compressor on supported x86_64
targets. Other targets retain Zig std. Prepared SHA-384 expansion derives the
QUIC `key`/`iv`/`hp` group from one cached ipad/opad pair; sixteen clean CPU14
samples measured 1,514.5 ns versus 3,191 ns for three independent Zig std
expansions, a 52.54% reduction. Use `bench-hkdf-sha384` and
`bench-hkdf-sha384-std` to reproduce that component comparison. Six clean
CPU14 A-B-B-A quartets against three raw AWS-LC `HKDF_expand` calls measured
1,526.333 ns for Vail and 2,507.000 ns for AWS-LC, giving Vail 39.117% lower
latency and about 1.6425x throughput. Both sides construct the same three RFC
9001 labels inside the timed region and match OpenSSL 3.6.3 fixed vectors plus
the complete-run checksum. Use `bench-aws-lc-hkdf-sha384` for the test-only
AWS-LC side.

The accelerated SHA-384/SHA-512 one-shot path feeds complete input blocks
directly to the shared AVX compressor and constructs only the final reusable
padding block. Non-empty whole-block inputs use a secondary internal entry that
keeps the chaining words live while consuming the non-contiguous padding block,
avoiding a second compression prologue, epilogue, and wipe. Prepared HMAC uses
the same fused boundary for its exact-block inner message. The AVX epilogue
wipes its 128-byte schedule with four aligned 32-byte stores. It explicitly
wipes the chaining state and any padding block that contains an input tail; an
exact-block final block contains only public padding and the public input
length. Streaming hashing and portable-target fallbacks are unchanged. Six
clean CPU14 A-B-B-A old/new quartets measured
183.500 -> 180.750 ns for a
64-byte SHA-384 digest, 1,521.583 -> 1,508.583 ns for a 1 KiB SHA-384 digest,
and 1,521.667 -> 1,508.833 ns for a 1 KiB SHA-512 digest, improvements of
1.499%, 0.854%, and 0.843%. The separate 32-byte SHA-512 seed-expansion path
was unchanged and remained within 0.046% noise. Across the complete benchmark,
the retained path also removed about 256.8 million instructions and 21.1
million branches.
Specializing the exact-block finalization boundary later reduced prepared
1 KiB HMAC-SHA-384 from 1,723.917 ns to 1,706.917 ns and HMAC-SHA-512 from
1,720.333 ns to 1,705.250 ns in six clean old/new quartets, improvements of
0.986% and 0.877%. The corresponding digest change was 0.066%, so it is
treated as noise-level rather than a separate throughput claim.

An independent AWS-LC primitive comparison used digest-sized HMAC keys,
varied the first input byte on every iteration, and checked every full-run
checksum plus OpenSSL 3.6.3 fixed vectors. One-shot HMAC includes key setup on
both sides; prepared HMAC initializes and destroys keyed state outside the
timer, then either copies Vail's prepared inner/outer states or resets an
AWS-LC `HMAC_CTX` for every operation. The mean of twelve retained samples per
side from six CPU14 A-B-B-A quartets was:

| SHA-2x64 primitive | Vail | AWS-LC | Vail latency |
| --- | ---: | ---: | ---: |
| SHA-384 digest, 64 B | 180.198 ns | 192.910 ns | 6.589% lower |
| SHA-384 digest, 1 KiB | 1,498.389 ns | 1,510.734 ns | 0.817% lower |
| SHA-512 digest, 32 B specialized | 180.201 ns | 195.165 ns | 7.668% lower |
| SHA-512 digest, 1 KiB | 1,498.367 ns | 1,511.192 ns | 0.849% lower |
| HMAC-SHA-384, one-shot 64 B | 746.750 ns | 816.745 ns | 8.570% lower |
| HMAC-SHA-384, prepared 64 B | 365.627 ns | 413.865 ns | 11.655% lower |
| HMAC-SHA-384, prepared 1 KiB | 1,695.612 ns | 1,729.005 ns | 1.931% lower |
| HMAC-SHA-512, one-shot 64 B | 749.404 ns | 818.886 ns | 8.485% lower |
| HMAC-SHA-512, prepared 64 B | 365.862 ns | 414.864 ns | 11.812% lower |
| HMAC-SHA-512, prepared 1 KiB | 1,691.825 ns | 1,730.433 ns | 2.231% lower |

Every retained quartet observed zero non-idle scheduler ticks on sibling CPU
15; all affected or out-of-envelope quartets were discarded in full. The
1 KiB SHA-384/SHA-512 digest rows now lead by 0.817%/0.849%, while the prepared
1 KiB HMAC rows lead by 1.931%/2.231%. Both harnesses also report picoseconds
per operation so sub-nanosecond differences are not hidden by integer
rounding. Use `bench-sha512-primitives` and `bench-aws-lc-sha512-primitives` to
reproduce the independent binaries.

On the 2026-11-14 Jetson AGX Thor ARM64 host, the in-tree ARMv8 SHA-512
compressor was added behind a runtime `HWCAP_SHA512` check with a portable
fallback. Three repeated `bench-sha512-primitives` /
`bench-aws-lc-sha512-primitives` runs produced these medians (single-run
samples, not ABBA quartets):

| ARM64 SHA-2 primitive | Vail | AWS-LC | Result |
| --- | ---: | ---: | --- |
| SHA-384 digest, 1 KiB | 1,186 ns | 1,190 ns | Vail 0.3% lower |
| SHA-512 digest, 1 KiB | 1,186 ns | 1,221 ns | Vail 2.9% lower |
| HMAC-SHA-512, prepared 1 KiB | 1,326 ns | 1,313 ns | Vail 1.0% higher |

The hardware path reduced Vail's previous portable medians from about 2,784 ns
to 1,186 ns for both 1 KiB SHA-384 and SHA-512 digests (2.35x), and prepared
HMAC-SHA-512 from 3,133 ns to 1,326 ns (2.36x). The portable compressor remains
the fallback when the kernel does not advertise SHA-512.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples of independent
ReleaseFast binaries measured:

| QUIC TLS 1.3 X25519/RSA-PSS/AES-128-GCM full handshake | Median |
| --- | ---: |
| Vail client and server | 528,197 ns |
| rustls/AWS-LC client and server | 610,207 ns |

Vail has 13.44% lower latency, or about 1.155x the throughput. Every retained
sample observed zero non-idle scheduler ticks on sibling CPU 15; affected
A-B-B-A quartets were discarded and replaced in full. Sampling profiles put the
large majority of both implementations' time in their RSA-2048 private
operation, followed by the two X25519 operations, with no unexpected QUIC
adapter hotspot. A separate old/new binary comparison measured 542,495.5 ns
with runtime empty-transcript hashing and 541,962.5 ns with the compile-time
constant, a 0.10% reduction. Directly initializing the first RSA exponent
window, building even table powers with the dedicated square kernel, and
moving the post-CRT check to paired prime fields then reduced a separate
542,291 ns baseline to 528,411.5 ns, a further 2.56%.

`bench-quic-tls-resumption` and
`bench-rustls-quic-tls-resumption` measure a complete QUIC PSK-DHE resumed
handshake followed by plaintext 1-RTT CRYPTO NewSessionTicket rollover. The
initial ticket is prepared outside the timer. Each timed iteration opens and
authenticates the current ticket, verifies its binder and age, performs both
X25519 operations, derives matching Handshake and 1-RTT packet keys, exchanges
and verifies both Finished messages, derives a fresh resumption PSK, seals a
replacement ticket, and caches it for the next connection. Both sides require
every handshake to report resumption and every replacement identity to differ
from its predecessor. Vail emits 329/96/58/36/133 bytes across client Initial,
server Initial, server Handshake, client Handshake, and ticket CRYPTO data;
rustls emits 386/96/58/36/193 bytes.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples measured:

| QUIC TLS 1.3 X25519/PSK/AES-128-GCM resumption plus ticket rollover | Median |
| --- | ---: |
| Vail client and server | 67,334.5 ns |
| rustls/AWS-LC client and server | 99,844.5 ns |

Vail has 32.56% lower latency, or about 1.483x the throughput. All retained
samples observed zero non-idle scheduler ticks on sibling CPU 15. A separate
old/new binary comparison measured 69,843.5 ns before prepared SHA-256 label
groups and 68,248.5 ns after, a 2.28% reduction. The fixed-base update then
reduced 68,191.5 ns to 67,782.5 ns, a further 0.60%. The QUIC
adapter's `writeNewSessionTicket` API keeps resumption-master derivation,
ticket-key rotation, optional ALPS/0-RTT binding, and plaintext handshake
framing in Zig; packet encryption remains the QUIC transport's responsibility.

`bench-quic-tls-0rtt` and `bench-rustls-quic-tls-0rtt` extend that boundary
with accepted early data. Every timed connection derives its client and server
0-RTT packet keys, protects and authenticates a 1,200-byte payload with packet
number 7 and fixed associated data, verifies the plaintext, then completes the
PSK-DHE handshake and replacement-ticket flow above. Vail uses its stateless,
server-bound AES-256-GCM ticket keyring. rustls uses its stateful session cache
because rustls intentionally permits QUIC early data only with stateful
resumption. Both configurations therefore include their production ticket
lookup/refresh mechanism inside the timer. Vail emits 333/96/62/36/141-byte
CRYPTO flights and ticket; rustls emits 278/96/62/36/89 bytes.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples measured 71,630.5 ns for
Vail and 101,624.5 ns for rustls/AWS-LC. Vail has 29.51% lower accepted-0-RTT
latency, or about 1.419x the throughput. Quartets with sibling activity or a
sample outside the established non-contended latency envelope were discarded
in full; every retained sample observed zero non-idle scheduler ticks on CPU
15. Prepared SHA-256 label groups reduced 74,315 ns to 72,490.5 ns; the
fixed-base update then reduced 72,561.5 ns to 72,042.5 ns, a further 0.72%.
Moving the empty-transcript hash from each connection to the specialized
schedule type reduced a separate paired median from 71,922 ns to 71,478 ns,
another 0.62%.

`bench-tls-resumption` and `bench-rustls-tls-resumption` measure a complete
TLS 1.3 PSK-DHE resumed handshake followed by replacement-ticket rollover.
The initial ticket and shared configuration are prepared outside the timer.
Each timed iteration creates fresh client and server states, authenticates the
ticket and ClientHello binder, performs both X25519 operations, exchanges and
verifies both Finished messages, issues an encrypted replacement ticket, and
caches that ticket for the next iteration. Both implementations require every
iteration to report a resumed handshake. Vail emits a 361-byte ClientHello,
216-byte server flight, 64-byte client flight, and 155-byte ticket; rustls emits
416, 212, 64, and 215 bytes respectively.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples of independent
ReleaseFast binaries measured:

| TLS 1.3 X25519/PSK/AES-128-GCM resumption plus ticket rollover | Median |
| --- | ---: |
| Vail client and server | 71,199.5 ns |
| rustls/AWS-LC client and server | 89,091.5 ns |

Vail has 20.08% lower latency, or about 1.251x the throughput. Caller-owned
application-state initialization and the compact `receiveInto` event avoid
implicitly initializing or copying the inactive portions of each roughly 35
KiB inline protected-record receiver. A fixed-CPU old/new binary A-B-B-A
comparison measured 85,339.5 ns for the compatibility wrapper path and 72,847
ns for direct caller-owned transfer, a 14.64% reduction; sampling reduced
`memcpy` from about 15.0% to 3.0% of cycles. The compact single-body X25519
ladder is included in the current result. Prepared SHA-256 label groups reduced
the preceding 72,924.5 ns implementation to 72,007 ns; the fixed-base update
then reduced 72,015 ns to 71,439 ns, a further 0.80%. Compile-time
empty-transcript hashing reduced a separate paired median from 71,136.5 ns to
70,903 ns, another 0.33%.

`zig build -Doptimize=ReleaseFast bench-x509-path` measures bounded unordered
AKI/SKI- and AKI issuer/serial-routed certificate paths, cross-sign
backtracking, issuer/delegated OCSP, and IP or RFC 4518 directoryName-constrained
paths, plus mapped explicit-policy, equivalent-DN issuer, and equivalent-DN
delegated OCSP paths, recursive AIA certs-only issuer retrieval, delta/indirect
CRL selection, conditional CRL-cache refresh, and complete P-521 ECDSA,
RSA-PSS, or RSA PKCS#1 v1.5 SHA3 certificate-plus-OCSP paths. Current pinned
baseline measurements for the RSA-PSS/SHA3-256 and RSA-PKCS1/SHA3-256 paths
are approximately 0.858 ms and 1.365 ms per operation respectively.
`bench-p521-verify` covers all pure-Zig P-521/SHA-512 verifier modes, while
`bench-p521-one-shot` isolates the one-shot path for lower-noise optimization
A/B runs, `bench-p521-prepared` isolates the ordinary prepared path,
`bench-p521-sign` measures the constant-time pure-Zig signer,
`bench-p521-ecdh` separates public-key recovery from one-shot ECDH, and
`bench-aws-lc-p521` is the test-only AWS-LC comparison. Interleaved
ReleaseFast runs pinned to one performance core currently measured medians of
about 0.240 ms for Vail's raw one-shot API, 0.244 ms for its parsed-key API,
0.235 ms for its compact API, 0.202 ms for its ordinary prepared API, 0.199 ms
for its explicit throughput API, and 0.250 ms for AWS-LC. In fifteen
alternating independent-binary one-shot rounds, the earlier Vail path measured
242,144 ns versus 249,978 ns for AWS-LC. After specializing cached-table
construction for its guaranteed-distinct operands, six clean CPU-14 ABBA
quartets (twelve runs per implementation) reduced Vail from 242,227.5 ns to
241,878.3 ns (0.144%), while ten isolated compact-table initialization quartets
reduced 9,459.8 ns to 9,289.2 ns (1.80%). Recognizing that the first cached
point is already affine avoids recomputing its known `Z`, `Z^2`, and `Z^3`:
another ten clean initialization quartets measured 9,282.5 ns before and
9,198.8 ns after (0.90%), while six one-shot quartets measured 242,135.4 ns
before and 241,935.7 ns after (0.083%) and retired about 874 fewer instructions
per verification. Replacing dense wNAF arrays with bounded sparse entries
reduced one-shot verification from 241,790.9 ns to 239,763.0 ns (0.839%) and
ordinary prepared verification from 205,066.6 ns to 203,247.8 ns (0.887%) in
six clean quartets each. Passing cached and affine signed-wNAF entries by
reference then reduced one-shot verification from 239,659.0 ns to 239,264.5 ns
(0.165%) and ordinary prepared verification from 203,065.6 ns to 201,853.8 ns
(0.597%). A fresh six-quartet comparison measured 239,539.3 ns for Vail versus
249,757.6 ns for AWS-LC, a 4.09% lead. The prepared and throughput leads are
about 19.2% and 20.6% respectively. The width-12 fixed generator table
adds about 121 KiB to the benchmark ELF without increasing any caller-owned
verifier object. Since every `PublicKey` constructor stores normalized affine
coordinates with `Z=1`, SEC1 serialization now encodes X and Y directly instead
of performing a redundant projective inversion. Twelve clean CPU-14 A-B-B-A
samples reduced uncompressed encoding from 2,955.0 ns to 210.7 ns (92.87%) and
compressed encoding from 2,832.9 ns to 105.1 ns (96.29%), without increasing
the 216-byte public-key representation. Use `bench-p521-public-key` to
reproduce this comparison boundary.
The wNAF loops call their mixed/cached additions only for non-zero digits, so
ReleaseFast omits the redundant table-entry identity branch while ReleaseSafe
retains the contract assertion. Coefficient-ordered squaring and narrow carry
propagation reduced the previous roughly 294 us one-shot path by about 17%.
Alternative `2YZ`, forced-inline multiplication, branchless-identity doubling,
wider one-shot windows, and one-shot affine-table candidates were measured and
reverted. Shared `dblAssign`/`addCached` branch hints improved one-shot
verification by 0.435% but regressed ordinary prepared verification by 0.959%;
the `addCached`-only split was noise-level and both variants were removed.
P-521 ECDH uses the four-group constant-time comb on portable targets. Linux
x86_64 BMI2/ADX builds instead use an embedded, formally verified s2n-bignum
Jacobian scalar-multiplication schedule and normalize the shared x-coordinate
directly in the native 9-limb field representation. AVX2-capable builds scan
all 16 Jacobian table entries in order. YMM equality masks feed memory-source
`vpand` operations and `vpor` accumulation for all 27 limbs, avoiding the
shuffle-port pressure of `vpblendvb`; BMI2/ADX-only builds retain the scalar
`cmov` scan. The complete scratch region, caller-visible registers, and vector
registers are cleared before return. Six clean CPU14 A-B-B-A quartets measured
70,108.1 ns for Vail public-key recovery versus 129,103.3 ns for AWS-LC, a
45.696% latency reduction or about 1.84x throughput.
Replacing `vpblendvb` reduced one-shot shared-secret derivation from 169,114.2
ns to 168,294.5 ns (0.485%) across six clean CPU14 quartets. A fresh
six-quartet comparison separated both setup boundaries: the raw-private-key
path measured 168,083.1 ns for Vail versus 303,588.6 ns for AWS-LC, giving
Vail 44.635% lower latency. The caller-owned 72-byte `PreparedEcdhSecret`
measured 168,101.6 ns versus 175,707.6 ns for AWS-LC's parsed private key,
giving Vail 4.329% lower latency. The earlier vector table selection had
reduced Vail's prior 174,489 ns median by 3.1%. Removing the
post-multiplication identity check reduced code size but improved the clean mean
by only 0.045% after excluding an outlier and slightly increased retired
instructions, so the fault check remains.
Use `bench-p521-ecdh` and `bench-aws-lc-p521-ecdh` to reproduce these isolated
measurements.
The initial P-521 signing path was reduced from about 1.41 ms to a median of
109,601 ns through deferred canonical reduction, a four-table 6-bit fixed-base
comb, affine precomputation, branchless mixed additions, an explicit no-inline
boundary around the doubling kernel, and x-only nonce-point normalization. On
x86_64, nonce inversion now reuses the formally verified generic s2n-bignum
fixed-round modular-inverse schedule with a nine-limb invocation; its 27-limb
scratch space and the ordinary/Montgomery conversion temporaries are explicitly
cleared. Other targets retain the constant-time exponentiation chain that
builds the order exponent's leading 262 one-bits as a Mersenne block before
applying a width-5 tail window. A separate fixed 21-round divstep inversion
schedule derived from s2n-bignum accelerates P-521 field normalization used by
signing, key generation, ECDH, and prepared verification. SHA-512 signing and
verification reuse the same in-tree AVX compressor as Ed25519.
Linux
x86_64 builds with AVX2, BMI2, and ADX use a fixed 9-limb Montgomery kernel
embedded in the Zig source; its product and reduction rounds are fully expanded and
carry overflow is retained between reduction rows. Other targets use the
portable Zig constant-time kernel. Fixed-base tables use a limb-major
eight-lane Zig vector layout: selection still scans all 64 entries, while
contiguous compare/mask/OR operations replace scalar AoS loads without
introducing secret-indexed memory access.
The coefficient-ordered constant-time field square, narrow carry propagation,
and scalar Montgomery kernel first reduced the single-signature path from
about 154.5 us to 109,601 ns. Replacing the scalar exponentiation with the
generic fixed-round inverse then reduced a random-nonce end-to-end mean from
111,771.0 ns to 77,084.1 ns, or 31.034%, across six clean CPU14 A-B-B-A
quartets. The corrected comparison uses the same 10,000 iterations, message,
SHA-512 hashing, DER encoding, and fresh system randomness on both sides. Six
more clean quartets measured 76,400.5 ns for Vail and 126,686.6 ns for AWS-LC,
giving Vail 39.693% lower latency and about 1.6582x throughput.
`interop-openssl-p521-sign`
generates PKCS#8 with OpenSSL, parses and signs it in Zig, then independently
verifies the pure-Zig signature with OpenSSL.
`interop-openssl-p521-server` extends that oracle through a complete TLS 1.3
handshake: Vail loads the generated PKCS#8 key and X.509 certificate, emits
`ecdsa_secp521r1_sha512` CertificateVerify over a P-521 ECDH handshake, and
OpenSSL authenticates it.
`interop-openssl-tls12-p521-server` exercises the corresponding TLS 1.2
ECDHE-ECDSA server path with both the ephemeral share and certificate on
P-521.
`interop-rustls-p521-server` and `interop-rustls-tls12-p521-server` exercise
the same two server directions with rustls/AWS-LC. Their custom test trust
policy skips chain trust only; CertificateVerify is now authenticated by
rustls's actual AWS-LC signature verifier rather than an assertion stub.
The same benchmark reports deterministic nonce preparation separately at about
74.3 us and the online `signPrepared` portion at about 639 ns. Prepared inverses,
the cached private scalar, and batch prefix/suffix products remain in the
Montgomery domain until the final signature conversion; an isolated
eleven-round A/B reduced the online path from 1,141 ns by about 24%, with all
rounds faster. This is a latency mode for callers that maintain a pool of fresh
one-use nonces; the 76,400.5 ns random-nonce single-signature result remains the
direct comparison.
For sustained signing, `prepareNonceBatch` validates a bounded batch of up to
64 distinct nonces, computes every `r` with one field inversion, and derives
all scalar inverses with one Montgomery inversion plus prefix/suffix products.
Batch-8 deterministic preparation now measures about 68.6 us per nonce, while
the complete random-nonce prepare-plus-sign path measures about 69.8 us per
signature versus 126,686.6 ns for repeated AWS-LC signing, about a 1.81x
throughput lead. The field batch inversion and Montgomery-resident scalar chain
improve Vail's previous 110,592 ns/sign baseline by about 37%.
Duplicate or malformed nonces abort before committing any output;
`prepareRandomNonceBatch` fills the same transactional API directly from
`std.Io.randomSecure`.
An XYZZ secret-point candidate passed the group and signature oracles but made
single signing about 2.3% slower in all eleven paired rounds; its extra
doubling products outweighed the mixed-add square savings, so it was removed.
Unscaled Jacobian addition, reusing Karatsuba multiplication for squaring, a
Mersenne-specific subtraction correction, a wider 4x7-bit comb, and a grouped
low-register-pressure SIMD scan were also rejected after their focused
benchmarks regressed.
Run `zig build -Doptimize=ReleaseFast -Dcpu=native bench-p521-sign-one-shot`
and `zig build bench-aws-lc-p521-sign` for the symmetric random-nonce
single-signature comparison; `bench-p521-sign` reports the detailed prepared
and batch modes.
Computing the inverse directly from the Montgomery-domain nonce and correcting
it with one `R^3` multiplication retired about 1,294 more instructions per
signature, but a longer 10,000-signature A-B-B-A comparison regressed the mean
by 0.423% and only three of six quartets favored it, so that candidate was
removed.
Reusing the compact
verification table across a certificate and its issuer-signed OCSP response
reduces that complete path from roughly 1.56 ms to 0.92 ms.
`zig build -Doptimize=ReleaseFast bench-certificate-compression` compares the
RFC 8879 zlib, Brotli, and Zstandard wire-size ratios, amortized preparation
costs, and per-handshake decompression costs.
`zig build -Doptimize=ReleaseFast interop-rustls-brotli-server` verifies Vort
Brotli output with a rustls decoder; `interop-rustls-min-client` verifies the
Vort decoder against rustls's independent Brotli encoder.
`interop-rustls-zstd-server` and `interop-rustls-zstd-client` perform the same
two directions for RFC 8879 Zstandard using rustls's public custom compression
interfaces and libzstd only as the independent test oracle.
`zig build interop-rustls-keylog-server` compares all five TLS 1.3 NSS key-log
lines byte-for-byte between a Vail server and rustls/AWS-LC client;
`interop-rustls-tls12-keylog-server` performs the corresponding TLS 1.2
`CLIENT_RANDOM` comparison.
`zig build interop-rustls-traffic-secrets-server` consumes both established
record layers and compares their transmit/receive AES-GCM key, IV, and current
sequence values byte-for-byte.
`zig build -Doptimize=ReleaseFast bench-rsa-pss` measures the built-in
constant-time RSA-2048 PSS and PKCS#1 v1.5 signing paths for SHA-2 and SHA3,
while `bench-aws-lc-rsa` is the independent test-only AWS-LC comparison.
`zig build interop-openssl-rsa-sha512-truncated-sign` checks pure-Zig
SHA-512/224 and SHA-512/256 PSS and PKCS#1 v1.5 signatures with OpenSSL; the
unit fixtures cover the reverse OpenSSL-to-Zig direction.
`zig build interop-openssl-rsa-shake-sign` uses OpenSSL's raw RSA operation to
recover pure-Zig RSA-PSS-SHAKE128/256 encodings and compares them byte-for-byte
with independently generated RFC 8692 fixtures.
SHA3-256 has essentially the same private-operation cost as SHA-256.
RSA-2048 CRT exponentiation uses a dedicated 16-limb, full-64-bit Montgomery
field. On Linux x86_64 targets with AVX2, BMI2, and ADX, fixed-shape assembly
embedded in the Zig source computes paired full products, coefficient-ordered squares,
Montgomery reductions, and final conditional reductions. Cross terms in a
square are multiplied once, while alternating ADX carry registers remove a
serial move from every reduction limb. Other targets retain the paired FIOS
kernel, which merges multiplication and Montgomery reduction into one limb
scan and interleaves the independent `mod p` and `mod q` chains. The retained
CIOS kernel serves as a differential oracle. A constant-time five-bit table is
selected in one paired full scan without changing its secret-independent access
pattern. Its leading four-bit window initializes the accumulator directly,
eliminating four identity squares and one identity multiply; dedicated squares
generate the even powers in the per-signature table.
Compiler barriers keep the selection and final modular reductions as mask
operations in optimized machine code instead of allowing LLVM to introduce
secret-dependent branches or table loads. The two final prime-field reductions
are interleaved, and reusable multiplication workspaces are reset between
products but securely wiped once at the private-operation boundary. Within
each FIOS limb, completing one residue's product/reduction chain before the
other reduces condition-flag spills while retaining inter-prime scheduling
freedom across the full loop. Prepared prime contexts also cache Montgomery
`1`, removing one full paired conversion from every signature. The mandatory
post-CRT fault check reduces the final recombined signature modulo both private
primes, evaluates the fixed 65537 addition chain with the same paired kernels,
and compares both residues with the original message. For canonical values
below `n = p*q`, this is equivalent to the former full-modulus check while
retaining detection of recombination faults. Uncommon public exponents and
3072- or 4096-bit keys retain the generic pure-Zig full-modulus path.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples of independent binaries
measured 439,614.5 ns for Vail RSA-PSS/SHA-256 against 479,391.5 ns for AWS-LC,
an 8.30% latency reduction. The PSS timing includes fresh secure-random salt
generation on both sides. The corresponding PKCS#1 v1.5 medians were 440,716 ns
and 477,349.5 ns, a 7.68% reduction. The earlier generic pure-Zig path measured
about 3.08 ms for either encoding. Fusing Montgomery reduction and final
conditional reduction improved an isolated long-run RSA median from 442,708 ns
to 440,320.5 ns, but regressed the complete QUIC handshake from 528,303.5 ns to
530,961 ns, so the smaller staged implementation remains. Register-resident
loop counters, an interleaved CRT power table, extra loop alignment, and
removing the intermediate `vzeroupper` were likewise rejected after paired
measurements failed to improve the end-to-end or low-noise result. Routing the
sparse wide-reduction multiply through the full-product ADX kernel regressed
the RSA median by about 0.5%; a hand-written AVX2 selector and a source-level
first-entry shortcut also failed their low-noise gates. The retained selector
therefore remains the compiler's compact mask-and-scan implementation, with an
exhaustive 0-through-31 index test alongside the multiplication oracle.
`zig build -Doptimize=ReleaseFast bench-hpke` measures RFC 9180 sender/receiver
setup plus stateful AES-128-GCM sealing and opening for ECH-sized payloads.
`zig build -Doptimize=ReleaseFast bench-ech` measures complete RFC 9849
ClientHelloInner encoding, HPKE protection, and server reconstruction.
`zig build -Doptimize=ReleaseFast interop-rustls-ech-server` exercises an
accepted ECH handshake from a rustls/AWS-LC client to the Vail server;
`interop-rustls-ech-hrr-server` repeats it across HelloRetryRequest.
When a Vail client receives no valid ECH acceptance confirmation, it switches
to the outer transcript, authenticates the ECH public name and server Finished,
then returns an owning `ech_rejected` event with any authenticated
`retry_configs`; callers must call `deinit()` on that event value. The client
also emits the RFC 9849 fatal `ech_required` alert and never exposes an
application connection for the rejected attempt.
`zig build -Doptimize=ReleaseFast bench-tls12-record-crypto` measures the
TLS 1.2 AES-GCM and ChaCha20-Poly1305 record paths.
`zig build -Doptimize=ReleaseFast bench-tls12-server-handshake` measures the
TLS 1.2 P-256/RSA-2048-PSS authenticated server flight.
`zig build -Doptimize=ReleaseFast bench-tls12-client-handshake` measures TLS
1.2 ClientHello generation, RSA-PSS ServerKeyExchange verification, P-256
ECDHE, EMS derivation, and the encrypted client flight.
`bench-tls12-handshake` and `bench-rustls-tls12-handshake` measure a complete
fresh TLS 1.2 handshake in process. Their `-pss` variants select RSA-PSS instead
of RSA PKCS#1 v1.5. Both sides reuse parsed RSA-2048 identity and configuration
state, use fixed client/server randoms and P-256 private keys, negotiate
ECDHE-RSA with SHA-256, Extended Master Secret, `h2`, and AES-128-GCM,
authenticate ServerKeyExchange, exchange and verify both Finished messages,
and destroy both connection states inside the timed loop. Vail emits 108-,
1,263-, 126-, and 51-byte flights; rustls emits 123, 1,289, 126, and 51 bytes
respectively for either signature encoding.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples measured:

| Complete TLS 1.2 P-256/RSA-2048/AES-128-GCM handshake | Vail | rustls/AWS-LC |
| --- | ---: | ---: |
| RSA-PKCS1-SHA256 | 579,649 ns | 619,935 ns |
| RSA-PSS-SHA256 | 578,738.5 ns | 622,390 ns |

Vail has 6.50% lower PKCS#1 latency and 7.01% lower PSS latency, or about
1.070x and 1.075x the throughput. Reusing the certificate-bound
RSA-2048/65537 Montgomery verifier for TLS 1.2 and moving the roughly 24 KiB
handshake states plus 34 KiB established states through caller-owned
initialization/transition APIs reduced Vail's initial 813,887.5 ns PKCS#1
median by 28.78%.

The dedicated AES-256-GCM/SHA-384 variant keeps the same P-256/RSA-PKCS1
handshake boundary. Sixteen clean fixed-CPU-14 samples measured 561,726.5 ns
for Vail and 619,450.5 ns for rustls/AWS-LC, giving Vail 9.32% lower latency.
Switching Vail's transcript and PRF from Zig std SHA-384 to the shared AVX
backend reduced a separate 32-sample median from 564,936.5 ns to 562,325 ns
(0.46%); the much larger RSA private operation dominates this full-handshake
measurement. Use `bench-tls12-handshake-aes256` and
`bench-rustls-tls12-handshake-aes256` to reproduce it.

`bench-tls12-resumption` and `bench-rustls-tls12-resumption` measure stateless
RFC 5077 ticket resumption with replacement-ticket rollover.
`bench-tls12-session-resumption` and
`bench-rustls-tls12-session-resumption` measure stateful session-ID reuse. Initial
ticket or session state is prepared outside the timer, and both implementations
perform 20,000 resumed handshakes per process to keep frequency ramp and timer
noise below the comparison margin. Every timed iteration creates fresh client
and server states, derives new record keys from the cached master secret and
fresh randoms, and verifies both Finished messages. Ticket mode additionally
authenticates a ticket, issues a distinct replacement, and caches it for the
next iteration. Vail emits 240/275/51-byte ticket flights and a 96-byte opaque
ticket versus rustls's 319/329/51 bytes. Session-ID mode emits 140/160/51 bytes
for Vail and 159/150/51 bytes for rustls.

Sixteen fixed-CPU-14, order-balanced A-B-B-A samples measured:

| Complete TLS 1.2 resumed handshake | Vail | rustls/AWS-LC |
| --- | ---: | ---: |
| Ticket rollover | 9,901.5 ns | 14,380 ns |
| Session-ID reuse | 8,488.5 ns | 11,183.5 ns |

Vail has 31.14% lower ticket-rollover latency and 24.10% lower session-ID
latency, or about 1.452x and 1.317x the throughput. The client and server now
use their handshake stage as the ownership discriminator for already-destroyed
pending state. This removes a redundant whole-payload optional clear after the
owned secrets, traffic keys, transcript buffers, and peer data have already
been individually destroyed or transferred. An independent old/new binary
A-B-B-A check reduced session-ID latency by about 14.1%; the same change
reduced the previous 11,391 ns ticket median by about 13.1% without weakening
secret erasure.

ClientHello interop checks are available with `zig build interop-openssl-clienthello`
and `zig build interop-rustls-clienthello`; both feed real OpenSSL/rustls
ClientHello wire bytes into Vail's parser and verify TLS 1.3, SNI, cipher-suite,
key-share, and OCSP `status_request` extraction.

`zig build interop-openssl-min-server` runs the experimental minimal TLS 1.3
server harness against `openssl s_client` and verifies that OpenSSL reaches
`New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256` and sends its encrypted client
Finished after parsing Vail's ServerHello, encrypted EncryptedExtensions,
Certificate, CertificateVerify, and Finished. The Vail harness decrypts and
verifies that client Finished, sends encrypted `close_notify`, and requires
OpenSSL to observe warning `close_notify`. `zig build interop-rustls-min-server`
performs the same minimal-server check with a zlib-enabled rustls client,
requires RFC 8879 certificate compression to be negotiated, and checks both
rustls connected state and Vail-side client Finished verification.
`interop-openssl-ccm-server`, `interop-openssl-ccm-client`,
`interop-openssl-ccm8-server`, and `interop-openssl-ccm8-client` force the
16-byte- and 8-byte-tag AES-CCM suites in both directions and verify the
complete handshake and protected application-data exchange against OpenSSL.
CCM-8 remains explicit opt-in and is rejected by QUIC key derivation because
QUIC packet protection requires a 16-byte authentication tag.
`zig build interop-vail-sm4-ccm` performs a complete
`TLS_SM4_CCM_SM3` handshake and protected application-data exchange between
the pure-Zig client and server harnesses. The local OpenSSL 3.6 provider
exposes the SM4-CCM primitive but not this RFC 8998 TLS cipher suite, so the
independent primitive oracle remains the RFC 8998 Appendix A.2 vector.
`zig build interop-rustls-tls13-resumption-server` keeps one rustls/AWS-LC
client session cache across two connections to Vail, processes Vail's
encrypted NewSessionTicket, and requires the second connection to complete as
an authenticated PSK-DHE resumed handshake. It also sends application data
before ServerHello and requires Vail's bounded anti-replay path to accept it.
`interop-rustls-tls13-resumption-client` covers the reverse direction: Vail
caches a rustls/AWS-LC ticket, emits the second ClientHello and binder, and
requires both peers to report a resumed handshake.
`interop-rustls-ticket-request-server` and
`interop-rustls-ticket-request-client` exercise RFC 9149 request and response
hints in both directions against rustls.
`interop-aws-lc-alps-client` and `interop-aws-lc-alps-new-client` exchange both
client and server ALPS settings against an independent test-only AWS-LC TLS
endpoint using the deployed old and new codepoints respectively.
`zig build interop-openssl-min-client` exercises the reverse direction: Vail's
incremental client state authenticates an OpenSSL server and its Finished,
sends its encrypted Finished, and verifies encrypted application data. The
server and client interop paths deliberately force a P-256
HelloRetryRequest, covering both directions of the retry state machine.
`interop-openssl-p521-client` and `interop-openssl-tls12-p521-client` force
OpenSSL P-521/SHA-512 CertificateVerify in complete TLS 1.3 and TLS 1.2
connections respectively, exercising Vail's pure-Zig verifier rather than a
foreign crypto provider.
`zig build interop-rustls-min-client` exercises Vail's client against a
zlib-enabled rustls server and requires Vail to authenticate a compressed
Certificate message before exchanging application data.
`zig build interop-rustls-cert-signatures-client` additionally sends a
dedicated TLS 1.3 `signature_algorithms_cert` offer and requires the Vail
client to enforce it while completing a handshake with rustls/AWS-LC.
`zig build interop-openssl-cert-signatures-mtls-server` exercises the reverse
direction: Vail constrains signatures on the client certificate chain in its
CertificateRequest and authenticates the resulting OpenSSL mTLS flight.
`zig build interop-rustls-rpk-server` and
`zig build interop-rustls-rpk-client` exercise mutual TLS 1.3 RFC 7250 Raw
Public Key authentication in both directions against rustls 0.23 with its
AWS-LC provider. Both peers send a single DER SubjectPublicKeyInfo, verify
RSA-PSS CertificateVerify possession, pin the peer SPKI exactly, and exchange
encrypted application data.
`interop-rustls-mldsa-rpk-server` and
`interop-rustls-mldsa-rpk-client` repeat mutual RPK authentication with
ML-DSA-44/65/87, using identical deterministic FIPS 204 seeds to cross-check
Zig std's public keys and signatures against AWS-LC.
`zig build interop-rustls-quic-client` drives a rustls/AWS-LC QUIC client
against Vail's server adapter, while `interop-rustls-quic-server` exercises the
reverse direction. Both checks exchange raw CRYPTO-stream handshake bytes,
perform real X25519 key exchange, authenticate RSA-PSS CertificateVerify and
both Finished messages, and require matching `h3` ALPN and opaque transport
parameters without linking Rust code into Vail.
`interop-rustls-quic-hybrid-client` and
`interop-rustls-quic-hybrid-server` repeat both directions with registered
X25519MLKEM768 (`0x11ec`), proving that Zig std's ML-KEM implementation and
AWS-LC agree on the complete hybrid wire shares and derived handshake secrets.
The corresponding `interop-rustls-quic-mlkem-client` and
`interop-rustls-quic-mlkem-server` checks cover the explicit pure ML-KEM-768
group (`0x0201`) in both directions.
`interop-rustls-quic-mlkem1024-client` and
`interop-rustls-quic-mlkem1024-server` cover pure ML-KEM-1024 (`0x0202`).
`zig build interop-openssl-tls12-server` and
`zig build interop-rustls-tls12-server` exercise Vail's incremental TLS 1.2
server, requiring ECDHE-RSA-AES128-GCM-SHA256, Extended Master Secret,
RSA-PSS-authenticated ephemeral P-256 parameters, verified client/server
Finished messages, and bidirectional application data.
`zig build interop-openssl-tls12-x25519-server` repeats the OpenSSL direction
with X25519 forced at both endpoints and requires the exact negotiated group,
both Finished messages, and bidirectional application data.
`zig build interop-openssl-tls12-client` and
`zig build interop-rustls-tls12-client` exercise the reverse direction and
require the Vail client to authenticate the server's certificate-bound
ServerKeyExchange, verify the server Finished, negotiate `http/1.1`, and
exchange application data. Rust interoperability fixtures use rustls 0.23's
AWS-LC provider and remain test-only dependencies; Vail itself links no
external cryptographic library.
`zig build interop-openssl-tls12-client-matrix` additionally forces all six
TLS 1.2 AEAD suites, both RSA and ECDSA authentication, and
X25519/P-256/P-384/P-521 ECDHE.
`interop-openssl-tls12-rsa-pkcs1-client`,
`interop-openssl-tls12-rsa-pkcs1-server`,
`interop-rustls-tls12-rsa-pkcs1-client`, and
`interop-rustls-tls12-rsa-pkcs1-server` force RSA PKCS#1 v1.5 SHA-256
handshake signatures in both directions instead of accepting a PSS fallback.
`interop-rustls-tls12-ocsp-client` and
`interop-rustls-tls12-ocsp-server` require an exact stapled response to cross
the Vail/rustls trust callbacks in both directions.
`zig build interop-openssl-tls12-mtls-client` and
`zig build interop-openssl-tls12-mtls-server` cover CertificateRequest,
client Certificate/CertificateVerify possession, mandatory-certificate policy,
and application data in both mTLS directions.
`zig build interop-openssl-tls12-resumption-client` and
`zig build interop-openssl-tls12-resumption-server` run a full connection and
a second abbreviated session-ID connection in each direction, verify the
resumed Finished transcript, and exchange application data under fresh record
keys.
The equivalent `interop-rustls-tls12-resumption-client` and
`interop-rustls-tls12-resumption-server` steps require rustls with AWS-LC to
report the second connection as `Resumed`.
`interop-openssl-tls12-ticket-client`,
`interop-openssl-tls12-ticket-server`,
`interop-rustls-tls12-ticket-client`, and
`interop-rustls-tls12-ticket-server` repeat the two-connection check with RFC
5077 stateless tickets and disable or omit server-side session-ID storage so a
false-positive cache hit cannot satisfy the gate.
Applications enable client-side RFC 5077 discovery with
`tls12_client_connection.Config.request_session_ticket`, turn an authenticated
ticket-bearing connection into owned cache state with
`Established.createTicketSession`, and offer that state through
`Config.ticket_resumption`. Servers configure a rotating
`ticket_keyring.Keyring` through
`tls12_server_connection.Config.session_tickets`. The unified client forwards
the same ticket in its shared TLS 1.2/TLS 1.3 ClientHello.
`interop-openssl-versioned-server-tls13`,
`interop-openssl-versioned-server-tls12`,
`interop-openssl-versioned-client-tls13`, and
`interop-openssl-versioned-client-tls12` exercise the unified version-selecting
entry points against real peers.

TLS 1.3 server flights can also emit CertificateRequest and retain an
incremental negotiated-hash transcript. `tls.client_auth.verifyClientFlight`
verifies required or optional client Certificate, CertificateVerify
possession, trust policy, and Finished messages. `tls.server_connection`
integrates both required authenticated mTLS and optional anonymous client
flights, enforces message ordering across arbitrary record fragmentation, and
transfers an owned authenticated client chain into established state. Lower-
level transports may still use the codecs directly.

For the client role, `tls.client_hello.write` emits a stream-oriented TLS 1.3
ClientHello without QUIC-only extensions, while
`tls.client_handshake.verifyServerAndWriteClientFlight` verifies the server
chain, CertificateVerify and Finished and builds an optional client-certificate
response. Its result deep-owns the authenticated server certificate chain so a
downstream transport can preserve peer identity after releasing its encrypted
handshake buffer. The same result retains the authenticated negotiated cipher
suite, allowing a transport to expose both its AEAD choice and transcript hash
without reparsing released ServerHello bytes. `tls.client_connection` composes
that verifier with incremental record processing; socket ownership remains a
downstream transport concern.

Transport integration belongs in downstream libraries such as `netz`; reusable
cryptography and TLS state belong here.

Consumers that only need ShangMi primitives can import the lightweight
`vail_sm` build module. It exposes `sm2` and `sm3` without pulling the TLS graph
into the consumer.

## macOS Apple M5 Pro (aarch64) comparison

Measured on a MacBook Pro (Mac17,8, Apple M5 Pro, 18 cores: 6 Super + 12
Performance, 48 GB) running macOS 26.6.2 (25G83), against aws-lc-rs 1.18.1 /
aws-lc-sys 0.45.0 (rustls 0.23.45). Vail was built with Zig 0.16.0,
`-Doptimize=ReleaseFast -Dcpu=native`, at commit `c26dca1`.

The ARM64 kernels are enabled on macOS through a build-time ELF-to-Mach-O
adaptation of the checked-in assembly snapshots; the build graph assembles them
as separate objects. Scoped tests and the full ReleaseFast suite pass
(603 passed, 12 skipped, 0 failed).

Pairs were run in A-B-B-A order with four samples per side (the TLS 1.3
handshake rows used eight) and reported as medians. The host was shared with
other builds, so small differences are noise.

| Boundary | Vail | AWS-LC | Result |
| --- | ---: | ---: | --- |
| TLS 1.3 server first flight | 20,261.5 ns | 34,209.5 ns | Vail 40.8% lower |
| TLS 1.3 client through Finished | 27,959.5 ns | 41,487.5 ns | Vail 32.6% lower |
| TLS 1.3 resumption | 41,703.5 ns | 56,537 ns | Vail 26.2% lower |
| TLS 1.2 RSA-PKCS1 AES-128 handshake | 362,087.5 ns | 372,852 ns | Vail 2.9% lower |
| TLS 1.2 RSA-PSS AES-128 handshake | 383,443 ns | 405,472 ns | Vail 5.4% lower |
| X.509 client handshake | 33,361 ns | 45,815.5 ns | Vail 27.2% lower |
| X.509 server flight | 293,350 ns | 319,324 ns | Vail 8.1% lower |
| QUIC TLS 1.3 handshake | 325,813 ns | 362,937.5 ns | Vail 10.2% lower |
| QUIC 0-RTT | 42,962 ns | 64,020 ns | Vail 32.9% lower |
| QUIC resumption | 39,309 ns | 65,454 ns | Vail 39.9% lower |
| RSA-2048 PSS SHA-256 sign | 275,141.5 ns | 287,197.5 ns | Vail 4.2% faster |
| P-256 sign | 10,375 ns | 11,702.5 ns | Vail 1.13x faster |
| P-256 prepared verify | 5,721 ns | 26,346.5 ns | Vail 4.61x faster |
| P-256 one-shot verify | 24,900 ns | 26,736.5 ns | Vail 1.07x faster |
| P-256 ECDH public | 5,224 ns | 10,240 ns | Vail 1.96x faster |
| P-256 ECDH shared | 29,704 ns | 30,786 ns | Vail 1.04x faster |
| P-384 verify | 94,083 ns | 103,035.5 ns | Vail 8.7% lower |
| P-384 sign | 39,932.5 ns | 44,443.5 ns | Vail 10.2% lower |
| P-384 ECDH public / shared | 22,286 / 93,000 ns | 52,400 / 123,900 ns | 2.36x / 1.33x faster |
| P-521 ECDH public / shared | 54,344 / 185,326 ns | 73,400 / 184,000 ns | 1.35x faster / equal |
| Ed25519 prepared verify | 8,604 ns | 17,392.5 ns | Vail 2.02x faster |
| Ed25519 one-shot verify | 18,181.5 ns | 17,392.5 ns | Vail 1.05x slower |
| Ed25519 sign | 3,822.5 ns | 3,833.5 ns | ~equal |
| Ed25519 keygen | 3,648.5 ns | 3,628 ns | ~equal |
| X25519 public / shared | 3,545.5 / 11,938.5 ns | 3,581 / 11,923.5 ns | ~equal |
| SHA-256 32 B / 1 KiB | 17 / 334 ns | 28 / 344 ns | 1.65x / 1.03x faster |
| HMAC-SHA256 prepared 32 B | 42 ns | 63 ns | Vail 1.50x faster |
| SHA-512 32 B / 1 KiB | 51.5 / 607.5 ns | 75 / 609.5 ns | 1.46x faster / equal |
| HKDF-SHA256 3 labels | 197.5 ns | 449.5 ns | Vail 2.28x faster |
| HKDF-SHA384 3 labels | 964 ns | 1,390 ns | Vail 1.44x faster |
| AES-128-GCM record seal / open+seal | 169 / 318 ns | 151 / 313 ns | 1.12x / 1.02x slower |
| AES-256-GCM record seal / open+seal | 192 / 355 ns | 172 / 345 ns | 1.12x / 1.03x slower |
| ChaCha20-Poly1305 record seal / open+seal | 646 / 1,374 ns | 664 / 1,389 ns | 1.03x / 1.01x faster |
| ML-KEM-768 encaps / decaps | 3,163 / 5,392 ns | 8,575 / 7,297 ns | 2.71x / 1.35x faster |
| ML-DSA-44 sign | 30,341 ns | 42,182 ns | Vail 1.39x faster |
| ML-DSA-44 prepared verify | 4,087 ns | 12,013 ns | Vail 2.94x faster |
| ML-DSA-44 raw verify | 12,688 ns | 12,097 ns | Vail 1.05x slower |
| ML-DSA-44 keygen | 12,809 ns | 12,595 ns | ~equal |

Notes:

- Prepared-verifier rows exclude preparation time. The prepared Ed25519,
  P-256, and ML-DSA paths are the ones TLS uses when a peer key is reused.
- The AEAD comparison crosses boundaries: Vail's numbers include TLS record
  framing and stateful nonces, while the AWS-LC harness measures raw AEAD. With
  a 1,200-byte payload, Vail's AES-GCM record seal is within 1.12x of
  AWS-LC's raw AEAD while its open+seal is within 1.03x; ChaCha20-Poly1305 is
  slightly faster on both.
- AES-GCM uses the AWS-LC stitched 4x/8x ARM64 kernels for whole ciphertext
  blocks: the context absorbs the associated data, the final partial block, and
  the length block around the kernel.
- Keccak uses the s2n-bignum SHA3-extension kernels on Apple silicon: scalar
  SHAKE through the one-way kernel and batched SHAKE through two two-way
  calls, matching AWS-LC's dispatch.
- ChaCha20-Poly1305 uses the AWS-LC stitched ARM64 kernel for disjoint
  seal/open buffers; in-place opening keeps the authenticate-first path.
- RSA private operations use the AWS-LC ARM64 `bn_mul_mont` kernel, which
  selects its eight-way squaring path for the CRT exponentiations.
- The P-256 signer uses the s2n-bignum `p256_scalarmulbase_alt` kernel with a
  520-entry precomputed table; its constant-time scalar inversion now runs
  through the AWS-LC scalar-order Montgomery multiply and square kernels.
- P-256 ECDH uses `p256_scalarmulbase_alt` for public-key recovery and the
  constant-time `p256_montjscalarmul_alt` kernel for the shared secret.
- P-256 verification uses the alt point and field schedules
  (`p256_montjdouble_alt`, `p256_montjmixadd_alt`, `bignum_montmul_p256_alt`,
  `bignum_montsqr_p256_alt`).
- Ed25519 signing and key generation use `edwards25519_scalarmulbase_alt`;
  one-shot verification uses `edwards25519_scalarmuldouble_alt`. The prepared
  path uses a table. Scalar reduction and multiply-add use the s2n-bignum
  n25519 kernels.

## Cross-platform optimization roadmap (2026-12-31)

Measured across three hosts with Zig `0.16.0` (`-Doptimize=ReleaseFast -Dcpu=native`):

- **macOS ARM64**: MacBook Pro (Apple M5 Pro, macOS 26.6.2)
- **Linux x86_64**: Intel Core i9-13900K (built with `-j2`)
- **Linux AArch64**: NVIDIA Jetson AGX Thor (ARMv9)

### Stage 1C — Binary `@embedFile` curve tables (`8d4c918`)

Replaced comptime P-521 table synthesis and seven large generated Zig array
literals (~70.6k LOC) with compact little-endian `.bin` blobs loaded via
`@embedFile`:

| Host / command | Before | After (`8d4c918`) | Result |
| --- | ---: | ---: | --- |
| macOS M5 Pro `test_layer_crypto` Sema | 74.85 s / 5.52 GiB | 3.82 s / 0.40 GiB | 19.6x faster, 13.8x less RAM |
| Linux x86_64 `test-crypto` (`-j2`) | 4m14.94s / 5.35 GB | 2m06.25s / 2.07 GiB | 2.02x faster, 2.58x less RAM |
| Linux x86_64 `zig build check` | Compiler SIGSEGV | 1m54.10s / 682 MiB | Passes |
| Jetson Thor `test-crypto` | 381 s | 176.36 s | 2.16x faster |
| Jetson Thor `test-layers` | 1,311 s | 406.44 s | 3.23x faster |

### Stage 2A — Protocol hot-path optimizations (`260e1c4`)

Zero-copy TLS 1.3 `record.sealPadded` (`aes_gcm.encryptWithTrailer`),
`PreparedAead` ChaCha20-Poly1305 cache, QUIC `PreparedKeys.hp` (`PreparedHp`)
header-protection key-schedule cache, and `versioned_client_connection` tagged
union `Engine`:

| Benchmark | macOS M5 Pro | Linux x86_64 | Jetson Thor AArch64 |
| --- | ---: | ---: | ---: |
| TLS 1.3 1200B `aes_128_gcm` seal | 186–212 → 143 ns (-23%..-32%) | 428–448 → 190 ns (2.25x) | 1,038–1,124 → 511 ns (2.0x–2.2x) |
| TLS 1.3 1200B `aes_128_gcm` open+seal | 335–349 → 278–280 ns (-18%..-20%) | 604 → 335 ns (1.80x) | 1,469–1,489 → 950 ns (-36%) |
| TLS 1.3 1200B `aes_256_gcm` seal | 201–204 → 165–166 ns (-18%) | 430–444 → 180–191 ns (2.39x) | 1,063–1,217 → 535–690 ns (-43%..-50%) |
| TLS 1.3 1200B `chacha20_poly1305` seal | ~unchanged | 797 → 605 ns (-24%) | 1,913–1,920 → 1,664–1,720 ns (-10%..-13%) |
| QUIC HP mask (AES-128 / AES-256) | 13 → 4 ns (3.25x) | 28→11 / 36→13 ns (2.55x–2.77x) | 55 → 40 ns (1.38x) |
| QUIC HP mask (SM4) | 241 → 124 ns (1.94x) | 215 → 120 ns (1.79x) | 362 → 236 ns (1.53x) |
| Versioned TLS 1.3 handshake | 334–344 → 320–328 µs (-4.5%) | — | 836.8 → 819.8 µs (-2.0%) |

### Stage 2B — Crypto kernel completions (`2ed13ad`)

Compile-time `.sha3` / cached `getauxval(AT_HWCAP)` ARM64 SHA-512 detection,
compact `[8]u64`/`[8]u32` chaining-state `PreparedHmac` for SHA-512 & SHA-256,
ARM64 2-way `shake256Noise2` + NEON `cbdEta2` batched ML-KEM noise sampling,
ML-DSA `decompose_32_arm64.S`, and fixed-width `MontgomeryFixed` RSA-3072/4096
CRT/verify acceleration:

| Benchmark | macOS M5 Pro | Linux x86_64 | Jetson Thor AArch64 |
| --- | ---: | ---: | ---: |
| `hmac-sha256-prepared-32` | — | 84 → 80–82 ns | — |
| `hkdf-sha256-three-labels` | — | 352 → 316 ns (-10.2%) | — |
| `hmac-sha384-prepared-64` | 156 → 122–123 ns (-21%..-22%) | — | 298 → 283 ns (-5.0%) |
| `hmac-sha512-prepared-64` | 155 → 118–125 ns (-19%..-24%) | 319 → 276–291 ns (-8.8%..-13.5%) | 294 → 282 ns (-4.1%) |
| `hkdf-sha384-three-labels` | — | 1,377 → 1,163 ns (-15.5%) | 1,277 → 1,163 ns (-8.9%) |
| `mlkem768` keygen / encaps / decaps | 8,344→7,496 / 3,139→2,637 / 5,387→4,884 ns (-10%/-16%/-9%) | — | 15,945→14,754 / 8,618→7,578 / 14,084→13,036 ns (-7.5%/-12.1%/-7.4%) |
| `mlkem1024` keygen / encaps / decaps | — | — | 24,048→23,100 / 13,368→12,019 / 20,277→19,749 ns (-3.9%/-10.1%/-2.6%) |
| `mldsa65-random-sign-prepared` | 55,442 → 50,396 ns (-9.1%) | — | 156,258 → 152,035 ns (-2.7%) |
| `rsa-2048-pss-sha256` | 275.1 → 268.7 µs | 378.6 → 341.4 µs | ~638–699 µs (shared-host jitter) |
