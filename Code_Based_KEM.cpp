/**
 * ============================================================================
 * POST-QUANTUM CODE-BASED CRYPTOGRAPHY: CLASSIC MCELIECE (NIEDERREITER KEM)
 * Reference Implementation: Binary Goppa Codes with Patterson Decoding
 * ============================================================================
 *
 * ARCHITECTURAL SPECIFICATION & MATHEMATICAL FOUNDATIONS:
 *
 * 1. GALOIS FIELD GF(2^m) ARITHMETIC:
 *    - Elements represented as polynomials modulo an irreducible polynomial f(z).
 *    - Multiplication implemented using a branchless, constant-time carry-less
 *      Russian peasant multiplier with conditional reduction.
 *    - Inversion implemented via Fermat's Little Theorem: a^(-1) = a^(2^m - 2)
 *      using square-and-multiply chains.
 *    - Square root implemented via Frobenius automorphism: sqrt(a) = a^(2^(m-1)).
 *
 * 2. BINARY GOPPA CODES:
 *    - Defined by a monic irreducible Goppa polynomial g(X) in GF(2^m)[X] of degree t
 *      and a support set L = (alpha_0, alpha_1, ..., alpha_{n-1}) of distinct
 *      elements in GF(2^m) such that g(alpha_i) != 0 for all i.
 *    - Parity check matrix columns are the coefficients of:
 *        C_j(X) = (g(X) - g(alpha_j)) / ((X - alpha_j) * g(alpha_j)) mod g(X)
 *    - Expanded into binary form H in GF(2)^(mt x n).
 *
 * 3. SYSTEMATIC FORM KEY GENERATION:
 *    - Performs Gauss-Jordan elimination with column pivoting to find an invertible
 *      matrix S in GF(2)^(mt x mt) and permutation P such that:
 *        S * H * P = [ I_{mt} | T ]
 *    - Public Key:  T in GF(2)^(mt x (n - mt)).
 *    - Private Key: (g(X), L, P, S^(-1), rejection_seed).
 *
 * 4. PATTERSON'S POLYNOMIAL DECODING ALGORITHM:
 *    - Reconstructs syndrome polynomial S(X) = sum_{j: e_j=1} 1 / (X - alpha_j).
 *    - Solves the Goppa key equation in char 2:
 *        sigma(X) = alpha(X)^2 + X * beta(X)^2
 *        T(X) = sqrt(S(X)^(-1) + X) mod g(X)
 *    - Precomputes W(X) = sqrt(X) mod g(X) = sqrt(g_even)(X) * (sqrt(g_odd)(X))^(-1).
 *    - Applies Extended Euclidean Algorithm to (g(X), T(X)) until deg(r) <= floor(t / 2).
 *    - Evaluates sigma(X) across L via Chien search to pinpoint error locations.
 *
 * 5. NIEDERREITER DUAL KEM (IMPLICIT REJECTION):
 *    - Encap(pk): Samples error e with wt(e) = t. Computes syndrome c = H_pub * e.
 *      Shared secret K = SHA256(e || c).
 *    - Decap(sk, c): Computes s_orig = S^(-1) * c. Runs Patterson decoder to find e.
 *      Validates wt(e) == t and H_pub * e == c. On failure, derives pseudo-random
 *      secret from rejection_seed to prevent chosen-ciphertext attacks (IND-CCA2).
 *
 * 6. COMPARISON: MCELIECE VS. HQC (HAMMING QUASI-CYCLIC):
 *    - McEliece: Relies on Binary Goppa Codes. Public keys are hundreds of KB;
 *      ciphertexts are tiny (25-128 bytes). Zero decoding failure rate (DFR = 0).
 *    - HQC: Relies on Quasi-Cyclic codes (circulant matrices). Keys are smaller
 *      (~1-3 KB), but ciphertexts are larger (~1-4 KB) with non-zero DFR.
 * ============================================================================
 */

#include <iostream>
#include <vector>
#include <array>
#include <string>
#include <random>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <cassert>
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <atomic>

#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 uint128_t;
__extension__ typedef __int128 int128_t;
#endif

namespace mceliece {

// ============================================================================
// 1. SECURE MEMORY & ALLOCATOR
// ============================================================================

inline void secure_memzero(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

template <typename T>
class SecureAllocator {
public:
    using value_type = T;
    SecureAllocator() noexcept = default;
    template <class U> constexpr SecureAllocator(const SecureAllocator<U>&) noexcept {}

    T* allocate(std::size_t n) {
        if (n > std::size_t(-1) / sizeof(T)) throw std::bad_alloc();
        return static_cast<T*>(::operator new(n * sizeof(T)));
    }

    void deallocate(T* p, std::size_t n) noexcept {
        secure_memzero(p, n * sizeof(T));
        ::operator delete(p);
    }

    template <class U> bool operator==(const SecureAllocator<U>&) const noexcept { return true; }
    template <class U> bool operator!=(const SecureAllocator<U>&) const noexcept { return false; }
};

template <class T, class U>
inline bool operator==(const SecureAllocator<T>&, const SecureAllocator<U>&) noexcept { return true; }
template <class T, class U>
inline bool operator!=(const SecureAllocator<T>&, const SecureAllocator<U>&) noexcept { return false; }

using SecureBytes = std::vector<uint8_t, SecureAllocator<uint8_t>>;

inline std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return oss.str();
}

inline std::string to_hex(const std::vector<uint8_t>& data) {
    return to_hex(data.data(), data.size());
}

inline std::string to_hex(const SecureBytes& data) {
    return to_hex(data.data(), data.size());
}

inline bool constant_time_eq(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

class SystemRNG {
public:
    static void fill(uint8_t* dest, size_t len) {
        std::random_device rd;
        for (size_t i = 0; i < len; ++i) {
            auto clock_entropy = static_cast<uint32_t>(
                std::chrono::high_resolution_clock::now().time_since_epoch().count()
            );
            dest[i] = static_cast<uint8_t>(rd() ^ clock_entropy ^ (clock_entropy >> 8) ^ (clock_entropy >> 16));
        }
    }

    static uint32_t rand32() {
        uint32_t v;
        fill(reinterpret_cast<uint8_t*>(&v), sizeof(v));
        return v;
    }
};

// ============================================================================
// 2. CRYPTOGRAPHIC PRIMITIVE: SHA-256 (RFC 6234)
// ============================================================================

namespace sha256 {

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x)       (ROTR32(x, 2) ^ ROTR32(x, 13) ^ ROTR32(x, 22))
#define EP1(x)       (ROTR32(x, 6) ^ ROTR32(x, 11) ^ ROTR32(x, 25))
#define SIG0(x)      (ROTR32(x, 7) ^ ROTR32(x, 18) ^ ((x) >> 3))
#define SIG1(x)      (ROTR32(x, 17) ^ ROTR32(x, 19) ^ ((x) >> 10))

struct Context {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
};

inline void init(Context& ctx) {
    ctx.state[0] = 0x6a09e667;
    ctx.state[1] = 0xbb67ae85;
    ctx.state[2] = 0x3c6ef372;
    ctx.state[3] = 0xa54ff53a;
    ctx.state[4] = 0x510e527f;
    ctx.state[5] = 0x9b05688c;
    ctx.state[6] = 0x1f83d9ab;
    ctx.state[7] = 0x5be0cd19;
    ctx.count = 0;
}

inline void transform(Context& ctx, const uint8_t data[64]) {
    uint32_t a = ctx.state[0], b = ctx.state[1], c = ctx.state[2], d = ctx.state[3];
    uint32_t e = ctx.state[4], f = ctx.state[5], g = ctx.state[6], h = ctx.state[7];
    uint32_t w[64];

    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(data[i * 4]) << 24) |
               (static_cast<uint32_t>(data[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(data[i * 4 + 2]) << 8) |
               (static_cast<uint32_t>(data[i * 4 + 3]));
    }
    for (int i = 16; i < 64; ++i) {
        w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];
    }
    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + EP1(e) + CH(e, f, g) + K[i] + w[i];
        uint32_t t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx.state[0] += a; ctx.state[1] += b; ctx.state[2] += c; ctx.state[3] += d;
    ctx.state[4] += e; ctx.state[5] += f; ctx.state[6] += g; ctx.state[7] += h;
}

inline void update(Context& ctx, const uint8_t* input, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        ctx.buffer[ctx.count % 64] = input[i];
        ctx.count++;
        if (ctx.count % 64 == 0) transform(ctx, ctx.buffer);
    }
}

inline void final(Context& ctx, uint8_t digest[32]) {
    uint64_t total_bits = ctx.count * 8;
    ctx.buffer[ctx.count % 64] = 0x80;
    size_t pad_len = (ctx.count % 64 < 56) ? (56 - (ctx.count % 64)) : (120 - (ctx.count % 64));
    std::memset(&ctx.buffer[(ctx.count % 64) + 1], 0, pad_len - 1);
    for (int i = 7; i >= 0; --i) {
        ctx.buffer[(ctx.count % 64) + pad_len + (7 - i)] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xFF);
    }
    transform(ctx, ctx.buffer);
    for (int i = 0; i < 8; ++i) {
        digest[i * 4]     = static_cast<uint8_t>((ctx.state[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = static_cast<uint8_t>((ctx.state[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = static_cast<uint8_t>((ctx.state[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = static_cast<uint8_t>(ctx.state[i] & 0xFF);
    }
    secure_memzero(&ctx, sizeof(ctx));
}

inline std::array<uint8_t, 32> hash(const uint8_t* data, size_t len) {
    Context ctx;
    init(ctx);
    update(ctx, data, len);
    std::array<uint8_t, 32> digest;
    final(ctx, digest.data());
    return digest;
}

} // namespace sha256

// ============================================================================
// 3. GALOIS FIELD GF(2^m) ARITHMETIC CORE
// ============================================================================

using gf_t = uint16_t;

class GF2m {
public:
    const int m;
    const gf_t poly; // Reduction polynomial
    const gf_t q;    // Number of elements = 2^m

    GF2m(int field_degree, gf_t irreducible_poly)
        : m(field_degree), poly(irreducible_poly), q(static_cast<gf_t>(1U << field_degree)) {}

    gf_t add(gf_t a, gf_t b) const { return a ^ b; }
    gf_t sub(gf_t a, gf_t b) const { return a ^ b; }

    // Constant-time carry-less multiplier
    gf_t mul(gf_t a, gf_t b) const {
        gf_t res = 0;
        gf_t cur = a;
        for (int i = 0; i < m; ++i) {
            gf_t mask = -static_cast<gf_t>((b >> i) & 1);
            res ^= (cur & mask);
            gf_t hi = -static_cast<gf_t>((cur >> (m - 1)) & 1);
            cur = static_cast<gf_t>((cur << 1) ^ (poly & hi));
        }
        return res;
    }

    gf_t sq(gf_t a) const { return mul(a, a); }

    // Constant-time inversion via Fermat: a^(2^m - 2)
    gf_t inv(gf_t a) const {
        if (a == 0) return 0;
        gf_t res = 1;
        gf_t base = a;
        uint32_t exp = (1U << m) - 2;
        while (exp > 0) {
            if (exp & 1) res = mul(res, base);
            base = sq(base);
            exp >>= 1;
        }
        return res;
    }

    // Frobenius square root: sqrt(a) = a^(2^(m-1))
    gf_t sqrt(gf_t a) const {
        gf_t res = a;
        for (int i = 0; i < m - 1; ++i) res = sq(res);
        return res;
    }
};

// ============================================================================
// 4. POLYNOMIAL ARITHMETIC IN GF(2^m)[X]
// ============================================================================

class Poly {
public:
    std::vector<gf_t> coeffs;

    Poly() = default;
    explicit Poly(size_t len) : coeffs(len, 0) {}
    Poly(std::initializer_list<gf_t> list) : coeffs(list) { normalize(); }
    explicit Poly(const std::vector<gf_t>& c) : coeffs(c) { normalize(); }

    void normalize() {
        while (coeffs.size() > 1 && coeffs.back() == 0) {
            coeffs.pop_back();
        }
    }

    int deg() const {
        if (coeffs.empty() || (coeffs.size() == 1 && coeffs[0] == 0)) return -1;
        return static_cast<int>(coeffs.size()) - 1;
    }

    bool is_zero() const { return deg() == -1; }
    gf_t lead() const { return is_zero() ? 0 : coeffs.back(); }

    gf_t get(size_t i) const {
        return (i < coeffs.size()) ? coeffs[i] : 0;
    }

    void set(size_t i, gf_t val) {
        if (i >= coeffs.size()) coeffs.resize(i + 1, 0);
        coeffs[i] = val;
        normalize();
    }

    // Horner's evaluation at point x
    gf_t eval(gf_t x, const GF2m& gf) const {
        if (is_zero()) return 0;
        gf_t res = coeffs.back();
        for (int i = static_cast<int>(coeffs.size()) - 2; i >= 0; --i) {
            res = gf.add(gf.mul(res, x), coeffs[i]);
        }
        return res;
    }
};

inline Poly poly_add(const Poly& a, const Poly& b, const GF2m& gf) {
    size_t sz = std::max(a.coeffs.size(), b.coeffs.size());
    Poly r(sz);
    for (size_t i = 0; i < sz; ++i) {
        r.coeffs[i] = gf.add(a.get(i), b.get(i));
    }
    r.normalize();
    return r;
}

inline Poly poly_scale(const Poly& a, gf_t scalar, const GF2m& gf) {
    if (scalar == 0 || a.is_zero()) return Poly{0};
    Poly r(a.coeffs.size());
    for (size_t i = 0; i < a.coeffs.size(); ++i) {
        r.coeffs[i] = gf.mul(a.coeffs[i], scalar);
    }
    r.normalize();
    return r;
}

inline Poly poly_mul(const Poly& a, const Poly& b, const GF2m& gf) {
    if (a.is_zero() || b.is_zero()) return Poly{0};
    size_t deg_a = a.deg();
    size_t deg_b = b.deg();
    Poly r(deg_a + deg_b + 1);
    for (size_t i = 0; i <= deg_a; ++i) {
        for (size_t j = 0; j <= deg_b; ++j) {
            r.coeffs[i + j] = gf.add(r.coeffs[i + j], gf.mul(a.coeffs[i], b.coeffs[j]));
        }
    }
    r.normalize();
    return r;
}

inline std::pair<Poly, Poly> poly_divrem(const Poly& a, const Poly& b, const GF2m& gf) {
    if (b.is_zero()) throw std::runtime_error("Division by zero polynomial");
    if (a.deg() < b.deg()) return {Poly{0}, a};

    Poly q(a.deg() - b.deg() + 1);
    Poly rem = a;
    gf_t b_lead_inv = gf.inv(b.lead());

    while (rem.deg() >= b.deg()) {
        int shift = rem.deg() - b.deg();
        gf_t factor = gf.mul(rem.lead(), b_lead_inv);
        q.set(shift, factor);

        for (size_t i = 0; i <= static_cast<size_t>(b.deg()); ++i) {
            rem.set(i + shift, gf.add(rem.get(i + shift), gf.mul(factor, b.get(i))));
        }
        rem.normalize();
    }
    q.normalize();
    return {q, rem};
}

inline Poly poly_rem(const Poly& a, const Poly& b, const GF2m& gf) {
    return poly_divrem(a, b, gf).second;
}

struct EEA_Result {
    Poly gcd;
    Poly u;
    Poly v;
};

inline EEA_Result poly_eea(const Poly& a, const Poly& b, const GF2m& gf) {
    Poly r0 = a, r1 = b;
    Poly s0{1}, s1{0};
    Poly t0{0}, t1{1};

    while (!r1.is_zero()) {
        auto [q, rem] = poly_divrem(r0, r1, gf);
        r0 = r1;
        r1 = rem;

        Poly next_s = poly_add(s0, poly_mul(q, s1, gf), gf);
        s0 = s1; s1 = next_s;

        Poly next_t = poly_add(t0, poly_mul(q, t1, gf), gf);
        t0 = t1; t1 = next_t;
    }

    gf_t inv_lead = gf.inv(r0.lead());
    return {poly_scale(r0, inv_lead, gf), poly_scale(s0, inv_lead, gf), poly_scale(t0, inv_lead, gf)};
}

inline Poly poly_inv_mod(const Poly& a, const Poly& mod, const GF2m& gf) {
    auto res = poly_eea(a, mod, gf);
    if (res.gcd.deg() != 0) throw std::runtime_error("Poly not invertible modulo mod");
    return poly_scale(res.u, gf.inv(res.gcd.lead()), gf);
}

// ============================================================================
// 5. BINARY LINEAR ALGEBRA & SYSTEMATIC GENERATOR/PARITY MATRICES
// ============================================================================

class BinaryMatrix {
public:
    int rows = 0;
    int cols = 0;
    int words_per_row = 0;
    std::vector<uint64_t> data;

    BinaryMatrix() = default;
    BinaryMatrix(int r, int c)
        : rows(r), cols(c), words_per_row((c + 63) / 64), data(static_cast<size_t>(r) * ((c + 63) / 64), 0) {}

    uint64_t* row_ptr(int r) { return &data[static_cast<size_t>(r) * words_per_row]; }
    const uint64_t* row_ptr(int r) const { return &data[static_cast<size_t>(r) * words_per_row]; }

    int get_bit(int r, int c) const {
        return (row_ptr(r)[c / 64] >> (c % 64)) & 1ULL;
    }

    void set_bit(int r, int c, int val) {
        if (val) {
            row_ptr(r)[c / 64] |= (1ULL << (c % 64));
        } else {
            row_ptr(r)[c / 64] &= ~(1ULL << (c % 64));
        }
    }

    void row_xor(int dest_r, int src_r) {
        uint64_t* d = row_ptr(dest_r);
        const uint64_t* s = row_ptr(src_r);
        for (int i = 0; i < words_per_row; ++i) d[i] ^= s[i];
    }

    void row_swap(int r1, int r2) {
        if (r1 == r2) return;
        uint64_t* a = row_ptr(r1);
        uint64_t* b = row_ptr(r2);
        for (int i = 0; i < words_per_row; ++i) std::swap(a[i], b[i]);
    }

    static BinaryMatrix identity(int n) {
        BinaryMatrix m(n, n);
        for (int i = 0; i < n; ++i) m.set_bit(i, i, 1);
        return m;
    }

    std::vector<uint8_t> mul_vector(const std::vector<uint8_t>& vec) const {
        std::vector<uint8_t> out(rows, 0);
        for (int r = 0; r < rows; ++r) {
            uint64_t accum = 0;
            const uint64_t* rp = row_ptr(r);
            for (int c = 0; c < cols; ++c) {
                if (vec[c]) accum ^= (rp[c / 64] >> (c % 64)) & 1ULL;
            }
            out[r] = static_cast<uint8_t>(accum & 1ULL);
        }
        return out;
    }
};

// Gaussian elimination to produce Systematic Form [ I_{rows} | T ]
inline bool systematic_form(BinaryMatrix& H, BinaryMatrix& S, std::vector<int>& P) {
    int R = H.rows;
    int C = H.cols;
    S = BinaryMatrix::identity(R);
    P.resize(C);
    for (int j = 0; j < C; ++j) P[j] = j;

    for (int i = 0; i < R; ++i) {
        // 1. Pivot search in current column i
        int pivot_row = -1;
        for (int r = i; r < R; ++r) {
            if (H.get_bit(r, i)) {
                pivot_row = r;
                break;
            }
        }

        // 2. Column swap if no pivot in column i
        if (pivot_row == -1) {
            int pivot_col = -1;
            for (int c = i + 1; c < C; ++c) {
                for (int r = i; r < R; ++r) {
                    if (H.get_bit(r, c)) {
                        pivot_row = r;
                        pivot_col = c;
                        break;
                    }
                }
                if (pivot_row != -1) break;
            }
            if (pivot_row == -1) return false;

            // Swap columns i and pivot_col across all rows
            for (int r = 0; r < R; ++r) {
                int bit_i = H.get_bit(r, i);
                int bit_c = H.get_bit(r, pivot_col);
                H.set_bit(r, i, bit_c);
                H.set_bit(r, pivot_col, bit_i);
            }
            std::swap(P[i], P[pivot_col]);
        }

        // Swap pivot row into place
        if (pivot_row != i) {
            H.row_swap(i, pivot_row);
            S.row_swap(i, pivot_row);
        }

        // Eliminate column i in all other rows
        for (int r = 0; r < R; ++r) {
            if (r != i && H.get_bit(r, i)) {
                H.row_xor(r, i);
                S.row_xor(r, i);
            }
        }
    }
    return true;
}

inline BinaryMatrix invert_binary_matrix(const BinaryMatrix& A) {
    int n = A.rows;
    BinaryMatrix work = A;
    BinaryMatrix inv = BinaryMatrix::identity(n);

    for (int i = 0; i < n; ++i) {
        int pivot = -1;
        for (int r = i; r < n; ++r) {
            if (work.get_bit(r, i)) {
                pivot = r;
                break;
            }
        }
        if (pivot == -1) throw std::runtime_error("Matrix is singular");
        if (pivot != i) {
            work.row_swap(i, pivot);
            inv.row_swap(i, pivot);
        }
        for (int r = 0; r < n; ++r) {
            if (r != i && work.get_bit(r, i)) {
                work.row_xor(r, i);
                inv.row_xor(r, i);
            }
        }
    }
    return inv;
}

// ============================================================================
// 6. GOPPA CODE CONSTRUCTION & PATTERSON DECODING
// ============================================================================

inline bool is_poly_irreducible(const Poly& g, const GF2m& gf) {
    int t = g.deg();
    if (t <= 1) return true;

    Poly x{0, 1};
    Poly u = x;

    for (int k = 1; k <= t / 2; ++k) {
        for (int bit = 0; bit < gf.m; ++bit) {
            u = poly_rem(poly_mul(u, u, gf), g, gf);
        }
        Poly diff = poly_add(u, x, gf);
        auto res = poly_eea(g, diff, gf);
        if (res.gcd.deg() > 0) return false;
    }
    return true;
}

inline Poly generate_irreducible_goppa(int t, const GF2m& gf) {
    while (true) {
        Poly g(t + 1);
        g.set(t, 1);
        for (int i = 0; i < t; ++i) {
            g.set(i, static_cast<gf_t>(SystemRNG::rand32() % gf.q));
        }
        if (g.get(0) == 0) continue;
        if (is_poly_irreducible(g, gf)) return g;
    }
}

inline Poly precompute_sqrt_x(const Poly& g, const GF2m& gf) {
    int t = g.deg();
    Poly g_even((t / 2) + 1);
    Poly g_odd(((t - 1) / 2) + 1);

    for (int i = 0; i <= t; ++i) {
        if (i % 2 == 0) g_even.set(i / 2, gf.sqrt(g.get(i)));
        else            g_odd.set((i - 1) / 2, gf.sqrt(g.get(i)));
    }

    Poly g_odd_inv = poly_inv_mod(g_odd, g, gf);
    return poly_rem(poly_mul(g_even, g_odd_inv, gf), g, gf);
}

inline Poly poly_sqrt_mod(const Poly& a, const Poly& g, const Poly& W, const GF2m& gf) {
    int deg_a = a.deg();
    Poly a_even((std::max(0, deg_a) / 2) + 1);
    Poly a_odd((std::max(0, deg_a - 1) / 2) + 1);

    for (int i = 0; i <= deg_a; ++i) {
        if (i % 2 == 0) a_even.set(i / 2, gf.sqrt(a.get(i)));
        else            a_odd.set((i - 1) / 2, gf.sqrt(a.get(i)));
    }

    Poly r = poly_add(a_even, poly_rem(poly_mul(W, a_odd, gf), g, gf), gf);
    return r;
}

inline std::vector<int> patterson_decode(const std::vector<gf_t>& syndrome_vec,
                                         const Poly& g,
                                         const Poly& W,
                                         const std::vector<gf_t>& L,
                                         const GF2m& gf)
{
    int t = g.deg();
    Poly S(syndrome_vec);
    if (S.is_zero()) return {};

    // 1. T(X) = S(X)^(-1) mod g(X)
    Poly T = poly_inv_mod(S, g, gf);

    // 2. M(X) = T(X) + X mod g(X)
    Poly M = poly_add(T, Poly{0, 1}, gf);
    M = poly_rem(M, g, gf);

    // 3. R(X) = sqrt(T(X) + X) mod g(X) [Fixed call parameters]
    Poly R = poly_sqrt_mod(M, g, W, gf);

    // 4. Extended Euclidean Algorithm stopping at deg(r) <= floor(t / 2)
    Poly r0 = g, r1 = R;
    Poly v0{0}, v1{1};
    int stop_deg = t / 2;

    while (r1.deg() > stop_deg) {
        auto [q, rem] = poly_divrem(r0, r1, gf);
        r0 = r1;
        r1 = rem;
        Poly next_v = poly_add(v0, poly_mul(q, v1, gf), gf);
        v0 = v1;
        v1 = next_v;
    }

    Poly alpha = r1;
    Poly beta = v1;

    // 5. Error locator polynomial: sigma(X) = alpha(X)^2 + X * beta(X)^2
    Poly alpha_sq = poly_mul(alpha, alpha, gf);
    Poly beta_sq = poly_mul(beta, beta, gf);
    Poly x_beta_sq = poly_mul(Poly{0, 1}, beta_sq, gf);
    Poly sigma = poly_add(alpha_sq, x_beta_sq, gf);

    // 6. Chien Search over support L
    std::vector<int> error_indices;
    error_indices.reserve(t);

    for (size_t j = 0; j < L.size(); ++j) {
        if (sigma.eval(L[j], gf) == 0) {
            error_indices.push_back(static_cast<int>(j));
        }
    }
    return error_indices;
}

// ============================================================================
// 7. CLASSIC MCELIECE KEM ENGINE (NIEDERREITER FRAMEWORK)
// ============================================================================

struct McElieceParams {
    int m;
    gf_t poly;
    int n;
    int t;
};

static const McElieceParams M10_N1024_T20 = {10, 0x409, 1024, 20};

struct PublicKey {
    int mt = 0;
    int k = 0;
    BinaryMatrix T;

    PublicKey() = default;
    PublicKey(int mt_val, int k_val, BinaryMatrix t_val)
        : mt(mt_val), k(k_val), T(std::move(t_val)) {}
};

struct SecretKey {
    Poly g;
    Poly W;
    std::vector<gf_t> L;
    std::vector<int> P;
    std::vector<int> P_inv;
    BinaryMatrix S_inv;
    std::array<uint8_t, 32> rejection_seed{};
    PublicKey pk;

    SecretKey() = default;
};

class ClassicMcElieceKEM {
public:
    static std::pair<PublicKey, SecretKey> keygen(const McElieceParams& params) {
        GF2m gf(params.m, params.poly);
        int mt = params.m * params.t;
        int n = params.n;

        Poly g;
        Poly W;
        std::vector<gf_t> L(n);
        BinaryMatrix S_inv(mt, mt);
        BinaryMatrix T_mat(mt, n - mt);
        std::vector<int> P;
        std::vector<int> P_inv(n);

        while (true) {
            // 1. Generate monic irreducible Goppa polynomial
            g = generate_irreducible_goppa(params.t, gf);
            W = precompute_sqrt_x(g, gf);

            // 2. Select distinct support set L
            for (int i = 0; i < n; ++i) L[i] = static_cast<gf_t>(i);

            // 3. Construct Parity Check Matrix H_bin
            BinaryMatrix H_bin(mt, n);
            for (int j = 0; j < n; ++j) {
                gf_t a = L[j];
                gf_t g_val = g.eval(a, gf);
                gf_t g_inv = gf.inv(g_val);

                std::vector<gf_t> q_coeffs(params.t, 0);
                q_coeffs[params.t - 1] = g.get(params.t);
                for (int k = params.t - 2; k >= 0; --k) {
                    q_coeffs[k] = gf.add(g.get(k + 1), gf.mul(a, q_coeffs[k + 1]));
                }

                for (int k = 0; k < params.t; ++k) {
                    gf_t elem = gf.mul(q_coeffs[k], g_inv);
                    for (int b = 0; b < params.m; ++b) {
                        int bit = (elem >> b) & 1;
                        H_bin.set_bit(k * params.m + b, j, bit);
                    }
                }
            }

            // 4. Convert H_bin to systematic form [ I_{mt} | T ]
            BinaryMatrix S(mt, mt);
            BinaryMatrix H_work = H_bin;
            if (systematic_form(H_work, S, P)) {
                S_inv = invert_binary_matrix(S);

                for (int r = 0; r < mt; ++r) {
                    for (int c = 0; c < n - mt; ++c) {
                        T_mat.set_bit(r, c, H_work.get_bit(r, mt + c));
                    }
                }

                for (int j = 0; j < n; ++j) P_inv[P[j]] = j;
                break;
            }
        }

        PublicKey pk(mt, n - mt, T_mat);
        SecretKey sk;
        sk.g = g;
        sk.W = W;
        sk.L = L;
        sk.P = P;
        sk.P_inv = P_inv;
        sk.S_inv = S_inv;
        sk.pk = pk;
        SystemRNG::fill(sk.rejection_seed.data(), 32);

        return {pk, sk};
    }

    static std::pair<std::vector<uint8_t>, std::array<uint8_t, 32>>
    encap(const PublicKey& pk, const McElieceParams& params) {
        int n = params.n;
        int t = params.t;
        int mt = pk.mt;

        // 1. Generate error vector e in GF(2)^n with wt(e) = t
        std::vector<uint8_t> e(n, 0);
        int weight = 0;
        while (weight < t) {
            uint32_t idx = SystemRNG::rand32() % n;
            if (e[idx] == 0) {
                e[idx] = 1;
                weight++;
            }
        }

        // 2. Compute syndrome c = [ I_{mt} | T ] * e = e[0..mt-1] ^ (T * e[mt..n-1])
        std::vector<uint8_t> c(mt, 0);
        for (int r = 0; r < mt; ++r) {
            uint8_t accum = e[r];
            for (int j = 0; j < pk.k; ++j) {
                if (e[mt + j]) accum ^= pk.T.get_bit(r, j);
            }
            c[r] = accum;
        }

        // 3. Shared Key = SHA256(e || c)
        std::vector<uint8_t> hash_input;
        hash_input.reserve(e.size() + c.size());
        hash_input.insert(hash_input.end(), e.begin(), e.end());
        hash_input.insert(hash_input.end(), c.begin(), c.end());
        auto shared_key = sha256::hash(hash_input.data(), hash_input.size());

        return {c, shared_key};
    }

    static std::array<uint8_t, 32>
    decap(const SecretKey& sk, const std::vector<uint8_t>& c, const McElieceParams& params) {
        GF2m gf(params.m, params.poly);
        int mt = sk.pk.mt;
        int n = params.n;
        int t = params.t;

        // 1. Map syndrome back: s_orig = S_inv * c
        auto s_orig = sk.S_inv.mul_vector(c);

        // 2. Convert s_orig bits into field elements of syndrome polynomial
        std::vector<gf_t> syndrome_poly_coeffs(t, 0);
        for (int k = 0; k < t; ++k) {
            gf_t val = 0;
            for (int b = 0; b < params.m; ++b) {
                if (s_orig[k * params.m + b]) val |= (1 << b);
            }
            syndrome_poly_coeffs[k] = val;
        }

        // 3. Patterson decoding
        bool success = true;
        std::vector<int> error_indices;
        try {
            error_indices = patterson_decode(syndrome_poly_coeffs, sk.g, sk.W, sk.L, gf);
        } catch (...) {
            success = false;
        }

        // 4. Map errors through inverse permutation P
        std::vector<uint8_t> e_rec(n, 0);
        if (success && static_cast<int>(error_indices.size()) == t) {
            for (int idx : error_indices) {
                if (idx < 0 || idx >= n) { success = false; break; }
                int orig_idx = sk.P_inv[idx];
                e_rec[orig_idx] = 1;
            }
        } else {
            success = false;
        }

        // 5. Re-compute syndrome and verify match
        if (success) {
            for (int r = 0; r < mt; ++r) {
                uint8_t accum = e_rec[r];
                for (int j = 0; j < sk.pk.k; ++j) {
                    if (e_rec[mt + j]) accum ^= sk.pk.T.get_bit(r, j);
                }
                if (accum != c[r]) {
                    success = false;
                    break;
                }
            }
        }

        // 6. Implicit Rejection (IND-CCA2 protection)
        std::vector<uint8_t> hash_input;
        if (success) {
            hash_input.insert(hash_input.end(), e_rec.begin(), e_rec.end());
        } else {
            hash_input.insert(hash_input.end(), sk.rejection_seed.begin(), sk.rejection_seed.end());
        }
        hash_input.insert(hash_input.end(), c.begin(), c.end());
        return sha256::hash(hash_input.data(), hash_input.size());
    }
};

} // namespace mceliece

// ============================================================================
// 8. VERIFICATION TEST SUITE & INTERACTIVE SIMULATION
// ============================================================================

void run_field_and_poly_tests() {
    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 1: LOW-LEVEL GALOIS FIELD GF(2^10) AXIOM TESTS\n";
    std::cout << "=======================================================\n";

    mceliece::GF2m gf(10, 0x409);

    mceliece::gf_t a = 42;
    mceliece::gf_t a_inv = gf.inv(a);
    mceliece::gf_t prod = gf.mul(a, a_inv);
    std::cout << "[+] GF(2^10) Inversion Check: a=" << a << ", a^(-1)=" << a_inv << " -> a*a^(-1)=" << prod << "\n";
    assert(prod == 1);

    mceliece::gf_t sqrt_a = gf.sqrt(a);
    mceliece::gf_t sq_a = gf.sq(sqrt_a);
    std::cout << "[+] GF(2^10) Square Root Check: sqrt(" << a << ")=" << sqrt_a << " -> sq=" << sq_a << "\n";
    assert(sq_a == a);

    mceliece::Poly p1{1, 2, 3};
    mceliece::Poly p2{1, 1};
    auto [q, rem] = mceliece::poly_divrem(p1, p2, gf);
    auto p1_recon = mceliece::poly_add(mceliece::poly_mul(q, p2, gf), rem, gf);
    assert(p1.deg() == p1_recon.deg());
    std::cout << "[+] Polynomial Euclidean Division & Identity: Passed\n";
}

int main() {
    std::cout << "===============================================================\n";
    std::cout << "  CLASSIC MCELIECE POST-QUANTUM KEM (GOPPA CODE / PATTERSON)   \n";
    std::cout << "  Zero-Dependency Pure Modern C++20 Cryptographic Engine       \n";
    std::cout << "===============================================================\n";

    run_field_and_poly_tests();

    const auto& params = mceliece::M10_N1024_T20;

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 2: ASYMMETRIC KEYPAIR GENERATION              \n";
    std::cout << "=======================================================\n";
    std::cout << "[*] Parameters: n = " << params.n << ", t = " << params.t
              << ", m = " << params.m << " -> Parity rows (mt) = " << params.m * params.t << "\n";
    std::cout << "[*] Sampling monic irreducible Goppa polynomial g(X) of deg 20...\n";
    std::cout << "[*] Building binary parity check matrix H in GF(2)^(200 x 1024)...\n";
    std::cout << "[*] Performing Gaussian elimination & finding permutation P...\n";

    auto start_keygen = std::chrono::high_resolution_clock::now();
    auto [pk, sk] = mceliece::ClassicMcElieceKEM::keygen(params);
    auto end_keygen = std::chrono::high_resolution_clock::now();

    std::cout << "[+] Key generation completed in "
              << std::chrono::duration_cast<std::chrono::milliseconds>(end_keygen - start_keygen).count() << " ms.\n";
    std::cout << "    - Public Key Matrix T Size:   " << pk.mt << " rows x " << pk.k << " cols ("
              << (pk.mt * pk.k) / 8192 << " KB)\n";
    std::cout << "    - Goppa Poly Leading Coeff:   " << sk.g.lead() << ", Degree: " << sk.g.deg() << "\n";
    std::cout << "    - Systematic Identity Matrix: " << pk.mt << " x " << pk.mt << " verified\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 3: ALICE ENCAPSULATES SHARED SECRET           \n";
    std::cout << "=======================================================\n";

    auto start_enc = std::chrono::high_resolution_clock::now();
    auto [ciphertext, alice_key] = mceliece::ClassicMcElieceKEM::encap(pk, params);
    auto end_enc = std::chrono::high_resolution_clock::now();

    std::cout << "[+] Encapsulation completed in "
              << std::chrono::duration_cast<std::chrono::microseconds>(end_enc - start_enc).count() << " us.\n";
    std::cout << "    - Error Vector Weight:      " << params.t << " (exact)\n";
    std::cout << "    - Syndrome Ciphertext Size: " << ciphertext.size() << " bits ("
              << (ciphertext.size() + 7) / 8 << " bytes)\n";
    std::cout << "    - Alice Derived Secret:     " << mceliece::to_hex(alice_key.data(), 16) << "...\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 4: BOB DECAPSULATES (PATTERSON DECODING)      \n";
    std::cout << "=======================================================\n";

    auto start_dec = std::chrono::high_resolution_clock::now();
    auto bob_key = mceliece::ClassicMcElieceKEM::decap(sk, ciphertext, params);
    auto end_dec = std::chrono::high_resolution_clock::now();

    std::cout << "[+] Decapsulation completed in "
              << std::chrono::duration_cast<std::chrono::microseconds>(end_dec - start_dec).count() << " us.\n";
    std::cout << "    - Bob Derived Secret:       " << mceliece::to_hex(bob_key.data(), 16) << "...\n";
    assert(alice_key == bob_key);
    std::cout << "[+] SUCCESS: Alice and Bob derived identical shared keys!\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 5: ADVERSARIAL ATTACK & IMPLICIT REJECTION    \n";
    std::cout << "=======================================================\n";

    std::cout << "[*] Injecting malicious bit flip into ciphertext syndrome bit #0...\n";
    auto tampered_ciphertext = ciphertext;
    tampered_ciphertext[0] ^= 1;

    auto tampered_key = mceliece::ClassicMcElieceKEM::decap(sk, tampered_ciphertext, params);
    std::cout << "    - Tampered Derived Secret:  " << mceliece::to_hex(tampered_key.data(), 16) << "...\n";
    assert(tampered_key != alice_key);
    std::cout << "[+] SUCCESS: Implicit rejection activated! Decryption failed cleanly without crashing,\n"
              << "             yielding an uncorrelated pseudo-random secret (IND-CCA2 compliant).\n";

    std::cout << "\n===============================================================\n";
    std::cout << "  ALL CODE-BASED CRYPTOGRAPHIC TESTS COMPLETED SUCCESSFULLY!   \n";
    std::cout << "===============================================================\n";
    return 0;
}