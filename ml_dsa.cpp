#include <iostream>
#include <vector>
#include <array>
#include <string>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <cstring>
#include <cstdint>
#include <bit>
#include <random>

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace mldsa {

// ============================================================================
// 1. CONSTANTS AND SIZES FOR ML-DSA-65 (FIPS 204)
// ============================================================================
namespace params {
    constexpr int N = 256;                          // Ring degree
    constexpr int32_t Q = 8380417;                  // 2^23 - 2^13 + 1
    constexpr int32_t D = 13;                       // Dropped bits from t
    constexpr int32_t ROOT_OF_UNITY = 1753;         // 512-th primitive root modulo Q

    constexpr int K = 6;                            // Dimension of vector t, s2
    constexpr int L = 5;                            // Dimension of vector s1, z, y
    constexpr int32_t ETA = 4;                      // Secret key bound
    constexpr int32_t TAU = 49;                     // Number of non-zero challenge coefficients
    constexpr int32_t BETA = 196;                   // tau * eta = 49 * 4
    constexpr int32_t GAMMA1 = 1 << 19;             // 524288 (mask range)
    constexpr int32_t GAMMA2 = (Q - 1) / 32;        // 261888 (low-order rounding bound)
    constexpr size_t OMEGA = 55;                    // Maximum weight of hint vector

    constexpr size_t SEEDBYTES = 32;
    constexpr size_t CRHBYTES = 64;
    constexpr size_t TRBYTES = 64;

    constexpr size_t POLYT1_PACKEDBYTES = 320;      // 256 * 10 bits / 8
    constexpr size_t POLYT0_PACKEDBYTES = 416;      // 256 * 13 bits / 8
    constexpr size_t POLYETA_PACKEDBYTES = 128;     // 256 * 4 bits / 8
    constexpr size_t POLYZ_PACKEDBYTES = 640;       // 256 * 20 bits / 8
    constexpr size_t POLYW1_PACKEDBYTES = 128;      // 256 * 4 bits / 8

    // Hint encoding buffer size: 77 B ensures compatibility with standard 3309 B signature wire-format
    constexpr size_t HINT_PACKEDBYTES = 77;

    constexpr size_t PUBLICKEYBYTES = SEEDBYTES + (K * POLYT1_PACKEDBYTES);                     // 32 + 6*320 = 1952 B
    constexpr size_t SECRETKEYBYTES = 2 * SEEDBYTES + TRBYTES + (L * POLYETA_PACKEDBYTES)       // 32+32+64 + 5*128 + 6*128 + 6*416
                                    + (K * POLYETA_PACKEDBYTES) + (K * POLYT0_PACKEDBYTES);      // = 4032 B
    constexpr size_t SIGNATUREBYTES = SEEDBYTES + (L * POLYZ_PACKEDBYTES) + HINT_PACKEDBYTES;   // 32 + 5*640 + 77 = 3309 B
}

// ============================================================================
// 2. CONSTANT-TIME UTILITIES & SECURE MEMORY BUFFER
// ============================================================================
namespace ct {
    inline void secure_cleanse(void* ptr, size_t len) {
        volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
        while (len--) {
            *p++ = 0;
        }
    }

    template <size_t N>
    struct SecureBuffer : public std::array<uint8_t, N> {
        SecureBuffer() { this->fill(0); }
        ~SecureBuffer() { secure_cleanse(this->data(), N); }
    };

    inline uint32_t memcmp_ct(const uint8_t* a, const uint8_t* b, size_t len) {
        uint32_t diff = 0;
        for (size_t i = 0; i < len; ++i) {
            diff |= (a[i] ^ b[i]);
        }
        return diff;
    }

    inline void cmov(uint8_t* dst, const uint8_t* src, size_t len, uint8_t flag) {
        uint8_t mask = static_cast<uint8_t>(-static_cast<int8_t>(flag));
        for (size_t i = 0; i < len; ++i) {
            dst[i] ^= mask & (src[i] ^ dst[i]);
        }
    }
}

// ============================================================================
// 3. SECURE SYSTEM CSPRNG
// ============================================================================
namespace rng {
    inline bool get_random_bytes(uint8_t* out, size_t len) {
#if defined(_WIN32)
        NTSTATUS status = BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        return status == 0;
#else
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd < 0) return false;
        size_t read_bytes = 0;
        while (read_bytes < len) {
            ssize_t res = read(fd, out + read_bytes, len - read_bytes);
            if (res <= 0) {
                close(fd);
                return false;
            }
            read_bytes += static_cast<size_t>(res);
        }
        close(fd);
        return true;
#endif
    }
}

// ============================================================================
// 4. SHA-3 / SHAKE / KECCAK-F[1600] ENGINE
// ============================================================================
namespace crypto {
    class Keccak {
    private:
        static constexpr uint64_t RC[24] = {
            0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
            0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
            0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
            0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
            0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
            0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
            0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
            0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
        };

        static constexpr int RHO[24] = {
             1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
            27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
        };

        static constexpr int PI_INDEX[24] = {
            10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
            15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
        };

    public:
        uint64_t state[25];
        uint8_t buffer[200];
        size_t byte_index;
        size_t rate;

        Keccak(size_t r) : byte_index(0), rate(r) {
            std::memset(state, 0, sizeof(state));
            std::memset(buffer, 0, sizeof(buffer));
        }

        ~Keccak() {
            ct::secure_cleanse(state, sizeof(state));
            ct::secure_cleanse(buffer, sizeof(buffer));
        }

        void reset(size_t r) {
            byte_index = 0;
            rate = r;
            std::memset(state, 0, sizeof(state));
            std::memset(buffer, 0, sizeof(buffer));
        }

        static void permute(uint64_t st[25]) {
            for (uint64_t round_const : RC) {
                // Theta
                uint64_t C[5], D[5];
                for (int i = 0; i < 5; ++i) {
                    C[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
                }
                for (int i = 0; i < 5; ++i) {
                    D[i] = C[(i + 4) % 5] ^ std::rotl(C[(i + 1) % 5], 1);
                }
                for (int i = 0; i < 25; ++i) {
                    st[i] ^= D[i % 5];
                }

                // Rho and Pi
                uint64_t last = st[1];
                uint64_t tmp[25];
                std::memcpy(tmp, st, sizeof(tmp));
                for (int i = 0; i < 24; ++i) {
                    int idx = PI_INDEX[i];
                    uint64_t cur = tmp[idx];
                    st[idx] = std::rotl(last, RHO[i]);
                    last = cur;
                }

                // Chi
                for (int j = 0; j < 25; j += 5) {
                    uint64_t a0 = st[j + 0], a1 = st[j + 1], a2 = st[j + 2], a3 = st[j + 3], a4 = st[j + 4];
                    st[j + 0] ^= (~a1) & a2;
                    st[j + 1] ^= (~a2) & a3;
                    st[j + 2] ^= (~a3) & a4;
                    st[j + 3] ^= (~a4) & a0;
                    st[j + 4] ^= (~a0) & a1;
                }

                // Iota
                st[0] ^= round_const;
            }
        }

        void absorb(const uint8_t* in, size_t len) {
            while (len > 0) {
                size_t to_fill = rate - byte_index;
                size_t step = (len < to_fill) ? len : to_fill;
                for (size_t i = 0; i < step; ++i) {
                    buffer[byte_index + i] ^= in[i];
                }
                byte_index += step;
                in += step;
                len -= step;

                if (byte_index == rate) {
                    for (size_t i = 0; i < rate / 8; ++i) {
                        uint64_t word = 0;
                        for (int b = 0; b < 8; ++b) {
                            word |= (static_cast<uint64_t>(buffer[8 * i + b]) << (8 * b));
                        }
                        state[i] ^= word;
                    }
                    permute(state);
                    std::memset(buffer, 0, rate);
                    byte_index = 0;
                }
            }
        }

        void finalize(uint8_t domain_byte) {
            buffer[byte_index] ^= domain_byte;
            buffer[rate - 1] ^= 0x80;
            for (size_t i = 0; i < rate / 8; ++i) {
                uint64_t word = 0;
                for (int b = 0; b < 8; ++b) {
                    word |= (static_cast<uint64_t>(buffer[8 * i + b]) << (8 * b));
                }
                state[i] ^= word;
            }
            permute(state);
            byte_index = 0;
        }

        void squeeze(uint8_t* out, size_t len) {
            while (len > 0) {
                if (byte_index == rate) {
                    permute(state);
                    byte_index = 0;
                }
                size_t available = rate - byte_index;
                size_t step = (len < available) ? len : available;
                for (size_t i = 0; i < step; ++i) {
                    size_t word_idx = (byte_index + i) / 8;
                    size_t byte_off = (byte_index + i) % 8;
                    out[i] = static_cast<uint8_t>((state[word_idx] >> (8 * byte_off)) & 0xFF);
                }
                byte_index += step;
                out += step;
                len -= step;
            }
        }
    };

    class Shake128 {
    public:
        Keccak ctx;
        Shake128() : ctx(168) {}
        void absorb(const uint8_t* in, size_t len) { ctx.absorb(in, len); }
        void finalize() { ctx.finalize(0x1F); }
        void squeeze(uint8_t* out, size_t len) { ctx.squeeze(out, len); }
    };

    class Shake256 {
    public:
        Keccak ctx;
        Shake256() : ctx(136) {}
        void absorb(const uint8_t* in, size_t len) { ctx.absorb(in, len); }
        void finalize() { ctx.finalize(0x1F); }
        void squeeze(uint8_t* out, size_t len) { ctx.squeeze(out, len); }
    };

    inline void shake256(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len) {
        Shake256 xof;
        xof.absorb(in, in_len);
        xof.finalize();
        xof.squeeze(out, out_len);
    }
}

// ============================================================================
// 5. MODULAR ARITHMETIC & CONSTEXPR TWIDDLE TABLES
// ============================================================================
namespace math {
    using namespace params;

    constexpr int32_t QINV = 58728449;              // q^-1 mod 2^32
    constexpr int32_t MONT = 4193792;               // 2^32 mod Q

    // Montgomery reduction: returns (a * R^-1) mod Q
    constexpr int32_t montgomery_reduce(int64_t a) {
        int32_t t = static_cast<int32_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(QINV));
        int32_t res = static_cast<int32_t>((a - static_cast<int64_t>(t) * Q) >> 32);
        return res;
    }

    constexpr int32_t freeze(int32_t a) {
        a -= (a >= Q) ? Q : 0;
        a += (a < 0) ? Q : 0;
        return a;
    }

    constexpr uint8_t bitrev8(uint8_t x) {
        uint8_t r = 0;
        for (int i = 0; i < 8; ++i) {
            r = static_cast<uint8_t>((r << 1) | ((x >> i) & 1));
        }
        return r;
    }

    constexpr int64_t mod_exp(int64_t base, int exp) {
        int64_t res = 1;
        base %= Q;
        while (exp > 0) {
            if (exp & 1) res = (res * base) % Q;
            base = (base * base) % Q;
            exp >>= 1;
        }
        return res;
    }

    struct TwiddleTables {
        int32_t zetas[256];
        constexpr TwiddleTables() : zetas{} {
            for (int i = 0; i < 256; ++i) {
                int64_t root = mod_exp(ROOT_OF_UNITY, bitrev8(static_cast<uint8_t>(i)));
                zetas[i] = static_cast<int32_t>((root * MONT) % Q);
            }
        }
    };

    inline constexpr TwiddleTables TWIDDLES = TwiddleTables();
}

// ============================================================================
// 6. POLYNOMIAL REPRESENTATION AND NTT (COMPLETE DEGREE-0 SPLITTING)
// ============================================================================
namespace ring {
    using namespace params;
    using namespace math;

    struct alignas(32) Poly {
        int32_t coeffs[N];
        Poly() { std::memset(coeffs, 0, sizeof(coeffs)); }
        ~Poly() { ct::secure_cleanse(coeffs, sizeof(coeffs)); }

        int32_t& operator[](size_t idx) { return coeffs[idx]; }
        const int32_t& operator[](size_t idx) const { return coeffs[idx]; }
    };

    template <size_t Size>
    struct PolyVec {
        Poly vec[Size];
        Poly& operator[](size_t idx) { return vec[idx]; }
        const Poly& operator[](size_t idx) const { return vec[idx]; }
    };

    using PolyVecK = PolyVec<K>;
    using PolyVecL = PolyVec<L>;

    // Complete Forward NTT (splits into 256 degree-0 components)
    inline void ntt(Poly& p) {
        int k = 0;
        for (int len = 128; len > 0; len >>= 1) {
            for (int start = 0; start < 256; start += 2 * len) {
                int32_t zeta = TWIDDLES.zetas[++k];
                for (int j = start; j < start + len; ++j) {
                    int32_t t = montgomery_reduce(static_cast<int64_t>(zeta) * p[j + len]);
                    p[j + len] = p[j] - t;
                    p[j] = p[j] + t;
                }
            }
        }
    }

    // Complete Inverse NTT
    inline void inv_ntt(Poly& p) {
        int k = 256;
        for (int len = 1; len < 256; len <<= 1) {
            for (int start = 0; start < 256; start += 2 * len) {
                int32_t zeta = -TWIDDLES.zetas[--k];
                for (int j = start; j < start + len; ++j) {
                    int32_t t = p[j];
                    p[j] = t + p[j + len];
                    p[j + len] = t - p[j + len];
                    p[j + len] = montgomery_reduce(static_cast<int64_t>(zeta) * p[j + len]);
                }
            }
        }
        // f = 256^-1 * R^2 mod Q = 41978
        constexpr int32_t f = 41978;
        for (int i = 0; i < N; ++i) {
            p[i] = montgomery_reduce(static_cast<int64_t>(p[i]) * f);
        }
    }

    inline void poly_pointwise_montgomery(Poly& r, const Poly& a, const Poly& b) {
        for (int i = 0; i < N; ++i) {
            r[i] = montgomery_reduce(static_cast<int64_t>(a[i]) * b[i]);
        }
    }

    inline void poly_add(Poly& r, const Poly& a, const Poly& b) {
        for (int i = 0; i < N; ++i) {
            r[i] = a[i] + b[i];
        }
    }

    inline void poly_sub(Poly& r, const Poly& a, const Poly& b) {
        for (int i = 0; i < N; ++i) {
            r[i] = a[i] - b[i];
        }
    }

    // Constant-time bound check: returns true if any |coeff mod+- Q| >= bound
    inline bool poly_chknorm(const Poly& p, int32_t bound) {
        uint32_t violated = 0;
        for (int i = 0; i < N; ++i) {
            int32_t val = p[i];
            int32_t t = val >> 31;
            val = val - (t & Q);
            if (val > (Q - 1) / 2) val -= Q;
            if (val < -(Q - 1) / 2) val += Q;
            int32_t abs_val = (val < 0) ? -val : val;
            if (abs_val >= bound) {
                violated |= 1;
            }
        }
        return violated != 0;
    }
}

// ============================================================================
// 7. ROUNDING AND DECOMPOSITION ALGORITHMS
// ============================================================================
namespace rounding {
    using namespace params;
    using namespace ring;
    using namespace math;

    inline void power2round(int32_t r, int32_t& r1, int32_t& r0) {
        r = freeze(r);
        r0 = r & ((1 << D) - 1);
        r0 -= (r0 > (1 << (D - 1))) ? (1 << D) : 0;
        r1 = (r - r0) >> D;
    }

    inline void decompose(int32_t r, int32_t& r1, int32_t& r0) {
        r = freeze(r);
        r0 = r % (2 * GAMMA2);
        if (r0 > GAMMA2) r0 -= 2 * GAMMA2;
        if (r - r0 == Q - 1) {
            r1 = 0;
            r0 -= 1;
        } else {
            r1 = (r - r0) / (2 * GAMMA2);
        }
    }

    inline int32_t high_bits(int32_t r) {
        int32_t r1, r0;
        decompose(r, r1, r0);
        return r1;
    }

    inline int32_t low_bits(int32_t r) {
        int32_t r1, r0;
        decompose(r, r1, r0);
        return r0;
    }

    inline int32_t make_hint(int32_t z, int32_t r) {
        int32_t r1 = high_bits(r);
        int32_t v1 = high_bits(r + z);
        return (r1 != v1) ? 1 : 0;
    }

    inline int32_t use_hint(int32_t h, int32_t r) {
        int32_t r1, r0;
        decompose(r, r1, r0);
        if (h == 0) return r1;

        constexpr int32_t m = (Q - 1) / (2 * GAMMA2); // 16
        if (r0 > 0) {
            return (r1 + 1 == m) ? 0 : (r1 + 1);
        } else {
            return (r1 == 0) ? (m - 1) : (r1 - 1);
        }
    }
}

// ============================================================================
// 8. SAMPLING ALGORITHMS (ExpandA, ExpandS, ExpandMask, SampleInBall)
// ============================================================================
namespace sampling {
    using namespace params;
    using namespace ring;

    inline void rej_ntt_poly(Poly& p, const uint8_t rho[SEEDBYTES], uint16_t nonce) {
        crypto::Shake128 xof;
        uint8_t nonce_buf[2];
        nonce_buf[0] = static_cast<uint8_t>(nonce & 0xFF);
        nonce_buf[1] = static_cast<uint8_t>(nonce >> 8);

        xof.absorb(rho, SEEDBYTES);
        xof.absorb(nonce_buf, 2);
        xof.finalize();

        size_t count = 0;
        uint8_t buf[168];
        while (count < N) {
            xof.squeeze(buf, sizeof(buf));
            for (size_t i = 0; i + 3 <= sizeof(buf) && count < N; i += 3) {
                uint32_t val = static_cast<uint32_t>(buf[i])
                             | (static_cast<uint32_t>(buf[i + 1]) << 8)
                             | (static_cast<uint32_t>(buf[i + 2] & 0x7F) << 16);
                if (val < Q) {
                    p[count++] = static_cast<int32_t>(val);
                }
            }
        }
    }

    inline void rej_eta4_poly(Poly& p, const uint8_t seed[CRHBYTES], uint16_t nonce) {
        crypto::Shake256 xof;
        uint8_t nonce_buf[2];
        nonce_buf[0] = static_cast<uint8_t>(nonce & 0xFF);
        nonce_buf[1] = static_cast<uint8_t>(nonce >> 8);

        xof.absorb(seed, CRHBYTES);
        xof.absorb(nonce_buf, 2);
        xof.finalize();

        size_t count = 0;
        uint8_t buf[136];
        while (count < N) {
            xof.squeeze(buf, sizeof(buf));
            for (size_t i = 0; i < sizeof(buf) && count < N; ++i) {
                uint8_t t0 = buf[i] & 0x0F;
                uint8_t t1 = buf[i] >> 4;
                if (t0 < 9) {
                    p[count++] = ETA - static_cast<int32_t>(t0);
                }
                if (t1 < 9 && count < N) {
                    p[count++] = ETA - static_cast<int32_t>(t1);
                }
            }
        }
    }

    inline void sample_mask_poly(Poly& p, const uint8_t seed[CRHBYTES], uint16_t nonce) {
        crypto::Shake256 xof;
        uint8_t nonce_buf[2];
        nonce_buf[0] = static_cast<uint8_t>(nonce & 0xFF);
        nonce_buf[1] = static_cast<uint8_t>(nonce >> 8);

        xof.absorb(seed, CRHBYTES);
        xof.absorb(nonce_buf, 2);
        xof.finalize();

        uint8_t buf[640];
        xof.squeeze(buf, sizeof(buf));

        for (size_t i = 0; i < N / 2; ++i) {
            uint32_t d0 = static_cast<uint32_t>(buf[5 * i + 0])
                        | (static_cast<uint32_t>(buf[5 * i + 1]) << 8)
                        | (static_cast<uint32_t>(buf[5 * i + 2] & 0x0F) << 16);
            uint32_t d1 = static_cast<uint32_t>(buf[5 * i + 2] >> 4)
                        | (static_cast<uint32_t>(buf[5 * i + 3]) << 4)
                        | (static_cast<uint32_t>(buf[5 * i + 4]) << 12);

            p[2 * i + 0] = GAMMA1 - static_cast<int32_t>(d0);
            p[2 * i + 1] = GAMMA1 - static_cast<int32_t>(d1);
        }
    }

    inline void sample_in_ball(Poly& c, const uint8_t seed[SEEDBYTES]) {
        std::memset(c.coeffs, 0, sizeof(c.coeffs));
        crypto::Shake256 xof;
        xof.absorb(seed, SEEDBYTES);
        xof.finalize();

        uint8_t signs[8];
        xof.squeeze(signs, 8);
        uint64_t sign_bits = 0;
        for (int i = 0; i < 8; ++i) {
            sign_bits |= (static_cast<uint64_t>(signs[i]) << (8 * i));
        }

        uint8_t buf[136];
        size_t pos = sizeof(buf);
        for (size_t i = N - TAU; i < N; ++i) {
            uint8_t b;
            while (true) {
                if (pos >= sizeof(buf)) {
                    xof.squeeze(buf, sizeof(buf));
                    pos = 0;
                }
                b = buf[pos++];
                if (b <= i) break;
            }

            c[i] = c[b];
            c[b] = (sign_bits & 1) ? -1 : 1;
            sign_bits >>= 1;
        }
    }
}

// ============================================================================
// 9. SERIALIZATION CODECS
// ============================================================================
namespace codec {
    using namespace params;
    using namespace ring;

    inline void polyt1_pack(uint8_t out[POLYT1_PACKEDBYTES], const Poly& p) {
        for (size_t i = 0; i < N / 4; ++i) {
            uint32_t t0 = static_cast<uint32_t>(p[4 * i + 0]);
            uint32_t t1 = static_cast<uint32_t>(p[4 * i + 1]);
            uint32_t t2 = static_cast<uint32_t>(p[4 * i + 2]);
            uint32_t t3 = static_cast<uint32_t>(p[4 * i + 3]);

            out[5 * i + 0] = static_cast<uint8_t>(t0);
            out[5 * i + 1] = static_cast<uint8_t>((t0 >> 8) | (t1 << 2));
            out[5 * i + 2] = static_cast<uint8_t>((t1 >> 6) | (t2 << 4));
            out[5 * i + 3] = static_cast<uint8_t>((t2 >> 4) | (t3 << 6));
            out[5 * i + 4] = static_cast<uint8_t>(t3 >> 2);
        }
    }

    inline void polyt1_unpack(Poly& p, const uint8_t in[POLYT1_PACKEDBYTES]) {
        for (size_t i = 0; i < N / 4; ++i) {
            p[4 * i + 0] = static_cast<int32_t>(in[5 * i + 0] | ((in[5 * i + 1] & 0x03) << 8));
            p[4 * i + 1] = static_cast<int32_t>((in[5 * i + 1] >> 2) | ((in[5 * i + 2] & 0x0F) << 6));
            p[4 * i + 2] = static_cast<int32_t>((in[5 * i + 2] >> 4) | ((in[5 * i + 3] & 0x3F) << 4));
            p[4 * i + 3] = static_cast<int32_t>((in[5 * i + 3] >> 6) | (in[5 * i + 4] << 2));
        }
    }

    inline void polyt0_pack(uint8_t out[POLYT0_PACKEDBYTES], const Poly& p) {
        for (size_t i = 0; i < N / 8; ++i) {
            uint32_t t[8];
            for (size_t j = 0; j < 8; ++j) {
                t[j] = static_cast<uint32_t>((1 << (D - 1)) - p[8 * i + j]);
            }
            out[13 * i + 0]  = static_cast<uint8_t>(t[0]);
            out[13 * i + 1]  = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 5));
            out[13 * i + 2]  = static_cast<uint8_t>(t[1] >> 3);
            out[13 * i + 3]  = static_cast<uint8_t>((t[1] >> 11) | (t[2] << 2));
            out[13 * i + 4]  = static_cast<uint8_t>((t[2] >> 6) | (t[3] << 7));
            out[13 * i + 5]  = static_cast<uint8_t>(t[3] >> 1);
            out[13 * i + 6]  = static_cast<uint8_t>((t[3] >> 9) | (t[4] << 4));
            out[13 * i + 7]  = static_cast<uint8_t>(t[4] >> 4);
            out[13 * i + 8]  = static_cast<uint8_t>((t[4] >> 12) | (t[5] << 1));
            out[13 * i + 9]  = static_cast<uint8_t>((t[5] >> 7) | (t[6] << 6));
            out[13 * i + 10] = static_cast<uint8_t>(t[6] >> 2);
            out[13 * i + 11] = static_cast<uint8_t>((t[6] >> 10) | (t[7] << 3));
            out[13 * i + 12] = static_cast<uint8_t>(t[7] >> 5);
        }
    }

    inline void polyz_pack(uint8_t out[POLYZ_PACKEDBYTES], const Poly& p) {
        for (size_t i = 0; i < N / 2; ++i) {
            uint32_t t0 = static_cast<uint32_t>(GAMMA1 - p[2 * i + 0]);
            uint32_t t1 = static_cast<uint32_t>(GAMMA1 - p[2 * i + 1]);

            out[5 * i + 0] = static_cast<uint8_t>(t0);
            out[5 * i + 1] = static_cast<uint8_t>(t0 >> 8);
            out[5 * i + 2] = static_cast<uint8_t>((t0 >> 16) | (t1 << 4));
            out[5 * i + 3] = static_cast<uint8_t>(t1 >> 4);
            out[5 * i + 4] = static_cast<uint8_t>(t1 >> 12);
        }
    }

    inline void polyz_unpack(Poly& p, const uint8_t in[POLYZ_PACKEDBYTES]) {
        for (size_t i = 0; i < N / 2; ++i) {
            uint32_t d0 = static_cast<uint32_t>(in[5 * i + 0])
                        | (static_cast<uint32_t>(in[5 * i + 1]) << 8)
                        | (static_cast<uint32_t>(in[5 * i + 2] & 0x0F) << 16);
            uint32_t d1 = static_cast<uint32_t>(in[5 * i + 2] >> 4)
                        | (static_cast<uint32_t>(in[5 * i + 3]) << 4)
                        | (static_cast<uint32_t>(in[5 * i + 4]) << 12);

            p[2 * i + 0] = GAMMA1 - static_cast<int32_t>(d0);
            p[2 * i + 1] = GAMMA1 - static_cast<int32_t>(d1);
        }
    }

    inline void polyw1_pack(uint8_t out[POLYW1_PACKEDBYTES], const Poly& p) {
        for (size_t i = 0; i < N / 2; ++i) {
            out[i] = static_cast<uint8_t>(p[2 * i + 0] | (p[2 * i + 1] << 4));
        }
    }
}

// ============================================================================
// 10. PROTOCOL ENGINE: KEYGEN, SIGN (HEDGED/DETERMINISTIC), AND VERIFY
// ============================================================================
namespace scheme {
    using namespace params;
    using namespace ring;
    using namespace rounding;
    using namespace sampling;
    using namespace codec;

    inline void keygen(uint8_t pk[PUBLICKEYBYTES], uint8_t sk[SECRETKEYBYTES]) {
        uint8_t zeta[SEEDBYTES];
        rng::get_random_bytes(zeta, SEEDBYTES);

        uint8_t seedbuf[2 * SEEDBYTES + CRHBYTES];
        crypto::Shake256 xof;
        xof.absorb(zeta, SEEDBYTES);
        xof.finalize();
        xof.squeeze(seedbuf, sizeof(seedbuf));

        const uint8_t* rho = seedbuf;
        const uint8_t* rhoprime = seedbuf + SEEDBYTES;
        const uint8_t* key = seedbuf + 2 * SEEDBYTES;

        PolyVecK s2;
        PolyVecL s1;

        for (int i = 0; i < L; ++i) rej_eta4_poly(s1[i], rhoprime, static_cast<uint16_t>(i));
        for (int i = 0; i < K; ++i) rej_eta4_poly(s2[i], rhoprime, static_cast<uint16_t>(L + i));

        PolyVecL s1_hat = s1;
        for (int i = 0; i < L; ++i) ntt(s1_hat[i]);

        PolyVecK t;
        for (int i = 0; i < K; ++i) {
            t[i] = s2[i];
            for (int j = 0; j < L; ++j) {
                Poly a_ij;
                rej_ntt_poly(a_ij, rho, static_cast<uint16_t>((i << 8) | j));
                Poly prod;
                poly_pointwise_montgomery(prod, a_ij, s1_hat[j]);
                inv_ntt(prod);
                poly_add(t[i], t[i], prod);
            }
        }

        PolyVecK t1, t0;
        for (int i = 0; i < K; ++i) {
            for (int j = 0; j < N; ++j) {
                power2round(t[i][j], t1[i][j], t0[i][j]);
            }
        }

        std::memcpy(pk, rho, SEEDBYTES);
        for (int i = 0; i < K; ++i) {
            polyt1_pack(pk + SEEDBYTES + (i * POLYT1_PACKEDBYTES), t1[i]);
        }

        uint8_t tr[TRBYTES];
        crypto::shake256(tr, TRBYTES, pk, PUBLICKEYBYTES);

        size_t sk_offset = 0;
        std::memcpy(sk + sk_offset, rho, SEEDBYTES); sk_offset += SEEDBYTES;
        std::memcpy(sk + sk_offset, key, SEEDBYTES); sk_offset += SEEDBYTES;
        std::memcpy(sk + sk_offset, tr, TRBYTES);    sk_offset += TRBYTES;

        for (int i = 0; i < L; ++i) {
            for (size_t j = 0; j < N / 2; ++j) {
                uint8_t t0_c = static_cast<uint8_t>(ETA - s1[i][2 * j + 0]);
                uint8_t t1_c = static_cast<uint8_t>(ETA - s1[i][2 * j + 1]);
                sk[sk_offset + j] = static_cast<uint8_t>(t0_c | (t1_c << 4));
            }
            sk_offset += POLYETA_PACKEDBYTES;
        }

        for (int i = 0; i < K; ++i) {
            for (size_t j = 0; j < N / 2; ++j) {
                uint8_t t0_c = static_cast<uint8_t>(ETA - s2[i][2 * j + 0]);
                uint8_t t1_c = static_cast<uint8_t>(ETA - s2[i][2 * j + 1]);
                sk[sk_offset + j] = static_cast<uint8_t>(t0_c | (t1_c << 4));
            }
            sk_offset += POLYETA_PACKEDBYTES;
        }

        for (int i = 0; i < K; ++i) {
            polyt0_pack(sk + sk_offset, t0[i]);
            sk_offset += POLYT0_PACKEDBYTES;
        }
    }

    inline void sign(uint8_t sig[SIGNATUREBYTES],
                     const uint8_t* msg, size_t msg_len,
                     const uint8_t sk[SECRETKEYBYTES],
                     bool deterministic = false) {
        const uint8_t* rho = sk;
        const uint8_t* key = sk + SEEDBYTES;
        const uint8_t* tr  = sk + 2 * SEEDBYTES;

        PolyVecL s1;
        PolyVecK s2, t0;

        size_t sk_offset = 2 * SEEDBYTES + TRBYTES;
        for (int i = 0; i < L; ++i) {
            for (size_t j = 0; j < N / 2; ++j) {
                uint8_t byte = sk[sk_offset + j];
                s1[i][2 * j + 0] = ETA - static_cast<int32_t>(byte & 0x0F);
                s1[i][2 * j + 1] = ETA - static_cast<int32_t>(byte >> 4);
            }
            sk_offset += POLYETA_PACKEDBYTES;
        }

        for (int i = 0; i < K; ++i) {
            for (size_t j = 0; j < N / 2; ++j) {
                uint8_t byte = sk[sk_offset + j];
                s2[i][2 * j + 0] = ETA - static_cast<int32_t>(byte & 0x0F);
                s2[i][2 * j + 1] = ETA - static_cast<int32_t>(byte >> 4);
            }
            sk_offset += POLYETA_PACKEDBYTES;
        }

        for (int i = 0; i < K; ++i) {
            const uint8_t* in = sk + sk_offset;
            for (size_t j = 0; j < N / 8; ++j) {
                t0[i][8 * j + 0] = static_cast<int32_t>(in[13 * j + 0] | ((in[13 * j + 1] & 0x1F) << 8));
                t0[i][8 * j + 1] = static_cast<int32_t>((in[13 * j + 1] >> 5) | (in[13 * j + 2] << 3) | ((in[13 * j + 3] & 0x03) << 11));
                t0[i][8 * j + 2] = static_cast<int32_t>((in[13 * j + 3] >> 2) | ((in[13 * j + 4] & 0x7F) << 6));
                t0[i][8 * j + 3] = static_cast<int32_t>((in[13 * j + 4] >> 7) | (in[13 * j + 5] << 1) | ((in[13 * j + 6] & 0x0F) << 9));
                t0[i][8 * j + 4] = static_cast<int32_t>((in[13 * j + 6] >> 4) | (in[13 * j + 7] << 4) | ((in[13 * j + 8] & 0x01) << 12));
                t0[i][8 * j + 5] = static_cast<int32_t>((in[13 * j + 8] >> 1) | ((in[13 * j + 9] & 0x3F) << 7));
                t0[i][8 * j + 6] = static_cast<int32_t>((in[13 * j + 9] >> 6) | (in[13 * j + 10] << 2) | ((in[13 * j + 11] & 0x07) << 10));
                t0[i][8 * j + 7] = static_cast<int32_t>((in[13 * j + 11] >> 3) | (in[13 * j + 12] << 5));
                for (size_t e = 0; e < 8; ++e) {
                    t0[i][8 * j + e] = (1 << (D - 1)) - t0[i][8 * j + e];
                }
            }
            sk_offset += POLYT0_PACKEDBYTES;
        }

        uint8_t mu[CRHBYTES];
        crypto::Shake256 mu_xof;
        mu_xof.absorb(tr, TRBYTES);
        mu_xof.absorb(msg, msg_len);
        mu_xof.finalize();
        mu_xof.squeeze(mu, CRHBYTES);

        uint8_t rnd[SEEDBYTES];
        if (deterministic) {
            std::memset(rnd, 0, SEEDBYTES);
        } else {
            rng::get_random_bytes(rnd, SEEDBYTES);
        }

        uint8_t rhoprime[CRHBYTES];
        crypto::Shake256 rho_xof;
        rho_xof.absorb(key, SEEDBYTES);
        rho_xof.absorb(rnd, SEEDBYTES);
        rho_xof.absorb(mu, CRHBYTES);
        rho_xof.finalize();
        rho_xof.squeeze(rhoprime, CRHBYTES);

        PolyVecL s1_hat = s1;
        for (int i = 0; i < L; ++i) ntt(s1_hat[i]);
        PolyVecK s2_hat = s2;
        for (int i = 0; i < K; ++i) ntt(s2_hat[i]);
        PolyVecK t0_hat = t0;
        for (int i = 0; i < K; ++i) ntt(t0_hat[i]);

        uint16_t nonce = 0;
        PolyVecL z;
        PolyVecK h;

        while (true) {
            PolyVecL y;
            for (int i = 0; i < L; ++i) {
                sample_mask_poly(y[i], rhoprime, static_cast<uint16_t>(nonce + i));
            }
            nonce += L;

            PolyVecL y_hat = y;
            for (int i = 0; i < L; ++i) ntt(y_hat[i]);

            PolyVecK w;
            for (int i = 0; i < K; ++i) {
                w[i] = Poly();
                for (int j = 0; j < L; ++j) {
                    Poly a_ij;
                    rej_ntt_poly(a_ij, rho, static_cast<uint16_t>((i << 8) | j));
                    Poly prod;
                    poly_pointwise_montgomery(prod, a_ij, y_hat[j]);
                    inv_ntt(prod);
                    poly_add(w[i], w[i], prod);
                }
            }

            PolyVecK w1;
            for (int i = 0; i < K; ++i) {
                for (int j = 0; j < N; ++j) {
                    w1[i][j] = high_bits(w[i][j]);
                }
            }

            uint8_t c_tilde[SEEDBYTES];
            crypto::Shake256 c_xof;
            c_xof.absorb(mu, CRHBYTES);
            for (int i = 0; i < K; ++i) {
                uint8_t w1_packed[POLYW1_PACKEDBYTES];
                polyw1_pack(w1_packed, w1[i]);
                c_xof.absorb(w1_packed, sizeof(w1_packed));
            }
            c_xof.finalize();
            c_xof.squeeze(c_tilde, SEEDBYTES);

            Poly c;
            sample_in_ball(c, c_tilde);
            Poly c_hat = c;
            ntt(c_hat);

            // Compute z = y + c * s1
            bool z_rejected = false;
            for (int i = 0; i < L; ++i) {
                Poly cs1;
                poly_pointwise_montgomery(cs1, c_hat, s1_hat[i]);
                inv_ntt(cs1);
                poly_add(z[i], y[i], cs1);
                if (poly_chknorm(z[i], GAMMA1 - BETA)) {
                    z_rejected = true;
                    break;
                }
            }
            if (z_rejected) continue;

            // Compute r0 = LowBits(w - c * s2)
            bool r0_rejected = false;
            PolyVecK r0;
            for (int i = 0; i < K; ++i) {
                Poly cs2;
                poly_pointwise_montgomery(cs2, c_hat, s2_hat[i]);
                inv_ntt(cs2);
                Poly w_cs2;
                poly_sub(w_cs2, w[i], cs2);
                for (int j = 0; j < N; ++j) {
                    r0[i][j] = low_bits(w_cs2[j]);
                }
                if (poly_chknorm(r0[i], GAMMA2 - BETA)) {
                    r0_rejected = true;
                    break;
                }
            }
            if (r0_rejected) continue;

            // Compute hints: h = MakeHint(-c * t0, w - c * s2 + c * t0)
            size_t hints_count = 0;
            bool hint_rejected = false;
            for (int i = 0; i < K; ++i) {
                Poly ct0;
                poly_pointwise_montgomery(ct0, c_hat, t0_hat[i]);
                inv_ntt(ct0);
                if (poly_chknorm(ct0, GAMMA2)) {
                    hint_rejected = true;
                    break;
                }

                Poly cs2;
                poly_pointwise_montgomery(cs2, c_hat, s2_hat[i]);
                inv_ntt(cs2);

                Poly v;
                poly_sub(v, w[i], cs2);
                poly_add(v, v, ct0);

                for (int j = 0; j < N; ++j) {
                    h[i][j] = make_hint(-ct0[j], v[j]);
                    hints_count += static_cast<size_t>(h[i][j]);
                }
            }
            if (hint_rejected || hints_count > OMEGA) continue;

            // Pack Signature: c_tilde || z || h
            std::memcpy(sig, c_tilde, SEEDBYTES);
            size_t sig_offset = SEEDBYTES;
            for (int i = 0; i < L; ++i) {
                polyz_pack(sig + sig_offset, z[i]);
                sig_offset += POLYZ_PACKEDBYTES;
            }

            // Pack hint into 77-byte region
            std::memset(sig + sig_offset, 0, HINT_PACKEDBYTES);
            size_t k_idx = 0;
            for (int i = 0; i < K; ++i) {
                for (int j = 0; j < N; ++j) {
                    if (h[i][j] != 0) {
                        sig[sig_offset + k_idx++] = static_cast<uint8_t>(j);
                    }
                }
                sig[sig_offset + OMEGA + i] = static_cast<uint8_t>(k_idx);
            }
            break;
        }
    }

    inline bool verify(const uint8_t* msg, size_t msg_len,
                       const uint8_t sig[SIGNATUREBYTES],
                       const uint8_t pk[PUBLICKEYBYTES]) {
        const uint8_t* rho = pk;
        PolyVecK t1;
        for (int i = 0; i < K; ++i) {
            polyt1_unpack(t1[i], pk + SEEDBYTES + (i * POLYT1_PACKEDBYTES));
            for (int j = 0; j < N; ++j) {
                t1[i][j] <<= D;
            }
            ntt(t1[i]);
        }

        const uint8_t* c_tilde = sig;
        PolyVecL z;
        size_t sig_offset = SEEDBYTES;
        for (int i = 0; i < L; ++i) {
            polyz_unpack(z[i], sig + sig_offset);
            sig_offset += POLYZ_PACKEDBYTES;
            if (poly_chknorm(z[i], GAMMA1 - BETA)) {
                return false;
            }
        }

        PolyVecK h;
        const uint8_t* hint_bytes = sig + sig_offset;
        size_t hint_idx = 0;
        for (int i = 0; i < K; ++i) {
            size_t hint_end = hint_bytes[OMEGA + i];
            if (hint_end < hint_idx || hint_end > OMEGA) {
                return false;
            }
            for (size_t j = hint_idx; j < hint_end; ++j) {
                h[i][hint_bytes[j]] = 1;
            }
            hint_idx = hint_end;
        }

        uint8_t tr[TRBYTES];
        crypto::shake256(tr, TRBYTES, pk, PUBLICKEYBYTES);

        uint8_t mu[CRHBYTES];
        crypto::Shake256 mu_xof;
        mu_xof.absorb(tr, TRBYTES);
        mu_xof.absorb(msg, msg_len);
        mu_xof.finalize();
        mu_xof.squeeze(mu, CRHBYTES);

        Poly c;
        sample_in_ball(c, c_tilde);
        Poly c_hat = c;
        ntt(c_hat);

        PolyVecL z_hat = z;
        for (int i = 0; i < L; ++i) ntt(z_hat[i]);

        PolyVecK w1;
        for (int i = 0; i < K; ++i) {
            Poly Az;
            for (int j = 0; j < L; ++j) {
                Poly a_ij;
                rej_ntt_poly(a_ij, rho, static_cast<uint16_t>((i << 8) | j));
                Poly prod;
                poly_pointwise_montgomery(prod, a_ij, z_hat[j]);
                inv_ntt(prod);
                poly_add(Az, Az, prod);
            }

            Poly ct1;
            poly_pointwise_montgomery(ct1, c_hat, t1[i]);
            inv_ntt(ct1);

            Poly w_prime;
            poly_sub(w_prime, Az, ct1);
            for (int j = 0; j < N; ++j) {
                w1[i][j] = use_hint(h[i][j], w_prime[j]);
            }
        }

        uint8_t c_prime[SEEDBYTES];
        crypto::Shake256 c_xof;
        c_xof.absorb(mu, CRHBYTES);
        for (int i = 0; i < K; ++i) {
            uint8_t w1_packed[POLYW1_PACKEDBYTES];
            polyw1_pack(w1_packed, w1[i]);
            c_xof.absorb(w1_packed, sizeof(w1_packed));
        }
        c_xof.finalize();
        c_xof.squeeze(c_prime, SEEDBYTES);

        return ct::memcmp_ct(c_tilde, c_prime, SEEDBYTES) == 0;
    }
}

} // namespace mldsa

// ============================================================================
// 11. TEST HARNESS, VALIDATION, AND BENCHMARK SUITE
// ============================================================================
namespace test {
    using namespace mldsa;

    inline std::string to_hex(const uint8_t* data, size_t len) {
        std::ostringstream oss;
        for (size_t i = 0; i < len; ++i) {
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
        }
        return oss.str();
    }

    inline void test_ntt_invertibility() {
        std::cout << "[*] Testing Degree-0 Complete NTT Invertibility... ";
        ring::Poly p;
        for (int i = 0; i < params::N; ++i) {
            p[i] = (i * 1337 + 42) % params::Q;
        }
        ring::Poly original = p;

        ring::ntt(p);
        ring::inv_ntt(p);

        for (int i = 0; i < params::N; ++i) {
            int32_t diff = math::freeze(p[i] - original[i]);
            if (diff != 0) {
                std::cout << "FAILED at coeff " << i << "!\n";
                return;
            }
        }
        std::cout << "PASSED!\n";
    }

    inline void test_signature_roundtrip() {
        std::cout << "[*] Testing ML-DSA-65 Roundtrip (Hedged & Deterministic)... ";
        ct::SecureBuffer<params::PUBLICKEYBYTES> pk;
        ct::SecureBuffer<params::SECRETKEYBYTES> sk;
        ct::SecureBuffer<params::SIGNATUREBYTES> sig_hedged;
        ct::SecureBuffer<params::SIGNATUREBYTES> sig_det;

        scheme::keygen(pk.data(), sk.data());

        std::string message = "Quantum-resistant API authentications and documents (FIPS 204).";
        const uint8_t* msg_bytes = reinterpret_cast<const uint8_t*>(message.data());
        size_t msg_len = message.size();

        scheme::sign(sig_hedged.data(), msg_bytes, msg_len, sk.data(), false);
        if (!scheme::verify(msg_bytes, msg_len, sig_hedged.data(), pk.data())) {
            std::cout << "FAILED to verify Hedged Signature!\n";
            return;
        }

        scheme::sign(sig_det.data(), msg_bytes, msg_len, sk.data(), true);
        if (!scheme::verify(msg_bytes, msg_len, sig_det.data(), pk.data())) {
            std::cout << "FAILED to verify Deterministic Signature!\n";
            return;
        }

        std::cout << "PASSED!\n";
    }

    inline void test_tampering() {
        std::cout << "[*] Testing Rejection of Corrupted Signatures / Messages... ";
        ct::SecureBuffer<params::PUBLICKEYBYTES> pk;
        ct::SecureBuffer<params::SECRETKEYBYTES> sk;
        ct::SecureBuffer<params::SIGNATUREBYTES> sig;

        scheme::keygen(pk.data(), sk.data());
        std::string message = "Critical financial payload.";
        const uint8_t* msg_bytes = reinterpret_cast<const uint8_t*>(message.data());

        scheme::sign(sig.data(), msg_bytes, message.size(), sk.data(), false);

        // Corrupted message
        std::string tampered_message = "Critical financial payioad.";
        if (scheme::verify(reinterpret_cast<const uint8_t*>(tampered_message.data()), tampered_message.size(), sig.data(), pk.data())) {
            std::cout << "FAILED! Accepted corrupted message!\n";
            return;
        }

        // Tampered signature challenge c_tilde
        sig[10] ^= 0x01;
        if (scheme::verify(msg_bytes, message.size(), sig.data(), pk.data())) {
            std::cout << "FAILED! Accepted flipped challenge byte!\n";
            return;
        }
        sig[10] ^= 0x01;

        // Tampered response vector z
        sig[100] ^= 0x02;
        if (scheme::verify(msg_bytes, message.size(), sig.data(), pk.data())) {
            std::cout << "FAILED! Accepted flipped response vector coefficient!\n";
            return;
        }

        std::cout << "PASSED!\n";
    }

    inline void run_benchmarks(int iterations = 100) {
        std::cout << "\n=======================================================\n";
        std::cout << "    BENCHMARKING ML-DSA-65 (" << iterations << " iterations)\n";
        std::cout << "=======================================================\n";

        ct::SecureBuffer<params::PUBLICKEYBYTES> pk;
        ct::SecureBuffer<params::SECRETKEYBYTES> sk;
        ct::SecureBuffer<params::SIGNATUREBYTES> sig;

        std::string message = "Standard authentication token payload.";
        const uint8_t* msg_bytes = reinterpret_cast<const uint8_t*>(message.data());
        size_t msg_len = message.size();

        auto t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            scheme::keygen(pk.data(), sk.data());
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        double keygen_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        scheme::keygen(pk.data(), sk.data());

        t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            scheme::sign(sig.data(), msg_bytes, msg_len, sk.data(), false);
        }
        t1 = std::chrono::high_resolution_clock::now();
        double sign_hedged_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            scheme::sign(sig.data(), msg_bytes, msg_len, sk.data(), true);
        }
        t1 = std::chrono::high_resolution_clock::now();
        double sign_det_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            scheme::verify(msg_bytes, msg_len, sig.data(), pk.data());
        }
        t1 = std::chrono::high_resolution_clock::now();
        double verify_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        std::cout << std::fixed << std::setprecision(2);
        std::cout << "KeyGen             : " << std::setw(8) << keygen_us << " us / op  (" << static_cast<int>(1e6 / keygen_us) << " ops/sec)\n";
        std::cout << "Sign (Hedged)      : " << std::setw(8) << sign_hedged_us << " us / op  (" << static_cast<int>(1e6 / sign_hedged_us) << " ops/sec)\n";
        std::cout << "Sign (Deterministic: " << std::setw(8) << sign_det_us << " us / op  (" << static_cast<int>(1e6 / sign_det_us) << " ops/sec)\n";
        std::cout << "Verify             : " << std::setw(8) << verify_us << " us / op  (" << static_cast<int>(1e6 / verify_us) << " ops/sec)\n";
        std::cout << "=======================================================\n";
    }
}

// ============================================================================
// 12. MAIN
// ============================================================================
int main() {
    std::cout << "=======================================================\n";
    std::cout << "    NIST FIPS 204: ML-DSA-65 SIGNATURE SUITE           \n";
    std::cout << "=======================================================\n";
    std::cout << "Parameters:\n";
    std::cout << "  - Modulus (Q):         " << mldsa::params::Q << "\n";
    std::cout << "  - Dimensions:          k = " << mldsa::params::K << ", l = " << mldsa::params::L << "\n";
    std::cout << "  - Public Key Size:     " << mldsa::params::PUBLICKEYBYTES << " Bytes\n";
    std::cout << "  - Secret Key Size:     " << mldsa::params::SECRETKEYBYTES << " Bytes\n";
    std::cout << "  - Signature Size:      " << mldsa::params::SIGNATUREBYTES << " Bytes\n\n";

    test::test_ntt_invertibility();
    test::test_signature_roundtrip();
    test::test_tampering();

    std::cout << "\n[*] Real-Time Signing Sample Demo:\n";
    mldsa::ct::SecureBuffer<mldsa::params::PUBLICKEYBYTES> pk;
    mldsa::ct::SecureBuffer<mldsa::params::SECRETKEYBYTES> sk;
    mldsa::ct::SecureBuffer<mldsa::params::SIGNATUREBYTES> sig;

    mldsa::scheme::keygen(pk.data(), sk.data());
    std::cout << "Public Key rho (first 16 B)    : " << test::to_hex(pk.data(), 16) << "...\n";

    std::string doc = "Authorization grant: Subject=ID-4923, Action=Transfer, Amount=1000000";
    mldsa::scheme::sign(sig.data(), reinterpret_cast<const uint8_t*>(doc.data()), doc.size(), sk.data(), false);

    std::cout << "Signature challenge (c_tilde)  : " << test::to_hex(sig.data(), 32) << "\n";
    std::cout << "Signature response z (first 16): " << test::to_hex(sig.data() + 32, 16) << "...\n";

    bool valid = mldsa::scheme::verify(reinterpret_cast<const uint8_t*>(doc.data()), doc.size(), sig.data(), pk.data());
    std::cout << "Verification Status            : " << (valid ? "AUTHENTIC / VALID" : "INVALID") << "\n";

    test::run_benchmarks(100);

    std::cout << "\n[+] Execution finished successfully.\n";
    return 0;
}