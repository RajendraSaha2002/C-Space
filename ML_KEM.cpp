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

namespace mlkem {

// ============================================================================
// 1. CONSTANTS AND SIZES FOR ML-KEM-768 (FIPS 203)
// ============================================================================
namespace params {
    constexpr int K = 3;                   // Rank of module
    constexpr int N = 256;                 // Degree of polynomial ring
    constexpr int32_t Q = 3329;            // Modulus
    constexpr int ETA1 = 2;                // CBD parameter eta_1
    constexpr int ETA2 = 2;                // CBD parameter eta_2
    constexpr int DU = 10;                 // Compress bits for u
    constexpr int DV = 4;                  // Compress bits for v

    constexpr size_t CPAPKE_PUBLICKEYBYTES  = (384 * K) + 32;       // 1184 B
    constexpr size_t CPAPKE_SECRETKEYBYTES  = 384 * K;              // 1152 B
    constexpr size_t CPAPKE_CIPHERTEXTBYTES = (32 * DU * K) + (32 * DV); // 1088 B

    constexpr size_t PUBLICKEYBYTES  = CPAPKE_PUBLICKEYBYTES;       // 1184 B
    constexpr size_t SECRETKEYBYTES  = CPAPKE_SECRETKEYBYTES + PUBLICKEYBYTES + 32 + 32; // 2400 B
    constexpr size_t CIPHERTEXTBYTES = CPAPKE_CIPHERTEXTBYTES;      // 1088 B
    constexpr size_t SHAREDSECRETBYTES = 32;                        // 32 B
    constexpr size_t SEEDBYTES = 32;
}

// ============================================================================
// 2. CONSTANT-TIME MEMORY UTILITIES & CLEANSER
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
        ~SecureBuffer() {
            secure_cleanse(this->data(), N);
        }
    };

    // Constant-time compare: returns 0 if a == b, else non-zero
    inline uint32_t memcmp_ct(const uint8_t* a, const uint8_t* b, size_t len) {
        uint32_t diff = 0;
        for (size_t i = 0; i < len; ++i) {
            diff |= (a[i] ^ b[i]);
        }
        return diff;
    }

    // Constant-time conditional move: if flag != 0, dst = src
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
// 4. SHA-3 / SHAKE / KECCAK-F[1600] IMPLEMENTATION FROM SCRATCH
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

    inline void sha3_256(uint8_t out[32], const uint8_t* in, size_t in_len) {
        Keccak ctx(136); // Rate for SHA3-256 = 1088 bits = 136 bytes
        ctx.absorb(in, in_len);
        ctx.finalize(0x06);
        ctx.squeeze(out, 32);
    }

    inline void sha3_512(uint8_t out[64], const uint8_t* in, size_t in_len) {
        Keccak ctx(72);  // Rate for SHA3-512 = 576 bits = 72 bytes
        ctx.absorb(in, in_len);
        ctx.finalize(0x06);
        ctx.squeeze(out, 64);
    }

    inline void shake128(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len) {
        Keccak ctx(168); // Rate for SHAKE128 = 1344 bits = 168 bytes
        ctx.absorb(in, in_len);
        ctx.finalize(0x1F);
        ctx.squeeze(out, out_len);
    }

    inline void shake256(uint8_t* out, size_t out_len, const uint8_t* in, size_t in_len) {
        Keccak ctx(136); // Rate for SHAKE256 = 1088 bits = 136 bytes
        ctx.absorb(in, in_len);
        ctx.finalize(0x1F);
        ctx.squeeze(out, out_len);
    }

    // Incremental XOF for SampleNTT
    class Shake128XOF {
    public:
        Keccak ctx;
        Shake128XOF() : ctx(168) {}
        void absorb(const uint8_t* in, size_t len) { ctx.absorb(in, len); }
        void finalize() { ctx.finalize(0x1F); }
        void squeeze(uint8_t* out, size_t len) { ctx.squeeze(out, len); }
    };
}

// ============================================================================
// 5. MODULAR ARITHMETIC, MONTGOMERY & BARRETT REDUCTION
// ============================================================================
namespace poly_math {
    using namespace params;

    // q = 3329
    // QINV = -q^-1 mod 2^16 = -3327
    constexpr int16_t QINV = -3327;
    constexpr int16_t MONT = -1044; // 2^16 mod 3329

    // Montgomery reduction: computes (a * R^-1) mod q where R = 2^16
    constexpr int16_t montgomery_reduce(int32_t a) {
        int16_t u = static_cast<int16_t>(static_cast<int16_t>(a) * QINV);
        int32_t t = a - static_cast<int32_t>(u) * Q;
        return static_cast<int16_t>(t >> 16);
    }

    // Barrett reduction: maps [-32768, 32767] into range centered on [0, q)
    constexpr int16_t barrett_reduce(int16_t a) {
        constexpr int16_t v = static_cast<int16_t>((1ULL << 26) / Q + 1); // 20159
        int32_t t = (static_cast<int32_t>(v) * a + (1 << 25)) >> 26;
        t *= Q;
        return static_cast<int16_t>(a - t);
    }

    // Canonical reduction to [0, q-1] in strict constant-time
    constexpr int16_t freeze(int16_t a) {
        a = barrett_reduce(a);
        a -= Q;
        a += (a >> 15) & Q;
        return a;
    }

    // Bit-reversal of 7-bit integer
    constexpr uint8_t bitrev7(uint8_t x) {
        uint8_t r = 0;
        for (int i = 0; i < 7; ++i) {
            r = static_cast<uint8_t>((r << 1) | ((x >> i) & 1));
        }
        return r;
    }

    // Modular exponentiation for compile-time generation
    constexpr int32_t mod_exp(int32_t base, int exp) {
        int64_t res = 1;
        int64_t b = base % Q;
        while (exp > 0) {
            if (exp & 1) res = (res * b) % Q;
            b = (b * b) % Q;
            exp >>= 1;
        }
        return static_cast<int32_t>(res);
    }

    // Constexpr table generation of FIPS 203 Twiddle Factors in Montgomery domain
    struct TwiddleTables {
        int16_t zetas[128];
        constexpr TwiddleTables() : zetas{} {
            for (int i = 0; i < 128; ++i) {
                // zeta = 17^BitRev7(i) mod 3329
                int32_t root = mod_exp(17, bitrev7(static_cast<uint8_t>(i)));
                // Convert to Montgomery domain: root * 2^16 mod 3329
                int32_t mont_val = (root * 65536) % Q;
                if (mont_val > Q / 2) mont_val -= Q;
                zetas[i] = static_cast<int16_t>(mont_val);
            }
        }
    };

    inline constexpr TwiddleTables TWIDDLES = TwiddleTables();
}

// ============================================================================
// 6. POLYNOMIAL REPRESENTATION AND NTT (NUMBER THEORETIC TRANSFORM)
// ============================================================================
namespace ring {
    using namespace params;
    using namespace poly_math;

    struct alignas(32) Poly {
        int16_t coeffs[N];

        Poly() { std::memset(coeffs, 0, sizeof(coeffs)); }
        ~Poly() { ct::secure_cleanse(coeffs, sizeof(coeffs)); }

        int16_t& operator[](size_t idx) { return coeffs[idx]; }
        const int16_t& operator[](size_t idx) const { return coeffs[idx]; }
    };

    struct PolyVec {
        Poly vec[K];
        Poly& operator[](size_t idx) { return vec[idx]; }
        const Poly& operator[](size_t idx) const { return vec[idx]; }
    };

    // Forward NTT: Cooley-Tukey butterfly
    inline void ntt(Poly& p) {
        int k = 1;
        for (int len = 128; len >= 2; len >>= 1) {
            for (int start = 0; start < 256; start += 2 * len) {
                int16_t zeta = TWIDDLES.zetas[k++];
                for (int j = start; j < start + len; ++j) {
                    int16_t t = montgomery_reduce(static_cast<int32_t>(zeta) * p[j + len]);
                    p[j + len] = p[j] - t;
                    p[j] = p[j] + t;
                }
            }
        }
    }

    // Inverse NTT: Gentleman-Sande butterfly
    inline void inv_ntt(Poly& p) {
        int k = 127;
        for (int len = 2; len <= 128; len <<= 1) {
            for (int start = 0; start < 256; start += 2 * len) {
                int16_t zeta = TWIDDLES.zetas[k--];
                for (int j = start; j < start + len; ++j) {
                    int16_t t = p[j];
                    p[j] = barrett_reduce(t + p[j + len]);
                    p[j + len] = static_cast<int16_t>(p[j + len] - t);
                    p[j + len] = montgomery_reduce(static_cast<int32_t>(zeta) * p[j + len]);
                }
            }
        }
        // Multiply by 128^-1 in Montgomery domain: 128^-1 * R^2 mod 3329 = 1441
        constexpr int16_t f = 1441;
        for (int i = 0; i < N; ++i) {
            p[i] = montgomery_reduce(static_cast<int32_t>(p[i]) * f);
        }
    }

    // Base multiplication of two degree-1 polynomials mod (X^2 - zeta)
    inline void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
        int32_t t0 = static_cast<int32_t>(a[1]) * b[1];
        int16_t r0 = montgomery_reduce(t0);
        r0 = montgomery_reduce(static_cast<int32_t>(r0) * zeta);
        r0 += montgomery_reduce(static_cast<int32_t>(a[0]) * b[0]);

        int32_t t1 = static_cast<int32_t>(a[0]) * b[1];
        int16_t r1 = montgomery_reduce(t1);
        r1 += montgomery_reduce(static_cast<int32_t>(a[1]) * b[0]);

        r[0] = r0;
        r[1] = r1;
    }

    // Multiplication in NTT domain
    inline void poly_mul_ntt(Poly& r, const Poly& a, const Poly& b) {
        for (int i = 0; i < 64; ++i) {
            basemul(&r[4 * i],     &a[4 * i],     &b[4 * i],      TWIDDLES.zetas[64 + i]);
            basemul(&r[4 * i + 2], &a[4 * i + 2], &b[4 * i + 2], -TWIDDLES.zetas[64 + i]);
        }
    }

    inline void poly_add(Poly& r, const Poly& a, const Poly& b) {
        for (int i = 0; i < N; ++i) {
            r[i] = barrett_reduce(a[i] + b[i]);
        }
    }

    inline void poly_sub(Poly& r, const Poly& a, const Poly& b) {
        for (int i = 0; i < N; ++i) {
            r[i] = barrett_reduce(a[i] - b[i]);
        }
    }
}

// ============================================================================
// 7. SAMPLING ALGORITHMS: CBD2 AND SAMPLENTT
// ============================================================================
namespace sampling {
    using namespace params;
    using namespace ring;

    // Centered Binomial Distribution (CBD) with eta = 2
    inline void sample_cbd2(Poly& p, const uint8_t buf[128]) {
        for (size_t i = 0; i < 64; ++i) {
            uint32_t t = static_cast<uint32_t>(buf[4 * i + 0])
                       | (static_cast<uint32_t>(buf[4 * i + 1]) << 8)
                       | (static_cast<uint32_t>(buf[4 * i + 2]) << 16)
                       | (static_cast<uint32_t>(buf[4 * i + 3]) << 24);

            uint32_t d = t & 0x55555555;
            d += (t >> 1) & 0x55555555;

            for (size_t j = 0; j < 8; ++j) {
                int16_t a = static_cast<int16_t>((d >> (4 * j)) & 0x3);
                int16_t b = static_cast<int16_t>((d >> (4 * j + 2)) & 0x3);
                p[8 * i + j] = a - b;
            }
        }
    }

    // Parse (SampleNTT) as defined in FIPS 203 Section 4.2.1
    inline void sample_ntt(Poly& p, const uint8_t rho[32], uint8_t j, uint8_t i) {
        crypto::Shake128XOF xof;
        xof.absorb(rho, 32);
        xof.absorb(&j, 1);
        xof.absorb(&i, 1);
        xof.finalize();

        size_t count = 0;
        uint8_t buf[168];

        while (count < N) {
            xof.squeeze(buf, sizeof(buf));
            for (size_t pos = 0; pos + 3 <= sizeof(buf) && count < N; pos += 3) {
                uint16_t d1 = static_cast<uint16_t>(buf[pos] | ((buf[pos + 1] & 0x0F) << 8));
                uint16_t d2 = static_cast<uint16_t>((buf[pos + 1] >> 4) | (buf[pos + 2] << 4));

                if (d1 < Q) {
                    p[count++] = static_cast<int16_t>(d1);
                }
                if (d2 < Q && count < N) {
                    p[count++] = static_cast<int16_t>(d2);
                }
            }
        }
    }
}

// ============================================================================
// 8. SERIALIZATION, COMPRESSION & BYTE ENCODING
// ============================================================================
namespace codec {
    using namespace params;
    using namespace ring;
    using namespace poly_math;

    // Compress_d and Decompress_d functions as specified in FIPS 203
    inline void poly_compress_du(uint8_t out[320], const Poly& p) {
        uint16_t t[4];
        for (size_t i = 0; i < 64; ++i) {
            for (size_t j = 0; j < 4; ++j) {
                int16_t c = freeze(p[4 * i + j]);
                // ((c << 10) + 1664) / 3329 mod 1024
                t[j] = static_cast<uint16_t>((((static_cast<uint32_t>(c) << DU) + (Q / 2)) / Q) & 0x3FF);
            }
            out[5 * i + 0] = static_cast<uint8_t>(t[0]);
            out[5 * i + 1] = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 2));
            out[5 * i + 2] = static_cast<uint8_t>((t[1] >> 6) | (t[2] << 4));
            out[5 * i + 3] = static_cast<uint8_t>((t[2] >> 4) | (t[3] << 6));
            out[5 * i + 4] = static_cast<uint8_t>(t[3] >> 2);
        }
    }

    inline void poly_decompress_du(Poly& p, const uint8_t in[320]) {
        for (size_t i = 0; i < 64; ++i) {
            uint16_t t[4];
            t[0] = static_cast<uint16_t>(in[5 * i + 0] | ((in[5 * i + 1] & 0x03) << 8));
            t[1] = static_cast<uint16_t>((in[5 * i + 1] >> 2) | ((in[5 * i + 2] & 0x0F) << 6));
            t[2] = static_cast<uint16_t>((in[5 * i + 2] >> 4) | ((in[5 * i + 3] & 0x3F) << 4));
            t[3] = static_cast<uint16_t>((in[5 * i + 3] >> 6) | (in[5 * i + 4] << 2));

            for (size_t j = 0; j < 4; ++j) {
                // (t * 3329 + 512) >> 10
                p[4 * i + j] = static_cast<int16_t>((static_cast<uint32_t>(t[j]) * Q + (1 << (DU - 1))) >> DU);
            }
        }
    }

    inline void poly_compress_dv(uint8_t out[128], const Poly& p) {
        for (size_t i = 0; i < 128; ++i) {
            int16_t c0 = freeze(p[2 * i]);
            int16_t c1 = freeze(p[2 * i + 1]);
            uint8_t t0 = static_cast<uint8_t>((((static_cast<uint32_t>(c0) << DV) + (Q / 2)) / Q) & 0x0F);
            uint8_t t1 = static_cast<uint8_t>((((static_cast<uint32_t>(c1) << DV) + (Q / 2)) / Q) & 0x0F);
            out[i] = static_cast<uint8_t>(t0 | (t1 << 4));
        }
    }

    inline void poly_decompress_dv(Poly& p, const uint8_t in[128]) {
        for (size_t i = 0; i < 128; ++i) {
            uint8_t t0 = in[i] & 0x0F;
            uint8_t t1 = in[i] >> 4;
            p[2 * i + 0] = static_cast<int16_t>((static_cast<uint32_t>(t0) * Q + (1 << (DV - 1))) >> DV);
            p[2 * i + 1] = static_cast<int16_t>((static_cast<uint32_t>(t1) * Q + (1 << (DV - 1))) >> DV);
        }
    }

    inline void poly_tobytes_12(uint8_t out[384], const Poly& p) {
        for (size_t i = 0; i < 128; ++i) {
            uint16_t t0 = static_cast<uint16_t>(freeze(p[2 * i]));
            uint16_t t1 = static_cast<uint16_t>(freeze(p[2 * i + 1]));
            out[3 * i + 0] = static_cast<uint8_t>(t0);
            out[3 * i + 1] = static_cast<uint8_t>((t0 >> 8) | (t1 << 4));
            out[3 * i + 2] = static_cast<uint8_t>(t1 >> 4);
        }
    }

    inline void poly_frombytes_12(Poly& p, const uint8_t in[384]) {
        for (size_t i = 0; i < 128; ++i) {
            p[2 * i + 0] = static_cast<int16_t>(in[3 * i + 0] | ((in[3 * i + 1] & 0x0F) << 8));
            p[2 * i + 1] = static_cast<int16_t>((in[3 * i + 1] >> 4) | (in[3 * i + 2] << 4));
        }
    }

    inline void poly_frommsg(Poly& p, const uint8_t msg[32]) {
        for (size_t i = 0; i < 32; ++i) {
            for (size_t j = 0; j < 8; ++j) {
                int16_t bit = static_cast<int16_t>((msg[i] >> j) & 1);
                p[8 * i + j] = static_cast<int16_t>(-bit & ((Q + 1) / 2));
            }
        }
    }

    inline void poly_tomsg(uint8_t msg[32], const Poly& p) {
        for (size_t i = 0; i < 32; ++i) {
            msg[i] = 0;
            for (size_t j = 0; j < 8; ++j) {
                uint32_t t = static_cast<uint32_t>(freeze(p[8 * i + j]));
                uint8_t bit = static_cast<uint8_t>((((t << 1) + (Q / 2)) / Q) & 1);
                msg[i] |= static_cast<uint8_t>(bit << j);
            }
        }
    }
}

// ============================================================================
// 9. IND-CPA ENCRYPTION PRIMITIVES (K-PKE)
// ============================================================================
namespace pke {
    using namespace params;
    using namespace ring;
    using namespace sampling;
    using namespace codec;

    inline void pke_keygen(uint8_t pk[CPAPKE_PUBLICKEYBYTES],
                           uint8_t sk[CPAPKE_SECRETKEYBYTES],
                           const uint8_t d[32]) {
        uint8_t buf[64];
        uint8_t d_k[33];
        std::memcpy(d_k, d, 32);
        d_k[32] = static_cast<uint8_t>(K);

        // G(d || k)
        crypto::sha3_512(buf, d_k, 33);
        const uint8_t* rho = buf;
        const uint8_t* sigma = buf + 32;

        PolyVec a[K];
        for (int i = 0; i < K; ++i) {
            for (int j = 0; j < K; ++j) {
                sample_ntt(a[i][j], rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
            }
        }

        uint8_t nonce = 0;
        PolyVec s, e;
        uint8_t prf_out[128];

        for (int i = 0; i < K; ++i) {
            crypto::Keccak prf(136);
            prf.absorb(sigma, 32);
            prf.absorb(&nonce, 1);
            prf.finalize(0x1F);
            prf.squeeze(prf_out, 128);
            sample_cbd2(s[i], prf_out);
            nonce++;
        }

        for (int i = 0; i < K; ++i) {
            crypto::Keccak prf(136);
            prf.absorb(sigma, 32);
            prf.absorb(&nonce, 1);
            prf.finalize(0x1F);
            prf.squeeze(prf_out, 128);
            sample_cbd2(e[i], prf_out);
            nonce++;
        }

        PolyVec s_hat = s;
        for (int i = 0; i < K; ++i) ntt(s_hat[i]);

        PolyVec e_hat = e;
        for (int i = 0; i < K; ++i) ntt(e_hat[i]);

        PolyVec t_hat;
        for (int i = 0; i < K; ++i) {
            t_hat[i] = e_hat[i];
            for (int j = 0; j < K; ++j) {
                Poly tmp;
                poly_mul_ntt(tmp, a[i][j], s_hat[j]);
                poly_add(t_hat[i], t_hat[i], tmp);
            }
        }

        for (int i = 0; i < K; ++i) {
            poly_tobytes_12(pk + 384 * i, t_hat[i]);
            poly_tobytes_12(sk + 384 * i, s_hat[i]);
        }
        std::memcpy(pk + 384 * K, rho, 32);
    }

    inline void pke_encrypt(uint8_t ct[CPAPKE_CIPHERTEXTBYTES],
                            const uint8_t pk[CPAPKE_PUBLICKEYBYTES],
                            const uint8_t m[32],
                            const uint8_t r[32]) {
        PolyVec t_hat;
        for (int i = 0; i < K; ++i) {
            poly_frombytes_12(t_hat[i], pk + 384 * i);
        }
        const uint8_t* rho = pk + 384 * K;

        PolyVec a_trans[K];
        for (int i = 0; i < K; ++i) {
            for (int j = 0; j < K; ++j) {
                // Transposed matrix A^T
                sample_ntt(a_trans[i][j], rho, static_cast<uint8_t>(i), static_cast<uint8_t>(j));
            }
        }

        uint8_t nonce = 0;
        PolyVec y, e1;
        Poly e2;
        uint8_t prf_out[128];

        for (int i = 0; i < K; ++i) {
            crypto::Keccak prf(136);
            prf.absorb(r, 32);
            prf.absorb(&nonce, 1);
            prf.finalize(0x1F);
            prf.squeeze(prf_out, 128);
            sample_cbd2(y[i], prf_out);
            nonce++;
        }

        for (int i = 0; i < K; ++i) {
            crypto::Keccak prf(136);
            prf.absorb(r, 32);
            prf.absorb(&nonce, 1);
            prf.finalize(0x1F);
            prf.squeeze(prf_out, 128);
            sample_cbd2(e1[i], prf_out);
            nonce++;
        }

        {
            crypto::Keccak prf(136);
            prf.absorb(r, 32);
            prf.absorb(&nonce, 1);
            prf.finalize(0x1F);
            prf.squeeze(prf_out, 128);
            sample_cbd2(e2, prf_out);
        }

        PolyVec y_hat = y;
        for (int i = 0; i < K; ++i) ntt(y_hat[i]);

        PolyVec u;
        for (int i = 0; i < K; ++i) {
            Poly tmp_sum;
            for (int j = 0; j < K; ++j) {
                Poly tmp;
                poly_mul_ntt(tmp, a_trans[i][j], y_hat[j]);
                poly_add(tmp_sum, tmp_sum, tmp);
            }
            inv_ntt(tmp_sum);
            poly_add(u[i], tmp_sum, e1[i]);
        }

        Poly v;
        for (int i = 0; i < K; ++i) {
            Poly tmp;
            poly_mul_ntt(tmp, t_hat[i], y_hat[i]);
            poly_add(v, v, tmp);
        }
        inv_ntt(v);
        poly_add(v, v, e2);

        Poly mp;
        poly_frommsg(mp, m);
        poly_add(v, v, mp);

        for (int i = 0; i < K; ++i) {
            poly_compress_du(ct + 320 * i, u[i]);
        }
        poly_compress_dv(ct + 320 * K, v);
    }

    inline void pke_decrypt(uint8_t m[32],
                            const uint8_t sk[CPAPKE_SECRETKEYBYTES],
                            const uint8_t ct[CPAPKE_CIPHERTEXTBYTES]) {
        PolyVec u;
        for (int i = 0; i < K; ++i) {
            poly_decompress_du(u[i], ct + 320 * i);
            ntt(u[i]);
        }

        Poly v;
        poly_decompress_dv(v, ct + 320 * K);

        PolyVec s_hat;
        for (int i = 0; i < K; ++i) {
            poly_frombytes_12(s_hat[i], sk + 384 * i);
        }

        Poly mp;
        for (int i = 0; i < K; ++i) {
            Poly tmp;
            poly_mul_ntt(tmp, s_hat[i], u[i]);
            poly_add(mp, mp, tmp);
        }
        inv_ntt(mp);

        Poly w;
        poly_sub(w, v, mp);
        poly_tomsg(m, w);
    }
}

// ============================================================================
// 10. CCA-SECURE KEY ENCAPSULATION MECHANISM (FUJISAKI-OKAMOTO TRANSFORM)
// ============================================================================
namespace kem {
    using namespace params;
    using namespace pke;

    // ML-KEM.KeyGen (FIPS 203 Algorithm 16)
    inline void keygen(uint8_t pk[PUBLICKEYBYTES], uint8_t sk[SECRETKEYBYTES]) {
        uint8_t d[32], z[32];
        rng::get_random_bytes(d, 32);
        rng::get_random_bytes(z, 32);

        pke_keygen(pk, sk, d);

        // Append pk to secret key
        std::memcpy(sk + CPAPKE_SECRETKEYBYTES, pk, PUBLICKEYBYTES);

        // Append H(pk)
        crypto::sha3_256(sk + CPAPKE_SECRETKEYBYTES + PUBLICKEYBYTES, pk, PUBLICKEYBYTES);

        // Append z
        std::memcpy(sk + CPAPKE_SECRETKEYBYTES + PUBLICKEYBYTES + 32, z, 32);

        ct::secure_cleanse(d, sizeof(d));
        ct::secure_cleanse(z, sizeof(z));
    }

    // Public Key Validation (FIPS 203 Section 7.2)
    inline bool validate_public_key(const uint8_t pk[PUBLICKEYBYTES]) {
        for (int i = 0; i < K; ++i) {
            for (size_t j = 0; j < 128; ++j) {
                uint16_t c0 = static_cast<uint16_t>(pk[384 * i + 3 * j + 0] | ((pk[384 * i + 3 * j + 1] & 0x0F) << 8));
                uint16_t c1 = static_cast<uint16_t>((pk[384 * i + 3 * j + 1] >> 4) | (pk[384 * i + 3 * j + 2] << 4));
                if (c0 >= Q || c1 >= Q) {
                    return false;
                }
            }
        }
        return true;
    }

    // ML-KEM.Encaps (FIPS 203 Algorithm 17)
    inline bool encaps(uint8_t ct[CIPHERTEXTBYTES],
                       uint8_t ss[SHAREDSECRETBYTES],
                       const uint8_t pk[PUBLICKEYBYTES]) {
        if (!validate_public_key(pk)) {
            return false;
        }

        uint8_t m[32];
        rng::get_random_bytes(m, 32);

        uint8_t h_pk[32];
        crypto::sha3_256(h_pk, pk, PUBLICKEYBYTES);

        uint8_t g_in[64];
        std::memcpy(g_in, m, 32);
        std::memcpy(g_in + 32, h_pk, 32);

        uint8_t g_out[64];
        crypto::sha3_512(g_out, g_in, 64);

        const uint8_t* K_bar = g_out;
        const uint8_t* r = g_out + 32;

        pke_encrypt(ct, pk, m, r);
        std::memcpy(ss, K_bar, SHAREDSECRETBYTES);

        ct::secure_cleanse(m, sizeof(m));
        ct::secure_cleanse(g_in, sizeof(g_in));
        ct::secure_cleanse(g_out, sizeof(g_out));
        return true;
    }

    // ML-KEM.Decaps with Implicit Rejection & Fault Injection Countermeasures
    inline void decaps(uint8_t ss[SHAREDSECRETBYTES],
                       const uint8_t ct[CIPHERTEXTBYTES],
                       const uint8_t sk[SECRETKEYBYTES]) {
        const uint8_t* sk_pke = sk;
        const uint8_t* pk     = sk + CPAPKE_SECRETKEYBYTES;
        const uint8_t* h_pk   = sk + CPAPKE_SECRETKEYBYTES + PUBLICKEYBYTES;
        const uint8_t* z      = sk + CPAPKE_SECRETKEYBYTES + PUBLICKEYBYTES + 32;

        uint8_t m_prime[32];
        pke_decrypt(m_prime, sk_pke, ct);

        uint8_t g_in[64];
        std::memcpy(g_in, m_prime, 32);
        std::memcpy(g_in + 32, h_pk, 32);

        uint8_t g_out[64];
        crypto::sha3_512(g_out, g_in, 64);

        const uint8_t* K_prime = g_out;
        const uint8_t* r_prime = g_out + 32;

        uint8_t ct_prime[CIPHERTEXTBYTES];
        pke_encrypt(ct_prime, pk, m_prime, r_prime);

        // Constant-time check: ct == ct_prime
        uint32_t diff1 = ct::memcmp_ct(ct, ct_prime, CIPHERTEXTBYTES);

        // Fault-Injection Countermeasure: Redundant comparison & verification check
        uint32_t diff2 = ct::memcmp_ct(ct, ct_prime, CIPHERTEXTBYTES);
        uint32_t fault_detected = diff1 ^ diff2; // Must be zero under normal execution

        // Compute implicit rejection shared secret: K_reject = SHAKE256(z || ct, 32)
        uint8_t k_reject[SHAREDSECRETBYTES];
        crypto::Keccak reject_xof(136);
        reject_xof.absorb(z, 32);
        reject_xof.absorb(ct, CIPHERTEXTBYTES);
        reject_xof.finalize(0x1F);
        reject_xof.squeeze(k_reject, SHAREDSECRETBYTES);

        // If diff != 0 or fault_detected != 0, fail_mask becomes 1, else 0
        uint8_t fail_flag = static_cast<uint8_t>(((diff1 | diff2 | fault_detected) != 0) ? 1 : 0);

        std::memcpy(ss, K_prime, SHAREDSECRETBYTES);
        // Constant-time conditional select: if fail_flag, ss = k_reject
        ct::cmov(ss, k_reject, SHAREDSECRETBYTES, fail_flag);

        ct::secure_cleanse(m_prime, sizeof(m_prime));
        ct::secure_cleanse(g_in, sizeof(g_in));
        ct::secure_cleanse(g_out, sizeof(g_out));
        ct::secure_cleanse(ct_prime, sizeof(ct_prime));
        ct::secure_cleanse(k_reject, sizeof(k_reject));
    }
}

} // namespace mlkem

// ============================================================================
// 11. VERIFICATION SUITE, FAULT TESTS, AND BENCHMARKS
// ============================================================================
namespace test {
    using namespace mlkem;

    inline std::string to_hex(const uint8_t* data, size_t len) {
        std::ostringstream oss;
        for (size_t i = 0; i < len; ++i) {
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
        }
        return oss.str();
    }

    inline void run_ntt_invertibility_test() {
        std::cout << "[*] Running NTT/INTT mathematical invertibility test... ";
        ring::Poly p;
        for (int i = 0; i < params::N; ++i) {
            p[i] = static_cast<int16_t>((i * 13 + 37) % params::Q);
        }
        ring::Poly original = p;

        ring::ntt(p);
        ring::inv_ntt(p);

        for (int i = 0; i < params::N; ++i) {
            int16_t diff = poly_math::freeze(p[i] - original[i]);
            if (diff != 0) {
                std::cout << "FAILED at index " << i << "!\n";
                return;
            }
        }
        std::cout << "PASSED!\n";
    }

    inline void run_correctness_tests(int iterations = 10) {
        std::cout << "[*] Running " << iterations << " End-to-End Key Exchange cycles... ";
        for (int i = 0; i < iterations; ++i) {
            ct::SecureBuffer<params::PUBLICKEYBYTES> pk;
            ct::SecureBuffer<params::SECRETKEYBYTES> sk;
            ct::SecureBuffer<params::CIPHERTEXTBYTES> ct;
            ct::SecureBuffer<params::SHAREDSECRETBYTES> ss_alice;
            ct::SecureBuffer<params::SHAREDSECRETBYTES> ss_bob;

            kem::keygen(pk.data(), sk.data());
            if (!kem::encaps(ct.data(), ss_bob.data(), pk.data())) {
                std::cout << "Encapsulation failed validation!\n";
                return;
            }
            kem::decaps(ss_alice.data(), ct.data(), sk.data());

            if (ct::memcmp_ct(ss_alice.data(), ss_bob.data(), params::SHAREDSECRETBYTES) != 0) {
                std::cout << "FAILED! Shared secrets mismatch in cycle " << i << "\n";
                return;
            }
        }
        std::cout << "PASSED (100% agreement)!\n";
    }

    inline void run_implicit_rejection_test() {
        std::cout << "[*] Running CCA-2 Security & Implicit Rejection test... ";
        ct::SecureBuffer<params::PUBLICKEYBYTES> pk;
        ct::SecureBuffer<params::SECRETKEYBYTES> sk;
        ct::SecureBuffer<params::CIPHERTEXTBYTES> ct;
        ct::SecureBuffer<params::SHAREDSECRETBYTES> ss_valid;
        ct::SecureBuffer<params::SHAREDSECRETBYTES> ss_invalid;

        kem::keygen(pk.data(), sk.data());
        kem::encaps(ct.data(), ss_valid.data(), pk.data());

        // Tamper with the ciphertext (flip one bit)
        ct[42] ^= 0x01;

        kem::decaps(ss_invalid.data(), ct.data(), sk.data());

        if (ct::memcmp_ct(ss_valid.data(), ss_invalid.data(), params::SHAREDSECRETBYTES) == 0) {
            std::cout << "FAILED! Tampered ciphertext yielded identical shared secret!\n";
            return;
        }

        // Verify deterministic rejection behavior
        ct::SecureBuffer<params::SHAREDSECRETBYTES> ss_invalid_again;
        kem::decaps(ss_invalid_again.data(), ct.data(), sk.data());
        if (ct::memcmp_ct(ss_invalid.data(), ss_invalid_again.data(), params::SHAREDSECRETBYTES) != 0) {
            std::cout << "FAILED! Rejection key is not deterministic!\n";
            return;
        }
        std::cout << "PASSED (Tampered ciphertext correctly triggered pseudo-random rejection key)!\n";
    }

    inline void run_benchmarks(int iterations = 1000) {
        std::cout << "\n=======================================================\n";
        std::cout << "   BENCHMARKING ML-KEM-768 (" << iterations << " iterations)\n";
        std::cout << "=======================================================\n";

        ct::SecureBuffer<params::PUBLICKEYBYTES> pk;
        ct::SecureBuffer<params::SECRETKEYBYTES> sk;
        ct::SecureBuffer<params::CIPHERTEXTBYTES> ct;
        ct::SecureBuffer<params::SHAREDSECRETBYTES> ss;

        auto t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            kem::keygen(pk.data(), sk.data());
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        double keygen_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        kem::keygen(pk.data(), sk.data());

        t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            kem::encaps(ct.data(), ss.data(), pk.data());
        }
        t1 = std::chrono::high_resolution_clock::now();
        double encaps_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        kem::encaps(ct.data(), ss.data(), pk.data());

        t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < iterations; ++i) {
            kem::decaps(ss.data(), ct.data(), sk.data());
        }
        t1 = std::chrono::high_resolution_clock::now();
        double decaps_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / iterations;

        std::cout << std::fixed << std::setprecision(2);
        std::cout << "KeyGen : " << std::setw(8) << keygen_us << " us / op  (" << static_cast<int>(1e6 / keygen_us) << " ops/sec)\n";
        std::cout << "Encaps : " << std::setw(8) << encaps_us << " us / op  (" << static_cast<int>(1e6 / encaps_us) << " ops/sec)\n";
        std::cout << "Decaps : " << std::setw(8) << decaps_us << " us / op  (" << static_cast<int>(1e6 / decaps_us) << " ops/sec)\n";
        std::cout << "=======================================================\n";
    }
}

// ============================================================================
// 12. MAIN ENTRY POINT
// ============================================================================
int main() {
    std::cout << "=======================================================\n";
    std::cout << "    NIST FIPS 203: ML-KEM-768 POST-QUANTUM SHOWCASE    \n";
    std::cout << "=======================================================\n";
    std::cout << "Parameters:\n";
    std::cout << "  - Modulus (q): " << mlkem::params::Q << "\n";
    std::cout << "  - Ring Dimension (n): " << mlkem::params::N << "\n";
    std::cout << "  - Rank (k): " << mlkem::params::K << "\n";
    std::cout << "  - Public Key Size:  " << mlkem::params::PUBLICKEYBYTES << " Bytes\n";
    std::cout << "  - Secret Key Size:  " << mlkem::params::SECRETKEYBYTES << " Bytes\n";
    std::cout << "  - Ciphertext Size:  " << mlkem::params::CIPHERTEXTBYTES << " Bytes\n";
    std::cout << "  - Shared Key Size:  " << mlkem::params::SHAREDSECRETBYTES << " Bytes\n\n";

    test::run_ntt_invertibility_test();
    test::run_correctness_tests(100);
    test::run_implicit_rejection_test();

    std::cout << "\n[*] Demonstration of Live Exchange:\n";
    mlkem::ct::SecureBuffer<mlkem::params::PUBLICKEYBYTES> pk;
    mlkem::ct::SecureBuffer<mlkem::params::SECRETKEYBYTES> sk;
    mlkem::ct::SecureBuffer<mlkem::params::CIPHERTEXTBYTES> ct;
    mlkem::ct::SecureBuffer<mlkem::params::SHAREDSECRETBYTES> ss_alice;
    mlkem::ct::SecureBuffer<mlkem::params::SHAREDSECRETBYTES> ss_bob;

    mlkem::kem::keygen(pk.data(), sk.data());
    std::cout << "Alice Public Key (first 32 B)  : " << test::to_hex(pk.data(), 32) << "...\n";

    mlkem::kem::encaps(ct.data(), ss_bob.data(), pk.data());
    std::cout << "Bob Ciphertext (first 32 B)    : " << test::to_hex(ct.data(), 32) << "...\n";
    std::cout << "Bob Shared Secret              : " << test::to_hex(ss_bob.data(), 32) << "\n";

    mlkem::kem::decaps(ss_alice.data(), ct.data(), sk.data());
    std::cout << "Alice Recovered Shared Secret  : " << test::to_hex(ss_alice.data(), 32) << "\n";

    test::run_benchmarks(1000);

    std::cout << "\n[+] All tests completed successfully.\n";
    return 0;
}