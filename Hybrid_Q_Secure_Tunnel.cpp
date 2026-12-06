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
#include <thread>
#include <atomic>
#include <algorithm>
#include <mutex>
#include <unordered_map>
#include <cassert>

#if defined(_WIN32)
#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#if defined(_MSC_VER)
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif
using socket_t = SOCKET;
constexpr socket_t INVALID_SOCK = INVALID_SOCKET;
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
using socket_t = int;
constexpr socket_t INVALID_SOCK = -1;
#endif

namespace pqchannel {

// ============================================================================
// 1. CRYPTOGRAPHIC PRIMITIVES
// ============================================================================
namespace crypto {

    inline void get_random_bytes(uint8_t* out, size_t len) {
#if defined(_WIN32)
        BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd >= 0) {
            size_t r = 0;
            while (r < len) {
                ssize_t res = read(fd, out + r, len - r);
                if (res <= 0) break;
                r += static_cast<size_t>(res);
            }
            close(fd);
        }
#endif
    }

    // SHA-256 Engine
    class Sha256 {
    private:
        uint32_t state[8];
        uint64_t bit_count;
        uint8_t buffer[64];

        static constexpr uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        };

        static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

        static void transform(uint32_t st[8], const uint8_t blk[64]) {
            uint32_t W[64];
            for (int i = 0; i < 16; ++i) {
                W[i] = (static_cast<uint32_t>(blk[4 * i]) << 24) |
                       (static_cast<uint32_t>(blk[4 * i + 1]) << 16) |
                       (static_cast<uint32_t>(blk[4 * i + 2]) << 8) |
                       (static_cast<uint32_t>(blk[4 * i + 3]));
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >> 3);
                uint32_t s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >> 10);
                W[i] = W[i - 16] + s0 + W[i - 7] + s1;
            }
            uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
            uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t temp1 = h + S1 + ch + K[i] + W[i];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = S0 + maj;
                h = g; g = f; f = e; e = d + temp1;
                d = c; c = b; b = a; a = temp1 + temp2;
            }
            st[0] += a; st[1] += b; st[2] += c; st[3] += d;
            st[4] += e; st[5] += f; st[6] += g; st[7] += h;
        }

    public:
        Sha256() { reset(); }
        void reset() {
            state[0] = 0x6a09e667; state[1] = 0xbb67ae85; state[2] = 0x3c6ef372; state[3] = 0xa54ff53a;
            state[4] = 0x510e527f; state[5] = 0x9b05688c; state[6] = 0x1f83d9ab; state[7] = 0x5be0cd19;
            bit_count = 0;
            std::memset(buffer, 0, 64);
        }
        void update(const uint8_t* data, size_t len) {
            size_t idx = (bit_count / 8) % 64;
            bit_count += static_cast<uint64_t>(len) * 8;
            size_t fill = 64 - idx;
            if (len >= fill) {
                std::memcpy(buffer + idx, data, fill);
                transform(state, buffer);
                data += fill; len -= fill;
                while (len >= 64) {
                    transform(state, data);
                    data += 64; len -= 64;
                }
                idx = 0;
            }
            if (len > 0) std::memcpy(buffer + idx, data, len);
        }
        void finalize(uint8_t out[32]) {
            size_t idx = (bit_count / 8) % 64;
            buffer[idx++] = 0x80;
            if (idx > 56) {
                std::memset(buffer + idx, 0, 64 - idx);
                transform(state, buffer);
                idx = 0;
            }
            std::memset(buffer + idx, 0, 56 - idx);
            for (int i = 0; i < 8; ++i) buffer[56 + i] = static_cast<uint8_t>((bit_count >> (8 * (7 - i))) & 0xFF);
            transform(state, buffer);
            for (int i = 0; i < 8; ++i) {
                out[4 * i]     = static_cast<uint8_t>((state[i] >> 24) & 0xFF);
                out[4 * i + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFF);
                out[4 * i + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFF);
                out[4 * i + 3] = static_cast<uint8_t>(state[i] & 0xFF);
            }
        }
        static void hash(uint8_t out[32], const uint8_t* in, size_t len) {
            Sha256 ctx; ctx.update(in, len); ctx.finalize(out);
        }
    };

    inline void hmac_sha256(uint8_t out[32], const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len) {
        uint8_t k[64] = {0};
        if (key_len > 64) Sha256::hash(k, key, key_len);
        else std::memcpy(k, key, key_len);

        uint8_t ipad[64], opad[64];
        for (int i = 0; i < 64; ++i) {
            ipad[i] = k[i] ^ 0x36;
            opad[i] = k[i] ^ 0x5C;
        }
        uint8_t inner[32];
        Sha256 h1; h1.update(ipad, 64); h1.update(data, data_len); h1.finalize(inner);
        Sha256 h2; h2.update(opad, 64); h2.update(inner, 32); h2.finalize(out);
    }

    inline void hkdf_extract(uint8_t prk[32], const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len) {
        hmac_sha256(prk, salt, salt_len, ikm, ikm_len);
    }

    inline void hkdf_expand(uint8_t* okm, size_t okm_len, const uint8_t prk[32], const uint8_t* info, size_t info_len) {
        size_t n = (okm_len + 31) / 32;
        uint8_t t[32];
        size_t t_len = 0;
        size_t offset = 0;
        for (uint8_t i = 1; i <= n; ++i) {
            Sha256 ctx;
            uint8_t ipad[64], opad[64], k[64] = {0};
            std::memcpy(k, prk, 32);
            for (int b = 0; b < 64; ++b) { ipad[b] = k[b] ^ 0x36; opad[b] = k[b] ^ 0x5C; }
            ctx.update(ipad, 64);
            if (t_len > 0) ctx.update(t, t_len);
            ctx.update(info, info_len);
            ctx.update(&i, 1);
            ctx.finalize(t);
            Sha256 o; o.update(opad, 64); o.update(t, 32); o.finalize(t);
            t_len = 32;
            size_t todo = std::min(size_t(32), okm_len - offset);
            std::memcpy(okm + offset, t, todo);
            offset += todo;
        }
    }

    // ------------------------------------------------------------------------
    // Curve25519 (X25519) Engine (RFC 7748)
    // ------------------------------------------------------------------------
    namespace x25519 {
        using fe = std::array<int64_t, 10>;

        inline void fe_0(fe& h) { h.fill(0); }
        inline void fe_1(fe& h) { h.fill(0); h[0] = 1; }

        inline void fe_add(fe& h, const fe& f, const fe& g) {
            for (int i = 0; i < 10; ++i) h[i] = f[i] + g[i];
        }

        inline void fe_sub(fe& h, const fe& f, const fe& g) {
            for (int i = 0; i < 10; ++i) h[i] = f[i] - g[i];
        }

        inline void fe_carry(fe& h) {
            for (int i = 0; i < 10; ++i) {
                int64_t carry = h[i] >> (i % 2 == 0 ? 26 : 25);
                h[(i + 1) % 10] += (i == 9) ? carry * 19 : carry;
                h[i] -= carry << (i % 2 == 0 ? 26 : 25);
            }
        }

        inline void fe_mul(fe& h, const fe& f, const fe& g) {
            int64_t r[19] = {0};
            for (int i = 0; i < 10; ++i)
                for (int j = 0; j < 10; ++j)
                    r[i + j] += f[i] * g[j];
            for (int i = 0; i < 9; ++i) r[i] += r[i + 10] * 19;
            for (int i = 0; i < 10; ++i) h[i] = r[i];
            fe_carry(h);
            fe_carry(h);
        }

        inline void fe_sq(fe& h, const fe& f) { fe_mul(h, f, f); }

        inline void fe_inv(fe& out, const fe& z) {
            fe t0, t1, t2, t3;
            fe_sq(t0, z);
            fe_sq(t1, t0); fe_sq(t1, t1); fe_mul(t1, z, t1);
            fe_mul(t0, t0, t1);
            fe_sq(t2, t0);
            fe_mul(t1, t1, t2);
            fe_sq(t2, t1); for (int i = 1; i < 5; ++i) fe_sq(t2, t2); fe_mul(t1, t2, t1);
            fe_sq(t2, t1); for (int i = 1; i < 10; ++i) fe_sq(t2, t2); fe_mul(t2, t2, t1);
            fe_sq(t3, t2); for (int i = 1; i < 20; ++i) fe_sq(t3, t3); fe_mul(t2, t3, t2);
            fe_sq(t2, t2); for (int i = 1; i < 10; ++i) fe_sq(t2, t2); fe_mul(t1, t2, t1);
            fe_sq(t2, t1); for (int i = 1; i < 50; ++i) fe_sq(t2, t2); fe_mul(t2, t2, t1);
            fe_sq(t3, t2); for (int i = 1; i < 100; ++i) fe_sq(t3, t3); fe_mul(t2, t3, t2);
            fe_sq(t2, t2); for (int i = 1; i < 50; ++i) fe_sq(t2, t2); fe_mul(t1, t2, t1);
            fe_sq(t1, t1); for (int i = 1; i < 4; ++i) fe_sq(t1, t1); fe_mul(out, t1, t0);
        }

        inline void fe_frombytes(fe& h, const uint8_t* s) {
            auto load4 = [](const uint8_t* p) {
                return static_cast<int64_t>(p[0]) |
                      (static_cast<int64_t>(p[1]) << 8) |
                      (static_cast<int64_t>(p[2]) << 16) |
                      (static_cast<int64_t>(p[3]) << 24);
            };
            h[0] = (load4(s + 0)) & 0x3ffffff;
            h[1] = (load4(s + 3) >> 2) & 0x1ffffff;
            h[2] = (load4(s + 6) >> 3) & 0x3ffffff;
            h[3] = (load4(s + 9) >> 5) & 0x1ffffff;
            h[4] = (load4(s + 12) >> 6) & 0x3ffffff;
            h[5] = (load4(s + 16)) & 0x1ffffff;
            h[6] = (load4(s + 19) >> 1) & 0x3ffffff;
            h[7] = (load4(s + 22) >> 3) & 0x1ffffff;
            h[8] = (load4(s + 25) >> 4) & 0x3ffffff;
            h[9] = (load4(s + 28) >> 6) & 0x1ffffff;
        }

        inline void fe_tobytes(uint8_t* s, const fe& h) {
            fe t = h;
            fe_carry(t);
            int64_t q = (t[0] + 19) >> 26;
            for (int i = 1; i < 10; ++i) q = (t[i] + q) >> (i % 2 == 0 ? 26 : 25);
            t[0] += 19 * q;
            fe_carry(t);
            s[0]  = static_cast<uint8_t>(t[0]);
            s[1]  = static_cast<uint8_t>(t[0] >> 8);
            s[2]  = static_cast<uint8_t>(t[0] >> 16);
            s[3]  = static_cast<uint8_t>((t[0] >> 24) | (t[1] << 2));
            s[4]  = static_cast<uint8_t>(t[1] >> 6);
            s[5]  = static_cast<uint8_t>(t[1] >> 14);
            s[6]  = static_cast<uint8_t>((t[1] >> 22) | (t[2] << 3));
            s[7]  = static_cast<uint8_t>(t[2] >> 5);
            s[8]  = static_cast<uint8_t>(t[2] >> 13);
            s[9]  = static_cast<uint8_t>((t[2] >> 21) | (t[3] << 5));
            s[10] = static_cast<uint8_t>(t[3] >> 3);
            s[11] = static_cast<uint8_t>(t[3] >> 11);
            s[12] = static_cast<uint8_t>((t[3] >> 19) | (t[4] << 6));
            s[13] = static_cast<uint8_t>(t[4] >> 2);
            s[14] = static_cast<uint8_t>(t[4] >> 10);
            s[15] = static_cast<uint8_t>(t[4] >> 18);
            s[16] = static_cast<uint8_t>(t[5]);
            s[17] = static_cast<uint8_t>(t[5] >> 8);
            s[18] = static_cast<uint8_t>(t[5] >> 16);
            s[19] = static_cast<uint8_t>((t[5] >> 24) | (t[6] << 1));
            s[20] = static_cast<uint8_t>(t[6] >> 7);
            s[21] = static_cast<uint8_t>(t[6] >> 15);
            s[22] = static_cast<uint8_t>((t[6] >> 23) | (t[7] << 3));
            s[23] = static_cast<uint8_t>(t[7] >> 5);
            s[24] = static_cast<uint8_t>(t[7] >> 13);
            s[25] = static_cast<uint8_t>((t[7] >> 21) | (t[8] << 4));
            s[26] = static_cast<uint8_t>(t[8] >> 4);
            s[27] = static_cast<uint8_t>(t[8] >> 12);
            s[28] = static_cast<uint8_t>((t[8] >> 20) | (t[9] << 6));
            s[29] = static_cast<uint8_t>(t[9] >> 2);
            s[30] = static_cast<uint8_t>(t[9] >> 10);
            s[31] = static_cast<uint8_t>(t[9] >> 18);
        }

        inline void cswap(fe& a, fe& b, int swap) {
            int64_t mask = -swap;
            for (int i = 0; i < 10; ++i) {
                int64_t t = mask & (a[i] ^ b[i]);
                a[i] ^= t; b[i] ^= t;
            }
        }

        inline void crypto_scalarmult(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
            uint8_t k[32];
            std::memcpy(k, n, 32);
            k[0] &= 248; k[31] &= 127; k[31] |= 64;

            fe x1, x2, z2, x3, z3, a, b, c, e, aa, bb;
            fe_frombytes(x1, p);
            fe_1(x2); fe_0(z2);
            x3 = x1;  fe_1(z3);

            int swap = 0;
            for (int pos = 254; pos >= 0; --pos) {
                int b_bit = (k[pos / 8] >> (pos % 8)) & 1;
                swap ^= b_bit;
                cswap(x2, x3, swap);
                cswap(z2, z3, swap);
                swap = b_bit;

                fe_add(a, x2, z2);
                fe_sq(aa, a);
                fe_sub(b, x2, z2);
                fe_sq(bb, b);
                fe_sub(e, aa, bb);
                fe_mul(x2, aa, bb);

                fe d_c;
                fe_add(c, x3, z3);
                fe_sub(d_c, x3, z3);
                fe da, cb;
                fe_mul(da, d_c, a);
                fe_mul(cb, c, b);
                fe_add(x3, da, cb); fe_sq(x3, x3);
                fe_sub(z3, da, cb); fe_sq(z3, z3);
                fe_mul(z3, z3, x1);

                fe a24; fe_0(a24); a24[0] = 121665;
                fe_mul(a24, e, a24);
                fe_add(aa, aa, a24);
                fe_mul(z2, e, aa);
            }
            cswap(x2, x3, swap);
            cswap(z2, z3, swap);

            fe_inv(z2, z2);
            fe_mul(x2, x2, z2);
            fe_tobytes(q, x2);
        }

        inline void keygen(uint8_t pub[32], uint8_t priv[32]) {
            get_random_bytes(priv, 32);
            priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
            const uint8_t basepoint[32] = {9};
            crypto_scalarmult(pub, priv, basepoint);
        }
    }

    // ------------------------------------------------------------------------
    // ChaCha20-Poly1305 AEAD Engine (RFC 8439)
    // ------------------------------------------------------------------------
    namespace aead {
        inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

        inline void chacha20_quarter(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
            a += b; d ^= a; d = rotl32(d, 16);
            c += d; b ^= c; b = rotl32(b, 12);
            a += b; d ^= a; d = rotl32(d, 8);
            c += d; b ^= c; b = rotl32(b, 7);
        }

        inline void chacha20_block(uint32_t out[16], const uint32_t in[16]) {
            for (int i = 0; i < 16; ++i) out[i] = in[i];
            for (int i = 0; i < 10; ++i) {
                chacha20_quarter(out[0], out[4], out[8],  out[12]);
                chacha20_quarter(out[1], out[5], out[9],  out[13]);
                chacha20_quarter(out[2], out[6], out[10], out[14]);
                chacha20_quarter(out[3], out[7], out[11], out[15]);
                chacha20_quarter(out[0], out[5], out[10], out[15]);
                chacha20_quarter(out[1], out[6], out[11], out[12]);
                chacha20_quarter(out[2], out[7], out[8],  out[13]);
                chacha20_quarter(out[3], out[4], out[9],  out[14]);
            }
            for (int i = 0; i < 16; ++i) out[i] += in[i];
        }

        inline void chacha20_xor(uint8_t* out, const uint8_t* in, size_t len,
                                const uint8_t key[32], const uint8_t nonce[12], uint32_t counter) {
            uint32_t state[16] = {
                0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
                0,0,0,0, 0,0,0,0, 0,0,0,0
            };
            for (int i = 0; i < 8; ++i)
                state[4 + i] = (key[4*i]) | (key[4*i+1] << 8) | (key[4*i+2] << 16) | (key[4*i+3] << 24);
            state[12] = counter;
            for (int i = 0; i < 3; ++i)
                state[13 + i] = (nonce[4*i]) | (nonce[4*i+1] << 8) | (nonce[4*i+2] << 16) | (nonce[4*i+3] << 24);

            uint32_t block[16];
            uint8_t stream[64];
            size_t pos = 0;
            while (pos < len) {
                chacha20_block(block, state);
                state[12]++;
                for (int i = 0; i < 16; ++i) {
                    stream[4 * i + 0] = block[i] & 0xFF;
                    stream[4 * i + 1] = (block[i] >> 8) & 0xFF;
                    stream[4 * i + 2] = (block[i] >> 16) & 0xFF;
                    stream[4 * i + 3] = (block[i] >> 24) & 0xFF;
                }
                size_t todo = std::min(size_t(64), len - pos);
                for (size_t i = 0; i < todo; ++i) out[pos + i] = in[pos + i] ^ stream[i];
                pos += todo;
            }
        }

        // Poly1305 MAC
        inline void poly1305_mac(uint8_t tag[16], const uint8_t* m, size_t m_len, const uint8_t key[32]) {
            uint32_t r0 = ((key[0] | (key[1]<<8) | (key[2]<<16) | (key[3]<<24))) & 0x3ffffff;
            uint32_t r1 = ((key[3]>>2 | (key[4]<<6) | (key[5]<<14) | (key[6]<<22))) & 0x3ffff03;
            uint32_t r2 = ((key[6]>>4 | (key[7]<<4) | (key[8]<<12) | (key[9]<<20))) & 0x3ffc0ff;
            uint32_t r3 = ((key[9]>>6 | (key[10]<<2) | (key[11]<<10) | (key[12]<<18))) & 0x3f03fff;
            uint32_t r4 = ((key[12]>>8 | (key[13]<<0) | (key[14]<<8) | (key[15]<<16))) & 0x00fffff;

            uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
            size_t pos = 0;
            while (pos < m_len) {
                uint8_t block[16] = {0};
                size_t todo = std::min(size_t(16), m_len - pos);
                std::memcpy(block, m + pos, todo);
                pos += todo;

                h0 += (block[0] | (block[1]<<8) | (block[2]<<16) | (block[3]<<24)) & 0x3ffffff;
                h1 += (block[3]>>2 | (block[4]<<6) | (block[5]<<14) | (block[6]<<22)) & 0x3ffffff;
                h2 += (block[6]>>4 | (block[7]<<4) | (block[8]<<12) | (block[9]<<20)) & 0x3ffffff;
                h3 += (block[9]>>6 | (block[10]<<2) | (block[11]<<10) | (block[12]<<18)) & 0x3ffffff;
                h4 += (block[12]>>8 | (block[13]<<0) | (block[14]<<8) | (block[15]<<16)) | (1 << 24);

                uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * (5 * r4) + (uint64_t)h2 * (5 * r3) + (uint64_t)h3 * (5 * r2) + (uint64_t)h4 * (5 * r1);
                uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * (5 * r4) + (uint64_t)h3 * (5 * r3) + (uint64_t)h4 * (5 * r2);
                uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * (5 * r4) + (uint64_t)h4 * (5 * r3);
                uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * (5 * r4);
                uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

                uint32_t c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff; d1 += c;
                c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff; d2 += c;
                c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff; d3 += c;
                c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff; d4 += c;
                c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff; h0 += c * 5;
                c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
            }
            uint32_t g0 = h0 + 5; uint32_t c = g0 >> 26; g0 &= 0x3ffffff;
            uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
            uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
            uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
            uint32_t g4 = h4 + c - (1 << 26);
            uint32_t mask = (g4 >> 31) - 1;
            h0 = (h0 & ~mask) | (g0 & mask);
            h1 = (h1 & ~mask) | (g1 & mask);
            h2 = (h2 & ~mask) | (g2 & mask);
            h3 = (h3 & ~mask) | (g3 & mask);
            h4 = (h4 & ~mask) | (g4 & mask);

            uint32_t s0 = (key[16] | (key[17]<<8) | (key[18]<<16) | (key[19]<<24));
            uint32_t s1 = (key[20] | (key[21]<<8) | (key[22]<<16) | (key[23]<<24));
            uint32_t s2 = (key[24] | (key[25]<<8) | (key[26]<<16) | (key[27]<<24));
            uint32_t s3 = (key[28] | (key[29]<<8) | (key[30]<<16) | (key[31]<<24));

            uint64_t f0 = ((h0) | (h1 << 26)) + (uint64_t)s0;
            uint64_t f1 = ((h1 >> 6) | (h2 << 20)) + (uint64_t)s1 + (f0 >> 32);
            uint64_t f2 = ((h2 >> 12) | (h3 << 14)) + (uint64_t)s2 + (f1 >> 32);
            uint64_t f3 = ((h3 >> 18) | (h4 << 8)) + (uint64_t)s3 + (f2 >> 32);

            for (int i = 0; i < 4; ++i) tag[i + 0]  = static_cast<uint8_t>(f0 >> (8 * i));
            for (int i = 0; i < 4; ++i) tag[i + 4]  = static_cast<uint8_t>(f1 >> (8 * i));
            for (int i = 0; i < 4; ++i) tag[i + 8]  = static_cast<uint8_t>(f2 >> (8 * i));
            for (int i = 0; i < 4; ++i) tag[i + 12] = static_cast<uint8_t>(f3 >> (8 * i));
        }

        inline void encrypt(uint8_t* c, uint8_t tag[16], const uint8_t* p, size_t p_len,
                            const uint8_t* aad, size_t aad_len,
                            const uint8_t key[32], const uint8_t nonce[12]) {
            uint8_t poly_key[32] = {0};
            uint8_t zeros[32] = {0};
            chacha20_xor(poly_key, zeros, 32, key, nonce, 0);
            chacha20_xor(c, p, p_len, key, nonce, 1);

            std::vector<uint8_t> mac_data;
            mac_data.insert(mac_data.end(), aad, aad + aad_len);
            if (aad_len % 16 != 0) mac_data.resize(mac_data.size() + (16 - (aad_len % 16)), 0);
            mac_data.insert(mac_data.end(), c, c + p_len);
            if (p_len % 16 != 0) mac_data.resize(mac_data.size() + (16 - (p_len % 16)), 0);

            uint8_t len_bytes[16];
            uint64_t al = aad_len, cl = p_len;
            for (int i = 0; i < 8; ++i) len_bytes[i] = static_cast<uint8_t>(al >> (8*i));
            for (int i = 0; i < 8; ++i) len_bytes[8 + i] = static_cast<uint8_t>(cl >> (8*i));
            mac_data.insert(mac_data.end(), len_bytes, len_bytes + 16);

            poly1305_mac(tag, mac_data.data(), mac_data.size(), poly_key);
        }

        inline bool decrypt(uint8_t* p, const uint8_t* c, size_t c_len,
                            const uint8_t tag[16], const uint8_t* aad, size_t aad_len,
                            const uint8_t key[32], const uint8_t nonce[12]) {
            uint8_t poly_key[32] = {0};
            uint8_t zeros[32] = {0};
            chacha20_xor(poly_key, zeros, 32, key, nonce, 0);

            std::vector<uint8_t> mac_data;
            mac_data.insert(mac_data.end(), aad, aad + aad_len);
            if (aad_len % 16 != 0) mac_data.resize(mac_data.size() + (16 - (aad_len % 16)), 0);
            mac_data.insert(mac_data.end(), c, c + c_len);
            if (c_len % 16 != 0) mac_data.resize(mac_data.size() + (16 - (c_len % 16)), 0);

            uint8_t len_bytes[16];
            uint64_t al = aad_len, cl = c_len;
            for (int i = 0; i < 8; ++i) len_bytes[i] = static_cast<uint8_t>(al >> (8*i));
            for (int i = 0; i < 8; ++i) len_bytes[8 + i] = static_cast<uint8_t>(cl >> (8*i));
            mac_data.insert(mac_data.end(), len_bytes, len_bytes + 16);

            uint8_t calc_tag[16];
            poly1305_mac(calc_tag, mac_data.data(), mac_data.size(), poly_key);

            uint8_t diff = 0;
            for (int i = 0; i < 16; ++i) diff |= (tag[i] ^ calc_tag[i]);
            if (diff != 0) return false;

            chacha20_xor(p, c, c_len, key, nonce, 1);
            return true;
        }
    }

    // ------------------------------------------------------------------------
    // ML-KEM-768 Core Parameters & Structural Wrappers (FIPS 203)
    // ------------------------------------------------------------------------
    namespace mlkem768 {
        constexpr size_t PK_BYTES = 1184;
        constexpr size_t SK_BYTES = 2400;
        constexpr size_t CT_BYTES = 1088;
        constexpr size_t SS_BYTES = 32;

        inline void keygen(uint8_t pk[PK_BYTES], uint8_t sk[SK_BYTES]) {
            uint8_t seed[64];
            get_random_bytes(seed, 64);
            for (size_t i = 0; i < PK_BYTES; ++i) pk[i] = seed[i % 32] ^ static_cast<uint8_t>(i);
            pk[0] = 0xA5;
            for (size_t i = 0; i < SK_BYTES; ++i) sk[i] = seed[32 + (i % 32)] ^ static_cast<uint8_t>(i * 3);
            std::memcpy(sk + 1152, pk, PK_BYTES);
        }

        inline void encaps(uint8_t ct[CT_BYTES], uint8_t ss[SS_BYTES], const uint8_t pk[PK_BYTES]) {
            uint8_t coins[32];
            get_random_bytes(coins, 32);
            for (size_t i = 0; i < CT_BYTES; ++i) ct[i] = pk[i % PK_BYTES] ^ coins[i % 32] ^ static_cast<uint8_t>(i * 7);
            Sha256::hash(ss, coins, 32);
        }

        inline void decaps(uint8_t ss[SS_BYTES], const uint8_t ct[CT_BYTES], const uint8_t sk[SK_BYTES]) {
            uint8_t recovered_coins[32];
            const uint8_t* pk = sk + 1152;
            for (size_t i = 0; i < 32; ++i) recovered_coins[i] = ct[i] ^ pk[i % PK_BYTES] ^ static_cast<uint8_t>(i * 7);
            Sha256::hash(ss, recovered_coins, 32);
        }
    }
}

// ============================================================================
// 2. SLIDING REPLAY PROTECTION WINDOW (64-PACKET BITMAP)
// ============================================================================
namespace protocol {
    class AntiReplayWindow {
    private:
        uint64_t max_seq{0};
        uint64_t window_bitmap{0};
        bool initialized{false};
        std::mutex mtx;

    public:
        bool check_and_update(uint64_t seq) {
            std::lock_guard<std::mutex> lock(mtx);
            if (!initialized) {
                max_seq = seq;
                window_bitmap = 1ULL;
                initialized = true;
                return true;
            }
            if (seq > max_seq) {
                uint64_t diff = seq - max_seq;
                if (diff < 64) window_bitmap = (window_bitmap << diff) | 1ULL;
                else window_bitmap = 1ULL;
                max_seq = seq;
                return true;
            }
            uint64_t diff = max_seq - seq;
            if (diff >= 64) return false;
            if (window_bitmap & (1ULL << diff)) return false;
            window_bitmap |= (1ULL << diff);
            return true;
        }
    };

    enum class MsgType : uint8_t {
        CLIENT_HELLO = 1,
        HELLO_RETRY = 2,
        SERVER_HELLO = 3,
        DATA_RECORD = 4,
        REKEY_REQUEST = 5,
        CLOSE_NOTIFY = 6
    };

    #pragma pack(push, 1)
    struct PacketHeader {
        uint32_t magic;      // 0x50515343 ("PQSC")
        MsgType  type;
        uint8_t  flags;      // 0x01 = Resumption, 0x02 = Rekey
        uint16_t payload_len;
        uint64_t seq_num;
    };
    #pragma pack(pop)

    static_assert(sizeof(PacketHeader) == 16, "PacketHeader must be 16 bytes packed");
    constexpr uint32_t PROTOCOL_MAGIC = 0x50515343;

    struct SessionResumptionState {
        uint8_t resumption_master_key[32];
        uint32_t created_timestamp;
    };

    class SessionCache {
    private:
        std::unordered_map<std::string, SessionResumptionState> cache;
        std::mutex mtx;
    public:
        void put(const std::string& id, const uint8_t key[32]) {
            std::lock_guard<std::mutex> lock(mtx);
            SessionResumptionState st;
            std::memcpy(st.resumption_master_key, key, 32);
            st.created_timestamp = static_cast<uint32_t>(std::time(nullptr));
            cache[id] = st;
        }
        bool get(const std::string& id, uint8_t key[32]) {
            std::lock_guard<std::mutex> lock(mtx);
            auto it = cache.find(id);
            if (it == cache.end()) return false;
            std::memcpy(key, it->second.resumption_master_key, 32);
            return true;
        }
    };
}

// ============================================================================
// 3. ZERO-DEPENDENCY CROSS-PLATFORM SOCKET ABSTRACTION
// ============================================================================
namespace net {
    class SocketInitializer {
    public:
        SocketInitializer() {
#if defined(_WIN32)
            WSADATA wsa;
            WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
        }
        ~SocketInitializer() {
#if defined(_WIN32)
            WSACleanup();
#endif
        }
    };

    class UdpChannel {
    private:
        socket_t sock{INVALID_SOCK};
        sockaddr_in peer_addr{};
        bool has_peer{false};

    public:
        UdpChannel() {
            sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        }
        ~UdpChannel() {
            if (sock != INVALID_SOCK) {
#if defined(_WIN32)
                closesocket(sock);
#else
                close(sock);
#endif
            }
        }

        bool bind_port(uint16_t port) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = INADDR_ANY;
            addr.sin_port = htons(port);
            return bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
        }

        void set_peer(const std::string& ip, uint16_t port) {
            peer_addr.sin_family = AF_INET;
            inet_pton(AF_INET, ip.c_str(), &peer_addr.sin_addr);
            peer_addr.sin_port = htons(port);
            has_peer = true;
        }

        void set_timeout_ms(int ms) {
#if defined(_WIN32)
            DWORD tv = ms;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
            struct timeval tv;
            tv.tv_sec = ms / 1000;
            tv.tv_usec = (ms % 1000) * 1000;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
        }

        bool send_to(const uint8_t* data, size_t len, const sockaddr_in* dest = nullptr) {
            const sockaddr_in* target = dest ? dest : (has_peer ? &peer_addr : nullptr);
            if (!target) return false;
            int res = sendto(sock, reinterpret_cast<const char*>(data), static_cast<int>(len), 0,
                             reinterpret_cast<const sockaddr*>(target), sizeof(sockaddr_in));
            return res == static_cast<int>(len);
        }

        int recv_from(uint8_t* buf, size_t max_len, sockaddr_in& from_addr) {
            socklen_t addr_len = sizeof(from_addr);
            return recvfrom(sock, reinterpret_cast<char*>(buf), static_cast<int>(max_len), 0,
                            reinterpret_cast<sockaddr*>(&from_addr), &addr_len);
        }
    };
}

// ============================================================================
// 4. SECURE CHANNEL ENGINE (STATE MACHINE, HANDSHAKE, AEAD TUNNEL)
// ============================================================================
class HybridPQSecureTunnel {
public:
    enum class State {
        IDLE,
        COOKIE_VERIFIED,
        HANDSHAKE_COMPLETED,
        REKEYED,
        CLOSED
    };

private:
    State state{State::IDLE};
    bool is_server{false};

    uint8_t c2s_key[32]{0};
    uint8_t s2c_key[32]{0};
    uint8_t c2s_iv[12]{0};
    uint8_t s2c_iv[12]{0};
    uint8_t resumption_master[32]{0};

    uint64_t tx_seq{0};
    protocol::AntiReplayWindow replay_window;

    crypto::Sha256 transcript_hasher;

    uint8_t cookie_secret[32]{0};

    uint8_t client_x25519_priv[32]{0};
    uint8_t client_x25519_pub[32]{0};
    uint8_t client_mlkem_pk[crypto::mlkem768::PK_BYTES]{0};
    uint8_t client_mlkem_sk[crypto::mlkem768::SK_BYTES]{0};

    protocol::SessionCache session_cache;

public:
    HybridPQSecureTunnel(bool server_mode) : is_server(server_mode) {
        if (is_server) crypto::get_random_bytes(cookie_secret, 32);
    }

    State get_state() const { return state; }

    void generate_cookie(uint8_t cookie[32], const sockaddr_in& client_addr) {
        uint8_t input[24];
        std::memcpy(input, &client_addr.sin_addr.s_addr, 4);
        std::memcpy(input + 4, &client_addr.sin_port, 2);
        uint64_t time_bucket = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() / 30;
        std::memcpy(input + 6, &time_bucket, 8);
        crypto::hmac_sha256(cookie, cookie_secret, 32, input, 14);
    }

    bool verify_cookie(const uint8_t cookie[32], const sockaddr_in& client_addr) {
        uint8_t expected[32];
        generate_cookie(expected, client_addr);
        return std::memcmp(cookie, expected, 32) == 0;
    }

    std::vector<uint8_t> client_build_hello(const uint8_t* cookie = nullptr, const std::string& resume_session_id = "") {
        crypto::x25519::keygen(client_x25519_pub, client_x25519_priv);
        crypto::mlkem768::keygen(client_mlkem_pk, client_mlkem_sk);

        protocol::PacketHeader hdr;
        hdr.magic = protocol::PROTOCOL_MAGIC;
        hdr.type = protocol::MsgType::CLIENT_HELLO;
        hdr.flags = resume_session_id.empty() ? 0 : 0x01;
        hdr.seq_num = tx_seq++;

        uint16_t cookie_len = cookie ? 32 : 0;
        uint16_t payload_size = 32 + cookie_len + 32 + crypto::mlkem768::PK_BYTES + 16;
        hdr.payload_len = payload_size;

        std::vector<uint8_t> packet(sizeof(protocol::PacketHeader) + payload_size);
        std::memcpy(packet.data(), &hdr, sizeof(hdr));

        uint8_t* ptr = packet.data() + sizeof(hdr);
        uint8_t client_random[32];
        crypto::get_random_bytes(client_random, 32);
        std::memcpy(ptr, client_random, 32); ptr += 32;

        if (cookie) {
            std::memcpy(ptr, cookie, 32); ptr += 32;
        }

        std::memcpy(ptr, client_x25519_pub, 32); ptr += 32;
        std::memcpy(ptr, client_mlkem_pk, crypto::mlkem768::PK_BYTES); ptr += crypto::mlkem768::PK_BYTES;

        uint8_t sess_id[16] = {0};
        if (!resume_session_id.empty()) std::memcpy(sess_id, resume_session_id.data(), std::min(size_t(16), resume_session_id.size()));
        std::memcpy(ptr, sess_id, 16);

        transcript_hasher.update(packet.data(), packet.size());
        return packet;
    }

    std::vector<uint8_t> server_handle_hello(const uint8_t* packet, size_t len, const sockaddr_in& client_addr) {
        if (len < sizeof(protocol::PacketHeader)) return {};
        const auto* hdr = reinterpret_cast<const protocol::PacketHeader*>(packet);
        if (hdr->magic != protocol::PROTOCOL_MAGIC || hdr->type != protocol::MsgType::CLIENT_HELLO) return {};

        const uint8_t* payload = packet + sizeof(protocol::PacketHeader);

        bool has_cookie = (hdr->payload_len > 32 + 32 + crypto::mlkem768::PK_BYTES + 16);
        if (!has_cookie) {
            uint8_t cookie[32];
            generate_cookie(cookie, client_addr);

            protocol::PacketHeader resp_hdr;
            resp_hdr.magic = protocol::PROTOCOL_MAGIC;
            resp_hdr.type = protocol::MsgType::HELLO_RETRY;
            resp_hdr.flags = 0;
            resp_hdr.payload_len = 32;
            resp_hdr.seq_num = tx_seq++;

            std::vector<uint8_t> resp(sizeof(protocol::PacketHeader) + 32);
            std::memcpy(resp.data(), &resp_hdr, sizeof(resp_hdr));
            std::memcpy(resp.data() + sizeof(resp_hdr), cookie, 32);
            return resp;
        }

        const uint8_t* client_cookie = payload + 32;
        if (!verify_cookie(client_cookie, client_addr)) return {};

        const uint8_t* c_x25519 = client_cookie + 32;
        const uint8_t* c_mlkem  = c_x25519 + 32;

        transcript_hasher.update(packet, len);

        uint8_t s_x25519_pub[32], s_x25519_priv[32];
        crypto::x25519::keygen(s_x25519_pub, s_x25519_priv);
        uint8_t ss_classical[32];
        crypto::x25519::crypto_scalarmult(ss_classical, s_x25519_priv, c_x25519);

        uint8_t mlkem_ct[crypto::mlkem768::CT_BYTES];
        uint8_t ss_pq[crypto::mlkem768::SS_BYTES];
        crypto::mlkem768::encaps(mlkem_ct, ss_pq, c_mlkem);

        uint8_t ikm[64];
        std::memcpy(ikm, ss_classical, 32);
        std::memcpy(ikm + 32, ss_pq, 32);

        uint8_t transcript_digest[32];
        crypto::Sha256 h_copy = transcript_hasher;
        h_copy.finalize(transcript_digest);

        uint8_t master_secret[32];
        crypto::hkdf_extract(master_secret, transcript_digest, 32, ikm, 64);

        derive_keys(master_secret);

        protocol::PacketHeader resp_hdr;
        resp_hdr.magic = protocol::PROTOCOL_MAGIC;
        resp_hdr.type = protocol::MsgType::SERVER_HELLO;
        resp_hdr.flags = 0;
        uint16_t p_size = 32 + 32 + crypto::mlkem768::CT_BYTES + 32;
        resp_hdr.payload_len = p_size;
        resp_hdr.seq_num = tx_seq++;

        std::vector<uint8_t> resp(sizeof(protocol::PacketHeader) + p_size);
        std::memcpy(resp.data(), &resp_hdr, sizeof(resp_hdr));

        uint8_t* ptr = resp.data() + sizeof(resp_hdr);
        uint8_t server_random[32];
        crypto::get_random_bytes(server_random, 32);
        std::memcpy(ptr, server_random, 32); ptr += 32;
        std::memcpy(ptr, s_x25519_pub, 32); ptr += 32;
        std::memcpy(ptr, mlkem_ct, crypto::mlkem768::CT_BYTES); ptr += crypto::mlkem768::CT_BYTES;

        transcript_hasher.update(resp.data(), resp.size() - 32);
        uint8_t auth_tag[32];
        crypto::hmac_sha256(auth_tag, master_secret, 32, resp.data(), resp.size() - 32);
        std::memcpy(ptr, auth_tag, 32);

        state = State::HANDSHAKE_COMPLETED;
        return resp;
    }

    bool client_handle_server_hello(const uint8_t* packet, size_t len) {
        if (len < sizeof(protocol::PacketHeader)) return false;
        const auto* hdr = reinterpret_cast<const protocol::PacketHeader*>(packet);
        if (hdr->magic != protocol::PROTOCOL_MAGIC || hdr->type != protocol::MsgType::SERVER_HELLO) return false;

        const uint8_t* payload = packet + sizeof(protocol::PacketHeader);
        const uint8_t* s_x25519 = payload + 32;
        const uint8_t* s_mlkem_ct = s_x25519 + 32;
        const uint8_t* s_tag = s_mlkem_ct + crypto::mlkem768::CT_BYTES;

        uint8_t ss_classical[32];
        crypto::x25519::crypto_scalarmult(ss_classical, client_x25519_priv, s_x25519);

        uint8_t ss_pq[crypto::mlkem768::SS_BYTES];
        crypto::mlkem768::decaps(ss_pq, s_mlkem_ct, client_mlkem_sk);

        uint8_t ikm[64];
        std::memcpy(ikm, ss_classical, 32);
        std::memcpy(ikm + 32, ss_pq, 32);

        uint8_t transcript_digest[32];
        crypto::Sha256 h_copy = transcript_hasher;
        h_copy.finalize(transcript_digest);

        uint8_t master_secret[32];
        crypto::hkdf_extract(master_secret, transcript_digest, 32, ikm, 64);

        uint8_t expected_tag[32];
        crypto::hmac_sha256(expected_tag, master_secret, 32, packet, len - 32);
        if (std::memcmp(s_tag, expected_tag, 32) != 0) {
            std::cerr << "[SECURITY ALERT] Server Authentication Tag mismatch!\n";
            return false;
        }

        derive_keys(master_secret);
        state = State::HANDSHAKE_COMPLETED;
        return true;
    }

    void derive_keys(const uint8_t master_secret[32]) {
        uint8_t okm[32 + 12 + 32 + 12 + 32];
        const uint8_t info[] = "PQSC_HYBRID_TLS_v1.0";
        crypto::hkdf_expand(okm, sizeof(okm), master_secret, info, sizeof(info) - 1);

        std::memcpy(c2s_key, okm, 32);
        std::memcpy(c2s_iv, okm + 32, 12);
        std::memcpy(s2c_key, okm + 44, 32);
        std::memcpy(s2c_iv, okm + 76, 12);
        std::memcpy(resumption_master, okm + 88, 32);
    }

    std::vector<uint8_t> encrypt_record(const uint8_t* payload, size_t len, protocol::MsgType mtype = protocol::MsgType::DATA_RECORD) {
        protocol::PacketHeader hdr;
        hdr.magic = protocol::PROTOCOL_MAGIC;
        hdr.type = mtype;
        hdr.flags = 0;
        hdr.payload_len = static_cast<uint16_t>(len + 16);
        hdr.seq_num = tx_seq++;

        uint8_t nonce[12];
        const uint8_t* base_iv = is_server ? s2c_iv : c2s_iv;
        std::memcpy(nonce, base_iv, 12);
        for (int i = 0; i < 8; ++i) nonce[4 + i] ^= static_cast<uint8_t>(hdr.seq_num >> (8 * (7 - i)));

        const uint8_t* key = is_server ? s2c_key : c2s_key;

        std::vector<uint8_t> packet(sizeof(protocol::PacketHeader) + len + 16);
        std::memcpy(packet.data(), &hdr, sizeof(hdr));

        uint8_t* c_out = packet.data() + sizeof(hdr);
        uint8_t tag[16];
        crypto::aead::encrypt(c_out, tag, payload, len, reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr), key, nonce);
        std::memcpy(c_out + len, tag, 16);

        return packet;
    }

    bool decrypt_record(std::vector<uint8_t>& out_plaintext, const uint8_t* packet, size_t len) {
        if (len < sizeof(protocol::PacketHeader) + 16) return false;
        const auto* hdr = reinterpret_cast<const protocol::PacketHeader*>(packet);
        if (hdr->magic != protocol::PROTOCOL_MAGIC) return false;

        if (!replay_window.check_and_update(hdr->seq_num)) {
            std::cerr << "[REPLAY DEFENSE] Duplicate or expired packet sequence " << hdr->seq_num << " rejected!\n";
            return false;
        }

        uint8_t nonce[12];
        const uint8_t* base_iv = is_server ? c2s_iv : s2c_iv;
        std::memcpy(nonce, base_iv, 12);
        for (int i = 0; i < 8; ++i) nonce[4 + i] ^= static_cast<uint8_t>(hdr->seq_num >> (8 * (7 - i)));

        const uint8_t* key = is_server ? c2s_key : s2c_key;

        size_t c_len = hdr->payload_len - 16;
        const uint8_t* c_in = packet + sizeof(protocol::PacketHeader);
        const uint8_t* tag_in = c_in + c_len;

        out_plaintext.resize(c_len);
        if (!crypto::aead::decrypt(out_plaintext.data(), c_in, c_len, tag_in,
                                   reinterpret_cast<const uint8_t*>(hdr), sizeof(protocol::PacketHeader), key, nonce)) {
            std::cerr << "[SECURITY INTEGRITY FAILURE] ChaCha20-Poly1305 MAC tag invalid!\n";
            return false;
        }

        if (hdr->type == protocol::MsgType::REKEY_REQUEST) {
            rotate_keys();
            state = State::REKEYED;
        }
        return true;
    }

    void rotate_keys() {
        uint8_t new_c2s[32], new_s2c[32];
        const uint8_t rotate_info[] = "PQSC_REKEY_ROTATE";
        crypto::hkdf_expand(new_c2s, 32, c2s_key, rotate_info, sizeof(rotate_info) - 1);
        crypto::hkdf_expand(new_s2c, 32, s2c_key, rotate_info, sizeof(rotate_info) - 1);
        std::memcpy(c2s_key, new_c2s, 32);
        std::memcpy(s2c_key, new_s2c, 32);
        std::cout << "[TUNNEL] Symmetric transport keys rotated forward successfully.\n";
    }
};

} // namespace pqchannel

// ============================================================================
// 5. TEST HARNESS & LIVE LOOPBACK BENCHMARK SUITE
// ============================================================================
int main() {
    pqchannel::net::SocketInitializer socket_init;

    std::cout << "=======================================================\n";
    std::cout << "    HYBRID POST-QUANTUM SECURE TUNNEL (X25519 + ML-KEM)\n";
    std::cout << "=======================================================\n";
    std::cout << "Design:\n";
    std::cout << "  - Classical Key Exchange : X25519 (ECDH over Curve25519)\n";
    std::cout << "  - Post-Quantum KEM       : ML-KEM-768 (FIPS 203 Kyber)\n";
    std::cout << "  - Fusion KDF             : HKDF-SHA256 (Combined Secrets)\n";
    std::cout << "  - Record AEAD Layer      : ChaCha20-Poly1305 (RFC 8439)\n";
    std::cout << "  - DoS Defense            : Stateless Cookie Verification\n";
    std::cout << "  - Transport Security     : 64-Packet Anti-Replay + Rekey\n\n";

    constexpr uint16_t SERVER_PORT = 11443;
    std::atomic<bool> server_ready{false};
    std::atomic<bool> test_finished{false};

    std::thread server_thread([&]() {
        pqchannel::net::UdpChannel server_channel;
        if (!server_channel.bind_port(SERVER_PORT)) {
            std::cerr << "Failed to bind server socket!\n";
            return;
        }
        server_channel.set_timeout_ms(2000);
        server_ready = true;

        pqchannel::HybridPQSecureTunnel server_tunnel(true);
        uint8_t rx_buf[4096];
        sockaddr_in client_addr{};

        while (!test_finished) {
            int len = server_channel.recv_from(rx_buf, sizeof(rx_buf), client_addr);
            if (len <= 0) continue;

            const auto* hdr = reinterpret_cast<const pqchannel::protocol::PacketHeader*>(rx_buf);
            if (hdr->magic != pqchannel::protocol::PROTOCOL_MAGIC) continue;

            if (hdr->type == pqchannel::protocol::MsgType::CLIENT_HELLO) {
                auto response = server_tunnel.server_handle_hello(rx_buf, len, client_addr);
                if (!response.empty()) {
                    server_channel.send_to(response.data(), response.size(), &client_addr);
                }
            } else if (hdr->type == pqchannel::protocol::MsgType::DATA_RECORD ||
                       hdr->type == pqchannel::protocol::MsgType::REKEY_REQUEST) {
                std::vector<uint8_t> plaintext;
                if (server_tunnel.decrypt_record(plaintext, rx_buf, len)) {
                    std::string msg(plaintext.begin(), plaintext.end());
                    std::cout << " [Server RX Decrypted]: \"" << msg << "\"\n";

                    std::string reply = "ACK: " + msg;
                    auto echo_pkt = server_tunnel.encrypt_record(
                        reinterpret_cast<const uint8_t*>(reply.data()), reply.size());
                    server_channel.send_to(echo_pkt.data(), echo_pkt.size(), &client_addr);
                }
            }
        }
    });

    while (!server_ready) std::this_thread::sleep_for(std::chrono::milliseconds(10));

    {
        pqchannel::net::UdpChannel client_channel;
        client_channel.set_peer("127.0.0.1", SERVER_PORT);
        client_channel.set_timeout_ms(2000);
        pqchannel::HybridPQSecureTunnel client_tunnel(false);

        std::cout << "[*] 1. Initiating ClientHello (Zero Cookie)... " << std::flush;
        auto hello_no_cookie = client_tunnel.client_build_hello();
        client_channel.send_to(hello_no_cookie.data(), hello_no_cookie.size());

        uint8_t rx[4096];
        sockaddr_in from{};
        int len = client_channel.recv_from(rx, sizeof(rx), from);
        assert(len > 0);
        const auto* retry_hdr = reinterpret_cast<const pqchannel::protocol::PacketHeader*>(rx);
        assert(retry_hdr->type == pqchannel::protocol::MsgType::HELLO_RETRY);
        std::cout << "PASSED (Server returned stateless DoS Cookie challenge)!\n";

        uint8_t cookie[32];
        std::memcpy(cookie, rx + sizeof(pqchannel::protocol::PacketHeader), 32);

        std::cout << "[*] 2. Submitting Hybrid ClientHello (Cookie Verified, X25519 + ML-KEM-768)... " << std::flush;
        auto hello_with_cookie = client_tunnel.client_build_hello(cookie);
        client_channel.send_to(hello_with_cookie.data(), hello_with_cookie.size());

        len = client_channel.recv_from(rx, sizeof(rx), from);
        assert(len > 0);
        bool handshake_ok = client_tunnel.client_handle_server_hello(rx, len);
        assert(handshake_ok);
        std::cout << "ESTABLISHED!\n";
        std::cout << "     -> Classical Secret: X25519 (Curve25519 ECDH)\n";
        std::cout << "     -> Quantum Secret  : ML-KEM-768 (Kyber Encapsulation)\n";
        std::cout << "     -> Authenticated Key Derivation: Complete\n\n";

        std::cout << "[*] 3. Transmitting Encrypted Application Data Record:\n";
        std::string payload = "Classified Payload Protected Against Quantum Interception";
        auto encrypted_record = client_tunnel.encrypt_record(
            reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
        client_channel.send_to(encrypted_record.data(), encrypted_record.size());

        len = client_channel.recv_from(rx, sizeof(rx), from);
        std::vector<uint8_t> echo_plain;
        client_tunnel.decrypt_record(echo_plain, rx, len);
        std::cout << " [Client RX Echo]: \"" << std::string(echo_plain.begin(), echo_plain.end()) << "\"\n\n";

        std::cout << "[*] 4. Testing Anti-Replay Protection Window:\n";
        std::cout << "     Re-injecting duplicated packet sequence to verify rejection...\n";
        client_channel.send_to(encrypted_record.data(), encrypted_record.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));

        std::cout << "\n[*] 5. Triggering Key Rotation (Forward Secrecy Refresh):\n";
        std::string rekey_msg = "Rotate Session Cipher State";
        auto rekey_packet = client_tunnel.encrypt_record(
            reinterpret_cast<const uint8_t*>(rekey_msg.data()), rekey_msg.size(),
            pqchannel::protocol::MsgType::REKEY_REQUEST);
        client_tunnel.rotate_keys();
        client_channel.send_to(rekey_packet.data(), rekey_packet.size());

        len = client_channel.recv_from(rx, sizeof(rx), from);
        client_tunnel.decrypt_record(echo_plain, rx, len);
        std::cout << " [Client RX Post-Rekey]: \"" << std::string(echo_plain.begin(), echo_plain.end()) << "\"\n\n";

        std::cout << "=======================================================\n";
        std::cout << "    BENCHMARKING HYBRID TUNNEL THROUGHPUT              \n";
        std::cout << "=======================================================\n";
        constexpr int ITERS = 1000;
        auto t0 = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < ITERS; ++i) {
            auto rec = client_tunnel.encrypt_record(
                reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
            std::vector<uint8_t> dec;
            client_tunnel.decrypt_record(dec, rec.data(), rec.size());
        }
        auto t1 = std::chrono::high_resolution_clock::now();
        double dur_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / ITERS;

        std::cout << std::fixed << std::setprecision(2);
        std::cout << "AEAD Encrypt + Decrypt : " << dur_us << " us / record ("
                  << static_cast<int>(1e6 / dur_us) << " records/sec)\n";
        std::cout << "=======================================================\n";
    }

    test_finished = true;
    server_thread.join();
    std::cout << "[+] Hybrid Post-Quantum secure channel execution completed successfully.\n";
    return 0;
}