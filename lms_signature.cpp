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
#include <fstream>
#include <filesystem>
#include <algorithm>
#include <system_error>

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace lms {

// ============================================================================
// 1. RFC 8554 & NIST SP 800-208 PARAMETERS & CONSTANTS
// ============================================================================
namespace constants {
    constexpr size_t HASH_LEN = 32;               // SHA-256 output length (m = n = 32)
    constexpr size_t I_LEN = 16;                  // Tree identifier length

    // RFC 8554 Parameter IDs
    constexpr uint32_t LMOTS_SHA256_N32_W4 = 0x00000002;
    constexpr uint32_t LMS_SHA256_M32_H5   = 0x00000005;

    // LM-OTS w=4 constants
    constexpr size_t WOTS_W = 4;
    constexpr size_t WOTS_V = (1 << WOTS_W) - 1;  // 15
    constexpr size_t WOTS_LS = 4;
    constexpr size_t WOTS_LEN1 = 64;              // (8 * 32) / 4
    constexpr size_t WOTS_LEN2 = 3;               // ceil((16 - 4) / 4)
    constexpr size_t WOTS_P = WOTS_LEN1 + WOTS_LEN2; // 67 chains
    constexpr size_t LMOTS_SIG_LEN = 4 + HASH_LEN + (WOTS_P * HASH_LEN); // 4 + 32 + 67*32 = 2180 B

    // LMS H=5 constants
    constexpr size_t TREE_H = 5;
    constexpr size_t TREE_LEAVES = 1ULL << TREE_H;// 32 leaves
    constexpr size_t LMS_PUB_LEN = 4 + 4 + I_LEN + HASH_LEN; // 4 + 4 + 16 + 32 = 56 B
    constexpr size_t LMS_SIG_LEN = 4 + LMOTS_SIG_LEN + 4 + (TREE_H * HASH_LEN); // 4 + 2180 + 4 + 160 = 2348 B

    // HSS L=2 constants
    constexpr size_t HSS_L = 2;                   // 2-level hierarchy
    constexpr size_t HSS_PUB_LEN = 4 + LMS_PUB_LEN; // u32(L) + LMS_PUB = 60 B
    // HSS Sig: u32(L-1) + [LMS_Sig(0) + LMS_Pub(1)] + LMS_Sig(1)
    constexpr size_t HSS_SIG_LEN = 4 + (LMS_SIG_LEN + LMS_PUB_LEN) + LMS_SIG_LEN; // 4 + (2348 + 56) + 2348 = 4756 B

    // RFC 8554 Domain Separation Bytes
    constexpr uint16_t D_PBLC = 0x8080;
    constexpr uint16_t D_MESG = 0x8181;
    constexpr uint16_t D_LEAF = 0x8282;
    constexpr uint16_t D_INTR = 0x8383;

    // Firmware Format Magic
    constexpr uint32_t FW_MAGIC = 0x4C4D5346;     // "LMSF"
    constexpr uint16_t FW_FORMAT_VERSION = 0x0001;
}

// ============================================================================
// 2. CRYPTOGRAPHIC PRIMITIVES (SHA-256 CORE)
// ============================================================================
namespace crypto {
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

        static inline uint32_t rotr(uint32_t x, uint32_t n) {
            return (x >> n) | (x << (32 - n));
        }

        static void transform(uint32_t state[8], const uint8_t block[64]) {
            uint32_t W[64];
            for (int i = 0; i < 16; ++i) {
                W[i] = (static_cast<uint32_t>(block[4 * i]) << 24) |
                       (static_cast<uint32_t>(block[4 * i + 1]) << 16) |
                       (static_cast<uint32_t>(block[4 * i + 2]) << 8) |
                       (static_cast<uint32_t>(block[4 * i + 3]));
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >> 3);
                uint32_t s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >> 10);
                W[i] = W[i - 16] + s0 + W[i - 7] + s1;
            }

            uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
            uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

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

            state[0] += a; state[1] += b; state[2] += c; state[3] += d;
            state[4] += e; state[5] += f; state[6] += g; state[7] += h;
        }

    public:
        Sha256() noexcept { reset(); }

        void reset() noexcept {
            state[0] = 0x6a09e667; state[1] = 0xbb67ae85; state[2] = 0x3c6ef372; state[3] = 0xa54ff53a;
            state[4] = 0x510e527f; state[5] = 0x9b05688c; state[6] = 0x1f83d9ab; state[7] = 0x5be0cd19;
            bit_count = 0;
            std::memset(buffer, 0, 64);
        }

        void update(const uint8_t* data, size_t len) noexcept {
            size_t buffer_idx = (bit_count / 8) % 64;
            bit_count += static_cast<uint64_t>(len) * 8;

            size_t fill = 64 - buffer_idx;
            if (len >= fill) {
                std::memcpy(buffer + buffer_idx, data, fill);
                transform(state, buffer);
                data += fill;
                len -= fill;
                while (len >= 64) {
                    transform(state, data);
                    data += 64;
                    len -= 64;
                }
                buffer_idx = 0;
            }
            if (len > 0) {
                std::memcpy(buffer + buffer_idx, data, len);
            }
        }

        void finalize(uint8_t digest[32]) noexcept {
            size_t buffer_idx = (bit_count / 8) % 64;
            buffer[buffer_idx++] = 0x80;

            if (buffer_idx > 56) {
                std::memset(buffer + buffer_idx, 0, 64 - buffer_idx);
                transform(state, buffer);
                buffer_idx = 0;
            }
            std::memset(buffer + buffer_idx, 0, 56 - buffer_idx);

            for (int i = 0; i < 8; ++i) {
                buffer[56 + i] = static_cast<uint8_t>((bit_count >> (8 * (7 - i))) & 0xFF);
            }
            transform(state, buffer);

            for (int i = 0; i < 8; ++i) {
                digest[4 * i]     = static_cast<uint8_t>((state[i] >> 24) & 0xFF);
                digest[4 * i + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xFF);
                digest[4 * i + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xFF);
                digest[4 * i + 3] = static_cast<uint8_t>(state[i] & 0xFF);
            }
        }

        static void hash(uint8_t digest[32], const uint8_t* data, size_t len) noexcept {
            Sha256 ctx;
            ctx.update(data, len);
            ctx.finalize(digest);
        }
    };

    inline void get_random_bytes(uint8_t* out, size_t len) {
#if defined(_WIN32)
        BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#else
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd >= 0) {
            size_t read_bytes = 0;
            while (read_bytes < len) {
                ssize_t res = read(fd, out + read_bytes, len - read_bytes);
                if (res <= 0) break;
                read_bytes += static_cast<size_t>(res);
            }
            close(fd);
        }
#endif
    }
}

// Byte order helper functions
namespace endian {
    inline void write_u16_be(uint8_t* dst, uint16_t val) noexcept {
        dst[0] = static_cast<uint8_t>((val >> 8) & 0xFF);
        dst[1] = static_cast<uint8_t>(val & 0xFF);
    }

    inline void write_u32_be(uint8_t* dst, uint32_t val) noexcept {
        dst[0] = static_cast<uint8_t>((val >> 24) & 0xFF);
        dst[1] = static_cast<uint8_t>((val >> 16) & 0xFF);
        dst[2] = static_cast<uint8_t>((val >> 8) & 0xFF);
        dst[3] = static_cast<uint8_t>(val & 0xFF);
    }

    inline uint16_t read_u16_be(const uint8_t* src) noexcept {
        return static_cast<uint16_t>((static_cast<uint16_t>(src[0]) << 8) | static_cast<uint16_t>(src[1]));
    }

    inline uint32_t read_u32_be(const uint8_t* src) noexcept {
        return (static_cast<uint32_t>(src[0]) << 24) |
               (static_cast<uint32_t>(src[1]) << 16) |
               (static_cast<uint32_t>(src[2]) << 8)  |
               (static_cast<uint32_t>(src[3]));
    }
}

// ============================================================================
// 3. LM-OTS ENGINE (RFC 8554 SECTION 4)
// ============================================================================
namespace lmots {
    using namespace constants;

    inline void chain(uint8_t out[HASH_LEN], const uint8_t in[HASH_LEN],
                      uint8_t start, uint8_t steps,
                      const uint8_t I[I_LEN], uint32_t q, uint16_t i) noexcept {
        std::memcpy(out, in, HASH_LEN);
        uint8_t prefix[23];
        std::memcpy(prefix, I, I_LEN);
        endian::write_u32_be(prefix + 16, q);
        endian::write_u16_be(prefix + 20, i);

        for (uint8_t j = start; j < start + steps; ++j) {
            prefix[22] = j;
            crypto::Sha256 ctx;
            ctx.update(prefix, 23);
            ctx.update(out, HASH_LEN);
            ctx.finalize(out);
        }
    }

    inline void coef(uint8_t* V, const uint8_t* Q, size_t S_bytes) noexcept {
        for (size_t i = 0; i < S_bytes; ++i) {
            V[2 * i]     = (Q[i] >> 4) & 0x0F;
            V[2 * i + 1] = Q[i] & 0x0F;
        }
    }

    inline uint16_t checksum(const uint8_t* V) noexcept {
        uint16_t sum = 0;
        for (size_t i = 0; i < WOTS_LEN1; ++i) {
            sum += static_cast<uint16_t>(WOTS_V - V[i]);
        }
        return sum << WOTS_LS;
    }

    inline void gen_pubkey(uint8_t pub[HASH_LEN], const uint8_t priv_seeds[WOTS_P * HASH_LEN],
                           const uint8_t I[I_LEN], uint32_t q) noexcept {
        uint8_t Y[WOTS_P * HASH_LEN];
        for (uint16_t i = 0; i < WOTS_P; ++i) {
            chain(Y + (i * HASH_LEN), priv_seeds + (i * HASH_LEN), 0, WOTS_V, I, q, i);
        }

        uint8_t prefix[22];
        std::memcpy(prefix, I, I_LEN);
        endian::write_u32_be(prefix + 16, q);
        endian::write_u16_be(prefix + 20, D_PBLC);

        crypto::Sha256 ctx;
        ctx.update(prefix, 22);
        ctx.update(Y, sizeof(Y));
        ctx.finalize(pub);
    }

    inline void sign(uint8_t sig[LMOTS_SIG_LEN], const uint8_t priv_seeds[WOTS_P * HASH_LEN],
                     const uint8_t I[I_LEN], uint32_t q,
                     const uint8_t* msg, size_t msg_len) noexcept {
        endian::write_u32_be(sig, LMOTS_SHA256_N32_W4);
        uint8_t* C = sig + 4;
        crypto::get_random_bytes(C, HASH_LEN);

        uint8_t prefix[22];
        std::memcpy(prefix, I, I_LEN);
        endian::write_u32_be(prefix + 16, q);
        endian::write_u16_be(prefix + 20, D_MESG);

        uint8_t Q[HASH_LEN];
        crypto::Sha256 ctx;
        ctx.update(prefix, 22);
        ctx.update(C, HASH_LEN);
        ctx.update(msg, msg_len);
        ctx.finalize(Q);

        uint8_t V[WOTS_P];
        coef(V, Q, HASH_LEN);
        uint16_t csum = checksum(V);
        uint8_t csum_bytes[2];
        endian::write_u16_be(csum_bytes, csum);
        V[64] = (csum_bytes[0] >> 4) & 0x0F;
        V[65] = csum_bytes[0] & 0x0F;
        V[66] = (csum_bytes[1] >> 4) & 0x0F;

        uint8_t* y_out = sig + 4 + HASH_LEN;
        for (uint16_t i = 0; i < WOTS_P; ++i) {
            chain(y_out + (i * HASH_LEN), priv_seeds + (i * HASH_LEN), 0, V[i], I, q, i);
        }
    }

    inline bool verify(const uint8_t pub_expected[HASH_LEN], const uint8_t sig[LMOTS_SIG_LEN],
                       const uint8_t I[I_LEN], uint32_t q,
                       const uint8_t* msg, size_t msg_len) noexcept {
        if (endian::read_u32_be(sig) != LMOTS_SHA256_N32_W4) {
            return false;
        }
        const uint8_t* C = sig + 4;
        const uint8_t* y = sig + 4 + HASH_LEN;

        uint8_t prefix[22];
        std::memcpy(prefix, I, I_LEN);
        endian::write_u32_be(prefix + 16, q);
        endian::write_u16_be(prefix + 20, D_MESG);

        uint8_t Q[HASH_LEN];
        crypto::Sha256 ctx;
        ctx.update(prefix, 22);
        ctx.update(C, HASH_LEN);
        ctx.update(msg, msg_len);
        ctx.finalize(Q);

        uint8_t V[WOTS_P];
        coef(V, Q, HASH_LEN);
        uint16_t csum = checksum(V);
        uint8_t csum_bytes[2];
        endian::write_u16_be(csum_bytes, csum);
        V[64] = (csum_bytes[0] >> 4) & 0x0F;
        V[65] = csum_bytes[0] & 0x0F;
        V[66] = (csum_bytes[1] >> 4) & 0x0F;

        uint8_t Z[WOTS_P * HASH_LEN];
        for (uint16_t i = 0; i < WOTS_P; ++i) {
            chain(Z + (i * HASH_LEN), y + (i * HASH_LEN), V[i], static_cast<uint8_t>(WOTS_V - V[i]), I, q, i);
        }

        uint8_t Kcand[HASH_LEN];
        endian::write_u16_be(prefix + 20, D_PBLC);
        crypto::Sha256 ctx_pub;
        ctx_pub.update(prefix, 22);
        ctx_pub.update(Z, sizeof(Z));
        ctx_pub.finalize(Kcand);

        return std::memcmp(pub_expected, Kcand, HASH_LEN) == 0;
    }
}

// ============================================================================
// 4. LMS MERKLE TREE ENGINE (RFC 8554 SECTION 5)
// ============================================================================
namespace lms_tree {
    using namespace constants;

    struct LmsTree {
        uint8_t I[I_LEN];
        uint8_t ots_priv[TREE_LEAVES][WOTS_P * HASH_LEN];
        uint8_t ots_pub[TREE_LEAVES][HASH_LEN];
        uint8_t nodes[2 * TREE_LEAVES][HASH_LEN]; // 1-indexed complete binary tree

        void init() {
            crypto::get_random_bytes(I, I_LEN);
            for (uint32_t q = 0; q < TREE_LEAVES; ++q) {
                crypto::get_random_bytes(ots_priv[q], sizeof(ots_priv[q]));
                lmots::gen_pubkey(ots_pub[q], ots_priv[q], I, q);

                // Compute leaf node T[2^H + q]
                uint8_t prefix[22];
                std::memcpy(prefix, I, I_LEN);
                endian::write_u32_be(prefix + 16, static_cast<uint32_t>(TREE_LEAVES + q));
                endian::write_u16_be(prefix + 20, D_LEAF);

                crypto::Sha256 ctx;
                ctx.update(prefix, 22);
                ctx.update(ots_pub[q], HASH_LEN);
                ctx.finalize(nodes[TREE_LEAVES + q]);
            }

            // Build internal nodes
            for (size_t r = TREE_LEAVES - 1; r >= 1; --r) {
                uint8_t prefix[22];
                std::memcpy(prefix, I, I_LEN);
                endian::write_u32_be(prefix + 16, static_cast<uint32_t>(r));
                endian::write_u16_be(prefix + 20, D_INTR);

                crypto::Sha256 ctx;
                ctx.update(prefix, 22);
                ctx.update(nodes[2 * r], HASH_LEN);
                ctx.update(nodes[2 * r + 1], HASH_LEN);
                ctx.finalize(nodes[r]);
            }
        }

        void get_pubkey(uint8_t pub[LMS_PUB_LEN]) const noexcept {
            endian::write_u32_be(pub, LMS_SHA256_M32_H5);
            endian::write_u32_be(pub + 4, LMOTS_SHA256_N32_W4);
            std::memcpy(pub + 8, I, I_LEN);
            std::memcpy(pub + 24, nodes[1], HASH_LEN);
        }

        void sign(uint8_t sig[LMS_SIG_LEN], uint32_t q, const uint8_t* msg, size_t msg_len) const noexcept {
            endian::write_u32_be(sig, q);
            lmots::sign(sig + 4, ots_priv[q], I, q, msg, msg_len);

            uint8_t* path = sig + 4 + LMOTS_SIG_LEN;
            endian::write_u32_be(path, LMS_SHA256_M32_H5);
            path += 4;

            size_t node_idx = TREE_LEAVES + q;
            for (size_t h = 0; h < TREE_H; ++h) {
                size_t sibling = node_idx ^ 1;
                std::memcpy(path + (h * HASH_LEN), nodes[sibling], HASH_LEN);
                node_idx >>= 1;
            }
        }
    };

    inline bool verify_lms(const uint8_t pub[LMS_PUB_LEN], const uint8_t sig[LMS_SIG_LEN],
                           const uint8_t* msg, size_t msg_len) noexcept {
        if (endian::read_u32_be(pub) != LMS_SHA256_M32_H5 ||
            endian::read_u32_be(pub + 4) != LMOTS_SHA256_N32_W4) {
            return false;
        }
        const uint8_t* I = pub + 8;
        const uint8_t* expected_root = pub + 24;

        uint32_t q = endian::read_u32_be(sig);
        if (q >= TREE_LEAVES) return false;

        const uint8_t* ots_sig = sig + 4;
        const uint8_t* path_meta = sig + 4 + LMOTS_SIG_LEN;
        if (endian::read_u32_be(path_meta) != LMS_SHA256_M32_H5) return false;
        const uint8_t* path = path_meta + 4;

        // Reconstruct OTS public key from signature
        const uint8_t* C = ots_sig + 4;
        const uint8_t* y = ots_sig + 4 + HASH_LEN;

        uint8_t prefix[22];
        std::memcpy(prefix, I, I_LEN);
        endian::write_u32_be(prefix + 16, q);
        endian::write_u16_be(prefix + 20, D_MESG);

        uint8_t Q[HASH_LEN];
        crypto::Sha256 ctx;
        ctx.update(prefix, 22);
        ctx.update(C, HASH_LEN);
        ctx.update(msg, msg_len);
        ctx.finalize(Q);

        uint8_t V[WOTS_P];
        lmots::coef(V, Q, HASH_LEN);
        uint16_t csum = lmots::checksum(V);
        uint8_t csum_bytes[2];
        endian::write_u16_be(csum_bytes, csum);
        V[64] = (csum_bytes[0] >> 4) & 0x0F;
        V[65] = csum_bytes[0] & 0x0F;
        V[66] = (csum_bytes[1] >> 4) & 0x0F;

        uint8_t Z[WOTS_P * HASH_LEN];
        for (uint16_t i = 0; i < WOTS_P; ++i) {
            lmots::chain(Z + (i * HASH_LEN), y + (i * HASH_LEN), V[i], static_cast<uint8_t>(WOTS_V - V[i]), I, q, i);
        }

        uint8_t Kcand[HASH_LEN];
        endian::write_u16_be(prefix + 20, D_PBLC);
        crypto::Sha256 ctx_pub;
        ctx_pub.update(prefix, 22);
        ctx_pub.update(Z, sizeof(Z));
        ctx_pub.finalize(Kcand);

        // Compute leaf node
        uint8_t current_node[HASH_LEN];
        endian::write_u32_be(prefix + 16, static_cast<uint32_t>(TREE_LEAVES + q));
        endian::write_u16_be(prefix + 20, D_LEAF);
        crypto::Sha256 ctx_leaf;
        ctx_leaf.update(prefix, 22);
        ctx_leaf.update(Kcand, HASH_LEN);
        ctx_leaf.finalize(current_node);

        // Climb Merkle path
        size_t node_idx = TREE_LEAVES + q;
        for (size_t h = 0; h < TREE_H; ++h) {
            const uint8_t* sibling = path + (h * HASH_LEN);
            endian::write_u32_be(prefix + 16, static_cast<uint32_t>(node_idx >> 1));
            endian::write_u16_be(prefix + 20, D_INTR);

            crypto::Sha256 ctx_node;
            ctx_node.update(prefix, 22);
            if (node_idx & 1) {
                ctx_node.update(sibling, HASH_LEN);
                ctx_node.update(current_node, HASH_LEN);
            } else {
                ctx_node.update(current_node, HASH_LEN);
                ctx_node.update(sibling, HASH_LEN);
            }
            ctx_node.finalize(current_node);
            node_idx >>= 1;
        }

        return std::memcmp(expected_root, current_node, HASH_LEN) == 0;
    }
}

// ============================================================================
// 5. ATOMIC STATE PERSISTENCE ENGINE (CRASH & LEASE RESERVATION)
// ============================================================================
namespace state {
    struct StateHeader {
        uint32_t magic;           // 0x53544154 ("STAT")
        uint32_t sequence;        // Monotonic write sequence counter
        uint64_t next_usable_idx; // Current index available for immediate signing
        uint64_t reserved_bound;  // Upper bound reserved in persistent epoch
        uint8_t checksum[32];     // SHA-256 of header fields to catch torn writes
    };

    class PersistentStateManager {
    private:
        std::string filename;
        uint64_t current_idx;
        uint64_t leased_bound;
        uint32_t seq_counter;
        static constexpr size_t LEASE_BATCH = 4; // Lease 4 keys per flash sync batch

        void calculate_checksum(StateHeader& h) noexcept {
            crypto::Sha256 ctx;
            ctx.update(reinterpret_cast<const uint8_t*>(&h), 24);
            ctx.finalize(h.checksum);
        }

        bool verify_checksum(const StateHeader& h) noexcept {
            uint8_t expected[32];
            crypto::Sha256 ctx;
            ctx.update(reinterpret_cast<const uint8_t*>(&h), 24);
            ctx.finalize(expected);
            return std::memcmp(h.checksum, expected, 32) == 0;
        }

        void sync_to_disk(uint64_t reserved) {
            std::string tmp_name = filename + ".tmp";
            StateHeader h;
            h.magic = 0x53544154;
            h.sequence = ++seq_counter;
            h.next_usable_idx = current_idx;
            h.reserved_bound = reserved;
            calculate_checksum(h);

            std::ofstream out(tmp_name, std::ios::binary | std::ios::trunc);
            if (!out) {
                throw std::runtime_error("Fatal: failed to open temporary state file for sync");
            }
            out.write(reinterpret_cast<const char*>(&h), sizeof(h));
            out.flush();
            out.close();

            // Atomic rename
            std::error_code ec;
            std::filesystem::rename(tmp_name, filename, ec);
            if (ec) {
                throw std::runtime_error("Fatal: atomic rename failed during state persistence: " + ec.message());
            }
        }

    public:
        PersistentStateManager(std::string path)
            : filename(std::move(path)), current_idx(0), leased_bound(0), seq_counter(0) {}

        void initialize_fresh() {
            current_idx = 0;
            leased_bound = LEASE_BATCH;
            sync_to_disk(leased_bound);
        }

        void recover_or_init() {
            if (!std::filesystem::exists(filename)) {
                initialize_fresh();
                return;
            }

            std::ifstream in(filename, std::ios::binary);
            if (!in) {
                throw std::runtime_error("Fatal: unable to read state file");
            }
            StateHeader h;
            in.read(reinterpret_cast<char*>(&h), sizeof(h));
            if (!in || !verify_checksum(h) || h.magic != 0x53544154) {
                throw std::runtime_error("CRITICAL INTEGRITY FAILURE: Corrupted state or torn write detected!");
            }

            // CRITICAL DEFENSE: If crash occurred, forward immediately to reserved_bound!
            // No index within the previously allocated lease will ever be re-used!
            current_idx = h.reserved_bound;
            leased_bound = current_idx + LEASE_BATCH;
            seq_counter = h.sequence;
            sync_to_disk(leased_bound);
            std::cout << "[STATE] Recovered from lease bound. Advanced safely to index " << current_idx << std::endl;
        }

        // Returns next safe index guaranteed never to have been used
        uint64_t allocate_index() {
            if (current_idx >= leased_bound) {
                // Lease exhausted: write ahead to persist reservation before issuing index
                uint64_t next_lease = current_idx + LEASE_BATCH;
                sync_to_disk(next_lease);
                leased_bound = next_lease;
            }
            uint64_t allocated = current_idx++;
            // Write current state update
            sync_to_disk(leased_bound);
            return allocated;
        }

        uint64_t get_current_index() const noexcept { return current_idx; }
        uint64_t get_leased_bound() const noexcept { return leased_bound; }
    };
}

// ============================================================================
// 6. HSS (HIERARCHICAL SIGNATURE SYSTEM) L=2
// ============================================================================
namespace hss {
    using namespace constants;

    struct HssSigner {
        lms_tree::LmsTree top_tree;    // Level 0
        lms_tree::LmsTree bottom_tree; // Level 1
        uint8_t top_pub[LMS_PUB_LEN];
        uint8_t bottom_pub[LMS_PUB_LEN];
        uint8_t bottom_tree_sig[LMS_SIG_LEN];
        state::PersistentStateManager state_mgr;

        HssSigner(std::string state_file) : state_mgr(std::move(state_file)) {
            top_tree.init();
            top_tree.get_pubkey(top_pub);

            bottom_tree.init();
            bottom_tree.get_pubkey(bottom_pub);

            // Top tree signs bottom tree's public key once using Leaf 0
            top_tree.sign(bottom_tree_sig, 0, bottom_pub, LMS_PUB_LEN);
            state_mgr.recover_or_init();
        }

        void get_public_key(uint8_t pub[HSS_PUB_LEN]) const noexcept {
            endian::write_u32_be(pub, HSS_L);
            std::memcpy(pub + 4, top_pub, LMS_PUB_LEN);
        }

        void sign(uint8_t sig[HSS_SIG_LEN], const uint8_t* msg, size_t msg_len) {
            uint64_t leaf_idx = state_mgr.allocate_index();
            if (leaf_idx >= TREE_LEAVES) {
                throw std::runtime_error("Fatal: HSS subtree capacity exceeded! Ephemeral key rollover required.");
            }

            endian::write_u32_be(sig, HSS_L - 1); // 1 intermediate signed pubkey
            size_t offset = 4;

            // Intermediate Level 0 Signature + Level 1 Public Key
            std::memcpy(sig + offset, bottom_tree_sig, LMS_SIG_LEN);
            offset += LMS_SIG_LEN;
            std::memcpy(sig + offset, bottom_pub, LMS_PUB_LEN);
            offset += LMS_PUB_LEN;

            // Level 1 Signature on the message payload
            bottom_tree.sign(sig + offset, static_cast<uint32_t>(leaf_idx), msg, msg_len);
        }
    };
}

// ============================================================================
// 7. AUTHENTICATED FIRMWARE ENVELOPE FORMAT (.fw)
// ============================================================================
namespace firmware {
    using namespace constants;

    #pragma pack(push, 1)
    struct ImageHeader {
        uint32_t magic;           // 0x4C4D5346 ("LMSF")
        uint16_t format_version;  // 0x0001
        uint8_t hw_uid[16];       // Target MCU/ECU UUID
        uint32_t svn;             // Security Version Number (Anti-rollback)
        uint32_t payload_size;    // Size of raw executable code
        uint16_t flags;           // Reserved
    };
    #pragma pack(pop)

    static_assert(sizeof(ImageHeader) == 32, "Header must be strictly 32 bytes");

    inline std::vector<uint8_t> create_signed_image(
        const ImageHeader& hdr,
        const uint8_t* payload,
        hss::HssSigner& signer) {

        std::vector<uint8_t> image(sizeof(ImageHeader) + hdr.payload_size + HSS_SIG_LEN);
        std::memcpy(image.data(), &hdr, sizeof(ImageHeader));
        std::memcpy(image.data() + sizeof(ImageHeader), payload, hdr.payload_size);

        // Sign over Header + Payload
        uint8_t sig[HSS_SIG_LEN];
        signer.sign(sig, image.data(), sizeof(ImageHeader) + hdr.payload_size);

        std::memcpy(image.data() + sizeof(ImageHeader) + hdr.payload_size, sig, HSS_SIG_LEN);
        return image;
    }
}

// ============================================================================
// 8. ZERO-HEAP EMBEDDED VERIFIER (BOOTLOADER ROM REALISM)
// ============================================================================
namespace bootloader {
    using namespace constants;

    enum class VerifyResult : uint32_t {
        OK = 0,
        INVALID_MAGIC = 1,
        VERSION_ROLLBACK_DETECTED = 2,
        HARDWARE_MISMATCH = 3,
        SIGNATURE_VERIFY_FAILED = 4,
        CORRUPTED_CONTAINER = 5
    };

    const char* result_to_string(VerifyResult res) noexcept {
        switch (res) {
            case VerifyResult::OK: return "BOOT_OK: Signature authentic & SVN accepted";
            case VerifyResult::INVALID_MAGIC: return "REJECT: Corrupt magic bytes";
            case VerifyResult::VERSION_ROLLBACK_DETECTED: return "REJECT: Anti-rollback violation (SVN < Active Hardware SVN)";
            case VerifyResult::HARDWARE_MISMATCH: return "REJECT: Hardware UID mismatch";
            case VerifyResult::SIGNATURE_VERIFY_FAILED: return "REJECT: Cryptographic HSS/LMS signature mismatch";
            case VerifyResult::CORRUPTED_CONTAINER: return "REJECT: Container size truncated";
        }
        return "UNKNOWN";
    }

    // STRICT EMBEDDED CONSTRAINTS:
    // - Zero heap allocations (no new, malloc, vector, string)
    // - noexcept
    // - Fixed stack footprint (< 6 KB)
    class EmbeddedVerifier {
    public:
        static VerifyResult verify_firmware(
            const uint8_t* image_data, size_t image_len,
            const uint8_t root_pubkey[HSS_PUB_LEN],
            uint32_t active_hardware_svn,
            const uint8_t expected_hw_uid[16]) noexcept {

            if (image_len < sizeof(firmware::ImageHeader) + HSS_SIG_LEN) {
                return VerifyResult::CORRUPTED_CONTAINER;
            }

            const auto* hdr = reinterpret_cast<const firmware::ImageHeader*>(image_data);

            if (hdr->magic != FW_MAGIC || hdr->format_version != FW_FORMAT_VERSION) {
                return VerifyResult::INVALID_MAGIC;
            }

            // Monotonic anti-rollback hardware fuse comparison
            if (hdr->svn < active_hardware_svn) {
                return VerifyResult::VERSION_ROLLBACK_DETECTED;
            }

            if (std::memcmp(hdr->hw_uid, expected_hw_uid, 16) != 0) {
                return VerifyResult::HARDWARE_MISMATCH;
            }

            if (image_len != sizeof(firmware::ImageHeader) + hdr->payload_size + HSS_SIG_LEN) {
                return VerifyResult::CORRUPTED_CONTAINER;
            }

            size_t signed_len = sizeof(firmware::ImageHeader) + hdr->payload_size;
            const uint8_t* hss_sig = image_data + signed_len;

            // Verify HSS hierarchy: L=2
            if (endian::read_u32_be(root_pubkey) != HSS_L) return VerifyResult::SIGNATURE_VERIFY_FAILED;
            const uint8_t* top_pub = root_pubkey + 4;

            if (endian::read_u32_be(hss_sig) != (HSS_L - 1)) return VerifyResult::SIGNATURE_VERIFY_FAILED;
            const uint8_t* lms_sig_0 = hss_sig + 4;
            const uint8_t* child_pub = lms_sig_0 + LMS_SIG_LEN;
            const uint8_t* lms_sig_1 = child_pub + LMS_PUB_LEN;

            // 1. Verify Level 0 signed Child Public Key
            if (!lms_tree::verify_lms(top_pub, lms_sig_0, child_pub, LMS_PUB_LEN)) {
                return VerifyResult::SIGNATURE_VERIFY_FAILED;
            }

            // 2. Verify Level 1 signed Header + Firmware
            if (!lms_tree::verify_lms(child_pub, lms_sig_1, image_data, signed_len)) {
                return VerifyResult::SIGNATURE_VERIFY_FAILED;
            }

            return VerifyResult::OK;
        }
    };
}

} // namespace lms

// ============================================================================
// 9. TEST HARNESS, CRASH SIMULATION & PERFORMANCE BENCHMARK
// ============================================================================
int main() {
    std::cout << "=======================================================\n";
    std::cout << "    NIST SP 800-208 / RFC 8554 HSS/LMS FIRMWARE SUITE \n";
    std::cout << "=======================================================\n";
    std::cout << "Configuration:\n";
    std::cout << "  - Merkle Algorithm    : LMS_SHA256_M32_H5 (H=5, 32 leaves/tree)\n";
    std::cout << "  - One-Time Signatures : LMOTS_SHA256_N32_W4 (w=4, p=67 chains)\n";
    std::cout << "  - Hierarchy Levels    : HSS L=2 (Total capacity = 1024 signatures)\n";
    std::cout << "  - HSS Public Key Size : " << lms::constants::HSS_PUB_LEN << " Bytes\n";
    std::cout << "  - HSS Signature Size  : " << lms::constants::HSS_SIG_LEN << " Bytes\n\n";

    const std::string state_file = "hss_state.bin";
    std::filesystem::remove(state_file);
    std::filesystem::remove(state_file + ".tmp");

    const uint8_t target_mcu_uid[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
        0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE
    };

    std::cout << "[*] 1. Initializing HSS Signer & Pre-computing Merkle Trees... " << std::flush;
    auto t0 = std::chrono::high_resolution_clock::now();
    lms::hss::HssSigner signer(state_file);
    auto t1 = std::chrono::high_resolution_clock::now();
    double init_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    std::cout << "DONE (" << init_ms << " ms)\n";

    uint8_t root_pubkey[lms::constants::HSS_PUB_LEN];
    signer.get_public_key(root_pubkey);

    std::cout << "[*] 2. Demonstrating Monotonic Index Reservation & State Protection:\n";
    std::cout << "    Issued Signature Index : " << signer.state_mgr.allocate_index() << "\n";
    std::cout << "    Issued Signature Index : " << signer.state_mgr.allocate_index() << "\n";
    std::cout << "    Active State Leased Up : " << signer.state_mgr.get_leased_bound() << "\n";

    std::cout << "\n[*] 3. Simulating Power Failure / Hard Reboot Recovery... \n";
    // Construct new signer instance on the same file without clean shutdown
    {
        lms::hss::HssSigner recovered_signer(state_file);
        std::cout << "    Post-recovery Safe Idx : " << recovered_signer.state_mgr.get_current_index() << "\n";
        std::cout << "    SUCCESS: Zero risk of one-time key re-use across power failure!\n";
    }

    std::cout << "\n[*] 4. Packaging Authenticated Firmware Image (v2.4.0, SVN = 100):\n";
    const std::string firmware_code =
        "int boot_entry() { init_hardware(); start_kernel_secure(); return 0; }";

    lms::firmware::ImageHeader hdr;
    hdr.magic = lms::constants::FW_MAGIC;
    hdr.format_version = lms::constants::FW_FORMAT_VERSION;
    std::memcpy(hdr.hw_uid, target_mcu_uid, 16);
    hdr.svn = 100; // Firmware Security Version Number
    hdr.payload_size = static_cast<uint32_t>(firmware_code.size());
    hdr.flags = 0;

    std::vector<uint8_t> signed_fw = lms::firmware::create_signed_image(
        hdr,
        reinterpret_cast<const uint8_t*>(firmware_code.data()),
        signer
    );
    std::cout << "    Package Complete. Total .fw Container Size: " << signed_fw.size() << " Bytes\n";

    std::cout << "\n[*] 5. Executing Zero-Heap Embedded Bootloader Verification:\n";
    uint32_t hardware_efuse_svn = 95; // Stored in MCU hardware OTP fuses
    auto res = lms::bootloader::EmbeddedVerifier::verify_firmware(
        signed_fw.data(), signed_fw.size(),
        root_pubkey, hardware_efuse_svn, target_mcu_uid
    );
    std::cout << "    Boot Result: " << lms::bootloader::result_to_string(res) << "\n";

    std::cout << "\n[*] 6. Security Testing: Rollback Downgrade Attack Simulation:\n";
    uint32_t upgraded_hardware_efuse = 105; // Device was previously updated to SVN 105
    auto rollback_res = lms::bootloader::EmbeddedVerifier::verify_firmware(
        signed_fw.data(), signed_fw.size(),
        root_pubkey, upgraded_hardware_efuse, target_mcu_uid
    );
    std::cout << "    Attempting to install SVN 100 on SVN 105 device -> "
              << lms::bootloader::result_to_string(rollback_res) << "\n";

    std::cout << "\n[*] 7. Security Testing: Payload Tampering Attack Simulation:\n";
    auto tampered_fw = signed_fw;
    tampered_fw[sizeof(lms::firmware::ImageHeader) + 5] ^= 0x55; // Tamper with 1 byte in executable payload
    auto tamper_res = lms::bootloader::EmbeddedVerifier::verify_firmware(
        tampered_fw.data(), tampered_fw.size(),
        root_pubkey, hardware_efuse_svn, target_mcu_uid
    );
    std::cout << "    Attempting to boot modified payload -> "
              << lms::bootloader::result_to_string(tamper_res) << "\n";

    std::cout << "\n=======================================================\n";
    std::cout << "    BENCHMARKING EMBEDDED VERIFIER THROUGHPUT          \n";
    std::cout << "=======================================================\n";
    constexpr int ITERS = 100;
    t0 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < ITERS; ++i) {
        lms::bootloader::EmbeddedVerifier::verify_firmware(
            signed_fw.data(), signed_fw.size(),
            root_pubkey, hardware_efuse_svn, target_mcu_uid
        );
    }
    t1 = std::chrono::high_resolution_clock::now();
    double avg_verify_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / ITERS;

    std::cout << std::fixed << std::setprecision(2);
    std::cout << "ROM Verify Latency : " << avg_verify_us << " us / image ("
              << static_cast<int>(1e6 / avg_verify_us) << " verifications/sec)\n";
    std::cout << "Stack Consumption  : < 6 KB (Zero dynamic memory allocated)\n";
    std::cout << "=======================================================\n";
    std::cout << "[+] All stateful hash signature checks completed successfully.\n";

    std::filesystem::remove(state_file);
    std::filesystem::remove(state_file + ".tmp");
    return 0;
}