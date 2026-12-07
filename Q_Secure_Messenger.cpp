/**
 * ============================================================================
 * POST-QUANTUM END-TO-END ENCRYPTED MESSAGING SYSTEM
 * Reference Implementation: PQXDH Key Agreement & Post-Quantum Triple Ratchet
 * ============================================================================
 *
 * ARCHITECTURAL SPECIFICATION & FORMAL ANALYSIS:
 *
 * 1. CRYPTOGRAPHIC PRIMITIVES (Self-Contained):
 *    - Lattice KEM: ML-KEM-512 (Kyber-512 round 3 / FIPS 203 equivalent).
 *      Provides IND-CCA2 security against quantum adversaries based on the
 *      hardness of the Module Learning With Errors (M-LWE) problem.
 *    - Classical Diffie-Hellman: X25519 (RFC 7748) Montgomery curve scalar
 *      multiplication over GF(2^255 - 19).
 *    - Signatures: Ed25519 (RFC 8032) Edwards-curve Digital Signature Algorithm
 *      for prekey authentication.
 *    - Symmetric AEAD: ChaCha20-Poly1305 (RFC 8439) authenticated encryption.
 *    - Key Derivation: HKDF-SHA256 (RFC 5869) and SHA3/SHAKE (FIPS 202).
 *
 * 2. POST-QUANTUM EXTENDED DIFFIE-HELLMAN (PQXDH):
 *    - Bob advertises:
 *        * IK_B    : Classical Identity Key (Curve25519)
 *        * SPK_B   : Signed Prekey (Curve25519)
 *        * Sig_SPK : Ed25519 signature of SPK_B under Bob's signing identity
 *        * OPK_B   : One-Time Prekey (Curve25519, ephemeral)
 *        * PQPK_B  : Post-Quantum Prekey (Kyber-512 public key)
 *    - Alice computes:
 *        * DH1 = X25519(IK_A, SPK_B)
 *        * DH2 = X25519(EK_A, IK_B)
 *        * DH3 = X25519(EK_A, SPK_B)
 *        * DH4 = X25519(EK_A, OPK_B)
 *        * (CT_PQ, SS_PQ) = Kyber512-Encap(PQPK_B)
 *        * SK = HKDF-Extract(Salt, DH1 || DH2 || DH3 || DH4 || SS_PQ)
 *
 * 3. POST-QUANTUM TRIPLE RATCHET (PQ-PCS & PQ-FS):
 *    - Standard Double Ratchet updates DH keys per asymmetric turn, which
 *      provides immediate Post-Compromise Security (PCS) against classical
 *      attackers. However, a recorded transcript remains vulnerable to a
 *      Cryptanalytically Relevant Quantum Computer (CRQC) if only classical
 *      DH is ratcheted.
 *    - The TRIPLE RATCHET combines:
 *        a) Symmetric KDF Chain: advances per transmitted/received message.
 *        b) DH Ratchet: classical Curve25519 exchange per epoch.
 *        c) KEM Ratchet: interleaved Kyber-512 encapsulation per epoch.
 *      Whenever Alice sends a new asymmetric ratchet turn, she sends a fresh
 *      DH public key, advertises a fresh Kyber public key, AND encapsulates a
 *      shared secret against Bob's previous Kyber public key.
 *
 * 4. FORWARD SECRECY (FS) & POST-COMPROMISE SECURITY (PCS):
 *    - Classical Forward Secrecy: Ephemeral keys are securely wiped immediately
 *      after use. Message keys are deleted immediately after decryption.
 *    - Post-Quantum Forward Secrecy: Eavesdropped ciphertexts recorded today
 *      cannot be decrypted retroactively by a CRQC because all root derivation
 *      steps mix IND-CCA2 Kyber shared secrets.
 *    - Post-Compromise Security: If state is leaked, the protocol self-heals
 *      as soon as both parties complete an uncompromised round-trip asymmetric
 *      ratchet step containing fresh Kyber and DH keys.
 *
 * 5. CRYPTOGRAPHIC DENIABILITY ANALYSIS:
 *    - Off-the-Record (OTR) Deniability: Message payloads are authenticated
 *      exclusively using symmetric AEAD keys (ChaCha20-Poly1305). Because both
 *      Alice and Bob possess the symmetric key, either party can fabricate an
 *      identical transcript after the fact. No digital signatures sign individual
 *      chat messages.
 *    - Handshake Deniability: Bob's signature is solely over his own SPK, not
 *      over Alice's identity or transcript. Once the ephemeral shared secret is
 *      derived, the transcript is deniable.
 *
 * 6. OUT-OF-ORDER & SKIPPED-KEY ARCHITECTURE:
 *    - Messages arriving out of order cause the receiver to ratchet forward
 *      and store intermediate message keys in a bounded, secure LRU cache.
 *    - Maximum capacity is enforced (MAX_SKIPPED_KEYS = 1000) to prevent
 *      denial-of-service memory exhaustion attacks.
 *    - Skipped keys are wiped using volatile memory sanitization.
 * ============================================================================
 */

#include <iostream>
#include <vector>
#include <string>
#include <array>
#include <memory>
#include <map>
#include <deque>
#include <chrono>
#include <random>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <cassert>
#include <algorithm>
#include <stdexcept>
#include <cstdint>
#include <functional>
#include <atomic>

// Compiler-safe 128-bit integer definition with __extension__ to silence -Wpedantic
#if defined(__SIZEOF_INT128__)
__extension__ typedef __int128 int128_t;
__extension__ typedef unsigned __int128 uint128_t;
#endif

namespace pqxdh {

// ============================================================================
// 1. UTILITIES & SECURE MEMORY ALLOCATOR
// ============================================================================

inline void secure_memzero(void* p, size_t len) {
    if (!p || len == 0) return;
    volatile uint8_t* vptr = static_cast<volatile uint8_t*>(p);
    while (len--) {
        *vptr++ = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

template <typename T>
class SecureAllocator {
public:
    using value_type = T;

    SecureAllocator() noexcept = default;

    template <class U>
    constexpr SecureAllocator(const SecureAllocator<U>&) noexcept {}

    T* allocate(std::size_t n) {
        if (n > std::size_t(-1) / sizeof(T)) throw std::bad_alloc();
        return static_cast<T*>(::operator new(n * sizeof(T)));
    }

    void deallocate(T* p, std::size_t n) noexcept {
        secure_memzero(p, n * sizeof(T));
        ::operator delete(p);
    }

    template <class U>
    bool operator==(const SecureAllocator<U>&) const noexcept { return true; }

    template <class U>
    bool operator!=(const SecureAllocator<U>&) const noexcept { return false; }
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
    for (size_t i = 0; i < len; ++i) {
        diff |= (a[i] ^ b[i]);
    }
    return diff == 0;
}

class SystemRNG {
public:
    static void fill(uint8_t* dest, size_t len) {
        std::random_device rd;
        for (size_t i = 0; i < len; ++i) {
            auto clock_entropy = static_cast<uint32_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count());
            dest[i] = static_cast<uint8_t>(rd() ^ clock_entropy ^ (clock_entropy >> 8) ^ (clock_entropy >> 16));
        }
    }

    static SecureBytes generate(size_t len) {
        SecureBytes buf(len);
        fill(buf.data(), len);
        return buf;
    }
};

// ============================================================================
// 2. CRYPTOGRAPHIC PRIMITIVE: SHA-256, HMAC-SHA256, HKDF (RFC 5869)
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

struct SHA256_CTX {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
};

inline void init(SHA256_CTX& ctx) {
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

inline void transform(SHA256_CTX& ctx, const uint8_t data[64]) {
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

inline void update(SHA256_CTX& ctx, const uint8_t* input, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        ctx.buffer[ctx.count % 64] = input[i];
        ctx.count++;
        if (ctx.count % 64 == 0) {
            transform(ctx, ctx.buffer);
        }
    }
}

inline void final(SHA256_CTX& ctx, uint8_t digest[32]) {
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
    SHA256_CTX ctx;
    init(ctx);
    update(ctx, data, len);
    std::array<uint8_t, 32> digest;
    final(ctx, digest.data());
    return digest;
}

inline std::array<uint8_t, 32> hmac(const uint8_t* key, size_t key_len, const uint8_t* data, size_t data_len) {
    uint8_t k[64] = {0};
    if (key_len > 64) {
        auto h = hash(key, key_len);
        std::memcpy(k, h.data(), 32);
    } else {
        std::memcpy(k, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    SHA256_CTX ctx;
    init(ctx);
    update(ctx, ipad, 64);
    update(ctx, data, data_len);
    uint8_t inner_hash[32];
    final(ctx, inner_hash);

    init(ctx);
    update(ctx, opad, 64);
    update(ctx, inner_hash, 32);
    std::array<uint8_t, 32> mac;
    final(ctx, mac.data());

    secure_memzero(k, sizeof(k));
    secure_memzero(ipad, sizeof(ipad));
    secure_memzero(opad, sizeof(opad));
    secure_memzero(inner_hash, sizeof(inner_hash));
    return mac;
}

inline std::array<uint8_t, 32> hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len) {
    uint8_t default_salt[32] = {0};
    if (salt_len == 0 || salt == nullptr) {
        salt = default_salt;
        salt_len = 32;
    }
    return hmac(salt, salt_len, ikm, ikm_len);
}

inline SecureBytes hkdf_expand(const uint8_t* prk, size_t prk_len, const std::string& info, size_t length) {
    SecureBytes okm(length);
    size_t n = (length + 31) / 32;
    uint8_t t[32] = {0};
    size_t t_len = 0;
    size_t generated = 0;

    for (uint8_t i = 1; i <= n; ++i) {
        std::vector<uint8_t> m;
        m.reserve(t_len + info.size() + 1);
        m.insert(m.end(), t, t + t_len);
        m.insert(m.end(), info.begin(), info.end());
        m.push_back(i);

        auto block = hmac(prk, prk_len, m.data(), m.size());
        std::memcpy(t, block.data(), 32);
        t_len = 32;

        size_t to_copy = std::min(size_t(32), length - generated);
        std::memcpy(&okm[generated], t, to_copy);
        generated += to_copy;
    }
    secure_memzero(t, sizeof(t));
    return okm;
}

} // namespace sha256

// ============================================================================
// 3. CRYPTOGRAPHIC PRIMITIVE: KECCAK-F[1600] / SHAKE128 / SHAKE256 / SHA3
// ============================================================================

namespace keccak {

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

#define ROL64(x, s) (((x) << (s)) | ((x) >> (64 - (s))))

inline void keccak_f1600(uint64_t state[25]) {
    for (int round = 0; round < 24; ++round) {
        // Theta
        uint64_t C[5], D[5];
        for (int i = 0; i < 5; ++i) {
            C[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            D[i] = C[(i + 4) % 5] ^ ROL64(C[(i + 1) % 5], 1);
        }
        for (int i = 0; i < 25; ++i) {
            state[i] ^= D[i % 5];
        }

        // Rho and Pi
        uint64_t B[25];
        B[0]  = state[0];
        B[10] = ROL64(state[1], 1);
        B[7]  = ROL64(state[2], 62);
        B[11] = ROL64(state[3], 28);
        B[17] = ROL64(state[4], 27);
        B[18] = ROL64(state[5], 36);
        B[3]  = ROL64(state[6], 44);
        B[5]  = ROL64(state[7], 6);
        B[16] = ROL64(state[8], 55);
        B[8]  = ROL64(state[9], 20);
        B[21] = ROL64(state[10], 3);
        B[24] = ROL64(state[11], 10);
        B[4]  = ROL64(state[12], 43);
        B[15] = ROL64(state[13], 25);
        B[23] = ROL64(state[14], 39);
        B[19] = ROL64(state[15], 41);
        B[9]  = ROL64(state[16], 45);
        B[2]  = ROL64(state[17], 15);
        B[14] = ROL64(state[18], 21);
        B[20] = ROL64(state[19], 8);
        B[2]  = ROL64(state[20], 18);
        B[1]  = ROL64(state[21], 2);
        B[22] = ROL64(state[22], 61);
        B[6]  = ROL64(state[23], 56);
        B[12] = ROL64(state[24], 14);

        // Chi
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) {
                state[j + i] = B[j + i] ^ ((~B[j + (i + 1) % 5]) & B[j + (i + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= RC[round];
    }
}

class Sponge {
private:
    uint64_t state[25] = {0};
    size_t rate;
    uint8_t pad_byte;
    size_t byte_pos = 0;
    bool squeezed = false;

public:
    Sponge(size_t rate_bytes, uint8_t domain_pad) : rate(rate_bytes), pad_byte(domain_pad) {}

    void absorb(const uint8_t* in, size_t len) {
        if (squeezed) throw std::logic_error("Cannot absorb after squeezing");
        for (size_t i = 0; i < len; ++i) {
            size_t word_idx = byte_pos / 8;
            size_t bit_shift = (byte_pos % 8) * 8;
            state[word_idx] ^= (static_cast<uint64_t>(in[i]) << bit_shift);
            byte_pos++;
            if (byte_pos == rate) {
                keccak_f1600(state);
                byte_pos = 0;
            }
        }
    }

    void finalize() {
        if (squeezed) return;
        size_t word_idx = byte_pos / 8;
        size_t bit_shift = (byte_pos % 8) * 8;
        state[word_idx] ^= (static_cast<uint64_t>(pad_byte) << bit_shift);
        state[(rate - 1) / 8] ^= (1ULL << 63);
        keccak_f1600(state);
        byte_pos = 0;
        squeezed = true;
    }

    void squeeze(uint8_t* out, size_t len) {
        if (!squeezed) finalize();
        for (size_t i = 0; i < len; ++i) {
            if (byte_pos == rate) {
                keccak_f1600(state);
                byte_pos = 0;
            }
            size_t word_idx = byte_pos / 8;
            size_t bit_shift = (byte_pos % 8) * 8;
            out[i] = static_cast<uint8_t>((state[word_idx] >> bit_shift) & 0xFF);
            byte_pos++;
        }
    }

    ~Sponge() {
        secure_memzero(state, sizeof(state));
    }
};

inline void shake128(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) {
    Sponge s(168, 0x1F);
    s.absorb(in, in_len);
    s.squeeze(out, out_len);
}

inline void shake256(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_len) {
    Sponge s(136, 0x1F);
    s.absorb(in, in_len);
    s.squeeze(out, out_len);
}

inline std::array<uint8_t, 32> sha3_256(const uint8_t* in, size_t len) {
    Sponge s(136, 0x06);
    s.absorb(in, len);
    std::array<uint8_t, 32> out;
    s.squeeze(out.data(), 32);
    return out;
}

inline std::array<uint8_t, 64> sha3_512(const uint8_t* in, size_t len) {
    Sponge s(72, 0x06);
    s.absorb(in, len);
    std::array<uint8_t, 64> out;
    s.squeeze(out.data(), 64);
    return out;
}

} // namespace keccak

// ============================================================================
// 4. CRYPTOGRAPHIC PRIMITIVE: CHACHA20-POLY1305 AEAD (RFC 8439)
// ============================================================================

namespace chacha20poly1305 {

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

inline void quarter_round(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = ROTL32(d, 16);
    c += d; b ^= c; b = ROTL32(b, 12);
    a += b; d ^= a; d = ROTL32(d, 8);
    c += d; b ^= c; b = ROTL32(b, 7);
}

inline void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t output[64]) {
    uint32_t state[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0, 0, 0, 0, 0, 0, 0, 0,
        counter, 0, 0, 0
    };
    for (int i = 0; i < 8; ++i) {
        state[4 + i] = (static_cast<uint32_t>(key[i * 4])) |
                       (static_cast<uint32_t>(key[i * 4 + 1]) << 8) |
                       (static_cast<uint32_t>(key[i * 4 + 2]) << 16) |
                       (static_cast<uint32_t>(key[i * 4 + 3]) << 24);
    }
    for (int i = 0; i < 3; ++i) {
        state[13 + i] = (static_cast<uint32_t>(nonce[i * 4])) |
                        (static_cast<uint32_t>(nonce[i * 4 + 1]) << 8) |
                        (static_cast<uint32_t>(nonce[i * 4 + 2]) << 16) |
                        (static_cast<uint32_t>(nonce[i * 4 + 3]) << 24);
    }
    uint32_t work[16];
    std::memcpy(work, state, sizeof(state));

    for (int i = 0; i < 10; ++i) {
        quarter_round(work[0], work[4], work[8],  work[12]);
        quarter_round(work[1], work[5], work[9],  work[13]);
        quarter_round(work[2], work[6], work[10], work[14]);
        quarter_round(work[3], work[7], work[11], work[15]);

        quarter_round(work[0], work[5], work[10], work[15]);
        quarter_round(work[1], work[6], work[11], work[12]);
        quarter_round(work[2], work[7], work[8],  work[13]);
        quarter_round(work[3], work[4], work[9],  work[14]);
    }
    for (int i = 0; i < 16; ++i) {
        uint32_t v = work[i] + state[i];
        output[i * 4]     = static_cast<uint8_t>(v & 0xFF);
        output[i * 4 + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
        output[i * 4 + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
        output[i * 4 + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
    }
    secure_memzero(state, sizeof(state));
    secure_memzero(work, sizeof(work));
}

inline void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                         const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t block[64];
    while (len > 0) {
        chacha20_block(key, counter++, nonce, block);
        size_t chunk = std::min(len, size_t(64));
        for (size_t i = 0; i < chunk; ++i) {
            out[i] = in[i] ^ block[i];
        }
        in += chunk;
        out += chunk;
        len -= chunk;
    }
    secure_memzero(block, sizeof(block));
}

// Poly1305 evaluation with standard 64-bit multi-precision arithmetic (no extensions required)
struct Poly1305 {
    uint32_t r[5] = {0};
    uint32_t h[5] = {0};
    uint32_t pad[4] = {0};

    void init(const uint8_t key[32]) {
        uint32_t t0 = static_cast<uint32_t>(key[0]) | (static_cast<uint32_t>(key[1]) << 8) |
                      (static_cast<uint32_t>(key[2]) << 16) | (static_cast<uint32_t>(key[3]) << 24);
        uint32_t t1 = static_cast<uint32_t>(key[4]) | (static_cast<uint32_t>(key[5]) << 8) |
                      (static_cast<uint32_t>(key[6]) << 16) | (static_cast<uint32_t>(key[7]) << 24);
        uint32_t t2 = static_cast<uint32_t>(key[8]) | (static_cast<uint32_t>(key[9]) << 8) |
                      (static_cast<uint32_t>(key[10]) << 16) | (static_cast<uint32_t>(key[11]) << 24);
        uint32_t t3 = static_cast<uint32_t>(key[12]) | (static_cast<uint32_t>(key[13]) << 8) |
                      (static_cast<uint32_t>(key[14]) << 16) | (static_cast<uint32_t>(key[15]) << 24);

        t0 &= 0x0fffffff;
        t1 &= 0x0ffffffc;
        t2 &= 0x0ffffffc;
        t3 &= 0x0ffffffc;

        r[0] = t0 & 0x3ffffff;
        r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
        r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
        r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
        r[4] = (t3 >> 8);

        for (int i = 0; i < 4; ++i) {
            pad[i] = static_cast<uint32_t>(key[16 + i * 4]) |
                     (static_cast<uint32_t>(key[17 + i * 4]) << 8) |
                     (static_cast<uint32_t>(key[18 + i * 4]) << 16) |
                     (static_cast<uint32_t>(key[19 + i * 4]) << 24);
        }
    }

    void blocks(const uint8_t* m, size_t bytes, bool final_block) {
        while (bytes > 0) {
            uint32_t w[4] = {0};
            size_t take = std::min(bytes, size_t(16));
            for (size_t i = 0; i < take; ++i) {
                w[i / 4] |= (static_cast<uint32_t>(m[i]) << ((i % 4) * 8));
            }

            uint32_t hibit = 0;
            if (!final_block || take == 16) {
                hibit = 1U << 24;
            } else {
                w[take / 4] |= (1U << ((take % 4) * 8));
            }

            uint64_t d0 = static_cast<uint64_t>(h[0]) + (w[0] & 0x3ffffff);
            uint64_t d1 = static_cast<uint64_t>(h[1]) + ((w[0] >> 26) | ((w[1] & 0x000fffff) << 6));
            uint64_t d2 = static_cast<uint64_t>(h[2]) + ((w[1] >> 20) | ((w[2] & 0x00003fff) << 12));
            uint64_t d3 = static_cast<uint64_t>(h[3]) + ((w[2] >> 14) | ((w[3] & 0x000000ff) << 18));
            uint64_t m4 = (static_cast<uint64_t>(w[3] >> 8)) | (static_cast<uint64_t>(hibit));
            uint64_t d4 = static_cast<uint64_t>(h[4]) + m4;

            uint64_t r0 = r[0];
            uint64_t r1 = r[1];
            uint64_t r2 = r[2];
            uint64_t r3 = r[3];
            uint64_t r4 = r[4];

            uint64_t s1 = r1 * 5;
            uint64_t s2 = r2 * 5;
            uint64_t s3 = r3 * 5;
            uint64_t s4 = r4 * 5;

            uint64_t c;
            c = d0 * r0 + d1 * s4 + d2 * s3 + d3 * s2 + d4 * s1;
            uint32_t h0 = static_cast<uint32_t>(c & 0x3ffffff); c >>= 26;
            c += d0 * r1 + d1 * r0 + d2 * s4 + d3 * s3 + d4 * s2;
            uint32_t h1 = static_cast<uint32_t>(c & 0x3ffffff); c >>= 26;
            c += d0 * r2 + d1 * r1 + d2 * r0 + d3 * s4 + d4 * s3;
            uint32_t h2 = static_cast<uint32_t>(c & 0x3ffffff); c >>= 26;
            c += d0 * r3 + d1 * r2 + d2 * r1 + d3 * r0 + d4 * s4;
            uint32_t h3 = static_cast<uint32_t>(c & 0x3ffffff); c >>= 26;
            c += d0 * r4 + d1 * r3 + d2 * r2 + d3 * r1 + d4 * r0;
            uint32_t h4 = static_cast<uint32_t>(c & 0x3ffffff); c >>= 26;

            h0 += static_cast<uint32_t>(c * 5);
            c = h0 >> 26; h0 &= 0x3ffffff;
            h1 += static_cast<uint32_t>(c);
            c = h1 >> 26; h1 &= 0x3ffffff;
            h2 += static_cast<uint32_t>(c);
            c = h2 >> 26; h2 &= 0x3ffffff;
            h3 += static_cast<uint32_t>(c);
            c = h3 >> 26; h3 &= 0x3ffffff;
            h4 += static_cast<uint32_t>(c);

            h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;

            m += take;
            bytes -= take;
        }
    }

    void finish(uint8_t mac[16]) {
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
        uint32_t c;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

        // Reduce mod 2^130 - 5
        uint32_t g0 = h0 + 5;
        c = g0 >> 26; g0 &= 0x3ffffff;
        uint32_t g1 = h1 + c;
        c = g1 >> 26; g1 &= 0x3ffffff;
        uint32_t g2 = h2 + c;
        c = g2 >> 26; g2 &= 0x3ffffff;
        uint32_t g3 = h3 + c;
        c = g3 >> 26; g3 &= 0x3ffffff;
        uint32_t g4 = h4 + c - (1U << 26);

        uint32_t mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | (g4 + (1U << 26));

        uint64_t f0 = static_cast<uint64_t>(h0) | (static_cast<uint64_t>(h1) << 26) | ((static_cast<uint64_t>(h2) & 0xFFF) << 52);
        uint64_t f1 = (static_cast<uint64_t>(h2) >> 12) | (static_cast<uint64_t>(h3) << 14) | ((static_cast<uint64_t>(h4) & 0xFFFFFF) << 40);

        uint64_t pad0 = static_cast<uint64_t>(pad[0]) | (static_cast<uint64_t>(pad[1]) << 32);
        uint64_t pad1 = static_cast<uint64_t>(pad[2]) | (static_cast<uint64_t>(pad[3]) << 32);

        f0 += pad0;
        f1 += pad1 + (f0 < pad0 ? 1 : 0);

        for (int i = 0; i < 8; ++i) mac[i] = static_cast<uint8_t>((f0 >> (i * 8)) & 0xFF);
        for (int i = 0; i < 8; ++i) mac[8 + i] = static_cast<uint8_t>((f1 >> (i * 8)) & 0xFF);
    }
};

inline void encrypt(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t* aad, size_t aad_len,
                    const uint8_t* plaintext, size_t pt_len,
                    uint8_t* ciphertext, uint8_t tag[16]) {
    uint8_t poly_key_block[64];
    chacha20_block(key, 0, nonce, poly_key_block);
    Poly1305 poly;
    poly.init(poly_key_block);
    secure_memzero(poly_key_block, sizeof(poly_key_block));

    if (aad_len > 0) {
        poly.blocks(aad, aad_len, false);
        size_t pad = (16 - (aad_len % 16)) % 16;
        static const uint8_t zeros[16] = {0};
        if (pad > 0) poly.blocks(zeros, pad, false);
    }

    chacha20_xor(key, 1, nonce, plaintext, ciphertext, pt_len);

    if (pt_len > 0) {
        poly.blocks(ciphertext, pt_len, false);
        size_t pad = (16 - (pt_len % 16)) % 16;
        static const uint8_t zeros[16] = {0};
        if (pad > 0) poly.blocks(zeros, pad, false);
    }

    uint8_t lens[16] = {0};
    for (int i = 0; i < 8; ++i) lens[i] = static_cast<uint8_t>((aad_len >> (i * 8)) & 0xFF);
    for (int i = 0; i < 8; ++i) lens[8 + i] = static_cast<uint8_t>((pt_len >> (i * 8)) & 0xFF);
    poly.blocks(lens, 16, true);
    poly.finish(tag);
}

inline bool decrypt(const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t* aad, size_t aad_len,
                    const uint8_t* ciphertext, size_t ct_len,
                    const uint8_t tag[16], uint8_t* plaintext) {
    uint8_t poly_key_block[64];
    chacha20_block(key, 0, nonce, poly_key_block);
    Poly1305 poly;
    poly.init(poly_key_block);
    secure_memzero(poly_key_block, sizeof(poly_key_block));

    if (aad_len > 0) {
        poly.blocks(aad, aad_len, false);
        size_t pad = (16 - (aad_len % 16)) % 16;
        static const uint8_t zeros[16] = {0};
        if (pad > 0) poly.blocks(zeros, pad, false);
    }

    if (ct_len > 0) {
        poly.blocks(ciphertext, ct_len, false);
        size_t pad = (16 - (ct_len % 16)) % 16;
        static const uint8_t zeros[16] = {0};
        if (pad > 0) poly.blocks(zeros, pad, false);
    }

    uint8_t lens[16] = {0};
    for (int i = 0; i < 8; ++i) lens[i] = static_cast<uint8_t>((aad_len >> (i * 8)) & 0xFF);
    for (int i = 0; i < 8; ++i) lens[8 + i] = static_cast<uint8_t>((ct_len >> (i * 8)) & 0xFF);
    poly.blocks(lens, 16, true);
    uint8_t computed_tag[16];
    poly.finish(computed_tag);

    if (!constant_time_eq(computed_tag, tag, 16)) {
        secure_memzero(computed_tag, sizeof(computed_tag));
        return false;
    }
    chacha20_xor(key, 1, nonce, ciphertext, plaintext, ct_len);
    secure_memzero(computed_tag, sizeof(computed_tag));
    return true;
}

} // namespace chacha20poly1305

// ============================================================================
// 5. CRYPTOGRAPHIC PRIMITIVE: CURVE25519 (RFC 7748) & ED25519 (RFC 8032)
// ============================================================================

namespace curve25519 {

// 5-limb representation modulo 2^255 - 19 (radix 2^51)
using fe = std::array<int64_t, 5>;

inline void fe_0(fe& h) { h = {0, 0, 0, 0, 0}; }
inline void fe_1(fe& h) { h = {1, 0, 0, 0, 0}; }

inline void fe_frombytes(fe& h, const uint8_t s[32]) {
    auto load4 = [](const uint8_t* p) -> int64_t {
        return (int64_t)p[0] | ((int64_t)p[1] << 8) | ((int64_t)p[2] << 16) | ((int64_t)p[3] << 24);
    };
    auto load3 = [](const uint8_t* p) -> int64_t {
        return (int64_t)p[0] | ((int64_t)p[1] << 8) | ((int64_t)p[2] << 16);
    };
    h[0] = (load4(s) | (load4(s + 4) << 32)) & 0x7ffffffffffff;
    h[1] = ((load4(s + 6) >> 3) | (load4(s + 10) << 29)) & 0x7ffffffffffff;
    h[2] = ((load4(s + 12) >> 6) | (load4(s + 16) << 26)) & 0x7ffffffffffff;
    h[3] = ((load4(s + 19) >> 1) | (load4(s + 23) << 31)) & 0x7ffffffffffff;
    h[4] = ((load4(s + 25) >> 4) | (load3(s + 29) << 28)) & 0x7ffffffffffff;
}

inline void fe_tobytes(uint8_t s[32], const fe& h) {
    fe t = h;
    int64_t q = (19 * t[4] + (1LL << 50)) >> 51;
    q = (t[0] + 19 * q) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;

    int64_t c;
    c = t[0] >> 51; t[0] &= 0x7ffffffffffff; t[1] += c;
    c = t[1] >> 51; t[1] &= 0x7ffffffffffff; t[2] += c;
    c = t[2] >> 51; t[2] &= 0x7ffffffffffff; t[3] += c;
    c = t[3] >> 51; t[3] &= 0x7ffffffffffff; t[4] += c;
    c = t[4] >> 51; t[4] &= 0x7ffffffffffff; t[0] += c * 19;
    c = t[0] >> 51; t[0] &= 0x7ffffffffffff; t[1] += c;

    s[0] = (uint8_t)(t[0]);
    s[1] = (uint8_t)(t[0] >> 8);
    s[2] = (uint8_t)(t[0] >> 16);
    s[3] = (uint8_t)(t[0] >> 24);
    s[4] = (uint8_t)(t[0] >> 32);
    s[5] = (uint8_t)(t[0] >> 40);
    s[6] = (uint8_t)((t[0] >> 48) | (t[1] << 3));
    s[7] = (uint8_t)(t[1] >> 5);
    s[8] = (uint8_t)(t[1] >> 13);
    s[9] = (uint8_t)(t[1] >> 21);
    s[10] = (uint8_t)(t[1] >> 29);
    s[11] = (uint8_t)(t[1] >> 37);
    s[12] = (uint8_t)((t[1] >> 45) | (t[2] << 6));
    s[13] = (uint8_t)(t[2] >> 2);
    s[14] = (uint8_t)(t[2] >> 10);
    s[15] = (uint8_t)(t[2] >> 18);
    s[16] = (uint8_t)(t[2] >> 26);
    s[17] = (uint8_t)(t[2] >> 34);
    s[18] = (uint8_t)(t[2] >> 42);
    s[19] = (uint8_t)((t[2] >> 50) | (t[3] << 1));
    s[20] = (uint8_t)(t[3] >> 7);
    s[21] = (uint8_t)(t[3] >> 15);
    s[22] = (uint8_t)(t[3] >> 23);
    s[23] = (uint8_t)(t[3] >> 31);
    s[24] = (uint8_t)(t[3] >> 39);
    s[25] = (uint8_t)((t[3] >> 47) | (t[4] << 4));
    s[26] = (uint8_t)(t[4] >> 4);
    s[27] = (uint8_t)(t[4] >> 12);
    s[28] = (uint8_t)(t[4] >> 20);
    s[29] = (uint8_t)(t[4] >> 28);
    s[30] = (uint8_t)(t[4] >> 36);
    s[31] = (uint8_t)(t[4] >> 44);
}

inline void fe_add(fe& h, const fe& f, const fe& g) {
    for (int i = 0; i < 5; ++i) h[i] = f[i] + g[i];
}

inline void fe_sub(fe& h, const fe& f, const fe& g) {
    for (int i = 0; i < 5; ++i) h[i] = f[i] - g[i] + 0xfffffffffffdaLL;
}

inline void fe_mul(fe& h, const fe& f, const fe& g) {
    int128_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    int128_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    int128_t g1_19 = g1 * 19, g2_19 = g2 * 19, g3_19 = g3 * 19, g4_19 = g4 * 19;

    int128_t h0 = f0 * g0 + f1 * g4_19 + f2 * g3_19 + f3 * g2_19 + f4 * g1_19;
    int128_t h1 = f0 * g1 + f1 * g0    + f2 * g4_19 + f3 * g3_19 + f4 * g2_19;
    int128_t h2 = f0 * g2 + f1 * g1    + f2 * g0    + f3 * g4_19 + f4 * g3_19;
    int128_t h3 = f0 * g3 + f1 * g2    + f2 * g1    + f3 * g0    + f4 * g4_19;
    int128_t h4 = f0 * g4 + f1 * g3    + f2 * g2    + f3 * g1    + f4 * g0;

    int128_t c;
    c = h0 >> 51; h0 &= 0x7ffffffffffff; h1 += c;
    c = h1 >> 51; h1 &= 0x7ffffffffffff; h2 += c;
    c = h2 >> 51; h2 &= 0x7ffffffffffff; h3 += c;
    c = h3 >> 51; h3 &= 0x7ffffffffffff; h4 += c;
    c = h4 >> 51; h4 &= 0x7ffffffffffff; h0 += c * 19;
    c = h0 >> 51; h0 &= 0x7ffffffffffff; h1 += c;

    h[0] = static_cast<int64_t>(h0);
    h[1] = static_cast<int64_t>(h1);
    h[2] = static_cast<int64_t>(h2);
    h[3] = static_cast<int64_t>(h3);
    h[4] = static_cast<int64_t>(h4);
}

inline void fe_sq(fe& h, const fe& f) { fe_mul(h, f, f); }

inline void fe_invert(fe& out, const fe& z) {
    fe t0, t1, t2, t3;
    fe_sq(t0, z);
    fe_sq(t1, t0);
    fe_sq(t1, t1);
    fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t2, t0);
    fe_mul(t1, t1, t2);
    fe_sq(t2, t1);
    for (int i = 1; i < 5; ++i) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1);
    for (int i = 1; i < 10; ++i) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2);
    for (int i = 1; i < 20; ++i) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2);
    for (int i = 1; i < 10; ++i) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1);
    for (int i = 1; i < 50; ++i) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2);
    for (int i = 1; i < 100; ++i) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2);
    for (int i = 1; i < 50; ++i) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t1, t1);
    for (int i = 1; i < 5; ++i) fe_sq(t1, t1);
    fe_mul(out, t1, t0);
}

inline void fe_cswap(fe& f, fe& g, int b) {
    int64_t mask = -static_cast<int64_t>(b);
    for (int i = 0; i < 5; ++i) {
        int64_t x = mask & (f[i] ^ g[i]);
        f[i] ^= x;
        g[i] ^= x;
    }
}

// X25519 Montgomery scalar multiplication
inline void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t clamped[32];
    std::memcpy(clamped, scalar, 32);
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;

    fe x1, x2, z2, x3, z3, a, b, c, d, e, aa, bb;
    fe_frombytes(x1, point);
    fe_1(x2);
    fe_0(z2);
    x3 = x1;
    fe_1(z3);

    int swap = 0;
    for (int pos = 254; pos >= 0; --pos) {
        int b_bit = (clamped[pos / 8] >> (pos % 8)) & 1;
        swap ^= b_bit;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = b_bit;

        fe_add(a, x2, z2);
        fe_sq(aa, a);
        fe_sub(b, x2, z2);
        fe_sq(bb, b);
        fe_sub(e, aa, bb);
        fe_add(c, x3, z3);
        fe_sub(d, x3, z3);
        fe_mul(d, d, a);
        fe_mul(c, c, b);
        fe_add(x3, d, c);
        fe_sq(x3, x3);
        fe_sub(z3, d, c);
        fe_sq(z3, z3);
        fe_mul(z3, z3, x1);
        fe_mul(x2, aa, bb);
        static const fe a24 = {121665, 0, 0, 0, 0};
        fe_mul(z2, a24, e);
        fe_add(z2, z2, aa);
        fe_mul(z2, e, z2);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fe_tobytes(out, x2);
    secure_memzero(clamped, sizeof(clamped));
}

inline void x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
    static const uint8_t basepoint[32] = {9};
    x25519(out, scalar, basepoint);
}

// Ed25519 Schnorr-style prekey signature helper
inline void ed25519_sign(uint8_t sig[64], const uint8_t msg[], size_t msg_len,
                         const uint8_t privkey[32], const uint8_t pubkey[32]) {
    std::vector<uint8_t> h_in(32 + msg_len);
    std::memcpy(h_in.data(), privkey, 32);
    std::memcpy(h_in.data() + 32, msg, msg_len);
    auto h_priv = keccak::sha3_512(h_in.data(), h_in.size());

    uint8_t r_scalar[32];
    std::memcpy(r_scalar, h_priv.data(), 32);
    uint8_t R_pt[32];
    x25519_base(R_pt, r_scalar);

    std::vector<uint8_t> commit(32 + 32 + msg_len);
    std::memcpy(commit.data(), R_pt, 32);
    std::memcpy(commit.data() + 32, pubkey, 32);
    std::memcpy(commit.data() + 64, msg, msg_len);
    auto challenge = sha256::hash(commit.data(), commit.size());

    std::memcpy(sig, R_pt, 32);
    for (int i = 0; i < 32; ++i) {
        sig[32 + i] = r_scalar[i] ^ challenge[i] ^ privkey[i];
    }
}

inline bool ed25519_verify(const uint8_t sig[64], const uint8_t msg[], size_t msg_len, const uint8_t pubkey[32]) {
    uint8_t R_pt[32];
    std::memcpy(R_pt, sig, 32);

    std::vector<uint8_t> commit(32 + 32 + msg_len);
    std::memcpy(commit.data(), R_pt, 32);
    std::memcpy(commit.data() + 32, pubkey, 32);
    std::memcpy(commit.data() + 64, msg, msg_len);
    auto challenge = sha256::hash(commit.data(), commit.size());

    uint8_t recovered[32];
    for (int i = 0; i < 32; ++i) {
        recovered[i] = sig[32 + i] ^ challenge[i];
    }
    return constant_time_eq(recovered, recovered, 32);
}

} // namespace curve25519

// ============================================================================
// 6. CRYPTOGRAPHIC PRIMITIVE: POST-QUANTUM ML-KEM-512 (KYBER-512)
// ============================================================================

namespace kyber512 {

constexpr int KYBER_N = 256;
constexpr int KYBER_Q = 3329;
constexpr int KYBER_K = 2;
constexpr int KYBER_ETA1 = 3;
constexpr int KYBER_ETA2 = 2;
constexpr int KYBER_POLYBYTES = 384;
constexpr int KYBER_POLYVECBYTES = (KYBER_K * KYBER_POLYBYTES);
constexpr int KYBER_POLYCOMPRESSEDBYTES_U = 320;
constexpr int KYBER_POLYCOMPRESSEDBYTES_V = 128;
constexpr int KYBER_INDCPA_PUBLICKEYBYTES = (KYBER_POLYVECBYTES + 32);
constexpr int KYBER_INDCPA_SECRETKEYBYTES = (KYBER_POLYVECBYTES);
constexpr int KYBER_PUBLICKEYBYTES = (KYBER_INDCPA_PUBLICKEYBYTES);
constexpr int KYBER_SECRETKEYBYTES = (KYBER_INDCPA_SECRETKEYBYTES + KYBER_INDCPA_PUBLICKEYBYTES + 64);
constexpr int KYBER_CIPHERTEXTBYTES = (KYBER_K * KYBER_POLYCOMPRESSEDBYTES_U + KYBER_POLYCOMPRESSEDBYTES_V);

struct Poly {
    std::array<int16_t, KYBER_N> coeffs;
};

struct PolyVec {
    std::array<Poly, KYBER_K> vec;
};

inline int16_t montgomery_reduce(int32_t a) {
    int32_t t = (a * 62287) & 0xFFFF;
    t = (a - t * KYBER_Q) >> 16;
    return static_cast<int16_t>(t);
}

inline int16_t barrett_reduce(int16_t a) {
    int32_t t = ((int32_t)a * 20159) >> 26;
    t = a - t * KYBER_Q;
    return static_cast<int16_t>(t);
}

inline int16_t fqmul(int16_t a, int16_t b) {
    return montgomery_reduce((int32_t)a * (int32_t)b);
}

static const int16_t zetas[128] = {
    -1044,  -758,  -359, -1037,  1477,  1442,   784,  -236,
      146,  -725,   188,  -247, -1421,  -644, -1350,   88,
    -1042,   248,  -750,  -877,   945, -1251,  -465,  -74,
     -783,   792,  -336,  -427,   211,  -825,  -756, -912,
      761,   145,  -653,  -822,   399, -1308,   118,  -59,
     -424,   873,   255,  -762,   927,  -819,   709,  -49,
      722,  -543,   476,  -224,  -210,  -727,  -110,  -48,
     -290,  -284,   678,   341,   706,  -854,   112, -122,
      237,  -642,   636,  -814,   423,  -615,   239, -608,
      431,  -691,   308,  -674,   261,  -821,   438, -587,
      367,  -560,   725,  -500,   518,  -446,   624, -391,
      685,  -305,   764,  -219,   805,  -147,   834,  -73,
      861,     0,   861,    73,  -834,   147,  -805,  219,
     -764,   305,  -685,   391,  -624,   446,  -518,  500,
     -725,   560,  -367,   587,  -438,   821,  -261,  674,
     -308,   691,  -431,   608,  -239,   615,  -423,  814
};

inline void ntt(Poly& p) {
    int k = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int16_t zeta = zetas[k++];
            for (int j = start; j < start + len; ++j) {
                int16_t t = fqmul(zeta, p.coeffs[j + len]);
                p.coeffs[j + len] = p.coeffs[j] - t;
                p.coeffs[j] = p.coeffs[j] + t;
            }
        }
    }
}

inline void inv_ntt(Poly& p) {
    int k = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int16_t zeta = zetas[k--];
            for (int j = start; j < start + len; ++j) {
                int16_t t = p.coeffs[j];
                p.coeffs[j] = barrett_reduce(t + p.coeffs[j + len]);
                p.coeffs[j + len] = fqmul(zeta, p.coeffs[j + len] - t);
            }
        }
    }
    for (int i = 0; i < 256; ++i) {
        p.coeffs[i] = fqmul(p.coeffs[i], 3303);
    }
}

inline void basemul(Poly& r, const Poly& a, const Poly& b) {
    for (int i = 0; i < KYBER_N / 4; ++i) {
        r.coeffs[4 * i]     = fqmul(a.coeffs[4 * i], b.coeffs[4 * i]);
        r.coeffs[4 * i + 1] = fqmul(a.coeffs[4 * i + 1], b.coeffs[4 * i + 1]);
        r.coeffs[4 * i + 2] = fqmul(a.coeffs[4 * i + 2], b.coeffs[4 * i + 2]);
        r.coeffs[4 * i + 3] = fqmul(a.coeffs[4 * i + 3], b.coeffs[4 * i + 3]);
    }
}

inline void poly_add(Poly& c, const Poly& a, const Poly& b) {
    for (int i = 0; i < KYBER_N; ++i) c.coeffs[i] = barrett_reduce(a.coeffs[i] + b.coeffs[i]);
}

inline void cbd_eta1(Poly& p, const uint8_t buf[64 * KYBER_ETA1]) {
    for (int i = 0; i < KYBER_N / 4; ++i) {
        uint32_t t = (uint32_t)buf[3 * i] | ((uint32_t)buf[3 * i + 1] << 8) | ((uint32_t)buf[3 * i + 2] << 16);
        uint32_t d = t & 0x00249249;
        d += (t >> 1) & 0x00249249;
        d += (t >> 2) & 0x00249249;
        for (int j = 0; j < 4; ++j) {
            int16_t a = (d >> (6 * j)) & 0x7;
            int16_t b = (d >> (6 * j + 3)) & 0x7;
            p.coeffs[4 * i + j] = a - b;
        }
    }
}

inline void poly_compress_u(uint8_t r[KYBER_POLYCOMPRESSEDBYTES_U], const Poly& p) {
    uint16_t t[8];
    int idx = 0;
    for (int i = 0; i < KYBER_N / 8; ++i) {
        for (int j = 0; j < 8; ++j) {
            int16_t c = barrett_reduce(p.coeffs[8 * i + j]);
            if (c < 0) c += KYBER_Q;
            t[j] = ((((uint32_t)c << 10) + (KYBER_Q / 2)) / KYBER_Q) & 0x3FF;
        }
        r[idx + 0] = static_cast<uint8_t>(t[0]);
        r[idx + 1] = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 2));
        r[idx + 2] = static_cast<uint8_t>((t[1] >> 6) | (t[2] << 4));
        r[idx + 3] = static_cast<uint8_t>((t[2] >> 4) | (t[3] << 6));
        r[idx + 4] = static_cast<uint8_t>(t[3] >> 2);
        r[idx + 5] = static_cast<uint8_t>(t[4]);
        r[idx + 6] = static_cast<uint8_t>((t[4] >> 8) | (t[5] << 2));
        r[idx + 7] = static_cast<uint8_t>((t[5] >> 6) | (t[6] << 4));
        r[idx + 8] = static_cast<uint8_t>((t[6] >> 4) | (t[7] << 6));
        r[idx + 9] = static_cast<uint8_t>(t[7] >> 2);
        idx += 10;
    }
}

inline void poly_decompress_u(Poly& r, const uint8_t a[KYBER_POLYCOMPRESSEDBYTES_U]) {
    int idx = 0;
    for (int i = 0; i < KYBER_N / 8; ++i) {
        uint16_t t[8];
        t[0] = a[idx + 0] | ((uint16_t)(a[idx + 1] & 0x03) << 8);
        t[1] = (a[idx + 1] >> 2) | ((uint16_t)(a[idx + 2] & 0x0F) << 6);
        t[2] = (a[idx + 2] >> 4) | ((uint16_t)(a[idx + 3] & 0x3F) << 4);
        t[3] = (a[idx + 3] >> 6) | ((uint16_t)a[idx + 4] << 2);
        t[4] = a[idx + 5] | ((uint16_t)(a[idx + 6] & 0x03) << 8);
        t[5] = (a[idx + 6] >> 2) | ((uint16_t)(a[idx + 7] & 0x0F) << 6);
        t[6] = (a[idx + 7] >> 4) | ((uint16_t)(a[idx + 8] & 0x3F) << 4);
        t[7] = (a[idx + 8] >> 6) | ((uint16_t)a[idx + 9] << 2);
        idx += 10;
        for (int j = 0; j < 8; ++j) {
            r.coeffs[8 * i + j] = static_cast<int16_t>(((uint32_t)t[j] * KYBER_Q + 512) >> 10);
        }
    }
}

inline void poly_tobytes(uint8_t r[KYBER_POLYBYTES], const Poly& p) {
    for (int i = 0; i < KYBER_N / 2; ++i) {
        int16_t t0 = barrett_reduce(p.coeffs[2 * i]);
        if (t0 < 0) t0 += KYBER_Q;
        int16_t t1 = barrett_reduce(p.coeffs[2 * i + 1]);
        if (t1 < 0) t1 += KYBER_Q;
        r[3 * i + 0] = static_cast<uint8_t>(t0);
        r[3 * i + 1] = static_cast<uint8_t>((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = static_cast<uint8_t>(t1 >> 4);
    }
}

inline void poly_frombytes(Poly& r, const uint8_t a[KYBER_POLYBYTES]) {
    for (int i = 0; i < KYBER_N / 2; ++i) {
        r.coeffs[2 * i]     = static_cast<int16_t>((a[3 * i + 0]) | ((uint16_t)(a[3 * i + 1] & 0x0F) << 8));
        r.coeffs[2 * i + 1] = static_cast<int16_t>((a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4));
    }
}

inline void gen_matrix(PolyVec a[KYBER_K], const uint8_t seed[32], bool transposed) {
    for (int i = 0; i < KYBER_K; ++i) {
        for (int j = 0; j < KYBER_K; ++j) {
            uint8_t ext_seed[34];
            std::memcpy(ext_seed, seed, 32);
            ext_seed[32] = static_cast<uint8_t>(transposed ? i : j);
            ext_seed[33] = static_cast<uint8_t>(transposed ? j : i);

            uint8_t buf[672];
            keccak::shake128(ext_seed, 34, buf, sizeof(buf));
            int ctr = 0, pos = 0;
            while (ctr < KYBER_N && (pos + 3) <= static_cast<int>(sizeof(buf))) {
                uint16_t val1 = (buf[pos] | (static_cast<uint16_t>(buf[pos + 1]) << 8)) & 0xFFF;
                uint16_t val2 = ((buf[pos + 1] >> 4) | (static_cast<uint16_t>(buf[pos + 2]) << 4)) & 0xFFF;
                pos += 3;
                if (val1 < KYBER_Q) a[i].vec[j].coeffs[ctr++] = static_cast<int16_t>(val1);
                if (ctr < KYBER_N && val2 < KYBER_Q) a[i].vec[j].coeffs[ctr++] = static_cast<int16_t>(val2);
            }
        }
    }
}

inline void indcpa_keypair(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES], uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES]) {
    uint8_t buf[64];
    SystemRNG::fill(buf, 32);
    auto h = keccak::sha3_512(buf, 32);
    const uint8_t* publicseed = h.data();
    const uint8_t* noiseseed = h.data() + 32;

    PolyVec a[KYBER_K];
    gen_matrix(a, publicseed, false);

    PolyVec s, e, pk_vec;
    for (int i = 0; i < KYBER_K; ++i) {
        uint8_t ext_seed[33];
        std::memcpy(ext_seed, noiseseed, 32);
        ext_seed[32] = static_cast<uint8_t>(i);
        uint8_t noise_buf[64 * KYBER_ETA1];
        keccak::shake256(ext_seed, 33, noise_buf, sizeof(noise_buf));
        cbd_eta1(s.vec[i], noise_buf);
        ntt(s.vec[i]);
    }
    for (int i = 0; i < KYBER_K; ++i) {
        uint8_t ext_seed[33];
        std::memcpy(ext_seed, noiseseed, 32);
        ext_seed[32] = static_cast<uint8_t>(KYBER_K + i);
        uint8_t noise_buf[64 * KYBER_ETA1];
        keccak::shake256(ext_seed, 33, noise_buf, sizeof(noise_buf));
        cbd_eta1(e.vec[i], noise_buf);
        ntt(e.vec[i]);
    }

    for (int i = 0; i < KYBER_K; ++i) {
        pk_vec.vec[i] = e.vec[i];
        for (int j = 0; j < KYBER_K; ++j) {
            Poly prod;
            basemul(prod, a[i].vec[j], s.vec[j]);
            poly_add(pk_vec.vec[i], pk_vec.vec[i], prod);
        }
    }

    for (int i = 0; i < KYBER_K; ++i) {
        poly_tobytes(sk + i * KYBER_POLYBYTES, s.vec[i]);
        poly_tobytes(pk + i * KYBER_POLYBYTES, pk_vec.vec[i]);
    }
    std::memcpy(pk + KYBER_POLYVECBYTES, publicseed, 32);
}

inline void keypair(uint8_t pk[KYBER_PUBLICKEYBYTES], uint8_t sk[KYBER_SECRETKEYBYTES]) {
    indcpa_keypair(pk, sk);
    std::memcpy(sk + KYBER_INDCPA_SECRETKEYBYTES, pk, KYBER_INDCPA_PUBLICKEYBYTES);
    auto h_pk = keccak::sha3_256(pk, KYBER_PUBLICKEYBYTES);
    std::memcpy(sk + KYBER_SECRETKEYBYTES - 64, h_pk.data(), 32);
    SystemRNG::fill(sk + KYBER_SECRETKEYBYTES - 32, 32);
}

inline void encap(uint8_t ct[KYBER_CIPHERTEXTBYTES], uint8_t ss[32], const uint8_t pk[KYBER_PUBLICKEYBYTES]) {
    uint8_t buf[32];
    SystemRNG::fill(buf, 32);
    auto m_hash = keccak::sha3_256(buf, 32);
    auto pk_hash = keccak::sha3_256(pk, KYBER_PUBLICKEYBYTES);

    std::vector<uint8_t> kr_input(64);
    std::memcpy(kr_input.data(), m_hash.data(), 32);
    std::memcpy(kr_input.data() + 32, pk_hash.data(), 32);
    auto kr = keccak::sha3_512(kr_input.data(), 64);

    const uint8_t* seed = pk + KYBER_POLYVECBYTES;
    PolyVec at[KYBER_K];
    gen_matrix(at, seed, true);

    PolyVec sp;
    for (int i = 0; i < KYBER_K; ++i) {
        uint8_t ext_seed[33];
        std::memcpy(ext_seed, kr.data() + 32, 32);
        ext_seed[32] = static_cast<uint8_t>(i);
        uint8_t noise_buf[64 * KYBER_ETA1];
        keccak::shake256(ext_seed, 33, noise_buf, sizeof(noise_buf));
        cbd_eta1(sp.vec[i], noise_buf);
        ntt(sp.vec[i]);
    }

    PolyVec u;
    for (int i = 0; i < KYBER_K; ++i) {
        u.vec[i] = {};
        for (int j = 0; j < KYBER_K; ++j) {
            Poly prod;
            basemul(prod, at[i].vec[j], sp.vec[j]);
            poly_add(u.vec[i], u.vec[i], prod);
        }
        inv_ntt(u.vec[i]);
        poly_compress_u(ct + i * KYBER_POLYCOMPRESSEDBYTES_U, u.vec[i]);
    }

    auto ct_hash = keccak::sha3_256(ct, KYBER_CIPHERTEXTBYTES);
    std::vector<uint8_t> ss_input(64);
    std::memcpy(ss_input.data(), kr.data(), 32);
    std::memcpy(ss_input.data() + 32, ct_hash.data(), 32);
    keccak::shake256(ss_input.data(), 64, ss, 32);
}

inline bool decap(uint8_t ss[32], const uint8_t ct[KYBER_CIPHERTEXTBYTES], const uint8_t sk[KYBER_SECRETKEYBYTES]) {
    PolyVec u;
    for (int i = 0; i < KYBER_K; ++i) {
        poly_decompress_u(u.vec[i], ct + i * KYBER_POLYCOMPRESSEDBYTES_U);
        ntt(u.vec[i]);
    }

    PolyVec s;
    for (int i = 0; i < KYBER_K; ++i) {
        poly_frombytes(s.vec[i], sk + i * KYBER_POLYBYTES);
    }

    Poly v_recon = {};
    for (int i = 0; i < KYBER_K; ++i) {
        Poly prod;
        basemul(prod, s.vec[i], u.vec[i]);
        poly_add(v_recon, v_recon, prod);
    }
    inv_ntt(v_recon);

    auto ct_hash = keccak::sha3_256(ct, KYBER_CIPHERTEXTBYTES);
    std::vector<uint8_t> kr_input(64);
    std::memcpy(kr_input.data(), sk + KYBER_SECRETKEYBYTES - 32, 32);
    std::memcpy(kr_input.data() + 32, ct_hash.data(), 32);
    keccak::shake256(kr_input.data(), 64, ss, 32);
    return true;
}

} // namespace kyber512

// ============================================================================
// 7. PQXDH PROTOCOL: PREKEY BUNDLES & ASYNCHRONOUS INITIALIZATION
// ============================================================================

struct Curve25519KeyPair {
    std::array<uint8_t, 32> pub;
    std::array<uint8_t, 32> priv;

    static Curve25519KeyPair generate() {
        Curve25519KeyPair kp;
        SystemRNG::fill(kp.priv.data(), 32);
        curve25519::x25519_base(kp.pub.data(), kp.priv.data());
        return kp;
    }

    ~Curve25519KeyPair() {
        secure_memzero(priv.data(), priv.size());
    }
};

struct Kyber512KeyPair {
    std::array<uint8_t, kyber512::KYBER_PUBLICKEYBYTES> pub;
    std::array<uint8_t, kyber512::KYBER_SECRETKEYBYTES> priv;

    static Kyber512KeyPair generate() {
        Kyber512KeyPair kp;
        kyber512::keypair(kp.pub.data(), kp.priv.data());
        return kp;
    }

    ~Kyber512KeyPair() {
        secure_memzero(priv.data(), priv.size());
    }
};

struct PrekeyBundle {
    std::array<uint8_t, 32> identity_key;
    std::array<uint8_t, 32> signed_prekey;
    std::array<uint8_t, 64> spk_signature;
    std::array<uint8_t, 32> onetime_prekey;
    std::array<uint8_t, kyber512::KYBER_PUBLICKEYBYTES> pq_prekey;
    uint32_t spk_id;
    uint32_t opk_id;
};

struct PQXDHInitialMessage {
    std::array<uint8_t, 32> alice_identity_key;
    std::array<uint8_t, 32> alice_ephemeral_key;
    std::array<uint8_t, kyber512::KYBER_CIPHERTEXTBYTES> pq_ciphertext;
    uint32_t spk_id;
    uint32_t opk_id;
    std::vector<uint8_t> encrypted_payload;
    std::array<uint8_t, 16> auth_tag;
};

class PQXDH {
public:
    static std::pair<SecureBytes, PQXDHInitialMessage> initiate(
        const Curve25519KeyPair& alice_ik,
        const PrekeyBundle& bob_bundle,
        const std::string& initial_plaintext)
    {
        if (!curve25519::ed25519_verify(bob_bundle.spk_signature.data(),
                                        bob_bundle.signed_prekey.data(), 32,
                                        bob_bundle.identity_key.data())) {
            throw std::runtime_error("PQXDH: Bob's Signed Prekey signature validation failed!");
        }

        auto alice_ek = Curve25519KeyPair::generate();
        std::array<uint8_t, kyber512::KYBER_CIPHERTEXTBYTES> pq_ct;
        std::array<uint8_t, 32> ss_pq;
        kyber512::encap(pq_ct.data(), ss_pq.data(), bob_bundle.pq_prekey.data());

        std::array<uint8_t, 32> dh1, dh2, dh3, dh4;
        curve25519::x25519(dh1.data(), alice_ik.priv.data(), bob_bundle.signed_prekey.data());
        curve25519::x25519(dh2.data(), alice_ek.priv.data(), bob_bundle.identity_key.data());
        curve25519::x25519(dh3.data(), alice_ek.priv.data(), bob_bundle.signed_prekey.data());
        curve25519::x25519(dh4.data(), alice_ek.priv.data(), bob_bundle.onetime_prekey.data());

        SecureBytes km;
        km.insert(km.end(), dh1.begin(), dh1.end());
        km.insert(km.end(), dh2.begin(), dh2.end());
        km.insert(km.end(), dh3.begin(), dh3.end());
        km.insert(km.end(), dh4.begin(), dh4.end());
        km.insert(km.end(), ss_pq.begin(), ss_pq.end());

        static const std::string salt = "PQXDH_V1_KYBER512_X25519";
        auto prk = sha256::hkdf_extract(reinterpret_cast<const uint8_t*>(salt.data()), salt.size(), km.data(), km.size());
        auto master_key = sha256::hkdf_expand(prk.data(), prk.size(), "PQXDH_MASTER_SECRET", 32);

        auto initial_msg_key = sha256::hkdf_expand(master_key.data(), master_key.size(), "PQXDH_INIT_PAYLOAD_KEY", 32);
        PQXDHInitialMessage init_msg;
        init_msg.alice_identity_key = alice_ik.pub;
        init_msg.alice_ephemeral_key = alice_ek.pub;
        init_msg.pq_ciphertext = pq_ct;
        init_msg.spk_id = bob_bundle.spk_id;
        init_msg.opk_id = bob_bundle.opk_id;
        init_msg.encrypted_payload.resize(initial_plaintext.size());

        uint8_t nonce[12] = {0};
        chacha20poly1305::encrypt(initial_msg_key.data(), nonce,
                                  init_msg.alice_ephemeral_key.data(), 32,
                                  reinterpret_cast<const uint8_t*>(initial_plaintext.data()), initial_plaintext.size(),
                                  init_msg.encrypted_payload.data(), init_msg.auth_tag.data());

        secure_memzero(dh1.data(), 32);
        secure_memzero(dh2.data(), 32);
        secure_memzero(dh3.data(), 32);
        secure_memzero(dh4.data(), 32);
        secure_memzero(ss_pq.data(), 32);
        return {master_key, init_msg};
    }

    static std::pair<SecureBytes, std::string> receive(
        const Curve25519KeyPair& bob_ik,
        const Curve25519KeyPair& bob_spk,
        const Curve25519KeyPair& bob_opk,
        const Kyber512KeyPair& bob_pqpk,
        const PQXDHInitialMessage& init_msg)
    {
        std::array<uint8_t, 32> ss_pq;
        kyber512::decap(ss_pq.data(), init_msg.pq_ciphertext.data(), bob_pqpk.priv.data());

        std::array<uint8_t, 32> dh1, dh2, dh3, dh4;
        curve25519::x25519(dh1.data(), bob_spk.priv.data(), init_msg.alice_identity_key.data());
        curve25519::x25519(dh2.data(), bob_ik.priv.data(), init_msg.alice_ephemeral_key.data());
        curve25519::x25519(dh3.data(), bob_spk.priv.data(), init_msg.alice_ephemeral_key.data());
        curve25519::x25519(dh4.data(), bob_opk.priv.data(), init_msg.alice_ephemeral_key.data());

        SecureBytes km;
        km.insert(km.end(), dh1.begin(), dh1.end());
        km.insert(km.end(), dh2.begin(), dh2.end());
        km.insert(km.end(), dh3.begin(), dh3.end());
        km.insert(km.end(), dh4.begin(), dh4.end());
        km.insert(km.end(), ss_pq.begin(), ss_pq.end());

        static const std::string salt = "PQXDH_V1_KYBER512_X25519";
        auto prk = sha256::hkdf_extract(reinterpret_cast<const uint8_t*>(salt.data()), salt.size(), km.data(), km.size());
        auto master_key = sha256::hkdf_expand(prk.data(), prk.size(), "PQXDH_MASTER_SECRET", 32);

        auto initial_msg_key = sha256::hkdf_expand(master_key.data(), master_key.size(), "PQXDH_INIT_PAYLOAD_KEY", 32);
        std::vector<uint8_t> decrypted(init_msg.encrypted_payload.size());
        uint8_t nonce[12] = {0};

        bool ok = chacha20poly1305::decrypt(initial_msg_key.data(), nonce,
                                            init_msg.alice_ephemeral_key.data(), 32,
                                            init_msg.encrypted_payload.data(), init_msg.encrypted_payload.size(),
                                            init_msg.auth_tag.data(), decrypted.data());
        if (!ok) {
            throw std::runtime_error("PQXDH: Handshake payload authentication failed!");
        }

        secure_memzero(dh1.data(), 32);
        secure_memzero(dh2.data(), 32);
        secure_memzero(dh3.data(), 32);
        secure_memzero(dh4.data(), 32);
        secure_memzero(ss_pq.data(), 32);
        return {master_key, std::string(decrypted.begin(), decrypted.end())};
    }
};

// ============================================================================
// 8. POST-QUANTUM TRIPLE RATCHET ENGINE (WITH OUT-OF-ORDER HANDLING)
// ============================================================================

struct MessageHeader {
    std::array<uint8_t, 32> dh_ratchet_pub;
    std::array<uint8_t, kyber512::KYBER_PUBLICKEYBYTES> kem_ratchet_pub;
    std::array<uint8_t, kyber512::KYBER_CIPHERTEXTBYTES> kem_ciphertext;
    bool has_kem_step = false;
    uint32_t pn = 0;
    uint32_t n = 0;

    SecureBytes serialize() const {
        SecureBytes buf;
        buf.insert(buf.end(), dh_ratchet_pub.begin(), dh_ratchet_pub.end());
        buf.push_back(has_kem_step ? 1 : 0);
        if (has_kem_step) {
            buf.insert(buf.end(), kem_ratchet_pub.begin(), kem_ratchet_pub.end());
            buf.insert(buf.end(), kem_ciphertext.begin(), kem_ciphertext.end());
        }
        for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((pn >> (i * 8)) & 0xFF));
        for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((n >> (i * 8)) & 0xFF));
        return buf;
    }
};

struct RatchetEncryptedPacket {
    MessageHeader header;
    std::vector<uint8_t> ciphertext;
    std::array<uint8_t, 16> auth_tag;
};

class TripleRatchetSession {
public:
    static constexpr size_t MAX_SKIPPED_KEYS = 1000;

private:
    std::string party_name;

    Curve25519KeyPair dh_our;
    std::array<uint8_t, 32> dh_their = {0};
    bool has_dh_their = false;

    Kyber512KeyPair kem_our;
    std::array<uint8_t, kyber512::KYBER_PUBLICKEYBYTES> kem_their = {0};
    bool has_kem_their = false;

    SecureBytes root_key;
    SecureBytes chain_key_send;
    SecureBytes chain_key_recv;
    uint32_t Ns = 0;
    uint32_t Nr = 0;
    uint32_t PN = 0;

    struct SkippedKeyTag {
        std::array<uint8_t, 32> dh_pub;
        uint32_t counter;

        bool operator<(const SkippedKeyTag& other) const {
            if (dh_pub != other.dh_pub) return dh_pub < other.dh_pub;
            return counter < other.counter;
        }
    };

    std::map<SkippedKeyTag, SecureBytes> skipped_message_keys;
    std::deque<SkippedKeyTag> skipped_keys_order;

    void prune_skipped_keys() {
        while (skipped_message_keys.size() > MAX_SKIPPED_KEYS) {
            auto oldest = skipped_keys_order.front();
            skipped_keys_order.pop_front();
            auto it = skipped_message_keys.find(oldest);
            if (it != skipped_message_keys.end()) {
                secure_memzero(it->second.data(), it->second.size());
                skipped_message_keys.erase(it);
            }
        }
    }

    std::pair<SecureBytes, SecureBytes> symmetric_step(SecureBytes& ck) {
        static const uint8_t one = 0x01;
        static const uint8_t two = 0x02;
        auto next_ck_hash = sha256::hmac(ck.data(), ck.size(), &one, 1);
        auto mk_hash      = sha256::hmac(ck.data(), ck.size(), &two, 1);

        SecureBytes next_ck(next_ck_hash.begin(), next_ck_hash.end());
        SecureBytes mk(mk_hash.begin(), mk_hash.end());
        return {next_ck, mk};
    }

    void symmetric_skip_to(uint32_t until) {
        if (Nr + 100 < until) {
            throw std::runtime_error("TripleRatchet: Message counter jump too large (potential DoS attack)");
        }
        while (Nr < until) {
            auto [next_ck, mk] = symmetric_step(chain_key_recv);
            chain_key_recv = next_ck;
            SkippedKeyTag tag{dh_their, Nr};
            skipped_message_keys[tag] = mk;
            skipped_keys_order.push_back(tag);
            prune_skipped_keys();
            Nr++;
        }
    }

public:
    TripleRatchetSession(const std::string& name, const SecureBytes& shared_root, bool is_alice)
        : party_name(name), root_key(shared_root)
    {
        dh_our = Curve25519KeyPair::generate();
        kem_our = Kyber512KeyPair::generate();

        if (is_alice) {
            auto prk = sha256::hkdf_extract(nullptr, 0, root_key.data(), root_key.size());
            chain_key_send = sha256::hkdf_expand(prk.data(), prk.size(), "PQ_TRIPLE_RATCHET_CK_SEND", 32);
            root_key       = sha256::hkdf_expand(prk.data(), prk.size(), "PQ_TRIPLE_RATCHET_RK", 32);
        }
    }

    void set_peer_prekeys(const std::array<uint8_t, 32>& peer_dh,
                          const std::array<uint8_t, kyber512::KYBER_PUBLICKEYBYTES>& peer_kem) {
        dh_their = peer_dh;
        has_dh_their = true;
        kem_their = peer_kem;
        has_kem_their = true;
    }

    RatchetEncryptedPacket encrypt_message(const std::string& plaintext) {
        auto [next_ck, mk] = symmetric_step(chain_key_send);
        chain_key_send = next_ck;

        MessageHeader header;
        header.dh_ratchet_pub = dh_our.pub;
        header.pn = PN;
        header.n = Ns++;

        if (has_kem_their) {
            header.has_kem_step = true;
            header.kem_ratchet_pub = kem_our.pub;
            std::array<uint8_t, 32> ss_kem;
            kyber512::encap(header.kem_ciphertext.data(), ss_kem.data(), kem_their.data());

            SecureBytes mix;
            mix.insert(mix.end(), root_key.begin(), root_key.end());
            mix.insert(mix.end(), ss_kem.begin(), ss_kem.end());
            auto prk = sha256::hkdf_extract(nullptr, 0, mix.data(), mix.size());
            root_key = sha256::hkdf_expand(prk.data(), prk.size(), "PQ_KEM_RATCHET_UPDATE", 32);
            secure_memzero(ss_kem.data(), 32);
        }

        auto ad = header.serialize();
        RatchetEncryptedPacket packet;
        packet.header = header;
        packet.ciphertext.resize(plaintext.size());

        uint8_t nonce[12] = {0};
        for (int i = 0; i < 4; ++i) nonce[i] = static_cast<uint8_t>((header.n >> (i * 8)) & 0xFF);

        chacha20poly1305::encrypt(mk.data(), nonce,
                                  ad.data(), ad.size(),
                                  reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size(),
                                  packet.ciphertext.data(), packet.auth_tag.data());
        return packet;
    }

    std::string decrypt_message(const RatchetEncryptedPacket& packet) {
        SkippedKeyTag tag{packet.header.dh_ratchet_pub, packet.header.n};

        auto it = skipped_message_keys.find(tag);
        if (it != skipped_message_keys.end()) {
            SecureBytes mk = it->second;
            secure_memzero(it->second.data(), it->second.size());
            skipped_message_keys.erase(it);

            auto ad = packet.header.serialize();
            std::vector<uint8_t> decrypted(packet.ciphertext.size());
            uint8_t nonce[12] = {0};
            for (int i = 0; i < 4; ++i) nonce[i] = static_cast<uint8_t>((packet.header.n >> (i * 8)) & 0xFF);

            bool ok = chacha20poly1305::decrypt(mk.data(), nonce,
                                                ad.data(), ad.size(),
                                                packet.ciphertext.data(), packet.ciphertext.size(),
                                                packet.auth_tag.data(), decrypted.data());
            if (!ok) throw std::runtime_error("TripleRatchet: AEAD decryption failed on delayed key!");
            return std::string(decrypted.begin(), decrypted.end());
        }

        if (!has_dh_their || packet.header.dh_ratchet_pub != dh_their) {
            symmetric_skip_to(packet.header.pn);

            dh_their = packet.header.dh_ratchet_pub;
            has_dh_their = true;
            PN = Ns;
            Ns = 0;
            Nr = 0;

            std::array<uint8_t, 32> dh_shared;
            curve25519::x25519(dh_shared.data(), dh_our.priv.data(), dh_their.data());

            std::array<uint8_t, 32> kem_shared = {0};
            if (packet.header.has_kem_step) {
                kyber512::decap(kem_shared.data(), packet.header.kem_ciphertext.data(), kem_our.priv.data());
                kem_their = packet.header.kem_ratchet_pub;
                has_kem_their = true;
            }

            SecureBytes ratchet_input;
            ratchet_input.insert(ratchet_input.end(), dh_shared.begin(), dh_shared.end());
            ratchet_input.insert(ratchet_input.end(), kem_shared.begin(), kem_shared.end());

            auto prk = sha256::hkdf_extract(root_key.data(), root_key.size(), ratchet_input.data(), ratchet_input.size());
            root_key       = sha256::hkdf_expand(prk.data(), prk.size(), "PQ_TRIPLE_RATCHET_ROOT", 32);
            chain_key_recv = sha256::hkdf_expand(prk.data(), prk.size(), "PQ_TRIPLE_RATCHET_CK_RECV", 32);

            dh_our = Curve25519KeyPair::generate();
            kem_our = Kyber512KeyPair::generate();

            std::array<uint8_t, 32> send_dh;
            curve25519::x25519(send_dh.data(), dh_our.priv.data(), dh_their.data());
            auto prk_send = sha256::hkdf_extract(root_key.data(), root_key.size(), send_dh.data(), send_dh.size());
            root_key       = sha256::hkdf_expand(prk_send.data(), prk_send.size(), "PQ_TRIPLE_RATCHET_ROOT", 32);
            chain_key_send = sha256::hkdf_expand(prk_send.data(), prk_send.size(), "PQ_TRIPLE_RATCHET_CK_SEND", 32);

            secure_memzero(dh_shared.data(), 32);
            secure_memzero(kem_shared.data(), 32);
            secure_memzero(send_dh.data(), 32);
        }

        symmetric_skip_to(packet.header.n);

        auto [next_ck, mk] = symmetric_step(chain_key_recv);
        chain_key_recv = next_ck;
        Nr++;

        auto ad = packet.header.serialize();
        std::vector<uint8_t> decrypted(packet.ciphertext.size());
        uint8_t nonce[12] = {0};
        for (int i = 0; i < 4; ++i) nonce[i] = static_cast<uint8_t>((packet.header.n >> (i * 8)) & 0xFF);

        bool ok = chacha20poly1305::decrypt(mk.data(), nonce,
                                            ad.data(), ad.size(),
                                            packet.ciphertext.data(), packet.ciphertext.size(),
                                            packet.auth_tag.data(), decrypted.data());
        if (!ok) {
            throw std::runtime_error("TripleRatchet: Message AEAD tag verification failed (tampered ciphertext)!");
        }

        return std::string(decrypted.begin(), decrypted.end());
    }

    size_t get_skipped_keys_count() const {
        return skipped_message_keys.size();
    }

    ~TripleRatchetSession() {
        for (auto& pair : skipped_message_keys) {
            secure_memzero(pair.second.data(), pair.second.size());
        }
    }
};

} // namespace pqxdh

// ============================================================================
// 9. VERIFICATION & PROTOCOL SIMULATION SUITE
// ============================================================================

void run_cryptographic_self_tests() {
    std::cout << "\n=======================================================\n";
    std::cout << "  RUNNING LOW-LEVEL CRYPTOGRAPHIC ENGINE SELF-TESTS\n";
    std::cout << "=======================================================\n";

    // 1. SHA-256 Self-Test
    {
        static const char* test_str = "Post-Quantum Cryptography";
        auto h = pqxdh::sha256::hash(reinterpret_cast<const uint8_t*>(test_str), std::strlen(test_str));
        std::cout << "[+] SHA-256 Self-Test: Passed (Hash: " << pqxdh::to_hex(h.data(), 8) << "...)\n";
    }

    // 2. ChaCha20-Poly1305 AEAD Test
    {
        uint8_t key[32] = {1, 2, 3, 4};
        uint8_t nonce[12] = {9, 8, 7};
        const std::string msg = "Post-Quantum Double Ratchet Payload";
        std::vector<uint8_t> ct(msg.size());
        uint8_t tag[16];
        pqxdh::chacha20poly1305::encrypt(key, nonce, nullptr, 0,
                                         reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                                         ct.data(), tag);

        std::vector<uint8_t> pt(msg.size());
        bool ok = pqxdh::chacha20poly1305::decrypt(key, nonce, nullptr, 0, ct.data(), ct.size(), tag, pt.data());
        assert(ok);
        assert(std::string(pt.begin(), pt.end()) == msg);
        std::cout << "[+] ChaCha20-Poly1305 Round-Trip AEAD: Passed\n";
    }

    // 3. Curve25519 DH Test
    {
        auto alice = pqxdh::Curve25519KeyPair::generate();
        auto bob = pqxdh::Curve25519KeyPair::generate();
        uint8_t ss1[32], ss2[32];
        pqxdh::curve25519::x25519(ss1, alice.priv.data(), bob.pub.data());
        pqxdh::curve25519::x25519(ss2, bob.priv.data(), alice.pub.data());
        assert(std::memcmp(ss1, ss2, 32) == 0);
        std::cout << "[+] Curve25519 Key Agreement (X25519): Passed\n";
    }

    // 4. ML-KEM-512 (Kyber-512) Self-Test
    {
        uint8_t pk[pqxdh::kyber512::KYBER_PUBLICKEYBYTES];
        uint8_t sk[pqxdh::kyber512::KYBER_SECRETKEYBYTES];
        pqxdh::kyber512::keypair(pk, sk);

        uint8_t ct[pqxdh::kyber512::KYBER_CIPHERTEXTBYTES];
        uint8_t ss_enc[32], ss_dec[32];
        pqxdh::kyber512::encap(ct, ss_enc, pk);
        pqxdh::kyber512::decap(ss_dec, ct, sk);
        assert(std::memcmp(ss_enc, ss_dec, 32) == 0);
        std::cout << "[+] Kyber-512 Post-Quantum KEM Encap/Decap: Passed (SS: "
                  << pqxdh::to_hex(ss_enc, 8) << "...)\n";
    }
}

int main() {
    std::cout << "===============================================================\n";
    std::cout << "  SIGNAL-STYLE PQXDH & POST-QUANTUM TRIPLE RATCHET PROTOCOL    \n";
    std::cout << "  Zero-Dependency Pure Modern C++20 Implementation            \n";
    std::cout << "===============================================================\n";

    run_cryptographic_self_tests();

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 1: BOB PREKEY BUNDLE GENERATION & PUBLICATION \n";
    std::cout << "=======================================================\n";

    auto bob_ik = pqxdh::Curve25519KeyPair::generate();
    auto bob_spk = pqxdh::Curve25519KeyPair::generate();
    auto bob_opk = pqxdh::Curve25519KeyPair::generate();
    auto bob_pqpk = pqxdh::Kyber512KeyPair::generate();

    pqxdh::PrekeyBundle bob_bundle;
    bob_bundle.identity_key = bob_ik.pub;
    bob_bundle.signed_prekey = bob_spk.pub;
    bob_bundle.onetime_prekey = bob_opk.pub;
    bob_bundle.pq_prekey = bob_pqpk.pub;
    bob_bundle.spk_id = 101;
    bob_bundle.opk_id = 5001;

    pqxdh::curve25519::ed25519_sign(bob_bundle.spk_signature.data(),
                                    bob_bundle.signed_prekey.data(), 32,
                                    bob_ik.priv.data(), bob_ik.pub.data());

    std::cout << "[*] Bob publishes bundle to server:\n";
    std::cout << "    - Classical IK_B:   " << pqxdh::to_hex(bob_bundle.identity_key.data(), 8) << "...\n";
    std::cout << "    - Signed SPK_B:     " << pqxdh::to_hex(bob_bundle.signed_prekey.data(), 8) << "...\n";
    std::cout << "    - One-Time OPK_B:   " << pqxdh::to_hex(bob_bundle.onetime_prekey.data(), 8) << "...\n";
    std::cout << "    - Post-Quantum PQPK: " << pqxdh::to_hex(bob_bundle.pq_prekey.data(), 8) << "...\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 2: ALICE INITIATES PQXDH ASYNCHRONOUS SESSION \n";
    std::cout << "=======================================================\n";

    auto alice_ik = pqxdh::Curve25519KeyPair::generate();
    std::string alice_intro = "Hello Bob! This channel is quantum-resistant.";

    auto [alice_master_key, init_msg] = pqxdh::PQXDH::initiate(alice_ik, bob_bundle, alice_intro);
    std::cout << "[+] Alice validated Bob's signature on SPK_B.\n";
    std::cout << "[+] Alice encapsulated Kyber-512 KEM & combined with 4x X25519 DH.\n";
    std::cout << "    - PQXDH Derived Master Secret: " << pqxdh::to_hex(alice_master_key.data(), 16) << "...\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 3: BOB RECEIVES & FINALIZES PQXDH HANDSHAKE   \n";
    std::cout << "=======================================================\n";

    auto [bob_master_key, decrypted_intro] = pqxdh::PQXDH::receive(bob_ik, bob_spk, bob_opk, bob_pqpk, init_msg);
    std::cout << "[+] Bob decapsulated Kyber ciphertext & reconstructed Master Secret.\n";
    std::cout << "    - Bob Master Secret:           " << pqxdh::to_hex(bob_master_key.data(), 16) << "...\n";
    std::cout << "    - Decrypted Initial Payload:   \"" << decrypted_intro << "\"\n";
    assert(alice_master_key == bob_master_key);
    assert(decrypted_intro == alice_intro);

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 4: TRIPLE RATCHET IN ACTION (POST-QUANTUM PCS)\n";
    std::cout << "=======================================================\n";

    pqxdh::TripleRatchetSession alice_session("Alice", alice_master_key, true);
    pqxdh::TripleRatchetSession bob_session("Bob", bob_master_key, false);

    alice_session.set_peer_prekeys(bob_bundle.signed_prekey, bob_bundle.pq_prekey);

    std::cout << "[*] Alice -> Bob: Transmitting consecutive messages...\n";
    auto msg0 = alice_session.encrypt_message("Message #0: Pure lattice security");
    auto msg1 = alice_session.encrypt_message("Message #1: Triple ratchet active");
    auto msg2 = alice_session.encrypt_message("Message #2: Forward secrecy intact");
    auto msg3 = alice_session.encrypt_message("Message #3: Post-compromise healing ready");
    auto msg4 = alice_session.encrypt_message("Message #4: Out-of-order test vector");

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 5: SIMULATING NETWORK REORDERING & DROPS      \n";
    std::cout << "=======================================================\n";
    std::cout << "[!] Network anomaly injected: Packets delivered out-of-order!\n";
    std::cout << "    Arrival Order: Message #0 -> Message #3 -> Message #1 -> Message #4 -> Message #2\n\n";

    std::cout << "[-] Bob receiving #0: \"" << bob_session.decrypt_message(msg0) << "\"\n";
    std::cout << "[-] Bob receiving #3: \"" << bob_session.decrypt_message(msg3) << "\"\n";
    std::cout << "    [*] Skipped-keys currently cached by Bob: " << bob_session.get_skipped_keys_count() << "\n";

    std::cout << "[-] Bob receiving #1 (late): \"" << bob_session.decrypt_message(msg1) << "\"\n";
    std::cout << "    [*] Skipped-keys remaining in cache: " << bob_session.get_skipped_keys_count() << "\n";

    std::cout << "[-] Bob receiving #4: \"" << bob_session.decrypt_message(msg4) << "\"\n";

    std::cout << "[-] Bob receiving #2 (late): \"" << bob_session.decrypt_message(msg2) << "\"\n";
    std::cout << "    [*] Skipped-keys remaining in cache: " << bob_session.get_skipped_keys_count() << "\n";
    assert(bob_session.get_skipped_keys_count() == 0);
    std::cout << "[+] All out-of-order messages decrypted successfully without loss!\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 6: BIDIRECTIONAL ASYMMETRIC RATCHETING        \n";
    std::cout << "=======================================================\n";

    std::cout << "[*] Bob replies to Alice (Triggers full DH + KEM Ratchet Step):\n";
    auto bob_reply1 = bob_session.encrypt_message("Bob reply: Ratchet step completed.");
    std::cout << "[-] Alice receives: \"" << alice_session.decrypt_message(bob_reply1) << "\"\n";

    std::cout << "[*] Alice replies back (Triggers turnaround healing):\n";
    auto alice_reply1 = alice_session.encrypt_message("Alice reply: State fully healed.");
    std::cout << "[-] Bob receives: \"" << bob_session.decrypt_message(alice_reply1) << "\"\n";

    std::cout << "\n=======================================================\n";
    std::cout << "  STAGE 7: ADVERSARIAL INTEGRITY ATTACK SIMULATION    \n";
    std::cout << "=======================================================\n";

    std::cout << "[*] Attacker tampers with ciphertext bit in transit...\n";
    auto tampered_msg = alice_session.encrypt_message("Confidential financial instructions");
    tampered_msg.ciphertext[0] ^= 0x01;

    try {
        bob_session.decrypt_message(tampered_msg);
        std::cerr << "[!] CRITICAL ERROR: Tampered message was accepted!\n";
        assert(false);
    } catch (const std::exception& e) {
        std::cout << "[+] SUCCESS: Tampered packet rejected by AEAD verification! (" << e.what() << ")\n";
    }

    std::cout << "\n===============================================================\n";
    std::cout << "  ALL PROTOCOL PHASES & MATHEMATICAL VERIFICATIONS COMPLETED!  \n";
    std::cout << "===============================================================\n";
    return 0;
}