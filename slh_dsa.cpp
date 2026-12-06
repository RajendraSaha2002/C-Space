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
#include <future>
#include <stack>
#include <algorithm>

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

namespace slhdsa {

// ============================================================================
// 1. PARAMETERS FOR SLH-DSA-SHAKE-128s (FIPS 205)
// ============================================================================
namespace params {
    constexpr size_t N = 16;                        // Security parameter (hash output bytes = 128 bits)
    constexpr size_t FULL_HEIGHT = 63;              // Total hypertree height h
    constexpr size_t D = 7;                         // Layers of XMSS trees d
    constexpr size_t TREE_HEIGHT = FULL_HEIGHT / D; // Height of each XMSS tree h' = 9

    constexpr size_t WOTS_W = 16;                   // Winternitz parameter w
    constexpr size_t WOTS_LOGW = 4;                 // log2(w)
    constexpr size_t WOTS_LEN1 = 32;                // ceil(8 * N / WOTS_LOGW)
    constexpr size_t WOTS_LEN2 = 3;                 // Checksum chains
    constexpr size_t WOTS_LEN = WOTS_LEN1 + WOTS_LEN2; // Total chains = 35
    constexpr size_t WOTS_BYTES = WOTS_LEN * N;     // 35 * 16 = 560 B

    constexpr size_t FORS_A = 12;                   // Height of each FORS tree
    constexpr size_t FORS_K = 14;                   // Number of FORS trees
    constexpr size_t FORS_TREESIZE = 1ULL << FORS_A;// Leaves per FORS tree = 4096
    constexpr size_t FORS_BYTES = FORS_K * (FORS_A + 1) * N; // 14 * 13 * 16 = 2912 B

    // Message digest length m = ceil(k*a / 8) + ceil((h - h/d) / 8) + ceil((h/d) / 8)
    // 168 bits (21 B) + 54 bits (7 B) + 9 bits (2 B) = 30 B
    constexpr size_t DIGEST_BYTES = 30;

    constexpr size_t PK_BYTES = 2 * N;              // PK.seed || PK.root = 32 B
    constexpr size_t SK_BYTES = 4 * N;              // SK.seed || SK.prf || PK.seed || PK.root = 64 B
    constexpr size_t XMSS_SIG_BYTES = WOTS_BYTES + (TREE_HEIGHT * N); // 560 + 144 = 704 B
    constexpr size_t SIG_BYTES = N + FORS_BYTES + (D * XMSS_SIG_BYTES); // 16 + 2912 + 7*704 = 7856 B
}

// ============================================================================
// 2. CONSTANT-TIME UTILITIES
// ============================================================================
namespace ct {
    inline void secure_cleanse(void* ptr, size_t len) {
        volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
        while (len--) {
            *p++ = 0;
        }
    }

    template <size_t Size>
    struct SecureBuffer : public std::array<uint8_t, Size> {
        SecureBuffer() { this->fill(0); }
        ~SecureBuffer() { secure_cleanse(this->data(), Size); }
    };

    inline uint32_t memcmp_ct(const uint8_t* a, const uint8_t* b, size_t len) {
        uint32_t diff = 0;
        for (size_t i = 0; i < len; ++i) {
            diff |= (a[i] ^ b[i]);
        }
        return diff;
    }
}

// ============================================================================
// 3. SECURE CSPRNG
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
// 4. KECCAK-F[1600] AND SHAKE256 CORE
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
        uint8_t buffer[136];
        size_t byte_index;
        size_t rate;

        Keccak(size_t r = 136) : byte_index(0), rate(r) {
            std::memset(state, 0, sizeof(state));
            std::memset(buffer, 0, sizeof(buffer));
        }

        ~Keccak() {
            ct::secure_cleanse(state, sizeof(state));
            ct::secure_cleanse(buffer, sizeof(buffer));
        }

        void reset(size_t r = 136) {
            byte_index = 0;
            rate = r;
            std::memset(state, 0, sizeof(state));
            std::memset(buffer, 0, sizeof(buffer));
        }

        static void permute(uint64_t st[25]) {
            for (uint64_t round_const : RC) {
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

                uint64_t last = st[1];
                uint64_t tmp[25];
                std::memcpy(tmp, st, sizeof(tmp));
                for (int i = 0; i < 24; ++i) {
                    int idx = PI_INDEX[i];
                    uint64_t cur = tmp[idx];
                    st[idx] = std::rotl(last, RHO[i]);
                    last = cur;
                }

                for (int j = 0; j < 25; j += 5) {
                    uint64_t a0 = st[j + 0], a1 = st[j + 1], a2 = st[j + 2], a3 = st[j + 3], a4 = st[j + 4];
                    st[j + 0] ^= (~a1) & a2;
                    st[j + 1] ^= (~a2) & a3;
                    st[j + 2] ^= (~a3) & a4;
                    st[j + 3] ^= (~a4) & a0;
                    st[j + 4] ^= (~a0) & a1;
                }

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

        void finalize(uint8_t domain_byte = 0x1F) {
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

    class Shake256 {
    public:
        Keccak ctx;
        Shake256() : ctx(136) {}
        void absorb(const uint8_t* in, size_t len) { ctx.absorb(in, len); }
        void finalize() { ctx.finalize(0x1F); }
        void squeeze(uint8_t* out, size_t len) { ctx.squeeze(out, len); }
    };
}

// ============================================================================
// 5. ADRS (ADDRESS STRUCTURE) IMPLEMENTATION (FIPS 205 SECTION 4.2)
// ============================================================================
namespace adrs {
    enum Type : uint32_t {
        WOTS_HASH  = 0,
        WOTS_PK    = 1,
        TREE       = 2,
        FORS_TREE  = 3,
        FORS_ROOTS = 4,
        WOTS_PRF   = 5,
        FORS_PRF   = 6
    };

    struct ADRS {
        uint8_t data[32];

        ADRS() { std::memset(data, 0, 32); }

        inline void set_layer_address(uint32_t layer) {
            data[0] = static_cast<uint8_t>(layer >> 24);
            data[1] = static_cast<uint8_t>(layer >> 16);
            data[2] = static_cast<uint8_t>(layer >> 8);
            data[3] = static_cast<uint8_t>(layer);
        }

        inline void set_tree_address(uint64_t tree) {
            std::memset(data + 4, 0, 4); // bytes 4..7 always 0
            for (int i = 0; i < 8; ++i) {
                data[8 + i] = static_cast<uint8_t>(tree >> (8 * (7 - i)));
            }
        }

        inline void set_type(Type t) {
            uint32_t type_val = static_cast<uint32_t>(t);
            data[16] = static_cast<uint8_t>(type_val >> 24);
            data[17] = static_cast<uint8_t>(type_val >> 16);
            data[18] = static_cast<uint8_t>(type_val >> 8);
            data[19] = static_cast<uint8_t>(type_val);
            std::memset(data + 20, 0, 12); // Clear words 5, 6, 7 on type shift
        }

        inline void set_key_pair_address(uint32_t kp) {
            data[20] = static_cast<uint8_t>(kp >> 24);
            data[21] = static_cast<uint8_t>(kp >> 16);
            data[22] = static_cast<uint8_t>(kp >> 8);
            data[23] = static_cast<uint8_t>(kp);
        }

        inline void set_chain_address(uint32_t chain) {
            data[24] = static_cast<uint8_t>(chain >> 24);
            data[25] = static_cast<uint8_t>(chain >> 16);
            data[26] = static_cast<uint8_t>(chain >> 8);
            data[27] = static_cast<uint8_t>(chain);
        }

        inline void set_hash_address(uint32_t hash) {
            data[28] = static_cast<uint8_t>(hash >> 24);
            data[29] = static_cast<uint8_t>(hash >> 16);
            data[30] = static_cast<uint8_t>(hash >> 8);
            data[31] = static_cast<uint8_t>(hash);
        }

        inline void set_tree_height(uint32_t height) {
            data[24] = static_cast<uint8_t>(height >> 24);
            data[25] = static_cast<uint8_t>(height >> 16);
            data[26] = static_cast<uint8_t>(height >> 8);
            data[27] = static_cast<uint8_t>(height);
        }

        inline void set_tree_index(uint32_t index) {
            data[28] = static_cast<uint8_t>(index >> 24);
            data[29] = static_cast<uint8_t>(index >> 16);
            data[30] = static_cast<uint8_t>(index >> 8);
            data[31] = static_cast<uint8_t>(index);
        }
    };
}

// ============================================================================
// 6. TWEAKABLE HASH FUNCTIONS (SHAKE256 INSTANTIATION)
// ============================================================================
namespace hash {
    using namespace params;
    using namespace adrs;

    inline void prf(uint8_t out[N], const uint8_t pk_seed[N], const uint8_t sk_seed[N], const ADRS& adrs) {
        crypto::Shake256 xof;
        xof.absorb(pk_seed, N);
        xof.absorb(adrs.data, 32);
        xof.absorb(sk_seed, N);
        xof.finalize();
        xof.squeeze(out, N);
    }

    inline void prf_msg(uint8_t out[N], const uint8_t sk_prf[N], const uint8_t opt_rand[N], const uint8_t* msg, size_t msg_len) {
        crypto::Shake256 xof;
        xof.absorb(sk_prf, N);
        xof.absorb(opt_rand, N);
        xof.absorb(msg, msg_len);
        xof.finalize();
        xof.squeeze(out, N);
    }

    inline void h_msg(uint8_t out[DIGEST_BYTES], const uint8_t r[N], const uint8_t pk_seed[N], const uint8_t pk_root[N], const uint8_t* msg, size_t msg_len) {
        crypto::Shake256 xof;
        xof.absorb(r, N);
        xof.absorb(pk_seed, N);
        xof.absorb(pk_root, N);
        xof.absorb(msg, msg_len);
        xof.finalize();
        xof.squeeze(out, DIGEST_BYTES);
    }

    inline void thash_1(uint8_t out[N], const uint8_t in[N], const uint8_t pk_seed[N], const ADRS& adrs) {
        crypto::Shake256 xof;
        xof.absorb(pk_seed, N);
        xof.absorb(adrs.data, 32);
        xof.absorb(in, N);
        xof.finalize();
        xof.squeeze(out, N);
    }

    inline void thash_2(uint8_t out[N], const uint8_t in1[N], const uint8_t in2[N], const uint8_t pk_seed[N], const ADRS& adrs) {
        crypto::Shake256 xof;
        xof.absorb(pk_seed, N);
        xof.absorb(adrs.data, 32);
        xof.absorb(in1, N);
        xof.absorb(in2, N);
        xof.finalize();
        xof.squeeze(out, N);
    }

    inline void thash_len(uint8_t out[N], const uint8_t* in, size_t len, const uint8_t pk_seed[N], const ADRS& adrs) {
        crypto::Shake256 xof;
        xof.absorb(pk_seed, N);
        xof.absorb(adrs.data, 32);
        xof.absorb(in, len * N);
        xof.finalize();
        xof.squeeze(out, N);
    }
}

// ============================================================================
// 7. WOTS+ ONE-TIME SIGNATURE ENGINE
// ============================================================================
namespace wots {
    using namespace params;
    using namespace adrs;

    inline void chain(uint8_t out[N], const uint8_t in[N], uint32_t start, uint32_t steps, const uint8_t pk_seed[N], ADRS& adrs) {
        std::memcpy(out, in, N);
        for (uint32_t i = start; i < (start + steps) && i < WOTS_W; ++i) {
            adrs.set_hash_address(i);
            hash::thash_1(out, out, pk_seed, adrs);
        }
    }

    inline void base_w(uint32_t* output, size_t out_len, const uint8_t* input) {
        size_t in = 0;
        size_t out = 0;
        uint32_t total = 0;
        size_t bits = 0;

        for (size_t consumed = 0; consumed < out_len; ++consumed) {
            if (bits == 0) {
                total = input[in++];
                bits += 8;
            }
            bits -= WOTS_LOGW;
            output[out++] = (total >> bits) & (WOTS_W - 1);
        }
    }

    inline void gen_pk(uint8_t pk[N], const uint8_t sk_seed[N], const uint8_t pk_seed[N], ADRS& adrs) {
        ADRS wots_adrs = adrs;
        wots_adrs.set_type(Type::WOTS_PRF);
        wots_adrs.set_key_pair_address(adrs.data[20] << 24 | adrs.data[21] << 16 | adrs.data[22] << 8 | adrs.data[23]);

        uint8_t leaf_keys[WOTS_BYTES];
        for (uint32_t i = 0; i < WOTS_LEN; ++i) {
            wots_adrs.set_type(Type::WOTS_PRF);
            wots_adrs.set_chain_address(i);
            wots_adrs.set_hash_address(0);
            uint8_t sk_i[N];
            hash::prf(sk_i, pk_seed, sk_seed, wots_adrs);

            wots_adrs.set_type(Type::WOTS_HASH);
            chain(leaf_keys + (i * N), sk_i, 0, WOTS_W - 1, pk_seed, wots_adrs);
        }

        ADRS pk_adrs = adrs;
        pk_adrs.set_type(Type::WOTS_PK);
        pk_adrs.set_key_pair_address(adrs.data[20] << 24 | adrs.data[21] << 16 | adrs.data[22] << 8 | adrs.data[23]);
        hash::thash_len(pk, leaf_keys, WOTS_LEN, pk_seed, pk_adrs);
    }

    inline void sign(uint8_t sig[WOTS_BYTES], const uint8_t msg[N], const uint8_t sk_seed[N], const uint8_t pk_seed[N], ADRS& adrs) {
        uint32_t basew[WOTS_LEN];
        base_w(basew, WOTS_LEN1, msg);

        uint32_t csum = 0;
        for (size_t i = 0; i < WOTS_LEN1; ++i) {
            csum += (static_cast<uint32_t>(WOTS_W) - 1 - basew[i]);
        }
        csum <<= ((8 - ((WOTS_LEN2 * WOTS_LOGW) % 8)) % 8);

        uint8_t csum_bytes[(WOTS_LEN2 * WOTS_LOGW + 7) / 8];
        for (int i = static_cast<int>(sizeof(csum_bytes)) - 1; i >= 0; --i) {
            csum_bytes[i] = static_cast<uint8_t>(csum & 0xFF);
            csum >>= 8;
        }

        base_w(basew + WOTS_LEN1, WOTS_LEN2, csum_bytes);

        ADRS wots_adrs = adrs;
        for (uint32_t i = 0; i < WOTS_LEN; ++i) {
            wots_adrs.set_type(Type::WOTS_PRF);
            wots_adrs.set_chain_address(i);
            wots_adrs.set_hash_address(0);
            uint8_t sk_i[N];
            hash::prf(sk_i, pk_seed, sk_seed, wots_adrs);

            wots_adrs.set_type(Type::WOTS_HASH);
            chain(sig + (i * N), sk_i, 0, basew[i], pk_seed, wots_adrs);
        }
    }

    inline void pk_from_sig(uint8_t pk[N], const uint8_t sig[WOTS_BYTES], const uint8_t msg[N], const uint8_t pk_seed[N], ADRS& adrs) {
        uint32_t basew[WOTS_LEN];
        base_w(basew, WOTS_LEN1, msg);

        uint32_t csum = 0;
        for (size_t i = 0; i < WOTS_LEN1; ++i) {
            csum += (static_cast<uint32_t>(WOTS_W) - 1 - basew[i]);
        }
        csum <<= ((8 - ((WOTS_LEN2 * WOTS_LOGW) % 8)) % 8);

        uint8_t csum_bytes[(WOTS_LEN2 * WOTS_LOGW + 7) / 8];
        for (int i = static_cast<int>(sizeof(csum_bytes)) - 1; i >= 0; --i) {
            csum_bytes[i] = static_cast<uint8_t>(csum & 0xFF);
            csum >>= 8;
        }

        base_w(basew + WOTS_LEN1, WOTS_LEN2, csum_bytes);

        uint8_t leaf_keys[WOTS_BYTES];
        ADRS wots_adrs = adrs;
        wots_adrs.set_type(Type::WOTS_HASH);

        for (uint32_t i = 0; i < WOTS_LEN; ++i) {
            wots_adrs.set_chain_address(i);
            chain(leaf_keys + (i * N), sig + (i * N), basew[i], (WOTS_W - 1) - basew[i], pk_seed, wots_adrs);
        }

        ADRS pk_adrs = adrs;
        pk_adrs.set_type(Type::WOTS_PK);
        pk_adrs.set_key_pair_address(adrs.data[20] << 24 | adrs.data[21] << 16 | adrs.data[22] << 8 | adrs.data[23]);
        hash::thash_len(pk, leaf_keys, WOTS_LEN, pk_seed, pk_adrs);
    }
}

// ============================================================================
// 8. FORS FEW-TIME SIGNATURE ENGINE
// ============================================================================
namespace fors {
    using namespace params;
    using namespace adrs;

    inline void treehash(uint8_t root[N], const uint8_t sk_seed[N], const uint8_t pk_seed[N], uint32_t tree_idx, ADRS& adrs) {
        struct StackNode {
            uint8_t node[N];
            uint32_t height;
        };
        std::stack<StackNode> s;

        uint32_t start_leaf = tree_idx * static_cast<uint32_t>(FORS_TREESIZE);
        for (uint32_t i = 0; i < FORS_TREESIZE; ++i) {
            uint32_t leaf_idx = start_leaf + i;
            ADRS prf_adrs = adrs;
            prf_adrs.set_type(Type::FORS_PRF);
            prf_adrs.set_tree_height(0);
            prf_adrs.set_tree_index(leaf_idx);

            uint8_t sk_i[N];
            hash::prf(sk_i, pk_seed, sk_seed, prf_adrs);

            ADRS tree_adrs = adrs;
            tree_adrs.set_type(Type::FORS_TREE);
            tree_adrs.set_tree_height(0);
            tree_adrs.set_tree_index(leaf_idx);

            StackNode current;
            hash::thash_1(current.node, sk_i, pk_seed, tree_adrs);
            current.height = 0;

            while (!s.empty() && s.top().height == current.height) {
                tree_adrs.set_tree_height(current.height + 1);
                tree_adrs.set_tree_index(leaf_idx >> (current.height + 1));

                StackNode left = s.top();
                s.pop();
                hash::thash_2(current.node, left.node, current.node, pk_seed, tree_adrs);
                current.height++;
            }
            s.push(current);
        }
        std::memcpy(root, s.top().node, N);
    }

    inline void sign(uint8_t sig[FORS_BYTES], uint8_t root[N], const uint8_t msg[DIGEST_BYTES], const uint8_t sk_seed[N], const uint8_t pk_seed[N], ADRS& adrs) {
        uint32_t indices[FORS_K];
        size_t bit_offset = 0;
        for (size_t i = 0; i < FORS_K; ++i) {
            uint32_t idx = 0;
            for (size_t b = 0; b < FORS_A; ++b) {
                size_t byte_pos = bit_offset / 8;
                size_t bit_pos = 7 - (bit_offset % 8);
                idx = (idx << 1) | ((msg[byte_pos] >> bit_pos) & 1);
                bit_offset++;
            }
            indices[i] = idx;
        }

        uint8_t roots[FORS_K * N];

        for (uint32_t i = 0; i < FORS_K; ++i) {
            uint32_t leaf_idx = indices[i];
            uint32_t global_leaf_idx = i * static_cast<uint32_t>(FORS_TREESIZE) + leaf_idx;

            ADRS prf_adrs = adrs;
            prf_adrs.set_type(Type::FORS_PRF);
            prf_adrs.set_tree_height(0);
            prf_adrs.set_tree_index(global_leaf_idx);

            uint8_t* sig_ptr = sig + i * (FORS_A + 1) * N;
            hash::prf(sig_ptr, pk_seed, sk_seed, prf_adrs);

            uint8_t current_node[N];
            ADRS tree_adrs = adrs;
            tree_adrs.set_type(Type::FORS_TREE);
            tree_adrs.set_tree_height(0);
            tree_adrs.set_tree_index(global_leaf_idx);
            hash::thash_1(current_node, sig_ptr, pk_seed, tree_adrs);

            for (uint32_t h = 0; h < FORS_A; ++h) {
                uint32_t s_idx = (leaf_idx >> h) ^ 1;
                uint8_t* auth_ptr = sig_ptr + (h + 1) * N;

                struct SiblingNode {
                    uint8_t node[N];
                    uint32_t height;
                };
                std::stack<SiblingNode> st;
                uint32_t base_idx = (i * static_cast<uint32_t>(FORS_TREESIZE)) + (s_idx << h);
                uint32_t leaves_in_subtree = 1U << h;

                for (uint32_t l = 0; l < leaves_in_subtree; ++l) {
                    uint32_t cur_l_idx = base_idx + l;
                    ADRS l_prf = adrs;
                    l_prf.set_type(Type::FORS_PRF);
                    l_prf.set_tree_height(0);
                    l_prf.set_tree_index(cur_l_idx);

                    uint8_t l_sk[N];
                    hash::prf(l_sk, pk_seed, sk_seed, l_prf);

                    ADRS l_tree = adrs;
                    l_tree.set_type(Type::FORS_TREE);
                    l_tree.set_tree_height(0);
                    l_tree.set_tree_index(cur_l_idx);

                    SiblingNode sn;
                    hash::thash_1(sn.node, l_sk, pk_seed, l_tree);
                    sn.height = 0;

                    while (!st.empty() && st.top().height == sn.height) {
                        l_tree.set_tree_height(sn.height + 1);
                        l_tree.set_tree_index(cur_l_idx >> (sn.height + 1));
                        SiblingNode top = st.top();
                        st.pop();
                        hash::thash_2(sn.node, top.node, sn.node, pk_seed, l_tree);
                        sn.height++;
                    }
                    st.push(sn);
                }
                std::memcpy(auth_ptr, st.top().node, N);

                tree_adrs.set_tree_height(h + 1);
                tree_adrs.set_tree_index(global_leaf_idx >> (h + 1));
                if ((leaf_idx >> h) & 1) {
                    hash::thash_2(current_node, auth_ptr, current_node, pk_seed, tree_adrs);
                } else {
                    hash::thash_2(current_node, current_node, auth_ptr, pk_seed, tree_adrs);
                }
            }
            std::memcpy(roots + (i * N), current_node, N);
        }

        ADRS roots_adrs = adrs;
        roots_adrs.set_type(Type::FORS_ROOTS);
        roots_adrs.set_key_pair_address(adrs.data[20] << 24 | adrs.data[21] << 16 | adrs.data[22] << 8 | adrs.data[23]);
        hash::thash_len(root, roots, FORS_K, pk_seed, roots_adrs);
    }

    inline void pk_from_sig(uint8_t root[N], const uint8_t sig[FORS_BYTES], const uint8_t msg[DIGEST_BYTES], const uint8_t pk_seed[N], ADRS& adrs) {
        uint32_t indices[FORS_K];
        size_t bit_offset = 0;
        for (size_t i = 0; i < FORS_K; ++i) {
            uint32_t idx = 0;
            for (size_t b = 0; b < FORS_A; ++b) {
                size_t byte_pos = bit_offset / 8;
                size_t bit_pos = 7 - (bit_offset % 8);
                idx = (idx << 1) | ((msg[byte_pos] >> bit_pos) & 1);
                bit_offset++;
            }
            indices[i] = idx;
        }

        uint8_t roots[FORS_K * N];

        for (uint32_t i = 0; i < FORS_K; ++i) {
            uint32_t leaf_idx = indices[i];
            uint32_t global_leaf_idx = i * static_cast<uint32_t>(FORS_TREESIZE) + leaf_idx;
            const uint8_t* sig_ptr = sig + i * (FORS_A + 1) * N;

            uint8_t current_node[N];
            ADRS tree_adrs = adrs;
            tree_adrs.set_type(Type::FORS_TREE);
            tree_adrs.set_tree_height(0);
            tree_adrs.set_tree_index(global_leaf_idx);
            hash::thash_1(current_node, sig_ptr, pk_seed, tree_adrs);

            for (uint32_t h = 0; h < FORS_A; ++h) {
                const uint8_t* auth_ptr = sig_ptr + (h + 1) * N;
                tree_adrs.set_tree_height(h + 1);
                tree_adrs.set_tree_index(global_leaf_idx >> (h + 1));
                if ((leaf_idx >> h) & 1) {
                    hash::thash_2(current_node, auth_ptr, current_node, pk_seed, tree_adrs);
                } else {
                    hash::thash_2(current_node, current_node, auth_ptr, pk_seed, tree_adrs);
                }
            }
            std::memcpy(roots + (i * N), current_node, N);
        }

        ADRS roots_adrs = adrs;
        roots_adrs.set_type(Type::FORS_ROOTS);
        roots_adrs.set_key_pair_address(adrs.data[20] << 24 | adrs.data[21] << 16 | adrs.data[22] << 8 | adrs.data[23]);
        hash::thash_len(root, roots, FORS_K, pk_seed, roots_adrs);
    }
}

// ============================================================================
// 9. XMSS TREE AND MEMORY-OPTIMIZED STACK TREEHASH
// ============================================================================
namespace xmss {
    using namespace params;
    using namespace adrs;

    inline void treehash(uint8_t root[N], uint8_t* auth_path, uint32_t target_leaf,
                         const uint8_t sk_seed[N], const uint8_t pk_seed[N], ADRS& adrs) {
        struct StackEntry {
            uint8_t node[N];
            uint32_t height;
        };
        std::stack<StackEntry> s;

        uint32_t num_leaves = 1U << TREE_HEIGHT;
        for (uint32_t i = 0; i < num_leaves; ++i) {
            ADRS wots_adrs = adrs;
            wots_adrs.set_type(Type::WOTS_HASH);
            wots_adrs.set_key_pair_address(i);

            StackEntry current;
            wots::gen_pk(current.node, sk_seed, pk_seed, wots_adrs);
            current.height = 0;

            ADRS tree_adrs = adrs;
            tree_adrs.set_type(Type::TREE);

            while (!s.empty() && s.top().height == current.height) {
                uint32_t h = current.height;
                uint32_t parent_idx = i >> (h + 1);

                if (auth_path != nullptr) {
                    uint32_t target_idx_at_h = target_leaf >> h;
                    if ((i >> h) == (target_idx_at_h ^ 1)) {
                        std::memcpy(auth_path + (h * N), current.node, N);
                    } else if (((i - (1U << h)) >> h) == (target_idx_at_h ^ 1)) {
                        std::memcpy(auth_path + (h * N), s.top().node, N);
                    }
                }

                tree_adrs.set_tree_height(h + 1);
                tree_adrs.set_tree_index(parent_idx);

                StackEntry left = s.top();
                s.pop();
                hash::thash_2(current.node, left.node, current.node, pk_seed, tree_adrs);
                current.height++;
            }
            s.push(current);
        }
        std::memcpy(root, s.top().node, N);
    }

    inline void pk_from_sig(uint8_t root[N], uint32_t leaf_idx, const uint8_t wots_sig[WOTS_BYTES],
                            const uint8_t* auth_path, const uint8_t msg[N], const uint8_t pk_seed[N], ADRS& adrs) {
        ADRS wots_adrs = adrs;
        wots_adrs.set_type(Type::WOTS_HASH);
        wots_adrs.set_key_pair_address(leaf_idx);

        uint8_t current[N];
        wots::pk_from_sig(current, wots_sig, msg, pk_seed, wots_adrs);

        ADRS tree_adrs = adrs;
        tree_adrs.set_type(Type::TREE);

        for (uint32_t h = 0; h < TREE_HEIGHT; ++h) {
            tree_adrs.set_tree_height(h + 1);
            tree_adrs.set_tree_index(leaf_idx >> (h + 1));
            const uint8_t* sibling = auth_path + (h * N);

            if ((leaf_idx >> h) & 1) {
                hash::thash_2(current, sibling, current, pk_seed, tree_adrs);
            } else {
                hash::thash_2(current, current, sibling, pk_seed, tree_adrs);
            }
        }
        std::memcpy(root, current, N);
    }
}

// ============================================================================
// 10. PROTOCOL ENGINE: KEYGEN, MULTITHREADED SIGN, AND VERIFY
// ============================================================================
namespace scheme {
    using namespace params;
    using namespace adrs;

    inline void keygen(uint8_t pk[PK_BYTES], uint8_t sk[SK_BYTES]) {
        uint8_t seeds[3 * N];
        rng::get_random_bytes(seeds, sizeof(seeds));

        uint8_t* sk_seed = sk;
        uint8_t* sk_prf  = sk + N;
        uint8_t* pk_seed = sk + 2 * N;
        uint8_t* pk_root = sk + 3 * N;

        std::memcpy(sk_seed, seeds, N);
        std::memcpy(sk_prf, seeds + N, N);
        std::memcpy(pk_seed, seeds + 2 * N, N);

        std::memcpy(pk, pk_seed, N);

        ADRS top_adrs;
        top_adrs.set_layer_address(static_cast<uint32_t>(D - 1));
        top_adrs.set_tree_address(0);

        xmss::treehash(pk_root, nullptr, 0, sk_seed, pk_seed, top_adrs);
        std::memcpy(pk + N, pk_root, N);
    }

    inline void sign(uint8_t sig[SIG_BYTES], const uint8_t* msg, size_t msg_len,
                     const uint8_t sk[SK_BYTES], bool deterministic = false) {
        const uint8_t* sk_seed = sk;
        const uint8_t* sk_prf  = sk + N;
        const uint8_t* pk_seed = sk + 2 * N;
        const uint8_t* pk_root = sk + 3 * N;

        uint8_t opt_rand[N];
        if (deterministic) {
            std::memcpy(opt_rand, pk_seed, N);
        } else {
            rng::get_random_bytes(opt_rand, N);
        }

        uint8_t* r_sig = sig;
        hash::prf_msg(r_sig, sk_prf, opt_rand, msg, msg_len);

        uint8_t digest[DIGEST_BYTES];
        hash::h_msg(digest, r_sig, pk_seed, pk_root, msg, msg_len);

        uint64_t idx_tree = 0;
        for (size_t i = 0; i < 7; ++i) {
            idx_tree = (idx_tree << 8) | digest[21 + i];
        }
        idx_tree &= ((1ULL << (FULL_HEIGHT - TREE_HEIGHT)) - 1);

        uint32_t idx_leaf = (static_cast<uint32_t>(digest[28]) << 8) | digest[29];
        idx_leaf &= ((1U << TREE_HEIGHT) - 1);

        ADRS fors_adrs;
        fors_adrs.set_layer_address(0);
        fors_adrs.set_tree_address(idx_tree);
        fors_adrs.set_key_pair_address(idx_leaf);

        uint8_t* fors_sig = sig + N;
        uint8_t current_msg[N];
        fors::sign(fors_sig, current_msg, digest, sk_seed, pk_seed, fors_adrs);

        uint8_t* ht_sig_ptr = sig + N + FORS_BYTES;

        for (uint32_t layer = 0; layer < D; ++layer) {
            ADRS xmss_adrs;
            xmss_adrs.set_layer_address(layer);
            xmss_adrs.set_tree_address(idx_tree);
            xmss_adrs.set_key_pair_address(idx_leaf);

            uint8_t* wots_sig_ptr = ht_sig_ptr + (layer * XMSS_SIG_BYTES);
            uint8_t* auth_path_ptr = wots_sig_ptr + WOTS_BYTES;

            // Parallelized execution: WOTS signing and XMSS treehash run concurrently
            auto wots_future = std::async(std::launch::async, [&]() {
                ADRS wots_sign_adrs = xmss_adrs;
                wots::sign(wots_sig_ptr, current_msg, sk_seed, pk_seed, wots_sign_adrs);
            });

            uint8_t tree_root[N];
            xmss::treehash(tree_root, auth_path_ptr, idx_leaf, sk_seed, pk_seed, xmss_adrs);

            wots_future.get();
            std::memcpy(current_msg, tree_root, N);

            idx_leaf = static_cast<uint32_t>(idx_tree & ((1ULL << TREE_HEIGHT) - 1));
            idx_tree >>= TREE_HEIGHT;
        }
    }

    inline bool verify(const uint8_t* msg, size_t msg_len, const uint8_t sig[SIG_BYTES], const uint8_t pk[PK_BYTES]) {
        const uint8_t* pk_seed = pk;
        const uint8_t* pk_root = pk + N;
        const uint8_t* r_sig = sig;

        uint8_t digest[DIGEST_BYTES];
        hash::h_msg(digest, r_sig, pk_seed, pk_root, msg, msg_len);

        uint64_t idx_tree = 0;
        for (size_t i = 0; i < 7; ++i) {
            idx_tree = (idx_tree << 8) | digest[21 + i];
        }
        idx_tree &= ((1ULL << (FULL_HEIGHT - TREE_HEIGHT)) - 1);

        uint32_t idx_leaf = (static_cast<uint32_t>(digest[28]) << 8) | digest[29];
        idx_leaf &= ((1U << TREE_HEIGHT) - 1);

        ADRS fors_adrs;
        fors_adrs.set_layer_address(0);
        fors_adrs.set_tree_address(idx_tree);
        fors_adrs.set_key_pair_address(idx_leaf);

        const uint8_t* fors_sig = sig + N;
        uint8_t current_msg[N];
        fors::pk_from_sig(current_msg, fors_sig, digest, pk_seed, fors_adrs);

        const uint8_t* ht_sig_ptr = sig + N + FORS_BYTES;

        for (uint32_t layer = 0; layer < D; ++layer) {
            ADRS xmss_adrs;
            xmss_adrs.set_layer_address(layer);
            xmss_adrs.set_tree_address(idx_tree);
            xmss_adrs.set_key_pair_address(idx_leaf);

            const uint8_t* wots_sig_ptr = ht_sig_ptr + (layer * XMSS_SIG_BYTES);
            const uint8_t* auth_path_ptr = wots_sig_ptr + WOTS_BYTES;

            uint8_t recovered_root[N];
            xmss::pk_from_sig(recovered_root, idx_leaf, wots_sig_ptr, auth_path_ptr, current_msg, pk_seed, xmss_adrs);
            std::memcpy(current_msg, recovered_root, N);

            idx_leaf = static_cast<uint32_t>(idx_tree & ((1ULL << TREE_HEIGHT) - 1));
            idx_tree >>= TREE_HEIGHT;
        }

        return ct::memcmp_ct(current_msg, pk_root, N) == 0;
    }
}

} // namespace slhdsa

// ============================================================================
// 11. TEST HARNESS & BENCHMARK SUITE
// ============================================================================
namespace test {
    using namespace slhdsa;

    inline std::string to_hex(const uint8_t* data, size_t len) {
        std::ostringstream oss;
        for (size_t i = 0; i < len; ++i) {
            oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
        }
        return oss.str();
    }

    inline void test_wots_roundtrip() {
        std::cout << "[*] Testing WOTS+ Signature Inversion... ";
        uint8_t pk_seed[params::N] = {1, 2, 3};
        uint8_t sk_seed[params::N] = {4, 5, 6};
        adrs::ADRS adrs;

        uint8_t pk_original[params::N];
        wots::gen_pk(pk_original, sk_seed, pk_seed, adrs);

        uint8_t msg[params::N] = {0xAB, 0xCD, 0xEF};
        uint8_t sig[params::WOTS_BYTES];
        wots::sign(sig, msg, sk_seed, pk_seed, adrs);

        uint8_t pk_recovered[params::N];
        wots::pk_from_sig(pk_recovered, sig, msg, pk_seed, adrs);

        if (ct::memcmp_ct(pk_original, pk_recovered, params::N) != 0) {
            std::cout << "FAILED!\n";
            return;
        }
        std::cout << "PASSED!\n";
    }

    inline void test_slhdsa_roundtrip() {
        std::cout << "[*] Testing SLH-DSA-SHAKE-128s Roundtrip (Hedged & Deterministic)... " << std::flush;
        ct::SecureBuffer<params::PK_BYTES> pk;
        ct::SecureBuffer<params::SK_BYTES> sk;
        ct::SecureBuffer<params::SIG_BYTES> sig_hedged;
        ct::SecureBuffer<params::SIG_BYTES> sig_det;

        scheme::keygen(pk.data(), sk.data());

        std::string doc = "Immutable root-of-trust identity assertion (FIPS 205).";
        const uint8_t* msg_bytes = reinterpret_cast<const uint8_t*>(doc.data());
        size_t msg_len = doc.size();

        scheme::sign(sig_hedged.data(), msg_bytes, msg_len, sk.data(), false);
        if (!scheme::verify(msg_bytes, msg_len, sig_hedged.data(), pk.data())) {
            std::cout << "FAILED on Hedged Signature!\n";
            return;
        }

        scheme::sign(sig_det.data(), msg_bytes, msg_len, sk.data(), true);
        if (!scheme::verify(msg_bytes, msg_len, sig_det.data(), pk.data())) {
            std::cout << "FAILED on Deterministic Signature!\n";
            return;
        }
        std::cout << "PASSED!\n";
    }

    inline void test_tampering() {
        std::cout << "[*] Testing Rejection of Corrupted Signature & Payload... " << std::flush;
        ct::SecureBuffer<params::PK_BYTES> pk;
        ct::SecureBuffer<params::SK_BYTES> sk;
        ct::SecureBuffer<params::SIG_BYTES> sig;

        scheme::keygen(pk.data(), sk.data());
        std::string doc = "Protected root certification certificate.";
        const uint8_t* msg = reinterpret_cast<const uint8_t*>(doc.data());

        scheme::sign(sig.data(), msg, doc.size(), sk.data(), false);

        std::string tampered_doc = "Protected root certification certificate!";
        if (scheme::verify(reinterpret_cast<const uint8_t*>(tampered_doc.data()), tampered_doc.size(), sig.data(), pk.data())) {
            std::cout << "FAILED! Corrupted message accepted!\n";
            return;
        }

        sig[50] ^= 0xFF;
        if (scheme::verify(msg, doc.size(), sig.data(), pk.data())) {
            std::cout << "FAILED! Corrupted signature accepted!\n";
            return;
        }
        std::cout << "PASSED!\n";
    }

    inline void run_benchmarks() {
        std::cout << "\n=======================================================\n";
        std::cout << "    BENCHMARKING SLH-DSA-SHAKE-128s (FIPS 205)         \n";
        std::cout << "=======================================================\n";

        ct::SecureBuffer<params::PK_BYTES> pk;
        ct::SecureBuffer<params::SK_BYTES> sk;
        ct::SecureBuffer<params::SIG_BYTES> sig;

        std::string doc = "Benchmark data packet payload for long-lived validation.";
        const uint8_t* msg = reinterpret_cast<const uint8_t*>(doc.data());

        auto t0 = std::chrono::high_resolution_clock::now();
        scheme::keygen(pk.data(), sk.data());
        auto t1 = std::chrono::high_resolution_clock::now();
        double keygen_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        t0 = std::chrono::high_resolution_clock::now();
        scheme::sign(sig.data(), msg, doc.size(), sk.data(), false);
        t1 = std::chrono::high_resolution_clock::now();
        double sign_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        t0 = std::chrono::high_resolution_clock::now();
        bool valid = scheme::verify(msg, doc.size(), sig.data(), pk.data());
        t1 = std::chrono::high_resolution_clock::now();
        double verify_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        std::cout << std::fixed << std::setprecision(2);
        std::cout << "KeyGen Execution : " << std::setw(8) << keygen_ms << " ms\n";
        std::cout << "Sign Execution   : " << std::setw(8) << sign_ms   << " ms\n";
        std::cout << "Verify Execution : " << std::setw(8) << verify_ms << " ms (Status: " << (valid ? "VALID" : "INVALID") << ")\n";
        std::cout << "=======================================================\n";
    }
}

// ============================================================================
// 12. MAIN
// ============================================================================
int main() {
    std::cout << "=======================================================\n";
    std::cout << "    NIST FIPS 205: SLH-DSA-SHAKE-128s SIGNATURE SUITE  \n";
    std::cout << "=======================================================\n";
    std::cout << "Parameters:\n";
    std::cout << "  - Security Parameter (n) : " << slhdsa::params::N << " Bytes (128 bits)\n";
    std::cout << "  - Hypertree Total Height : " << slhdsa::params::FULL_HEIGHT << " (d = " << slhdsa::params::D << ", h' = " << slhdsa::params::TREE_HEIGHT << ")\n";
    std::cout << "  - FORS Configuration    : k = " << slhdsa::params::FORS_K << ", a = " << slhdsa::params::FORS_A << "\n";
    std::cout << "  - Public Key Size        : " << slhdsa::params::PK_BYTES << " Bytes\n";
    std::cout << "  - Secret Key Size        : " << slhdsa::params::SK_BYTES << " Bytes\n";
    std::cout << "  - Signature Size         : " << slhdsa::params::SIG_BYTES << " Bytes\n\n";

    test::test_wots_roundtrip();
    test::test_slhdsa_roundtrip();
    test::test_tampering();

    std::cout << "\n[*] Real-Time Signing Demo:\n";
    slhdsa::ct::SecureBuffer<slhdsa::params::PK_BYTES> pk;
    slhdsa::ct::SecureBuffer<slhdsa::params::SK_BYTES> sk;
    slhdsa::ct::SecureBuffer<slhdsa::params::SIG_BYTES> sig;

    slhdsa::scheme::keygen(pk.data(), sk.data());
    std::cout << "Public Key Seed (16 B)   : " << test::to_hex(pk.data(), 16) << "\n";
    std::cout << "Public Key Root (16 B)   : " << test::to_hex(pk.data() + 16, 16) << "\n";

    std::string payload = "Firmware Manifest Root v2.0.4-SECURE-BOOT";
    slhdsa::scheme::sign(sig.data(), reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), sk.data(), false);

    std::cout << "Signature R (16 B)       : " << test::to_hex(sig.data(), 16) << "\n";
    std::cout << "Signature FORS (first 16): " << test::to_hex(sig.data() + 16, 16) << "...\n";

    bool authentic = slhdsa::scheme::verify(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(), sig.data(), pk.data());
    std::cout << "Verification Status      : " << (authentic ? "AUTHENTIC / VALID" : "INVALID") << "\n";

    test::run_benchmarks();

    std::cout << "\n[+] Execution finished successfully.\n";
    return 0;
}