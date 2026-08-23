#ifndef ASCON128_H
#define ASCON128_H

#include <vector>
#include <string>
#include <cstdint>
#include <array>

class Ascon128 {
public:
    struct CipherResult {
        std::vector<uint8_t> ciphertext;
        std::array<uint8_t, 16> tag;
        std::array<uint8_t, 16> nonce;
        bool success;
    };

    static std::array<uint8_t, 16> derive_key_from_password(const std::string& password);
    static std::array<uint8_t, 16> generate_random_nonce();

    static CipherResult encrypt(const std::vector<uint8_t>& plaintext,
                                const std::array<uint8_t, 16>& key,
                                const std::array<uint8_t, 16>& nonce);

    static CipherResult decrypt(const std::vector<uint8_t>& ciphertext,
                                const std::array<uint8_t, 16>& key,
                                const std::array<uint8_t, 16>& nonce,
                                const std::array<uint8_t, 16>& expected_tag);

    static std::string to_hex(const uint8_t* data, size_t len);
    static std::string sha256_file_hash(const std::string& filepath);

private:
    static uint64_t rotr(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
    static void permutation(std::array<uint64_t, 5>& state, int rounds);
};

#endif // ASCON128_H