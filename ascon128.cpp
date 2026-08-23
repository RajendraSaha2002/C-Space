//
// Created by cyber on 23-08-2026.
//

#include "ascon128.h"
#include "ascon128.h"
#include <random>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <QCryptographicHash>
#include <QFile>

static const uint64_t ROUND_CONSTANTS[12] = {
    0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b
};

void Ascon128::permutation(std::array<uint64_t, 5>& s, int rounds) {
    for (int r = 12 - rounds; r < 12; ++r) {
        // 1. Constant addition
        s[2] ^= ROUND_CONSTANTS[r];

        // 2. Non-linear Substitution Layer (5-bit S-box)
        s[0] ^= s[4]; s[4] ^= s[3]; s[2] ^= s[1];
        uint64_t t0 = ~s[0] & s[1];
        uint64_t t1 = ~s[1] & s[2];
        uint64_t t2 = ~s[2] & s[3];
        uint64_t t3 = ~s[3] & s[4];
        uint64_t t4 = ~s[4] & s[0];
        s[0] ^= t1; s[1] ^= t2; s[2] ^= t3; s[3] ^= t4; s[4] ^= t0;
        s[1] ^= s[0]; s[0] ^= s[4]; s[3] ^= s[2]; s[2] = ~s[2];

        // 3. Linear Diffusion Layer
        s[0] ^= rotr(s[0], 19) ^ rotr(s[0], 28);
        s[1] ^= rotr(s[1], 61) ^ rotr(s[1], 39);
        s[2] ^= rotr(s[2], 1)  ^ rotr(s[2], 6);
        s[3] ^= rotr(s[3], 10) ^ rotr(s[3], 17);
        s[4] ^= rotr(s[4], 7)  ^ rotr(s[4], 41);
    }
}

static uint64_t load64(const uint8_t* b) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | b[i];
    return v;
}

static void store64(uint8_t* b, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        b[i] = static_cast<uint8_t>(v);
        v >>= 8;
    }
}

std::array<uint8_t, 16> Ascon128::derive_key_from_password(const std::string& password) {
    QByteArray hash = QCryptographicHash::hash(QByteArray::fromStdString(password), QCryptographicHash::Sha256);
    std::array<uint8_t, 16> key{};
    std::memcpy(key.data(), hash.constData(), 16);
    return key;
}

std::array<uint8_t, 16> Ascon128::generate_random_nonce() {
    std::array<uint8_t, 16> nonce{};
    std::random_device rd;
    std::mt19937_64 gen(rd());
    uint64_t* ptr = reinterpret_cast<uint64_t*>(nonce.data());
    ptr[0] = gen();
    ptr[1] = gen();
    return nonce;
}

Ascon128::CipherResult Ascon128::encrypt(const std::vector<uint8_t>& plaintext,
                                         const std::array<uint8_t, 16>& key,
                                         const std::array<uint8_t, 16>& nonce)
{
    uint64_t K0 = load64(key.data());
    uint64_t K1 = load64(key.data() + 8);
    uint64_t N0 = load64(nonce.data());
    uint64_t N1 = load64(nonce.data() + 8);

    // Initialization: Ascon-128 IV = 0x80400c0600000000
    std::array<uint64_t, 5> s = { 0x80400c0600000000ULL, K0, K1, N0, N1 };
    permutation(s, 12);
    s[3] ^= K0;
    s[4] ^= K1;

    // Plaintext Processing (Rate = 8 bytes)
    std::vector<uint8_t> ciphertext(plaintext.size());
    size_t len = plaintext.size();
    size_t offset = 0;

    while (len >= 8) {
        s[0] ^= load64(plaintext.data() + offset);
        store64(ciphertext.data() + offset, s[0]);
        permutation(s, 6);
        offset += 8;
        len -= 8;
    }

    // Process padded last block
    uint8_t last_block[8] = {0};
    std::memcpy(last_block, plaintext.data() + offset, len);
    last_block[len] = 0x80;
    s[0] ^= load64(last_block);

    uint8_t last_out[8];
    store64(last_out, s[0]);
    std::memcpy(ciphertext.data() + offset, last_out, len);

    // Finalization (Tag Generation)
    s[1] ^= K0;
    s[2] ^= K1;
    permutation(s, 12);
    s[3] ^= K0;
    s[4] ^= K1;

    std::array<uint8_t, 16> tag{};
    store64(tag.data(), s[3]);
    store64(tag.data() + 8, s[4]);

    return { ciphertext, tag, nonce, true };
}

Ascon128::CipherResult Ascon128::decrypt(const std::vector<uint8_t>& ciphertext,
                                         const std::array<uint8_t, 16>& key,
                                         const std::array<uint8_t, 16>& nonce,
                                         const std::array<uint8_t, 16>& expected_tag)
{
    uint64_t K0 = load64(key.data());
    uint64_t K1 = load64(key.data() + 8);
    uint64_t N0 = load64(nonce.data());
    uint64_t N1 = load64(nonce.data() + 8);

    std::array<uint64_t, 5> s = { 0x80400c0600000000ULL, K0, K1, N0, N1 };
    permutation(s, 12);
    s[3] ^= K0;
    s[4] ^= K1;

    std::vector<uint8_t> plaintext(ciphertext.size());
    size_t len = ciphertext.size();
    size_t offset = 0;

    while (len >= 8) {
        uint64_t c = load64(ciphertext.data() + offset);
        store64(plaintext.data() + offset, s[0] ^ c);
        s[0] = c;
        permutation(s, 6);
        offset += 8;
        len -= 8;
    }

    uint8_t last_c[8] = {0};
    std::memcpy(last_c, ciphertext.data() + offset, len);
    uint8_t last_out[8];
    store64(last_out, s[0]);
    for (size_t i = 0; i < len; ++i) {
        plaintext[offset + i] = last_out[i] ^ last_c[i];
        last_out[i] = last_c[i];
    }
    last_out[len] ^= 0x80;
    s[0] = load64(last_out);

    s[1] ^= K0;
    s[2] ^= K1;
    permutation(s, 12);
    s[3] ^= K0;
    s[4] ^= K1;

    std::array<uint8_t, 16> calculated_tag{};
    store64(calculated_tag.data(), s[3]);
    store64(calculated_tag.data() + 8, s[4]);

    bool valid = (std::memcmp(calculated_tag.data(), expected_tag.data(), 16) == 0);
    return { plaintext, calculated_tag, nonce, valid };
}

std::string Ascon128::to_hex(const uint8_t* data, size_t len) {
    std::stringstream ss;
    for (size_t i = 0; i < len; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return ss.str();
}

std::string Ascon128::sha256_file_hash(const std::string& filepath) {
    QFile file(QString::fromStdString(filepath));
    if (!file.open(QIODevice::ReadOnly)) return "";
    QCryptographicHash hash(QCryptographicHash::Sha256);
    hash.addData(&file);
    return hash.result().toHex().toStdString();
}