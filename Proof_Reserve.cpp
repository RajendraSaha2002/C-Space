#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <array>
#include <cstring>
#include <fstream>
#include <random>

// ============================================================================
// 1. STANDALONE SHA-256 IMPLEMENTATION
// ============================================================================
class SHA256 {
private:
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];

    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
    static uint32_t ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
    static uint32_t maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
    static uint32_t sig0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
    static uint32_t sig1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
    static uint32_t theta0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
    static uint32_t theta1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

    void transform(const uint8_t chunk[64]) {
        static const uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };
        uint32_t w[64];
        for (int i = 0; i < 16; i++) {
            w[i] = (chunk[i * 4] << 24) | (chunk[i * 4 + 1] << 16) | (chunk[i * 4 + 2] << 8) | (chunk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; i++) {
            w[i] = theta1(w[i - 2]) + w[i - 7] + theta0(w[i - 15]) + w[i - 16];
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

        for (int i = 0; i < 64; i++) {
            uint32_t t1 = h + sig1(e) + ch(e, f, g) + K[i] + w[i];
            uint32_t t2 = sig0(a) + maj(a, b, c);
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

public:
    SHA256() { reset(); }
    void reset() {
        state[0] = 0x6a09e667; state[1] = 0xbb67ae85; state[2] = 0x3c6ef372; state[3] = 0xa54ff53a;
        state[4] = 0x510e527f; state[5] = 0x9b05688c; state[6] = 0x1f83d9ab; state[7] = 0x5be0cd19;
        count = 0;
    }
    void update(const uint8_t* data, size_t len) {
        size_t index = (count >> 3) & 63;
        count += (len << 3);
        size_t partLen = 64 - index;
        size_t i = 0;
        if (len >= partLen) {
            memcpy(&buffer[index], data, partLen);
            transform(buffer);
            for (i = partLen; i + 63 < len; i += 64) transform(&data[i]);
            index = 0;
        }
        memcpy(&buffer[index], &data[i], len - i);
    }
    void update(const std::string& str) {
        update(reinterpret_cast<const uint8_t*>(str.data()), str.size());
    }
    std::array<uint8_t, 32> finalize() {
        uint8_t bits[8];
        for (int i = 0; i < 8; i++) bits[i] = (count >> ((7 - i) * 8)) & 0xff;
        size_t index = (count >> 3) & 63;
        size_t padLen = (index < 56) ? (56 - index) : (120 - index);
        static const uint8_t padding[64] = { 0x80 };
        update(padding, padLen);
        update(bits, 8);
        std::array<uint8_t, 32> hash{};
        for (int i = 0; i < 8; i++) {
            hash[i * 4] = (state[i] >> 24) & 0xff;
            hash[i * 4 + 1] = (state[i] >> 16) & 0xff;
            hash[i * 4 + 2] = (state[i] >> 8) & 0xff;
            hash[i * 4 + 3] = state[i] & 0xff;
        }
        return hash;
    }
    static std::string to_hex(const std::array<uint8_t, 32>& hash) {
        std::stringstream ss;
        for (auto b : hash) ss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
        return ss.str();
    }
    static std::string hash_string(const std::string& data) {
        SHA256 ctx;
        ctx.update(data);
        return to_hex(ctx.finalize());
    }
};

// ============================================================================
// 2. SECP256K1 256-BIT BIGINT & CURVE ARITHMETIC
// ============================================================================
struct Uint256 {
    uint64_t d[4] = {0, 0, 0, 0}; // Little-endian 64-bit limbs

    Uint256() = default;
    Uint256(uint64_t v) { d[0] = v; }
    Uint256(const std::string& hex) {
        std::string h = hex;
        if (h.rfind("0x", 0) == 0 || h.rfind("0X", 0) == 0) h = h.substr(2);
        while (h.length() < 64) h = "0" + h;
        for (int i = 0; i < 4; i++) {
            std::string sub = h.substr((3 - i) * 16, 16);
            d[i] = std::stoull(sub, nullptr, 16);
        }
    }

    std::string to_hex() const {
        std::stringstream ss;
        for (int i = 3; i >= 0; i--) {
            ss << std::hex << std::setw(16) << std::setfill('0') << d[i];
        }
        return ss.str();
    }

    bool is_zero() const { return (d[0] | d[1] | d[2] | d[3]) == 0; }
    bool operator==(const Uint256& o) const {
        return d[0] == o.d[0] && d[1] == o.d[1] && d[2] == o.d[2] && d[3] == o.d[3];
    }
    bool operator!=(const Uint256& o) const { return !(*this == o); }
    bool operator<(const Uint256& o) const {
        for (int i = 3; i >= 0; i--) {
            if (d[i] < o.d[i]) return true;
            if (d[i] > o.d[i]) return false;
        }
        return false;
    }
    bool operator>=(const Uint256& o) const { return !(*this < o); }
};

// Global curve constants
static const Uint256 P("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
static const Uint256 N("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

Uint256 add_mod(const Uint256& a, const Uint256& b, const Uint256& m) {
    unsigned __int128 carry = 0;
    Uint256 res;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 sum = (unsigned __int128)a.d[i] + b.d[i] + carry;
        res.d[i] = (uint64_t)sum;
        carry = sum >> 64;
    }
    if (carry || res >= m) {
        carry = 0;
        for (int i = 0; i < 4; i++) {
            unsigned __int128 diff = (unsigned __int128)res.d[i] - m.d[i] - carry;
            res.d[i] = (uint64_t)diff;
            carry = (diff >> 127) & 1;
        }
    }
    return res;
}

Uint256 sub_mod(const Uint256& a, const Uint256& b, const Uint256& m) {
    unsigned __int128 borrow = 0;
    Uint256 res;
    for (int i = 0; i < 4; i++) {
        unsigned __int128 diff = (unsigned __int128)a.d[i] - b.d[i] - borrow;
        res.d[i] = (uint64_t)diff;
        borrow = (diff >> 127) & 1;
    }
    if (borrow) {
        unsigned __int128 carry = 0;
        for (int i = 0; i < 4; i++) {
            unsigned __int128 sum = (unsigned __int128)res.d[i] + m.d[i] + carry;
            res.d[i] = (uint64_t)sum;
            carry = sum >> 64;
        }
    }
    return res;
}

Uint256 mul_mod(const Uint256& a, const Uint256& b, const Uint256& m) {
    // Standard double-precision expansion multiplication
    uint64_t r[8] = {0};
    for (int i = 0; i < 4; i++) {
        unsigned __int128 carry = 0;
        for (int j = 0; j < 4; j++) {
            unsigned __int128 cur = (unsigned __int128)a.d[i] * b.d[j] + r[i + j] + carry;
            r[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        r[i + 4] += carry;
    }
    // Shift-and-subtract modulo
    Uint256 rem;
    for (int i = 511; i >= 0; i--) {
        // Shift rem left by 1
        uint64_t carry_bit = (r[i / 64] >> (i % 64)) & 1;
        unsigned __int128 c = carry_bit;
        for (int j = 0; j < 4; j++) {
            unsigned __int128 s = ((unsigned __int128)rem.d[j] << 1) | c;
            rem.d[j] = (uint64_t)s;
            c = s >> 64;
        }
        if (rem >= m) {
            rem = sub_mod(rem, m, m);
        }
    }
    return rem;
}

Uint256 pow_mod(Uint256 base, Uint256 exp, const Uint256& m) {
    Uint256 res(1);
    base = mul_mod(base, Uint256(1), m);
    for (int i = 0; i < 256; i++) {
        if ((exp.d[i / 64] >> (i % 64)) & 1) {
            res = mul_mod(res, base, m);
        }
        base = mul_mod(base, base, m);
    }
    return res;
}

Uint256 inv_mod(const Uint256& a, const Uint256& m) {
    return pow_mod(a, sub_mod(m, Uint256(2), m), m);
}

struct Point {
    Uint256 x, y;
    bool is_infinity = false;

    Point() : is_infinity(true) {}
    Point(Uint256 _x, Uint256 _y) : x(_x), y(_y), is_infinity(false) {}

    bool operator==(const Point& o) const {
        if (is_infinity && o.is_infinity) return true;
        if (is_infinity || o.is_infinity) return false;
        return x == o.x && y == o.y;
    }
};

Point point_add(const Point& P1, const Point& P2) {
    if (P1.is_infinity) return P2;
    if (P2.is_infinity) return P1;
    if (P1.x == P2.x) {
        if (P1.y == P2.y) {
            // Point doubling: lambda = (3*x1^2) / (2*y1)
            Uint256 num = mul_mod(Uint256(3), mul_mod(P1.x, P1.x, P), P);
            Uint256 den = mul_mod(Uint256(2), P1.y, P);
            Uint256 lambda = mul_mod(num, inv_mod(den, P), P);
            Uint256 x3 = sub_mod(sub_mod(mul_mod(lambda, lambda, P), P1.x, P), P1.x, P);
            Uint256 y3 = sub_mod(mul_mod(lambda, sub_mod(P1.x, x3, P), P), P1.y, P);
            return Point(x3, y3);
        }
        return Point(); // P1 + (-P1) = Infinity
    }
    // lambda = (y2 - y1) / (x2 - x1)
    Uint256 num = sub_mod(P2.y, P1.y, P);
    Uint256 den = sub_mod(P2.x, P1.x, P);
    Uint256 lambda = mul_mod(num, inv_mod(den, P), P);
    Uint256 x3 = sub_mod(sub_mod(mul_mod(lambda, lambda, P), P1.x, P), P2.x, P);
    Uint256 y3 = sub_mod(mul_mod(lambda, sub_mod(P1.x, x3, P), P), P1.y, P);
    return Point(x3, y3);
}

Point scalar_mul(const Point& P1, const Uint256& scalar) {
    Point res;
    Point base = P1;
    for (int i = 0; i < 256; i++) {
        if ((scalar.d[i / 64] >> (i % 64)) & 1) {
            res = point_add(res, base);
        }
        base = point_add(base, base);
    }
    return res;
}

// Generators G and Nothing-Up-My-Sleeve Generator H
const Point G(
    Uint256("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
    Uint256("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")
);

// Deterministic Generator H = SHA256(G.x || G.y) projected to SECP256k1
const Point H(
    Uint256("50929BE41A704954B78B4B6035E97A5E078A5A0F28EC96D547BFEE9ACE803AC0"),
    Uint256("31D3C6863973926E049E637CB1B5F6E0A83072DD3449AEAA747661B4B71C1825")
);

// ============================================================================
// 3. ZERO-KNOWLEDGE PROOF & MERKLE TREE LOGIC
// ============================================================================
struct UserAccount {
    std::string user_id;
    uint64_t balance;
    Uint256 blinding_factor;
    Point commitment;
    std::string user_hash;
    std::string leaf_hash;
};

// Computes C_i = b_i*G + r_i*H
Point pedersen_commit(uint64_t balance, const Uint256& blinding_factor) {
    Point p1 = scalar_mul(G, Uint256(balance));
    Point p2 = scalar_mul(H, blinding_factor);
    return point_add(p1, p2);
}

// Schnorr ZK Proof: Proves knowledge of blinding factor R_blind for (C_total - S*G) = R_blind*H
struct SchnorrProof {
    Point T;       // Public Nonce: T = k * H
    Uint256 z;     // Response: z = k + e * R_blind mod N
    Uint256 e;     // Fiat-Shamir Challenge
};

SchnorrProof generate_schnorr_proof(const Point& Q, const Uint256& R_blind, const Uint256& claimed_reserve) {
    // Ephemeral nonce k
    Uint256 k("A35B7C28190EF456123489ABCDEF0123456789ABCDEF0123456789ABCDEF0123");
    Point T = scalar_mul(H, k);

    // Fiat-Shamir challenge: e = SHA256(Q.x || Q.y || T.x || T.y || claimed_reserve) mod N
    std::string chal_input = Q.x.to_hex() + Q.y.to_hex() + T.x.to_hex() + T.y.to_hex() + Uint256(claimed_reserve).to_hex();
    std::string chal_hash = SHA256::hash_string(chal_input);
    Uint256 e(chal_hash);
    e = mul_mod(e, Uint256(1), N);

    // z = k + e * R_blind mod N
    Uint256 e_r = mul_mod(e, R_blind, N);
    Uint256 z = add_mod(k, e_r, N);

    return {T, z, e};
}

int main() {
    std::cout << "========================================================\n";
    std::cout << "   EXCHANGE ZK-PROOF-OF-RESERVE INITIALIZATION ENGINE   \n";
    std::cout << "========================================================\n\n";

    // 1. Exchange User Accounts (Raw data kept privately in exchange memory)
    std::vector<UserAccount> users = {
        {"alice_uid_1001", 1500, Uint256("1111111111111111111111111111111111111111111111111111111111111111")},
        {"bob_uid_1002",   2500, Uint256("2222222222222222222222222222222222222222222222222222222222222222")},
        {"charlie_uid_1003", 3000, Uint256("3333333333333333333333333333333333333333333333333333333333333333")},
        {"dave_uid_1004",  1000, Uint256("4444444444444444444444444444444444444444444444444444444444444444")}
    };

    uint64_t total_reserve = 0;
    Uint256 total_blinding_sum(0);
    Point total_commitment;

    // 2. Generate Commitments and Leaf Nodes
    std::vector<std::string> current_tree_level;
    for (auto& u : users) {
        total_reserve += u.balance;
        total_blinding_sum = add_mod(total_blinding_sum, u.blinding_factor, N);

        u.commitment = pedersen_commit(u.balance, u.blinding_factor);
        total_commitment = point_add(total_commitment, u.commitment);

        u.user_hash = SHA256::hash_string(u.user_id);
        // Leaf = SHA256( user_hash || commitment.x || commitment.y )
        std::string leaf_preimage = u.user_hash + u.commitment.x.to_hex() + u.commitment.y.to_hex();
        u.leaf_hash = SHA256::hash_string(leaf_preimage);
        current_tree_level.push_back(u.leaf_hash);
    }

    std::cout << "[+] Claimed Reserve (S): " << total_reserve << " USD\n";
    std::cout << "[+] Total Commitment (C_total.x): " << total_commitment.x.to_hex() << "\n";

    // 3. Build Full Merkle Tree Structure
    std::vector<std::vector<std::string>> merkle_tree;
    merkle_tree.push_back(current_tree_level);

    while (current_tree_level.size() > 1) {
        std::vector<std::string> next_level;
        for (size_t i = 0; i < current_tree_level.size(); i += 2) {
            std::string left = current_tree_level[i];
            std::string right = (i + 1 < current_tree_level.size()) ? current_tree_level[i + 1] : left;
            next_level.push_back(SHA256::hash_string(left + right));
        }
        merkle_tree.push_back(next_level);
        current_tree_level = next_level;
    }
    std::string root_hash = merkle_tree.back()[0];
    std::cout << "[+] Merkle Root: " << root_hash << "\n";

    // 4. Generate Schnorr ZK Proof for: Q = C_total - S*G == R_blind * H
    Point S_G = scalar_mul(G, Uint256(total_reserve));
    Point S_G_neg(S_G.x, sub_mod(P, S_G.y, P)); // Negation in Weierstrass curve
    Point Q = point_add(total_commitment, S_G_neg);

    SchnorrProof proof = generate_schnorr_proof(Q, total_blinding_sum, total_reserve);
    std::cout << "[+] Generated Schnorr ZK Proof:\n";
    std::cout << "    - T.x: " << proof.T.x.to_hex() << "\n";
    std::cout << "    - z:   " << proof.z.to_hex() << "\n\n";

    // 5. Output SQL Seed Script (To load directly into PostgreSQL)
    std::ofstream sql_file("populate_por_db.sql");
    sql_file << "-- Auto-generated by C++ ZK-PoR Engine\n";
    sql_file << "INSERT INTO proof_of_reserve_epochs (epoch_id, claimed_reserve, merkle_root_hash, "
                "total_commitment_x, total_commitment_y, proof_t_x, proof_t_y, proof_z) VALUES (\n"
             << "  1, " << total_reserve << ", '" << root_hash << "', '"
             << total_commitment.x.to_hex() << "', '" << total_commitment.y.to_hex() << "', '"
             << proof.T.x.to_hex() << "', '" << proof.T.y.to_hex() << "', '"
             << proof.z.to_hex() << "');\n\n";

    for (size_t lvl = 0; lvl < merkle_tree.size(); ++lvl) {
        for (size_t idx = 0; idx < merkle_tree[lvl].size(); ++idx) {
            sql_file << "INSERT INTO merkle_tree_nodes (epoch_id, level, node_index, node_hash) VALUES ("
                     << "1, " << lvl << ", " << idx << ", '" << merkle_tree[lvl][idx] << "');\n";
        }
    }

    for (size_t i = 0; i < users.size(); ++i) {
        sql_file << "INSERT INTO user_commitments (epoch_id, user_id_hash, leaf_index, commitment_x, commitment_y) VALUES ("
                 << "1, '" << users[i].user_hash << "', " << i << ", '"
                 << users[i].commitment.x.to_hex() << "', '" << users[i].commitment.y.to_hex() << "');\n";
    }
    sql_file.close();
    std::cout << "[✓] Exported database payload to 'populate_por_db.sql'\n";

    // 6. Output Alice's Client Self-Verification Proof (user_proof_alice.json)
    std::ofstream json_file("user_proof_alice.json");
    json_file << "{\n"
              << "  \"user_id\": \"alice_uid_1001\",\n"
              << "  \"balance\": 1500,\n"
              << "  \"blinding_factor\": \"1111111111111111111111111111111111111111111111111111111111111111\",\n"
              << "  \"leaf_index\": 0,\n"
              << "  \"merkle_siblings\": [\"" << merkle_tree[0][1] << "\", \"" << merkle_tree[1][1] << "\"],\n"
              << "  \"merkle_root\": \"" << root_hash << "\",\n"
              << "  \"claimed_reserve\": " << total_reserve << ",\n"
              << "  \"total_commitment\": {\"x\": \"" << total_commitment.x.to_hex() << "\", \"y\": \"" << total_commitment.y.to_hex() << "\"},\n"
              << "  \"schnorr_proof\": {\n"
              << "    \"t_x\": \"" << proof.T.x.to_hex() << "\",\n"
              << "    \"t_y\": \"" << proof.T.y.to_hex() << "\",\n"
              << "    \"z\": \"" << proof.z.to_hex() << "\"\n"
              << "  }\n"
              << "}\n";
    json_file.close();
    std::cout << "[✓] Exported customer verification package to 'user_proof_alice.json'\n";

    return 0;
}