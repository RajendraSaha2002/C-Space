#include <iostream>
#include <vector>
#include <random>
#include <fstream>
#include <iomanip>
#include <cstdlib>

struct Qubit {
    int basis; // 0 = Rectilinear (+), 1 = Diagonal (X)
    int bit;   // 0 or 1
};

class BB84Simulator {
private:
    std::mt19937 rng;
    std::uniform_int_distribution<int> bit_dist;
    std::uniform_real_distribution<double> prob_dist;

public:
    BB84Simulator() : rng(std::random_device{}()), bit_dist(0, 1), prob_dist(0.0, 1.0) {}

    void run_monte_carlo(int qubits_per_trial, int trials_per_rate, double qber_threshold) {
        std::ofstream sql_file("populate_db.sql");
        if (!sql_file.is_open()) {
            std::cerr << "[-] Error creating SQL population file!\n";
            return;
        }

        sql_file << "TRUNCATE TABLE bb84_simulations;\n";
        sql_file << "INSERT INTO bb84_simulations (trial_id, eve_rate, num_qubits, sifted_key_length, sample_size, qber, eve_detected) VALUES\n";

        int trial_id = 1;
        bool first_entry = true;

        std::cout << "[+] Running C++ Quantum Simulation Engine across 11 Eve Interception Rates...\n";

        for (int step = 0; step <= 10; ++step) {
            double eve_rate = step * 0.1;

            for (int t = 0; t < trials_per_rate; ++t) {
                // 1. Alice generates random bits & bases
                std::vector<int> alice_bits(qubits_per_trial), alice_bases(qubits_per_trial);
                for (int i = 0; i < qubits_per_trial; ++i) {
                    alice_bits[i] = bit_dist(rng);
                    alice_bases[i] = bit_dist(rng);
                }

                // 2. Transmission & Eve Intercept-Resend Attack
                std::vector<Qubit> sent_qubits(qubits_per_trial);
                for (int i = 0; i < qubits_per_trial; ++i) {
                    if (prob_dist(rng) < eve_rate) {
                        int eve_basis = bit_dist(rng);
                        int eve_bit = (eve_basis == alice_bases[i]) ? alice_bits[i] : bit_dist(rng);
                        sent_qubits[i] = {eve_basis, eve_bit};
                    } else {
                        sent_qubits[i] = {alice_bases[i], alice_bits[i]};
                    }
                }

                // 3. Bob measures with random bases
                std::vector<int> bob_bases(qubits_per_trial), bob_bits(qubits_per_trial);
                for (int i = 0; i < qubits_per_trial; ++i) {
                    bob_bases[i] = bit_dist(rng);
                    bob_bits[i] = (bob_bases[i] == sent_qubits[i].basis) ? sent_qubits[i].bit : bit_dist(rng);
                }

                // 4. Public Basis Sifting
                std::vector<int> sifted_alice, sifted_bob;
                for (int i = 0; i < qubits_per_trial; ++i) {
                    if (alice_bases[i] == bob_bases[i]) {
                        sifted_alice.push_back(alice_bits[i]);
                        sifted_bob.push_back(bob_bits[i]);
                    }
                }

                int sifted_length = static_cast<int>(sifted_alice.size());
                int sample_size = (sifted_length / 2 > 0) ? sifted_length / 2 : 1;

                // 5. QBER Calculation
                int error_count = 0;
                for (int i = 0; i < sample_size; ++i) {
                    if (sifted_alice[i] != sifted_bob[i]) error_count++;
                }

                double qber = static_cast<double>(error_count) / sample_size;
                bool eve_detected = (qber > qber_threshold);

                // Write SQL row
                if (!first_entry) sql_file << ",\n";
                sql_file << std::fixed << std::setprecision(6)
                         << "(" << trial_id++ << ", " << eve_rate << ", " << qubits_per_trial << ", "
                         << sifted_length << ", " << sample_size << ", " << qber << ", "
                         << (eve_detected ? "TRUE" : "FALSE") << ")";

                first_entry = false;
            }
        }

        sql_file << ";\n";
        sql_file.close();

        std::cout << "[+] Simulation complete! 550 trials written to 'populate_db.sql'.\n";

        // Push generated simulation data into PostgreSQL directly from C++
        std::cout << "[+] Sending generated simulation data to PostgreSQL...\n";
        int res = std::system("psql -U postgres -d postgres -f populate_db.sql");
        if (res == 0) {
            std::cout << "[+] PostgreSQL database successfully populated from C++!\n";
        } else {
            std::cout << "[!] 'populate_db.sql' created successfully. (Execute it in PostgreSQL if psql CLI is not in PATH).\n";
        }
    }
};

int main() {
    BB84Simulator sim;
    sim.run_monte_carlo(1000, 50, 0.05); // 1000 qubits/trial, 50 trials/rate, 5% QBER threshold
    return 0;
}