#include "entropy_engine.h"
#include <chrono>
#include <cmath>
#include <array>
#include <numeric>

std::vector<uint8_t> EntropyEngine::collect_timer_jitter(size_t sample_size) {
    std::vector<uint8_t> buffer(sample_size);
    for (size_t i = 0; i < sample_size; ++i) {
        auto t1 = std::chrono::high_resolution_clock::now();
        for (volatile int k = 0; k < 60; ++k);
        auto t2 = std::chrono::high_resolution_clock::now();
        auto delta = std::chrono::duration_cast<std::chrono::nanoseconds>(t2 - t1).count();
        buffer[i] = static_cast<uint8_t>(delta & 0xFF);
    }
    return buffer;
}

double EntropyEngine::compute_shannon_entropy(const std::vector<uint8_t>& data) {
    if (data.empty()) return 0.0;

    std::array<int, 256> freq{};
    for (uint8_t b : data) {
        freq[b]++;
    }

    double entropy = 0.0;
    double n = static_cast<double>(data.size());

    for (int count : freq) {
        if (count > 0) {
            double p = static_cast<double>(count) / n;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

double EntropyEngine::compute_chi_square(const std::vector<uint8_t>& data) {
    if (data.empty()) return 0.0;

    std::array<int, 256> freq{};
    for (uint8_t b : data) {
        freq[b]++;
    }

    double n = static_cast<double>(data.size());
    double expected = n / 256.0;
    double chi_sq = 0.0;

    for (int count : freq) {
        double diff = static_cast<double>(count) - expected;
        chi_sq += (diff * diff) / expected;
    }
    return chi_sq;
}

EntropySample EntropyEngine::evaluate_stream(const std::vector<uint8_t>& data) {
    if (data.empty()) return {0.0, 0.0, 0.0, 0};

    double entropy = compute_shannon_entropy(data);
    double chi_sq = compute_chi_square(data);

    double sum_jitter = 0.0;
    for (uint8_t b : data) {
        sum_jitter += b;
    }
    double mean_jitter = sum_jitter / static_cast<double>(data.size());

    return { entropy, chi_sq, mean_jitter, data.size() };
}