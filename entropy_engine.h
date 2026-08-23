#ifndef ENTROPY_ENGINE_H
#define ENTROPY_ENGINE_H

#include <vector>
#include <cstdint>
#include <cstddef>

struct EntropySample {
    double shannon_entropy; // [0.0, 8.0] bits/byte
    double chi_square;      // Chi-square uniformity metric
    double mean_jitter_ns;  // Mean CPU cycle timing delta
    size_t sample_size;
};

class EntropyEngine {
public:
    static std::vector<uint8_t> collect_timer_jitter(size_t sample_size = 512);
    static EntropySample evaluate_stream(const std::vector<uint8_t>& data);
    static double compute_shannon_entropy(const std::vector<uint8_t>& data);
    static double compute_chi_square(const std::vector<uint8_t>& data);
};

#endif // ENTROPY_ENGINE_H