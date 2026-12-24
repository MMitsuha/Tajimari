#include "tajimari/compress.hpp"

#include <array>
#include <algorithm>
#include <cstddef>
#include <limits>

#include "tajimari/base.hpp"

namespace tajimari::compress {

namespace {

constexpr size_t WINDOW_SIZE = 8192;
constexpr size_t WINDOW_MASK = WINDOW_SIZE - 1;
constexpr size_t MAX_MATCH = 258;
constexpr size_t HASH_SIZE = 4096;

class BitWriter {
public:
    void write_bit(uint8_t bit) {
        current_ |= (bit & 1U) << used_;
        ++used_;
        if (used_ == 8) {
            bytes_.push_back(current_);
            current_ = 0;
            used_ = 0;
        }
    }

    void write_bits(uint64_t value, unsigned count) {
        for (unsigned i = 0; i < count; ++i) {
            write_bit(static_cast<uint8_t>((value >> i) & 1U));
        }
    }

    std::vector<uint8_t> finish() {
        if (used_ != 0) {
            bytes_.push_back(current_);
            current_ = 0;
            used_ = 0;
        }
        return std::move(bytes_);
    }

private:
    std::vector<uint8_t> bytes_;
    uint8_t current_ = 0;
    unsigned used_ = 0;
};

class BitReader {
public:
    explicit BitReader(std::span<const uint8_t> data) : data_(data) {}

    uint8_t read_bit() {
        if (used_ == 8) {
            if (position_ >= data_.size()) {
                throw Error("compressed payload is truncated");
            }
            current_ = data_[position_++];
            used_ = 0;
        }
        uint8_t bit = static_cast<uint8_t>((current_ >> used_) & 1U);
        ++used_;
        return bit;
    }

    uint64_t read_bits(unsigned count) {
        uint64_t value = 0;
        for (unsigned i = 0; i < count; ++i) {
            value |= static_cast<uint64_t>(read_bit()) << i;
        }
        return value;
    }

    bool has_trailing_data() {
        if (used_ < 8) {
            if ((current_ >> used_) != 0) {
                return true;
            }
            used_ = 8;
        }
        return position_ < data_.size();
    }

private:
    std::span<const uint8_t> data_;
    size_t position_ = 0;
    uint8_t current_ = 0;
    unsigned used_ = 8;
};

inline uint32_t hash3(std::span<const uint8_t> data, size_t position) {
    uint32_t a = data[position];
    uint32_t b = data[position + 1];
    uint32_t c = data[position + 2];
    uint32_t h = (a << 8) ^ (b * 251U) ^ (c * 17U);
    h ^= h >> 12;
    return h & (HASH_SIZE - 1);
}

}  // namespace

std::vector<uint8_t> lzss_compress(std::span<const uint8_t> input) {
    const size_t n = input.size();
    std::vector<uint8_t> output;
    BitWriter writer;

    constexpr size_t no_position = std::numeric_limits<size_t>::max();
    std::array<size_t, HASH_SIZE> head{};
    head.fill(no_position);
    std::array<size_t, WINDOW_SIZE> prev{};
    prev.fill(no_position);

    auto insert = [&](size_t position) {
        if (position + 2 >= n) {
            return;
        }
        uint32_t h = hash3(input, position);
        size_t slot = position & WINDOW_MASK;
        prev[slot] = head[h];
        head[h] = position;
    };

    size_t position = 0;
    while (position < n) {
        size_t best_length = 0;
        size_t best_position = 0;

        if (position + 2 < n) {
            uint32_t h = hash3(input, position);
            size_t candidate = head[h];
            int inspected = 0;

            while (candidate != no_position && inspected < 64) {
                size_t cand = candidate;
                if (cand >= position) {
                    break;
                }
                if (position - cand > WINDOW_SIZE) {
                    break;
                }

                size_t limit = std::min(MAX_MATCH, n - position);
                size_t length = 0;
                while (length < limit && input[cand + length] == input[position + length]) {
                    ++length;
                }

                if (length >= 3 && length > best_length) {
                    best_length = length;
                    best_position = cand;
                    if (length == limit) {
                        break;
                    }
                }

                size_t next = prev[cand & WINDOW_MASK];
                if (next == no_position || next >= candidate) {
                    break;
                }
                candidate = next;
                ++inspected;
            }
        }

        if (best_length >= 3) {
            writer.write_bit(0);  // back-reference
            writer.write_bits(position - best_position - 1, 13);
            writer.write_bits(best_length - 3, 8);

            for (size_t i = 0; i < best_length; ++i) {
                insert(position + i);
            }
            position += best_length;
        } else {
            writer.write_bit(1);  // literal
            writer.write_bits(input[position], 8);
            insert(position);
            ++position;
        }
    }

    return writer.finish();
}

std::vector<uint8_t> lzss_decompress(std::span<const uint8_t> compressed,
                                     uint64_t expected_size) {
    if (expected_size > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
        throw Error("payload size exceeds addressable memory");
    }
    // A back-reference consumes 22 bits and can produce at most 258 bytes,
    // so a compressed stream cannot expand beyond ~94x its size (plus tail).
    const uint64_t maximum_expansion =
        static_cast<uint64_t>(compressed.size()) * 96ULL + 258ULL;
    if (expected_size > maximum_expansion) {
        throw Error("declared uncompressed size is impossible for compressed payload");
    }

    std::vector<uint8_t> output;
    output.reserve(static_cast<size_t>(expected_size));

    BitReader reader(compressed);
    while (output.size() < expected_size) {
        uint8_t flag = reader.read_bit();
        if (flag != 0) {
            uint64_t literal = reader.read_bits(8);
            if (output.size() >= expected_size) {
                throw Error("compressed payload expands past the declared size");
            }
            output.push_back(static_cast<uint8_t>(literal));
        } else {
            uint64_t distance = reader.read_bits(13) + 1;
            uint64_t length = reader.read_bits(8) + 3;

            if (distance > output.size()) {
                throw Error("invalid back-reference distance in compressed payload");
            }
            if (output.size() + length > expected_size) {
                throw Error("compressed payload expands past the declared size");
            }

            for (uint64_t i = 0; i < length; ++i) {
                output.push_back(output[output.size() - static_cast<size_t>(distance)]);
            }
        }
    }

    if (reader.has_trailing_data()) {
        throw Error("compressed payload has trailing data");
    }
    return output;
}

}  // namespace tajimari::compress
