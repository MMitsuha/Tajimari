#include "tajimari/compress.hpp"

#include <algorithm>
#include <array>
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
        if (++used_ == 8) {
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
        return static_cast<uint8_t>((current_ >> used_++) & 1U);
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
    uint32_t h = (static_cast<uint32_t>(data[position]) << 8) ^
                 (static_cast<uint32_t>(data[position + 1]) * 251U) ^
                 (static_cast<uint32_t>(data[position + 2]) * 17U);
    return (h ^ (h >> 12)) & (HASH_SIZE - 1);
}

}  // namespace

std::vector<uint8_t> lzss_compress(std::span<const uint8_t> input) {
    const size_t n = input.size();
    BitWriter writer;

    constexpr size_t kNone = std::numeric_limits<size_t>::max();
    std::array<size_t, HASH_SIZE> head;
    head.fill(kNone);
    std::array<size_t, WINDOW_SIZE> prev;
    prev.fill(kNone);

    auto insert = [&](size_t position) {
        if (position + 2 >= n) {
            return;
        }
        uint32_t h = hash3(input, position);
        prev[position & WINDOW_MASK] = head[h];
        head[h] = position;
    };

    for (size_t position = 0; position < n;) {
        size_t best_length = 0;
        size_t best_position = 0;

        if (position + 2 < n) {
            const size_t limit = std::min(MAX_MATCH, n - position);
            size_t candidate = head[hash3(input, position)];
            for (int inspected = 0;
                 candidate != kNone && inspected < 64 &&
                 candidate < position && position - candidate <= WINDOW_SIZE;
                 ++inspected) {
                size_t length = 0;
                while (length < limit &&
                       input[candidate + length] == input[position + length]) {
                    ++length;
                }
                if (length >= 3 && length > best_length) {
                    best_length = length;
                    best_position = candidate;
                    if (length == limit) {
                        break;
                    }
                }
                size_t next = prev[candidate & WINDOW_MASK];
                if (next == kNone || next >= candidate) {
                    break;
                }
                candidate = next;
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
        if (reader.read_bit() != 0) {
            output.push_back(static_cast<uint8_t>(reader.read_bits(8)));
            continue;
        }
        const uint64_t distance = reader.read_bits(13) + 1;
        const uint64_t length = reader.read_bits(8) + 3;
        if (distance > output.size()) {
            throw Error("invalid back-reference distance in compressed payload");
        }
        if (length > expected_size - output.size()) {
            throw Error("compressed payload expands past the declared size");
        }
        for (uint64_t i = 0; i < length; ++i) {
            output.push_back(output[output.size() - static_cast<size_t>(distance)]);
        }
    }

    if (reader.has_trailing_data()) {
        throw Error("compressed payload has trailing data");
    }
    return output;
}

}  // namespace tajimari::compress
