#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace tajimari {

class Error : public std::runtime_error {
public:
    explicit Error(const std::string& message)
        : std::runtime_error(message) {}
};

inline void require_range(std::span<const uint8_t> data, size_t offset, size_t length,
                          const std::string& context) {
    if (offset > data.size() || length > data.size() - offset) {
        throw Error("truncated data while reading " + context);
    }
}

inline uint8_t read_u8(std::span<const uint8_t> data, size_t offset,
                       const std::string& context = "byte") {
    require_range(data, offset, 1, context);
    return data[offset];
}

inline uint16_t read_u16(std::span<const uint8_t> data, size_t offset,
                         const std::string& context = "uint16") {
    require_range(data, offset, 2, context);
    return static_cast<uint16_t>(data[offset]) |
           (static_cast<uint16_t>(data[offset + 1]) << 8);
}

inline uint32_t read_u32(std::span<const uint8_t> data, size_t offset,
                         const std::string& context = "uint32") {
    require_range(data, offset, 4, context);
    return static_cast<uint32_t>(data[offset]) |
           (static_cast<uint32_t>(data[offset + 1]) << 8) |
           (static_cast<uint32_t>(data[offset + 2]) << 16) |
           (static_cast<uint32_t>(data[offset + 3]) << 24);
}

inline uint64_t read_u64(std::span<const uint8_t> data, size_t offset,
                         const std::string& context = "uint64") {
    require_range(data, offset, 8, context);
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<uint64_t>(data[offset + i]) << (i * 8);
    }
    return value;
}

inline int32_t read_i32(std::span<const uint8_t> data, size_t offset,
                        const std::string& context = "int32") {
    return static_cast<int32_t>(read_u32(data, offset, context));
}

inline int64_t read_i64(std::span<const uint8_t> data, size_t offset,
                        const std::string& context = "int64") {
    return static_cast<int64_t>(read_u64(data, offset, context));
}

inline uint32_t read_be32(std::span<const uint8_t> data, size_t offset,
                          const std::string& context = "big-endian uint32") {
    require_range(data, offset, 4, context);
    return (static_cast<uint32_t>(data[offset]) << 24) |
           (static_cast<uint32_t>(data[offset + 1]) << 16) |
           (static_cast<uint32_t>(data[offset + 2]) << 8) |
           static_cast<uint32_t>(data[offset + 3]);
}

inline void append_u8(std::vector<uint8_t>& out, uint8_t value) {
    out.push_back(value);
}

inline void append_u16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value & 0xFF));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
}

inline void append_u32(std::vector<uint8_t>& out, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
    }
}

inline void append_u64(std::vector<uint8_t>& out, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
    }
}

inline void append_bytes(std::vector<uint8_t>& out,
                         std::span<const uint8_t> bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}

inline uint64_t fnv1a64(std::span<const uint8_t> data) {
    constexpr uint64_t offset_basis = 0xcbf29ce484222325ULL;
    constexpr uint64_t prime = 0x100000001b3ULL;
    uint64_t hash = offset_basis;
    for (uint8_t byte : data) {
        hash ^= byte;
        hash *= prime;
    }
    return hash;
}

inline uint64_t splitmix64(uint64_t& state) {
    state += 0x9e3779b97f4a7c15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

inline std::mt19937_64& random_generator() {
    static std::mt19937_64 generator(
        std::random_device{}() ^
        static_cast<uint64_t>(
            std::chrono::high_resolution_clock::now().time_since_epoch().count()));
    return generator;
}

inline uint64_t random_u64() {
    return random_generator()();
}

template <size_t N>
inline std::array<uint8_t, N> random_bytes() {
    std::array<uint8_t, N> bytes{};
    auto& generator = random_generator();
    for (size_t i = 0; i < N; ++i) {
        bytes[i] = static_cast<uint8_t>(generator() & 0xFF);
    }
    return bytes;
}

template <size_t N>
inline std::array<uint8_t, N> seeded_bytes(uint64_t seed) {
    std::array<uint8_t, N> bytes{};
    uint64_t state = seed ? seed : 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < N; ++i) {
        bytes[i] = static_cast<uint8_t>(splitmix64(state) & 0xFF);
    }
    return bytes;
}

inline std::string hex_u64(uint64_t value) {
    std::string result;
    if (value == 0) {
        return "0";
    }
    static constexpr char digits[] = "0123456789abcdef";
    while (value != 0) {
        result.push_back(digits[value & 0xF]);
        value >>= 4;
    }
    std::reverse(result.begin(), result.end());
    return result;
}

}  // namespace tajimari
