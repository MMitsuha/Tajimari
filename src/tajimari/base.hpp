#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tajimari {

#if defined(_MSC_VER)
#define TAJIMARI_FORCE_INLINE __forceinline
#else
#define TAJIMARI_FORCE_INLINE inline __attribute__((always_inline))
#endif

#ifdef TAJIMARI_STUB_BUILD
inline std::runtime_error make_stub_error() { return std::runtime_error(""); }
#define Error(...) ::tajimari::make_stub_error()
#define TAJIMARI_MSG(expr) ""
#else
class Error : public std::runtime_error {
public:
    explicit Error(const std::string& message) : std::runtime_error(message) {}
};
#define TAJIMARI_MSG(expr) (expr)
#endif

template <size_t N>
struct ObfuscatedLiteral {
    std::array<uint8_t, N - 1> encoded{};
    uint8_t key = 0;

    consteval ObfuscatedLiteral(const char (&str)[N], uint8_t k) : key(k) {
        for (size_t i = 0; i + 1 < N; ++i) {
            const uint8_t mask = static_cast<uint8_t>(
                (k ^ static_cast<uint8_t>(i * 0x5DU + 0xA3U)) +
                static_cast<uint8_t>(i * 17U));
            encoded[i] = static_cast<uint8_t>(str[i]) ^ mask;
        }
    }

    std::string decode() const {
        volatile uint8_t k = key;
        std::string out(N - 1, '\0');
        for (size_t i = 0; i + 1 < N; ++i) {
            const uint8_t mask = static_cast<uint8_t>(
                (static_cast<uint8_t>(k) ^ static_cast<uint8_t>(i * 0x5DU + 0xA3U)) +
                static_cast<uint8_t>(i * 17U));
            out[i] = static_cast<char>(encoded[i] ^ mask);
        }
        return out;
    }
};

#define TAJIMARI_OBFSTR(lit) \
    ([]() -> std::string { \
        static constexpr ::tajimari::ObfuscatedLiteral<sizeof(lit)> obf( \
            lit, static_cast<uint8_t>((__LINE__ * 37U) ^ (sizeof(lit) * 19U) ^ 0x5AU)); \
        return obf.decode(); \
    }())

TAJIMARI_FORCE_INLINE void require_range(std::span<const uint8_t> data, size_t offset,
                                         size_t length, std::string_view context) {
    if (offset > data.size() || length > data.size() - offset) {
#ifdef TAJIMARI_STUB_BUILD
        (void)context;
        throw make_stub_error();
#else
        throw Error("truncated data while reading " + std::string(context));
#endif
    }
}

namespace detail {

template <typename T>
TAJIMARI_FORCE_INLINE T read_le(std::span<const uint8_t> data, size_t offset,
                                std::string_view context) {
    require_range(data, offset, sizeof(T), context);
    T value = 0;
    for (size_t i = 0; i < sizeof(T); ++i) {
        value = static_cast<T>(value | (static_cast<T>(data[offset + i]) << (i * 8)));
    }
    return value;
}

template <typename T>
inline void append_le(std::vector<uint8_t>& out, T value) {
    for (size_t i = 0; i < sizeof(T); ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
    }
}

}  // namespace detail

TAJIMARI_FORCE_INLINE uint8_t read_u8(std::span<const uint8_t> data, size_t offset,
                                      std::string_view context = "byte") {
    return detail::read_le<uint8_t>(data, offset, context);
}

TAJIMARI_FORCE_INLINE uint16_t read_u16(std::span<const uint8_t> data, size_t offset,
                                        std::string_view context = "uint16") {
    return detail::read_le<uint16_t>(data, offset, context);
}

TAJIMARI_FORCE_INLINE uint32_t read_u32(std::span<const uint8_t> data, size_t offset,
                                        std::string_view context = "uint32") {
    return detail::read_le<uint32_t>(data, offset, context);
}

TAJIMARI_FORCE_INLINE uint64_t read_u64(std::span<const uint8_t> data, size_t offset,
                                        std::string_view context = "uint64") {
    return detail::read_le<uint64_t>(data, offset, context);
}

TAJIMARI_FORCE_INLINE int32_t read_i32(std::span<const uint8_t> data, size_t offset,
                                       std::string_view context = "int32") {
    return static_cast<int32_t>(read_u32(data, offset, context));
}

TAJIMARI_FORCE_INLINE int64_t read_i64(std::span<const uint8_t> data, size_t offset,
                                       std::string_view context = "int64") {
    return static_cast<int64_t>(read_u64(data, offset, context));
}

TAJIMARI_FORCE_INLINE uint32_t read_be32(std::span<const uint8_t> data, size_t offset,
                                         std::string_view context = "big-endian uint32") {
    require_range(data, offset, 4, context);
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i) {
        value = (value << 8) | data[offset + i];
    }
    return value;
}

inline void append_u8(std::vector<uint8_t>& out, uint8_t value) { out.push_back(value); }
inline void append_u16(std::vector<uint8_t>& out, uint16_t value) { detail::append_le(out, value); }
inline void append_u32(std::vector<uint8_t>& out, uint32_t value) { detail::append_le(out, value); }
inline void append_u64(std::vector<uint8_t>& out, uint64_t value) { detail::append_le(out, value); }

inline void append_bytes(std::vector<uint8_t>& out, std::span<const uint8_t> bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}

inline uint64_t fnv1a64(std::span<const uint8_t> data) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (uint8_t byte : data) {
        hash ^= byte;
        hash *= 0x100000001b3ULL;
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

inline uint64_t random_u64() { return random_generator()(); }

template <size_t N>
inline std::array<uint8_t, N> random_bytes() {
    std::array<uint8_t, N> bytes{};
    auto& generator = random_generator();
    for (uint8_t& byte : bytes) {
        byte = static_cast<uint8_t>(generator() & 0xFF);
    }
    return bytes;
}

template <size_t N>
inline std::array<uint8_t, N> seeded_bytes(uint64_t seed) {
    std::array<uint8_t, N> bytes{};
    uint64_t state = seed ? seed : 0x9e3779b97f4a7c15ULL;
    for (uint8_t& byte : bytes) {
        byte = static_cast<uint8_t>(splitmix64(state) & 0xFF);
    }
    return bytes;
}

inline std::string hex_u64(uint64_t value) {
    if (value == 0) {
        return "0";
    }
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    while (value != 0) {
        result.push_back(digits[value & 0xF]);
        value >>= 4;
    }
    std::reverse(result.begin(), result.end());
    return result;
}

}  // namespace tajimari
