#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace tajimari::crypto {

using Key = std::array<uint8_t, 32>;
using Nonce = std::array<uint8_t, 12>;

// ChaCha20 stream cipher, RFC 8439. Encryption and decryption are the same XOR
// operation against the keystream.
class ChaCha20 {
public:
    ChaCha20(const Key& key, const Nonce& nonce)
        : key_(key), nonce_(nonce) {}

    void xor_stream(std::span<uint8_t> data) const {
        uint32_t counter = 1;
        size_t position = 0;
        while (position < data.size()) {
            std::array<uint32_t, 16> state = build_state(counter++);
            const std::array<uint32_t, 16> initial = state;
            run_rounds(state);
            const size_t chunk = std::min<size_t>(64, data.size() - position);
            for (size_t i = 0; i < chunk; ++i) {
                uint32_t word = state[i / 4] + initial[i / 4];
                uint8_t keystream = static_cast<uint8_t>(
                    (word >> ((i % 4) * 8)) & 0xFF);
                data[position + i] ^= keystream;
            }
            position += chunk;
        }
    }

private:
    static uint32_t rotl32(uint32_t value, unsigned shift) {
        return (value << shift) | (value >> (32 - shift));
    }

    static void quarter_round(std::array<uint32_t, 16>& s,
                              int a, int b, int c, int d) {
        s[a] += s[b];
        s[d] ^= s[a];
        s[d] = rotl32(s[d], 16);
        s[c] += s[d];
        s[b] ^= s[c];
        s[b] = rotl32(s[b], 12);
        s[a] += s[b];
        s[d] ^= s[a];
        s[d] = rotl32(s[d], 8);
        s[c] += s[d];
        s[b] ^= s[c];
        s[b] = rotl32(s[b], 7);
    }

    static void run_rounds(std::array<uint32_t, 16>& s) {
        for (int round = 0; round < 10; ++round) {
            quarter_round(s, 0, 4, 8, 12);
            quarter_round(s, 1, 5, 9, 13);
            quarter_round(s, 2, 6, 10, 14);
            quarter_round(s, 3, 7, 11, 15);
            quarter_round(s, 0, 5, 10, 15);
            quarter_round(s, 1, 6, 11, 12);
            quarter_round(s, 2, 7, 8, 13);
            quarter_round(s, 3, 4, 9, 14);
        }
    }

    uint32_t key_word(size_t index) const {
        size_t offset = index * 4;
        return static_cast<uint32_t>(key_[offset]) |
               (static_cast<uint32_t>(key_[offset + 1]) << 8) |
               (static_cast<uint32_t>(key_[offset + 2]) << 16) |
               (static_cast<uint32_t>(key_[offset + 3]) << 24);
    }

    uint32_t nonce_word(size_t index) const {
        size_t offset = index * 4;
        return static_cast<uint32_t>(nonce_[offset]) |
               (static_cast<uint32_t>(nonce_[offset + 1]) << 8) |
               (static_cast<uint32_t>(nonce_[offset + 2]) << 16) |
               (static_cast<uint32_t>(nonce_[offset + 3]) << 24);
    }

    std::array<uint32_t, 16> build_state(uint32_t counter) const {
        std::array<uint32_t, 16> state{};
        state[0] = 0x61707865U;
        state[1] = 0x3320646eU;
        state[2] = 0x79622d32U;
        state[3] = 0x6b206574U;
        for (size_t i = 0; i < 8; ++i) {
            state[4 + i] = key_word(i);
        }
        state[12] = counter;
        for (size_t i = 0; i < 3; ++i) {
            state[13 + i] = nonce_word(i);
        }
        return state;
    }

    Key key_;
    Nonce nonce_;
};

// Encrypt or decrypt an in-place byte vector. ChaCha20's XOR stream is
// symmetric, so decrypting means calling the same function with the same key.
inline void encrypt_bytes(std::span<uint8_t> data, const Key& key, const Nonce& nonce) {
    ChaCha20 cipher(key, nonce);
    cipher.xor_stream(data);
}

inline void decrypt_bytes(std::span<uint8_t> data, const Key& key, const Nonce& nonce) {
    encrypt_bytes(data, key, nonce);
}

// SHA-256 (FIPS 180-4). Used to bind archive keys to the shell image and to
// derive independent per-region keys.
inline std::array<uint8_t, 32> sha256(std::span<const uint8_t> data) {
    static constexpr uint32_t kRoundConstants[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

    auto rotr = [](uint32_t value, unsigned shift) -> uint32_t {
        return (value >> shift) | (value << (32U - shift));
    };

    uint32_t h[8] = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                     0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};

    auto process_block = [&](const uint8_t* block) {
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^
                          (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^
                          (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0; i < 64; ++i) {
            uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + s1 + ch + kRoundConstants[i] + w[i];
            uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = s0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    };

    size_t offset = 0;
    while (data.size() - offset >= 64) {
        process_block(data.data() + offset);
        offset += 64;
    }

    uint8_t tail[128]{};
    size_t remaining = data.size() - offset;
    for (size_t i = 0; i < remaining; ++i) {
        tail[i] = data[offset + i];
    }
    tail[remaining] = 0x80;
    size_t total = remaining < 56 ? 64 : 128;
    uint64_t bit_length = static_cast<uint64_t>(data.size()) * 8ULL;
    for (size_t i = 0; i < 8; ++i) {
        tail[total - 1 - i] =
            static_cast<uint8_t>((bit_length >> (i * 8)) & 0xFF);
    }
    process_block(tail);
    if (total == 128) {
        process_block(tail + 64);
    }

    std::array<uint8_t, 32> digest{};
    for (size_t i = 0; i < 8; ++i) {
        digest[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFF);
    }
    return digest;
}

// HMAC-SHA256 (RFC 2104) built on the SHA-256 implementation above. Used by
// the licensing runtime to authenticate serial numbers.
inline std::array<uint8_t, 32> hmac_sha256(std::span<const uint8_t> key,
                                           std::span<const uint8_t> data) {
    std::array<uint8_t, 64> key_block{};
    if (key.size() > 64) {
        std::array<uint8_t, 32> hashed = sha256(key);
        std::copy(hashed.begin(), hashed.end(), key_block.begin());
    } else {
        std::copy(key.begin(), key.end(), key_block.begin());
    }
    std::vector<uint8_t> inner;
    inner.reserve(64 + data.size());
    for (size_t i = 0; i < 64; ++i) {
        inner.push_back(static_cast<uint8_t>(key_block[i] ^ 0x36U));
    }
    inner.insert(inner.end(), data.begin(), data.end());
    std::array<uint8_t, 32> inner_hash = sha256(inner);

    std::array<uint8_t, 64 + 32> outer{};
    for (size_t i = 0; i < 64; ++i) {
        outer[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
    }
    std::copy(inner_hash.begin(), inner_hash.end(), outer.begin() + 64);
    return sha256(outer);
}

}  // namespace tajimari::crypto
