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

}  // namespace tajimari::crypto
