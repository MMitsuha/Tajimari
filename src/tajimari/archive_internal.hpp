#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"

namespace tajimari::pack::detail {

inline constexpr uint16_t KNOWN_FLAGS =
    FLAG_COMPRESSED | FLAG_ANTI_DEBUG | FLAG_VM | FLAG_TARGET_VM |
    FLAG_SCRUBBED | FLAG_ANTI_VM | FLAG_MEMORY_PROTECTED |
    FLAG_IMPORT_PROTECTED | FLAG_LICENSING | FLAG_VIRTUAL_FILES |
    FLAG_STRING_PROTECTED | FLAG_RESOURCE_PROTECTED;

// Derive a distinct nonce for each encrypted archive region so the same
// ChaCha20 keystream is never reused.
inline crypto::Nonce region_nonce(const crypto::Nonce& base, uint32_t region) {
    crypto::Nonce nonce = base;
    if (region == 0) {
        return nonce;
    }
    const uint32_t value = read_be32(nonce, 8) + region;
    for (size_t i = 0; i < 4; ++i) {
        nonce[8 + i] = static_cast<uint8_t>((value >> ((3 - i) * 8)) & 0xFF);
    }
    return nonce;
}

inline crypto::Key xor_key(const crypto::Key& lhs, const crypto::Key& rhs) {
    crypto::Key out{};
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(lhs[i] ^ rhs[i]);
    }
    return out;
}

inline crypto::Key derive_labeled_key(
    std::string_view label, const crypto::Key& material,
    const crypto::Nonce& nonce,
    std::optional<uint32_t> region = std::nullopt) {
    std::vector<uint8_t> input;
    input.reserve(label.size() + material.size() + nonce.size() +
                  (region.has_value() ? 4 : 0));
    append_bytes(input, std::span<const uint8_t>(
                            reinterpret_cast<const uint8_t*>(label.data()),
                            label.size()));
    append_bytes(input, material);
    append_bytes(input, nonce);
    if (region.has_value()) {
        append_u32(input, *region);
    }
    return crypto::sha256(input);
}

// Bind the archive key to the shell image contents: the footer stores only
// key XOR mask where mask = SHA256(label || SHA256(shell) || nonce).
inline crypto::Key derive_key_mask(const crypto::Key& shell_digest,
                                   const crypto::Nonce& nonce) {
    const std::string label = TAJIMARI_OBFSTR("TJMR-v3/key-mask");
    return derive_labeled_key(label, shell_digest, nonce);
}

// Each encrypted archive region gets an independent ChaCha20 key and nonce.
inline void crypt_region(std::span<uint8_t> data,
                         const crypto::Key& master_key,
                         const crypto::Nonce& nonce, uint32_t region) {
    const std::string label = TAJIMARI_OBFSTR("TJMR-v3/region-key");
    const crypto::Key key =
        derive_labeled_key(label, master_key, nonce, region);
    crypto::encrypt_bytes(data, key, region_nonce(nonce, region));
}

}  // namespace tajimari::pack::detail
