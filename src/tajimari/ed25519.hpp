#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace tajimari::ed25519 {

using Seed = std::array<uint8_t, 32>;
using PublicKey = std::array<uint8_t, 32>;
using Signature = std::array<uint8_t, 64>;

PublicKey public_key_from_seed(const Seed& seed);
Signature sign(std::span<const uint8_t> message, const Seed& seed,
               const PublicKey& public_key);
bool verify(std::span<const uint8_t> message, const Signature& signature,
            const PublicKey& public_key);

}  // namespace tajimari::ed25519
