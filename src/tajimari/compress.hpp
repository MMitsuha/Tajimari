#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace tajimari::compress {

// Self-contained LZSS codec used by the shell payload. The format uses a
// bit-packed stream: one flag bit per token. A literal token carries 8 bits;
// a back-reference token carries a 13-bit distance and an 8-bit length.
std::vector<uint8_t> lzss_compress(std::span<const uint8_t> input);
std::vector<uint8_t> lzss_decompress(std::span<const uint8_t> compressed,
                                     uint64_t expected_size);

}  // namespace tajimari::compress
