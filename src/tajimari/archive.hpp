#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace tajimari::pack {

constexpr uint32_t PACK_MAGIC = 0x524D4A54U;  // little-endian bytes "TJMR"
constexpr uint16_t PACK_VERSION = 2;

constexpr uint16_t FLAG_COMPRESSED = 1U << 0;
constexpr uint16_t FLAG_ANTI_DEBUG = 1U << 1;
constexpr uint16_t FLAG_VM = 1U << 2;
constexpr uint16_t FLAG_TARGET_VM = 1U << 3;

struct Footer {
    uint32_t magic = PACK_MAGIC;
    uint16_t version = PACK_VERSION;
    uint16_t flags = 0;
    uint64_t payload_offset = 0;
    uint64_t payload_size = 0;
    uint64_t original_size = 0;
    uint64_t vm_offset = 0;
    uint64_t vm_size = 0;
    uint64_t target_vm_offset = 0;
    uint64_t target_vm_size = 0;
    uint64_t fnv_hash = 0;
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 12> nonce{};
};

struct PackOptions {
    bool compress = true;
    bool anti_debug = false;
    bool virtualize = true;
    std::optional<uint64_t> seed;
    // Plain serialized VM program for the target entry function, produced by
    // targetvm::translate_entry. It is encrypted before being stored.
    std::optional<std::vector<uint8_t>> target_vm_blob;
};

struct Unpacked {
    Footer footer;
    std::vector<uint8_t> payload;
    std::vector<uint8_t> target_vm_blob;  // decrypted VM program, empty if absent
};

constexpr size_t FOOTER_SIZE = 116;

std::vector<uint8_t> serialize_footer(const Footer& footer);
std::optional<Footer> parse_footer(std::span<const uint8_t> file);

// A protected executable consists of a native shell executable, an encrypted
// (optionally compressed) payload, an encrypted VM guard program, and this
// fixed-size footer.
std::vector<uint8_t> create_pack(std::span<const uint8_t> shell,
                                 std::span<const uint8_t> target,
                                 const PackOptions& options);

// Decrypts and decompresses the payload, verifies its integrity in both native
// code and, when enabled, through the virtualized guard routine, and returns
// the original executable bytes.
Unpacked unpack(std::span<const uint8_t> file);

}  // namespace tajimari::pack
