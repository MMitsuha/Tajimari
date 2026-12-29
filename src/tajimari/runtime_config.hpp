#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "tajimari/binary.hpp"
#include "tajimari/license.hpp"

namespace tajimari::runtime {

struct VirtualFile {
    std::string name;
    std::vector<uint8_t> data;
};

// File-offset range inside the stored payload used by payload-level
// protection (string literals or resource sections).
struct ByteRange {
    uint64_t offset = 0;
    uint64_t size = 0;
};

// Optional runtime configuration carried in a trailer appended to the stored
// target payload. The shell extracts and strips it before mapping the payload,
// then configures SDK services (licensing, virtual files) from it.
struct Config {
    bool has_license_secret = false;
    std::array<uint8_t, 32> license_secret{};
    bool has_license_public_key = false;
    std::array<uint8_t, 32> license_public_key{};
    license::Date build_date;
    std::vector<VirtualFile> virtual_files;
    bool has_payload_key = false;
    std::array<uint8_t, 32> payload_key{};
    std::vector<ByteRange> string_ranges;
    std::vector<ByteRange> resource_ranges;
    // TJRT v4 extensions: revoked serial SHA-256 hashes, embedded watermark,
    // and runtime memory/file CRC enable flag.
    std::vector<std::array<uint8_t, 32>> revoked_serial_hashes;
    std::vector<uint8_t> watermark;
    bool memory_crc_enabled = false;

    bool empty() const {
        return !has_license_secret && !has_license_public_key &&
               virtual_files.empty() && string_ranges.empty() &&
               resource_ranges.empty() && revoked_serial_hashes.empty() &&
               watermark.empty() && !memory_crc_enabled;
    }
};

struct Extracted {
    std::vector<uint8_t> payload;
    Config config;
};

std::vector<uint8_t> append_config(std::vector<uint8_t> payload,
                                   const Config& config);

Extracted extract_config(std::span<const uint8_t> payload_with_trailer);

// Discovers printable NUL-terminated strings in non-executable data sections
// (excluding PE .rsrc) for --string-protection.
std::vector<ByteRange> find_string_ranges(std::span<const uint8_t> payload,
                                          const binary::BinaryInfo& info);

// Discovers resource-section file ranges (currently PE .rsrc) for
// --resource-protection.
std::vector<ByteRange> find_resource_ranges(std::span<const uint8_t> payload,
                                            const binary::BinaryInfo& info);

// XOR-transforms all string and resource ranges in `payload` with the config's
// per-pack payload key. Encryption and restoration are the same operation.
void apply_payload_protection(std::vector<uint8_t>& payload,
                              const Config& config);

// Generates a random payload key if one is not present.
void ensure_payload_key(Config& config);

}  // namespace tajimari::runtime
