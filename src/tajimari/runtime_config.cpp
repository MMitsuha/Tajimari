#include "tajimari/runtime_config.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"

namespace tajimari::runtime {

namespace {

constexpr uint32_t TRAILER_MAGIC = 0x54524A54U;  // little-endian "TJRT"
constexpr size_t TRAILER_SUFFIX = 8;             // config_size + magic
constexpr size_t MAX_CONFIG_SIZE = 64U * 1024U * 1024U;
constexpr size_t MAX_VIRTUAL_FILES = 4096;

std::array<uint8_t, 32> virtual_file_mask(const std::string& name) {
    std::string seed = "TJRT-vfile-v1:";
    seed += name;
    return crypto::sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(seed.data()),
                                 seed.size()));
}

void xor_virtual_file(std::string& name, std::vector<uint8_t>& data) {
    std::array<uint8_t, 32> mask = virtual_file_mask(name);
    for (size_t i = 0; i < data.size(); ++i) {
        uint8_t stream = static_cast<uint8_t>(
            mask[i % mask.size()] ^ static_cast<uint8_t>((i * 0x5D + 0xA7) & 0xFF));
        data[i] ^= stream;
    }
}

void transform_payload_range(std::vector<uint8_t>& payload, const ByteRange& range,
                             const std::array<uint8_t, 32>& key) {
    if (range.size == 0 || range.offset > payload.size() ||
        range.size > payload.size() - range.offset) {
        throw Error("payload protection range is out of bounds");
    }
    std::vector<uint8_t> seed_input;
    seed_input.reserve(key.size() + 16);
    seed_input.insert(seed_input.end(), key.begin(), key.end());
    append_u64(seed_input, range.offset);
    append_u64(seed_input, range.size);
    std::array<uint8_t, 32> seed = crypto::sha256(seed_input);
    crypto::Nonce nonce{};
    std::copy(seed.begin(), seed.begin() + nonce.size(), nonce.begin());
    crypto::ChaCha20 cipher(key, nonce);
    cipher.xor_stream(std::span<uint8_t>(
        payload.data() + static_cast<std::size_t>(range.offset),
        static_cast<std::size_t>(range.size)));
}

void append_range_list(std::vector<uint8_t>& blob,
                       const std::vector<ByteRange>& ranges) {
    if (ranges.size() > 100000) {
        throw Error("too many protected payload ranges");
    }
    append_u32(blob, static_cast<uint32_t>(ranges.size()));
    for (const ByteRange& range : ranges) {
        append_u64(blob, range.offset);
        append_u64(blob, range.size);
    }
}

std::vector<ByteRange> read_range_list(std::span<const uint8_t> blob,
                                       size_t& cursor) {
    if (blob.size() - cursor < 4) {
        throw Error("runtime configuration range list is truncated");
    }
    uint32_t count = read_u32(blob, cursor);
    cursor += 4;
    if (count > 100000) {
        throw Error("runtime configuration has too many protected ranges");
    }
    if (static_cast<uint64_t>(count) * 16 > blob.size() - cursor) {
        throw Error("runtime configuration range entries are truncated");
    }
    std::vector<ByteRange> ranges;
    ranges.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        ByteRange range;
        range.offset = read_u64(blob, cursor);
        range.size = read_u64(blob, cursor + 8);
        cursor += 16;
        ranges.push_back(range);
    }
    return ranges;
}

}  // namespace

std::vector<uint8_t> append_config(std::vector<uint8_t> payload,
                                   const Config& config) {
    if (config.empty()) {
        return payload;
    }
    std::vector<uint8_t> blob;
    append_u8(blob, 3);  // version
    uint8_t flags = config.has_license_secret ? 1U : 0U;
    if (config.has_payload_key) {
        flags |= 2U;
    }
    if (config.has_license_public_key) {
        flags |= 4U;
    }
    append_u8(blob, flags);
    if (config.has_license_secret) {
        append_bytes(blob, config.license_secret);
    }
    if (config.has_license_public_key) {
        append_bytes(blob, config.license_public_key);
    }
    if (config.has_payload_key) {
        append_bytes(blob, config.payload_key);
    }
    append_u16(blob, config.build_date.year);
    append_u8(blob, config.build_date.month);
    append_u8(blob, config.build_date.day);
    if (config.virtual_files.size() > MAX_VIRTUAL_FILES) {
        throw Error("too many virtual files");
    }
    append_u32(blob, static_cast<uint32_t>(config.virtual_files.size()));
    for (const VirtualFile& file : config.virtual_files) {
        if (file.name.empty() || file.name.size() > 4096 ||
            file.data.size() > MAX_CONFIG_SIZE) {
            throw Error("invalid virtual file entry");
        }
        append_u16(blob, static_cast<uint16_t>(file.name.size()));
        append_bytes(blob, std::span<const uint8_t>(
                               reinterpret_cast<const uint8_t*>(file.name.data()),
                               file.name.size()));
        append_u32(blob, static_cast<uint32_t>(file.data.size()));
        std::vector<uint8_t> obfuscated = file.data;
        std::string name = file.name;
        xor_virtual_file(name, obfuscated);
        append_bytes(blob, obfuscated);
    }
    append_range_list(blob, config.string_ranges);
    append_range_list(blob, config.resource_ranges);
    if (blob.size() > MAX_CONFIG_SIZE) {
        throw Error("runtime configuration is too large");
    }
    append_bytes(payload, blob);
    append_u32(payload, static_cast<uint32_t>(blob.size()));
    append_u32(payload, TRAILER_MAGIC);
    return payload;
}

Extracted extract_config(std::span<const uint8_t> payload_with_trailer) {
    Extracted result;
    result.payload.assign(payload_with_trailer.begin(),
                          payload_with_trailer.end());
    if (result.payload.size() < TRAILER_SUFFIX) {
        return result;
    }
    size_t suffix = result.payload.size() - TRAILER_SUFFIX;
    if (read_u32(result.payload, suffix + 4, "runtime config magic") !=
        TRAILER_MAGIC) {
        return result;
    }
    uint32_t blob_size =
        read_u32(result.payload, suffix, "runtime config size");
    if (blob_size > MAX_CONFIG_SIZE || blob_size > suffix) {
        throw Error("runtime configuration trailer is truncated");
    }
    size_t blob_offset = suffix - blob_size;
    std::span<const uint8_t> blob(result.payload.data() + blob_offset, blob_size);
    size_t cursor = 0;
    if (blob.size() < 2 || (blob[0] != 2 && blob[0] != 3)) {
        throw Error("unsupported runtime configuration version");
    }
    uint8_t version = blob[0];
    cursor = 1;
    uint8_t flags = blob[cursor++];
    uint8_t allowed_flags = version >= 3 ? 7U : 3U;
    if ((flags & ~allowed_flags) != 0) {
        throw Error("runtime configuration contains unknown flags");
    }
    Config config;
    if ((flags & 1U) != 0) {
        if (blob.size() - cursor < config.license_secret.size()) {
            throw Error("runtime configuration license secret is truncated");
        }
        std::memcpy(config.license_secret.data(), blob.data() + cursor,
                    config.license_secret.size());
        cursor += config.license_secret.size();
        config.has_license_secret = true;
    }
    if (version >= 3 && (flags & 4U) != 0) {
        if (blob.size() - cursor < config.license_public_key.size()) {
            throw Error("runtime configuration license public key is truncated");
        }
        std::memcpy(config.license_public_key.data(), blob.data() + cursor,
                    config.license_public_key.size());
        cursor += config.license_public_key.size();
        config.has_license_public_key = true;
    }
    if ((flags & 2U) != 0) {
        if (blob.size() - cursor < config.payload_key.size()) {
            throw Error("runtime configuration payload key is truncated");
        }
        std::memcpy(config.payload_key.data(), blob.data() + cursor,
                    config.payload_key.size());
        cursor += config.payload_key.size();
        config.has_payload_key = true;
    }
    if (blob.size() - cursor < 4 + 4) {
        throw Error("runtime configuration header is truncated");
    }
    config.build_date.year = read_u16(blob, cursor);
    config.build_date.month = read_u8(blob, cursor + 2);
    config.build_date.day = read_u8(blob, cursor + 3);
    cursor += 4;
    uint32_t file_count = read_u32(blob, cursor);
    cursor += 4;
    if (file_count > MAX_VIRTUAL_FILES) {
        throw Error("runtime configuration has too many virtual files");
    }
    for (uint32_t i = 0; i < file_count; ++i) {
        if (blob.size() - cursor < 2) {
            throw Error("runtime configuration virtual file is truncated");
        }
        uint16_t name_length = read_u16(blob, cursor);
        cursor += 2;
        if (blob.size() - cursor < name_length) {
            throw Error("runtime configuration virtual file name is truncated");
        }
        VirtualFile file;
        file.name.assign(
            reinterpret_cast<const char*>(blob.data() + cursor), name_length);
        cursor += name_length;
        if (blob.size() - cursor < 4) {
            throw Error("runtime configuration virtual file size is truncated");
        }
        uint32_t data_len = read_u32(blob, cursor);
        cursor += 4;
        if (data_len > blob.size() - cursor) {
            throw Error("runtime configuration virtual file data is truncated");
        }
        file.data.assign(blob.begin() + static_cast<std::ptrdiff_t>(cursor),
                         blob.begin() + static_cast<std::ptrdiff_t>(cursor + data_len));
        cursor += data_len;
        xor_virtual_file(file.name, file.data);
        config.virtual_files.push_back(std::move(file));
    }
    config.string_ranges = read_range_list(blob, cursor);
    config.resource_ranges = read_range_list(blob, cursor);
    if (cursor != blob.size()) {
        throw Error("runtime configuration has trailing bytes");
    }
    result.payload.resize(blob_offset);
    result.config = std::move(config);
    return result;
}

void ensure_payload_key(Config& config) {
    if (!config.has_payload_key) {
        config.payload_key = random_bytes<32>();
        config.has_payload_key = true;
    }
}

std::vector<ByteRange> find_string_ranges(std::span<const uint8_t> payload,
                                          const binary::BinaryInfo& info) {
    std::vector<ByteRange> ranges;
    for (const binary::Section& section : info.sections) {
        if (section.file_size == 0 || section.name == ".rsrc") {
            continue;
        }
        if (section.executable && section.name != "__cstring") {
            continue;
        }
        if (section.file_offset >= payload.size()) {
            continue;
        }
        uint64_t available = payload.size() - section.file_offset;
        uint64_t size = std::min<uint64_t>(section.file_size, available);
        if (size < 5) {
            continue;
        }
        uint64_t base = section.file_offset;
        uint64_t cursor = 0;
        while (cursor < size) {
            uint8_t byte = payload[static_cast<size_t>(base + cursor)];
            bool printable = byte >= 0x20 && byte <= 0x7E;
            if (!printable) {
                ++cursor;
                continue;
            }
            uint64_t start = cursor;
            while (cursor < size) {
                uint8_t current = payload[static_cast<size_t>(base + cursor)];
                if (current < 0x20 || current > 0x7E) {
                    break;
                }
                ++cursor;
            }
            uint64_t length = cursor - start;
            if (length >= 4 && cursor < size &&
                payload[static_cast<size_t>(base + cursor)] == 0) {
                if (ranges.size() >= 100000) {
                    throw Error("too many strings to protect");
                }
                ranges.push_back(ByteRange{base + start, length + 1});
            }
        }
    }
    return ranges;
}

std::vector<ByteRange> find_resource_ranges(std::span<const uint8_t> payload,
                                            const binary::BinaryInfo& info) {
    std::vector<ByteRange> ranges;
    if (info.format != binary::Format::PE) {
        return ranges;
    }
    for (const binary::Section& section : info.sections) {
        if (section.name != ".rsrc" || section.file_size == 0 ||
            section.file_offset >= payload.size()) {
            continue;
        }
        uint64_t available = payload.size() - section.file_offset;
        uint64_t size = std::min<uint64_t>(section.file_size, available);
        if (size > 0) {
            ranges.push_back(ByteRange{section.file_offset, size});
        }
    }
    return ranges;
}

void apply_payload_protection(std::vector<uint8_t>& payload,
                              const Config& config) {
    if (!config.has_payload_key) {
        if (!config.string_ranges.empty() || !config.resource_ranges.empty()) {
            throw Error("protected payload ranges require a payload key");
        }
        return;
    }
    for (const ByteRange& range : config.string_ranges) {
        transform_payload_range(payload, range, config.payload_key);
    }
    for (const ByteRange& range : config.resource_ranges) {
        transform_payload_range(payload, range, config.payload_key);
    }
}

}  // namespace tajimari::runtime
