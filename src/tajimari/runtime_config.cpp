#include "tajimari/runtime_config.hpp"

#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"

namespace tajimari::runtime {

namespace {

constexpr uint32_t TRAILER_MAGIC = 0x54524A54U;  // little-endian "TJRT"
constexpr size_t TRAILER_SUFFIX = 8;             // config_size + magic
constexpr size_t MAX_CONFIG_SIZE = 64U * 1024U * 1024U;
constexpr size_t MAX_VIRTUAL_FILES = 4096;
constexpr size_t MAX_PROTECTED_RANGES = 100000;

constexpr uint8_t FLAG_LICENSE_SECRET = 1U;
constexpr uint8_t FLAG_PAYLOAD_KEY = 2U;
constexpr uint8_t FLAG_LICENSE_PUBLIC_KEY = 4U;
constexpr uint8_t FLAG_MEMORY_CRC = 8U;
constexpr size_t MAX_REVOKED_SERIALS = 16384;
constexpr size_t MAX_WATERMARK_BYTES = 4096;

std::span<const uint8_t> as_bytes(std::string_view text) {
    return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
}

struct BlobReader {
    std::span<const uint8_t> blob;
    size_t cursor = 0;

    void require(size_t count, const char* context) const {
        if (count > blob.size() - cursor) {
            (void)context;
            throw Error(TAJIMARI_MSG(std::string("runtime configuration ") + context + " is truncated"));
        }
    }

    template <typename T>
    T read(const char* context) {
        require(sizeof(T), context);
        const T value = detail::read_le<T>(blob, cursor, context);
        cursor += sizeof(T);
        return value;
    }

    template <size_t N>
    void array(std::array<uint8_t, N>& out, const char* context) {
        require(N, context);
        std::memcpy(out.data(), blob.data() + cursor, N);
        cursor += N;
    }

    std::span<const uint8_t> slice(size_t length, const char* context) {
        require(length, context);
        auto result = blob.subspan(cursor, length);
        cursor += length;
        return result;
    }
};

void xor_virtual_file(const std::string& name, std::vector<uint8_t>& data) {
    const auto mask = crypto::sha256(as_bytes(TAJIMARI_OBFSTR("TJRT-vfile-v1:") + name));
    for (size_t i = 0; i < data.size(); ++i) {
        const uint8_t stream = static_cast<uint8_t>(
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
    append_bytes(seed_input, key);
    append_u64(seed_input, range.offset);
    append_u64(seed_input, range.size);
    const auto seed = crypto::sha256(seed_input);
    crypto::Nonce nonce{};
    std::copy_n(seed.begin(), nonce.size(), nonce.begin());
    crypto::encrypt_bytes(
        std::span<uint8_t>(payload.data() + static_cast<size_t>(range.offset),
                           static_cast<size_t>(range.size)),
        key, nonce);
}

void append_range_list(std::vector<uint8_t>& blob,
                       const std::vector<ByteRange>& ranges) {
    if (ranges.size() > MAX_PROTECTED_RANGES) {
        throw Error("too many protected payload ranges");
    }
    append_u32(blob, static_cast<uint32_t>(ranges.size()));
    for (const ByteRange& range : ranges) {
        append_u64(blob, range.offset);
        append_u64(blob, range.size);
    }
}

std::vector<ByteRange> read_range_list(BlobReader& reader) {
    const uint32_t count = reader.read<uint32_t>("range list");
    if (count > MAX_PROTECTED_RANGES) {
        throw Error("runtime configuration has too many protected ranges");
    }
    reader.require(static_cast<uint64_t>(count) * 16, "range entries");
    std::vector<ByteRange> ranges;
    ranges.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t offset = reader.read<uint64_t>("range entries");
        const uint64_t size = reader.read<uint64_t>("range entries");
        ranges.push_back(ByteRange{offset, size});
    }
    return ranges;
}

uint64_t section_file_size(const binary::Section& section, size_t payload_size) {
    if (section.file_size == 0 || section.file_offset >= payload_size) {
        return 0;
    }
    return std::min<uint64_t>(section.file_size, payload_size - section.file_offset);
}

bool is_printable(uint8_t byte) { return byte >= 0x20 && byte <= 0x7E; }

}  // namespace

std::vector<uint8_t> append_config(std::vector<uint8_t> payload,
                                   const Config& config) {
    if (config.empty()) {
        return payload;
    }
    const bool needs_v4 = !config.revoked_serial_hashes.empty() ||
                          !config.watermark.empty() ||
                          config.memory_crc_enabled;
    std::vector<uint8_t> blob;
    append_u8(blob, needs_v4 ? 4U : 3U);  // version
    uint8_t flags = 0;
    if (config.has_license_secret) flags |= FLAG_LICENSE_SECRET;
    if (config.has_payload_key) flags |= FLAG_PAYLOAD_KEY;
    if (config.has_license_public_key) flags |= FLAG_LICENSE_PUBLIC_KEY;
    if (config.memory_crc_enabled) flags |= FLAG_MEMORY_CRC;
    append_u8(blob, flags);
    if (config.has_license_secret) append_bytes(blob, config.license_secret);
    if (config.has_license_public_key) append_bytes(blob, config.license_public_key);
    if (config.has_payload_key) append_bytes(blob, config.payload_key);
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
        append_bytes(blob, as_bytes(file.name));
        append_u32(blob, static_cast<uint32_t>(file.data.size()));
        std::vector<uint8_t> obfuscated = file.data;
        xor_virtual_file(file.name, obfuscated);
        append_bytes(blob, obfuscated);
    }
    append_range_list(blob, config.string_ranges);
    append_range_list(blob, config.resource_ranges);
    if (needs_v4) {
        if (config.revoked_serial_hashes.size() > MAX_REVOKED_SERIALS) {
            throw Error("too many revoked serial entries");
        }
        if (config.watermark.size() > MAX_WATERMARK_BYTES) {
            throw Error("watermark exceeds maximum size");
        }
        append_u32(blob, static_cast<uint32_t>(config.revoked_serial_hashes.size()));
        for (const std::array<uint8_t, 32>& h : config.revoked_serial_hashes) {
            append_bytes(blob, h);
        }
        append_u16(blob, static_cast<uint16_t>(config.watermark.size()));
        if (!config.watermark.empty()) {
            std::vector<uint8_t> obf_wm = config.watermark;
            const auto wm_mask = crypto::sha256(as_bytes(TAJIMARI_OBFSTR("TJRT-wm-v1")));
            for (size_t i = 0; i < obf_wm.size(); ++i) {
                obf_wm[i] ^= static_cast<uint8_t>(wm_mask[i % wm_mask.size()] ^ (i * 0x3DU));
            }
            append_bytes(blob, obf_wm);
        }
    }
    if (blob.size() > MAX_CONFIG_SIZE) {
        throw Error("runtime configuration is too large");
    }
    append_bytes(payload, blob);
    append_u32(payload, static_cast<uint32_t>(blob.size()));
    volatile uint32_t magic_mask = 0x5C39A17EU;
    const uint32_t magic = (TRAILER_MAGIC ^ 0x5C39A17EU) ^ magic_mask;
    append_u32(payload, magic);
    return payload;
}

Extracted extract_config(std::span<const uint8_t> payload_with_trailer) {
    Extracted result;
    result.payload.assign(payload_with_trailer.begin(), payload_with_trailer.end());
    if (result.payload.size() < TRAILER_SUFFIX) {
        return result;
    }
    const size_t suffix = result.payload.size() - TRAILER_SUFFIX;
    volatile uint32_t magic_mask = 0x5C39A17EU;
    const uint32_t expected_magic = (TRAILER_MAGIC ^ 0x5C39A17EU) ^ magic_mask;
    if (read_u32(result.payload, suffix + 4, "runtime config magic") != expected_magic) {
        return result;
    }
    const uint32_t blob_size = read_u32(result.payload, suffix, "runtime config size");
    if (blob_size > MAX_CONFIG_SIZE || blob_size > suffix) {
        throw Error("runtime configuration trailer is truncated");
    }
    const size_t blob_offset = suffix - blob_size;
    BlobReader reader{
        std::span<const uint8_t>(result.payload.data() + blob_offset, blob_size)};
    if (reader.blob.size() < 2 ||
        (reader.blob[0] != 2 && reader.blob[0] != 3 && reader.blob[0] != 4)) {
        throw Error("unsupported runtime configuration version");
    }
    const uint8_t version = reader.read<uint8_t>("header");
    const uint8_t flags = reader.read<uint8_t>("header");
    const uint8_t allowed_flags =
        version >= 4 ? (FLAG_LICENSE_SECRET | FLAG_PAYLOAD_KEY |
                        FLAG_LICENSE_PUBLIC_KEY | FLAG_MEMORY_CRC)
        : (version >= 3 ? (FLAG_LICENSE_SECRET | FLAG_PAYLOAD_KEY | FLAG_LICENSE_PUBLIC_KEY)
                        : (FLAG_LICENSE_SECRET | FLAG_PAYLOAD_KEY));
    if ((flags & ~allowed_flags) != 0) {
        throw Error("runtime configuration contains unknown flags");
    }

    Config config;
    if ((flags & FLAG_LICENSE_SECRET) != 0) {
        reader.array(config.license_secret, "license secret");
        config.has_license_secret = true;
    }
    if (version >= 3 && (flags & FLAG_LICENSE_PUBLIC_KEY) != 0) {
        reader.array(config.license_public_key, "license public key");
        config.has_license_public_key = true;
    }
    if ((flags & FLAG_PAYLOAD_KEY) != 0) {
        reader.array(config.payload_key, "payload key");
        config.has_payload_key = true;
    }
    if (version >= 4 && (flags & FLAG_MEMORY_CRC) != 0) {
        config.memory_crc_enabled = true;
    }
    config.build_date.year = reader.read<uint16_t>("header");
    config.build_date.month = reader.read<uint8_t>("header");
    config.build_date.day = reader.read<uint8_t>("header");
    const uint32_t file_count = reader.read<uint32_t>("header");
    if (file_count > MAX_VIRTUAL_FILES) {
        throw Error("runtime configuration has too many virtual files");
    }
    for (uint32_t i = 0; i < file_count; ++i) {
        const uint16_t name_length = reader.read<uint16_t>("virtual file");
        const auto name_bytes = reader.slice(name_length, "virtual file name");
        const uint32_t data_len = reader.read<uint32_t>("virtual file size");
        const auto data_bytes = reader.slice(data_len, "virtual file data");
        VirtualFile file;
        file.name.assign(reinterpret_cast<const char*>(name_bytes.data()), name_bytes.size());
        file.data.assign(data_bytes.begin(), data_bytes.end());
        xor_virtual_file(file.name, file.data);
        config.virtual_files.push_back(std::move(file));
    }
    config.string_ranges = read_range_list(reader);
    config.resource_ranges = read_range_list(reader);
    if (version >= 4) {
        const uint32_t revoked_count = reader.read<uint32_t>("revoked list");
        if (revoked_count > MAX_REVOKED_SERIALS) {
            throw Error("runtime configuration has too many revoked serials");
        }
        config.revoked_serial_hashes.reserve(revoked_count);
        for (uint32_t i = 0; i < revoked_count; ++i) {
            std::array<uint8_t, 32> h{};
            reader.array(h, "revoked hash");
            config.revoked_serial_hashes.push_back(h);
        }
        const uint16_t wm_len = reader.read<uint16_t>("watermark length");
        if (wm_len > MAX_WATERMARK_BYTES) {
            throw Error("runtime configuration watermark is too large");
        }
        if (wm_len > 0) {
            const auto wm_bytes = reader.slice(wm_len, "watermark");
            config.watermark.assign(wm_bytes.begin(), wm_bytes.end());
            const auto wm_mask = crypto::sha256(as_bytes(TAJIMARI_OBFSTR("TJRT-wm-v1")));
            for (size_t i = 0; i < config.watermark.size(); ++i) {
                config.watermark[i] ^=
                    static_cast<uint8_t>(wm_mask[i % wm_mask.size()] ^ (i * 0x3DU));
            }
        }
    }
    if (reader.cursor != reader.blob.size()) {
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
        if (section.name == ".rsrc" ||
            (section.executable && section.name != "__cstring")) {
            continue;
        }
        const uint64_t size = section_file_size(section, payload.size());
        if (size < 5) {
            continue;
        }
        const uint64_t base = section.file_offset;
        for (uint64_t cursor = 0; cursor < size;) {
            if (!is_printable(payload[static_cast<size_t>(base + cursor)])) {
                ++cursor;
                continue;
            }
            const uint64_t start = cursor;
            while (cursor < size &&
                   is_printable(payload[static_cast<size_t>(base + cursor)])) {
                ++cursor;
            }
            const uint64_t length = cursor - start;
            if (length >= 4 && cursor < size &&
                payload[static_cast<size_t>(base + cursor)] == 0) {
                if (ranges.size() >= MAX_PROTECTED_RANGES) {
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
        if (section.name != ".rsrc") {
            continue;
        }
        const uint64_t size = section_file_size(section, payload.size());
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
    for (const auto* list : {&config.string_ranges, &config.resource_ranges}) {
        for (const ByteRange& range : *list) {
            transform_payload_range(payload, range, config.payload_key);
        }
    }
}

}  // namespace tajimari::runtime
