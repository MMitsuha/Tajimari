#include "tajimari/archive.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "tajimari/base.hpp"
#include "tajimari/compress.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::pack {

namespace {

constexpr uint16_t KNOWN_FLAGS =
    FLAG_COMPRESSED | FLAG_ANTI_DEBUG | FLAG_VM | FLAG_TARGET_VM |
    FLAG_SCRUBBED | FLAG_ANTI_VM | FLAG_MEMORY_PROTECTED |
    FLAG_IMPORT_PROTECTED | FLAG_LICENSING | FLAG_VIRTUAL_FILES |
    FLAG_STRING_PROTECTED | FLAG_RESOURCE_PROTECTED;

// Virtualized integrity guard executed by the shell before launching the
// payload. Inputs: r0 = payload address, r1 = payload size, r5 = expected
// FNV-1a hash. Returns 0 when intact, 1 when tampered.
constexpr const char* GUARD_SCRIPT = R"(# Tajimari virtualized integrity guard
mov r2, 0xcbf29ce484222325   # FNV-1a offset basis
mov r3, 0                     # byte index
mov r7, 0x100000001b3   # FNV-1a prime
loop:
cmp r3, r1                    # index == length?
je done
load8 r4, r0, r3              # byte at payload[index]
xor r2, r4
mul r2, r7
add r3, 1
jmp loop
done:
cmp r2, r5                    # computed hash == expected?
je ok
mov r6, 1
ret r6
ok:
mov r6, 0
ret r6
)";

// Derive a distinct nonce for each encrypted archive region so the same
// ChaCha20 keystream is never reused.
crypto::Nonce region_nonce(const crypto::Nonce& base, uint32_t region) {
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

crypto::Key xor_key(const crypto::Key& lhs, const crypto::Key& rhs) {
    crypto::Key out{};
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>(lhs[i] ^ rhs[i]);
    }
    return out;
}

crypto::Key derive_labeled_key(std::string_view label,
                               const crypto::Key& material,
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
crypto::Key derive_key_mask(const crypto::Key& shell_digest,
                            const crypto::Nonce& nonce) {
    return derive_labeled_key("TJMR-v3/key-mask", shell_digest, nonce);
}

// Each encrypted archive region gets an independent ChaCha20 key and nonce.
void crypt_region(std::span<uint8_t> data, const crypto::Key& master_key,
                  const crypto::Nonce& nonce, uint32_t region) {
    const crypto::Key key =
        derive_labeled_key("TJMR-v3/region-key", master_key, nonce, region);
    crypto::encrypt_bytes(data, key, region_nonce(nonce, region));
}

crypto::Key unwrap_master_key(std::span<const uint8_t> file,
                              const Footer& footer) {
    if (footer.payload_offset > file.size()) {
        throw Error("archive payload offset exceeds file data");
    }
    const crypto::Key shell_digest =
        crypto::sha256(file.first(static_cast<size_t>(footer.payload_offset)));
    return xor_key(footer.key, derive_key_mask(shell_digest, footer.nonce));
}

struct Region {
    uint64_t offset;
    uint64_t size;
    const char* name;
};

bool regions_overlap(const Region& lhs, const Region& rhs) {
    if (lhs.size == 0 || rhs.size == 0) {
        return false;
    }
    return lhs.offset < rhs.offset + rhs.size &&
           rhs.offset < lhs.offset + lhs.size;
}

void require_flag_size_match(uint16_t flags, uint16_t flag, uint64_t size,
                             const char* label) {
    const bool flag_set = (flags & flag) != 0;
    if (flag_set && size == 0) {
        throw Error(std::string(label) + " flag set but no " + label + " blob is present");
    }
    if (!flag_set && size != 0) {
        throw Error(std::string(label) + " blob present but " + label + " flag is not set");
    }
}

std::vector<uint8_t> slice_region(std::span<const uint8_t> file,
                                  uint64_t offset, uint64_t size) {
    const auto begin = file.begin() + static_cast<std::ptrdiff_t>(offset);
    return std::vector<uint8_t>(begin, begin + static_cast<std::ptrdiff_t>(size));
}

}  // namespace

std::vector<uint8_t> serialize_footer(const Footer& footer) {
    std::vector<uint8_t> bytes;
    bytes.reserve(FOOTER_SIZE);
    append_u32(bytes, footer.magic);
    append_u16(bytes, footer.version);
    append_u16(bytes, footer.flags);
    append_u64(bytes, footer.payload_offset);
    append_u64(bytes, footer.payload_size);
    append_u64(bytes, footer.original_size);
    append_u64(bytes, footer.vm_offset);
    append_u64(bytes, footer.vm_size);
    append_u64(bytes, footer.target_vm_offset);
    append_u64(bytes, footer.target_vm_size);
    append_u64(bytes, footer.fnv_hash);
    append_bytes(bytes, footer.key);
    append_bytes(bytes, footer.nonce);
    return bytes;
}

std::optional<Footer> parse_footer(std::span<const uint8_t> file) {
    if (file.size() < FOOTER_SIZE) {
        return std::nullopt;
    }
    const size_t base = file.size() - FOOTER_SIZE;
    const uint32_t magic = read_u32(file, base, "archive footer magic");
    if (magic != PACK_MAGIC) {
        return std::nullopt;
    }
    const uint16_t version = read_u16(file, base + 4, "archive footer version");
    if (version != PACK_VERSION) {
        return std::nullopt;
    }

    Footer footer;
    footer.magic = magic;
    footer.version = version;
    footer.flags = read_u16(file, base + 6, "archive footer flags");
    footer.payload_offset = read_u64(file, base + 8, "archive payload offset");
    footer.payload_size = read_u64(file, base + 16, "archive payload size");
    footer.original_size = read_u64(file, base + 24, "archive original size");
    footer.vm_offset = read_u64(file, base + 32, "archive VM offset");
    footer.vm_size = read_u64(file, base + 40, "archive VM size");
    footer.target_vm_offset = read_u64(file, base + 48, "archive target VM offset");
    footer.target_vm_size = read_u64(file, base + 56, "archive target VM size");
    footer.fnv_hash = read_u64(file, base + 64, "archive payload hash");
    std::copy_n(file.data() + base + 72, footer.key.size(), footer.key.begin());
    std::copy_n(file.data() + base + 104, footer.nonce.size(), footer.nonce.begin());
    return footer;
}

std::vector<uint8_t> create_pack(std::span<const uint8_t> shell,
                                 std::span<const uint8_t> target,
                                 const PackOptions& options) {
    if (shell.empty()) {
        throw Error("shell executable image is empty");
    }

    crypto::Key key;
    crypto::Nonce nonce;
    uint64_t vm_seed = 0;  // 0 requests fresh entropy inside the assembler
    if (options.seed.has_value()) {
        const uint64_t seed = *options.seed;
        key = seeded_bytes<32>(seed);
        nonce = seeded_bytes<12>(seed ^ 0x9e3779b97f4a7c15ULL);
        vm_seed = seed == 0 ? 1 : seed;
    } else {
        key = random_bytes<32>();
        nonce = random_bytes<12>();
    }

    std::vector<uint8_t> payload_bytes;
    bool compressed_flag = false;
    if (options.compress) {
        payload_bytes = compress::lzss_compress(target);
        compressed_flag = payload_bytes.size() < target.size();
    }
    if (!compressed_flag) {
        payload_bytes.assign(target.begin(), target.end());
    }
    crypt_region(payload_bytes, key, nonce, 0);

    std::vector<uint8_t> vm_encrypted;
    if (options.virtualize) {
        vm_encrypted = vm::assemble_script(GUARD_SCRIPT, vm_seed);
        crypt_region(vm_encrypted, key, nonce, 1);
    }

    std::vector<uint8_t> target_vm_encrypted;
    if (options.target_vm_blob.has_value() && !options.target_vm_blob->empty()) {
        target_vm_encrypted = *options.target_vm_blob;
        crypt_region(target_vm_encrypted, key, nonce, 2);
    }

    Footer footer;
    const std::pair<bool, uint16_t> flag_entries[] = {
        {compressed_flag, FLAG_COMPRESSED},
        {options.anti_debug, FLAG_ANTI_DEBUG},
        {options.anti_vm, FLAG_ANTI_VM},
        {options.memory_protection, FLAG_MEMORY_PROTECTED},
        {options.import_protection, FLAG_IMPORT_PROTECTED},
        {options.licensing, FLAG_LICENSING},
        {options.virtual_files, FLAG_VIRTUAL_FILES},
        {options.string_protection, FLAG_STRING_PROTECTED},
        {options.resource_protection, FLAG_RESOURCE_PROTECTED},
        {!vm_encrypted.empty(), FLAG_VM},
        {!target_vm_encrypted.empty(), FLAG_TARGET_VM},
        {options.code_scrubbed, FLAG_SCRUBBED},
    };
    for (const auto& [enabled, bit] : flag_entries) {
        if (enabled) {
            footer.flags |= bit;
        }
    }

    footer.payload_offset = shell.size();
    footer.payload_size = payload_bytes.size();
    footer.original_size = target.size();
    footer.vm_offset = footer.payload_offset + footer.payload_size;
    footer.vm_size = vm_encrypted.size();
    footer.target_vm_offset = footer.vm_offset + footer.vm_size;
    footer.target_vm_size = target_vm_encrypted.size();
    footer.fnv_hash = fnv1a64(target);
    footer.key = xor_key(key, derive_key_mask(crypto::sha256(shell), nonce));
    footer.nonce = nonce;

    std::vector<uint8_t> result;
    result.reserve(shell.size() + payload_bytes.size() + vm_encrypted.size() +
                   target_vm_encrypted.size() + FOOTER_SIZE);
    append_bytes(result, shell);
    append_bytes(result, payload_bytes);
    append_bytes(result, vm_encrypted);
    append_bytes(result, target_vm_encrypted);
    append_bytes(result, serialize_footer(footer));
    return result;
}

Unpacked unpack(std::span<const uint8_t> file) {
    const auto footer_opt = parse_footer(file);
    if (!footer_opt.has_value()) {
        throw Error("protected executable has no Tajimari footer");
    }
    const Footer footer = *footer_opt;
    const uint64_t footer_offset = file.size() - FOOTER_SIZE;

    const Region regions[3] = {
        {footer.payload_offset, footer.payload_size, "archive payload"},
        {footer.vm_offset, footer.vm_size, "archive VM blob"},
        {footer.target_vm_offset, footer.target_vm_size, "archive target VM blob"},
    };
    for (const Region& region : regions) {
        if (region.offset > footer_offset ||
            region.size > footer_offset - region.offset) {
            throw Error(std::string(region.name) + " extends beyond file data");
        }
    }

    if ((footer.flags & static_cast<uint16_t>(~KNOWN_FLAGS)) != 0) {
        throw Error("archive footer contains unknown flags");
    }
    require_flag_size_match(footer.flags, FLAG_VM, footer.vm_size, "VM");
    require_flag_size_match(footer.flags, FLAG_TARGET_VM, footer.target_vm_size,
                            "target VM");
    for (size_t i = 0; i < 3; ++i) {
        for (size_t j = i + 1; j < 3; ++j) {
            if (regions_overlap(regions[i], regions[j])) {
                throw Error(std::string(regions[i].name) + " and " +
                            regions[j].name + " overlap");
            }
        }
    }

    const crypto::Key master_key = unwrap_master_key(file, footer);

    std::vector<uint8_t> payload =
        slice_region(file, footer.payload_offset, footer.payload_size);
    crypt_region(payload, master_key, footer.nonce, 0);

    if ((footer.flags & FLAG_COMPRESSED) != 0) {
        payload = compress::lzss_decompress(payload, footer.original_size);
    } else if (payload.size() != footer.original_size) {
        throw Error("uncompressed archive payload size does not match footer");
    }

    if (fnv1a64(payload) != footer.fnv_hash) {
        throw Error("payload integrity check failed");
    }

    if ((footer.flags & FLAG_VM) != 0) {
        std::vector<uint8_t> vm_blob =
            slice_region(file, footer.vm_offset, footer.vm_size);
        crypt_region(vm_blob, master_key, footer.nonce, 1);

        const vm::Program program = vm::parse_blob(vm_blob);
        if (program.register_count < 8) {
            throw Error("VM guard expects at least eight registers");
        }

        std::vector<uint64_t> registers(program.register_count, 0);
        const uint64_t base_address = reinterpret_cast<uint64_t>(payload.data());
        registers[0] = base_address;
        registers[1] = payload.size();
        registers[5] = footer.fnv_hash;

        vm::MemoryWindow window{payload.data(), payload.size(), base_address};
        // The guard executes roughly 18 VM instructions per payload byte.
        const uint64_t step_budget =
            payload.size() * 24ULL + program.instructions.size() * 2ULL + 128ULL;
        if (vm::execute(program, registers, &window, step_budget) != 0) {
            throw Error("virtualized integrity guard rejected the payload");
        }
    }

    std::vector<uint8_t> target_vm_blob;
    if ((footer.flags & FLAG_TARGET_VM) != 0) {
        target_vm_blob =
            slice_region(file, footer.target_vm_offset, footer.target_vm_size);
        crypt_region(target_vm_blob, master_key, footer.nonce, 2);
        // Validate the serialized target function VM bundle during unpack.
        targetvm::parse_bundle(target_vm_blob);
    }

    return Unpacked{footer, std::move(payload), std::move(target_vm_blob)};
}

}  // namespace tajimari::pack
