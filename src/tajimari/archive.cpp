#include "tajimari/archive.hpp"

#include <algorithm>
#include <string>
#include <vector>

#include "tajimari/archive_internal.hpp"
#include "tajimari/base.hpp"
#include "tajimari/compress.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::pack {

namespace {

crypto::Key unwrap_master_key(std::span<const uint8_t> file,
                              const Footer& footer) {
    if (footer.payload_offset > file.size()) {
        throw Error("archive payload offset exceeds file data");
    }
    const crypto::Key shell_digest =
        crypto::sha256(file.first(static_cast<size_t>(footer.payload_offset)));
    return detail::xor_key(
        footer.key, detail::derive_key_mask(shell_digest, footer.nonce));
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
        throw Error(TAJIMARI_MSG(std::string(label) + " flag set but no " + label + " blob is present"));
    }
    if (!flag_set && size != 0) {
        throw Error(TAJIMARI_MSG(std::string(label) + " blob present but " + label + " flag is not set"));
    }
}

std::vector<uint8_t> slice_region(std::span<const uint8_t> file,
                                  uint64_t offset, uint64_t size) {
    const auto begin = file.begin() + static_cast<std::ptrdiff_t>(offset);
    return std::vector<uint8_t>(begin, begin + static_cast<std::ptrdiff_t>(size));
}

}  // namespace

std::optional<Footer> parse_footer(std::span<const uint8_t> file) {
    if (file.size() < FOOTER_SIZE) {
        return std::nullopt;
    }
    const size_t base = file.size() - FOOTER_SIZE;
    const uint32_t raw_magic = read_u32(file, base, "archive footer magic");
    const uint32_t nonce_tail = read_u32(file, base + 112, "archive footer nonce");
    volatile uint32_t const_mask = 0x91A3C5E7U;
    const uint32_t expected_magic = (PACK_MAGIC ^ 0x91A3C5E7U) ^ const_mask;
    const uint32_t magic = raw_magic ^ nonce_tail;
    if (magic != expected_magic) {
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
            throw Error(TAJIMARI_MSG(std::string(region.name) + " extends beyond file data"));
        }
    }

    if ((footer.flags & static_cast<uint16_t>(~detail::KNOWN_FLAGS)) != 0) {
        throw Error("archive footer contains unknown flags");
    }
    require_flag_size_match(footer.flags, FLAG_VM, footer.vm_size, "VM");
    require_flag_size_match(footer.flags, FLAG_TARGET_VM, footer.target_vm_size,
                            "target VM");
    for (size_t i = 0; i < 3; ++i) {
        for (size_t j = i + 1; j < 3; ++j) {
            if (regions_overlap(regions[i], regions[j])) {
                throw Error(TAJIMARI_MSG(std::string(regions[i].name) + " and " +
                            regions[j].name + " overlap"));
            }
        }
    }

    const crypto::Key master_key = unwrap_master_key(file, footer);

    std::vector<uint8_t> payload =
        slice_region(file, footer.payload_offset, footer.payload_size);
    detail::crypt_region(payload, master_key, footer.nonce, 0);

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
        detail::crypt_region(vm_blob, master_key, footer.nonce, 1);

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
        detail::crypt_region(target_vm_blob, master_key, footer.nonce, 2);
        // Validate the serialized target function VM bundle during unpack.
        targetvm::parse_bundle(target_vm_blob);
    }

    return Unpacked{footer, std::move(payload), std::move(target_vm_blob)};
}

}  // namespace tajimari::pack
