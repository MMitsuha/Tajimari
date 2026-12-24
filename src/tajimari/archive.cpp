#include "tajimari/archive.hpp"

#include <optional>
#include <string>

#include "tajimari/base.hpp"
#include "tajimari/compress.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::pack {

namespace {

constexpr const char* FNV_PRIME = "0x100000001b3";

// Derive a distinct nonce for each encrypted archive region so the same
// ChaCha20 keystream is never reused.
crypto::Nonce region_nonce(const crypto::Nonce& base, uint32_t region) {
    if (region == 0) {
        return base;
    }
    crypto::Nonce nonce = base;
    uint32_t value = (static_cast<uint32_t>(nonce[8]) << 24) |
                     (static_cast<uint32_t>(nonce[9]) << 16) |
                     (static_cast<uint32_t>(nonce[10]) << 8) |
                     static_cast<uint32_t>(nonce[11]);
    value += region;
    nonce[8] = static_cast<uint8_t>((value >> 24) & 0xFF);
    nonce[9] = static_cast<uint8_t>((value >> 16) & 0xFF);
    nonce[10] = static_cast<uint8_t>((value >> 8) & 0xFF);
    nonce[11] = static_cast<uint8_t>(value & 0xFF);
    return nonce;
}

bool regions_overlap(uint64_t lhs_offset, uint64_t lhs_size,
                     uint64_t rhs_offset, uint64_t rhs_size) {
    if (lhs_size == 0 || rhs_size == 0) {
        return false;
    }
    return lhs_offset < rhs_offset + rhs_size &&
           rhs_offset < lhs_offset + lhs_size;
}

// This routine is virtualized into bytecode and executed by the shell before
// the payload is launched. Inputs: r0 = payload address, r1 = payload size,
// r5 = expected FNV-1a hash. Result: 0 when intact, 1 when tampered.
std::string guard_script() {
    return
        "# Tajimari virtualized integrity guard\n"
        "mov r2, 0xcbf29ce484222325   # FNV-1a offset basis\n"
        "mov r3, 0                     # byte index\n"
        "mov r7, " + std::string(FNV_PRIME) + "   # FNV-1a prime\n"
        "loop:\n"
        "cmp r3, r1                    # index == length?\n"
        "je done\n"
        "load8 r4, r0, r3              # byte at payload[index]\n"
        "xor r2, r4\n"
        "mul r2, r7\n"
        "add r3, 1\n"
        "jmp loop\n"
        "done:\n"
        "cmp r2, r5                    # computed hash == expected?\n"
        "je ok\n"
        "mov r6, 1\n"
        "ret r6\n"
        "ok:\n"
        "mov r6, 0\n"
        "ret r6\n";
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
    size_t base = file.size() - FOOTER_SIZE;
    uint32_t magic = read_u32(file, base, "archive footer magic");
    if (magic != PACK_MAGIC) {
        return std::nullopt;
    }
    uint16_t version = read_u16(file, base + 4, "archive footer version");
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
    for (size_t i = 0; i < 32; ++i) {
        footer.key[i] = file[base + 72 + i];
    }
    for (size_t i = 0; i < 12; ++i) {
        footer.nonce[i] = file[base + 104 + i];
    }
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
    uint64_t vm_seed;
    if (options.seed.has_value()) {
        uint64_t seed = options.seed.value();
        key = seeded_bytes<32>(seed);
        nonce = seeded_bytes<12>(seed ^ 0x9e3779b97f4a7c15ULL);
        vm_seed = seed == 0 ? 1 : seed;
    } else {
        key = random_bytes<32>();
        nonce = random_bytes<12>();
        vm_seed = 0;  // fresh entropy inside the assembler
    }

    uint64_t hash = fnv1a64(target);

    std::vector<uint8_t> compressed;
    bool compressed_flag = false;
    if (options.compress) {
        compressed = compress::lzss_compress(target);
        if (compressed.size() < target.size()) {
            compressed_flag = true;
        } else {
            compressed.assign(target.begin(), target.end());
        }
    } else {
        compressed.assign(target.begin(), target.end());
    }

    crypto::encrypt_bytes(compressed, key, region_nonce(nonce, 0));

    std::vector<uint8_t> vm_encrypted;
    bool vm_flag = false;
    if (options.virtualize) {
        std::vector<uint8_t> vm_blob = vm::assemble_script(guard_script(), vm_seed);
        crypto::encrypt_bytes(vm_blob, key, region_nonce(nonce, 1));
        vm_encrypted = std::move(vm_blob);
        vm_flag = true;
    }

    std::vector<uint8_t> target_vm_encrypted;
    bool target_vm_flag = false;
    if (options.target_vm_blob.has_value() && !options.target_vm_blob->empty()) {
        std::vector<uint8_t> blob = options.target_vm_blob.value();
        crypto::encrypt_bytes(blob, key, region_nonce(nonce, 2));
        target_vm_encrypted = std::move(blob);
        target_vm_flag = true;
    }

    Footer footer;
    footer.flags = 0;
    if (compressed_flag) footer.flags |= FLAG_COMPRESSED;
    if (options.anti_debug) footer.flags |= FLAG_ANTI_DEBUG;
    if (vm_flag) footer.flags |= FLAG_VM;
    if (target_vm_flag) footer.flags |= FLAG_TARGET_VM;

    footer.payload_offset = shell.size();
    footer.payload_size = compressed.size();
    footer.original_size = target.size();
    footer.vm_offset = footer.payload_offset + footer.payload_size;
    footer.vm_size = vm_encrypted.size();
    footer.target_vm_offset = footer.vm_offset + footer.vm_size;
    footer.target_vm_size = target_vm_encrypted.size();
    footer.fnv_hash = hash;
    footer.key = key;
    footer.nonce = nonce;

    std::vector<uint8_t> result;
    result.reserve(shell.size() + compressed.size() + vm_encrypted.size() +
                   target_vm_encrypted.size() + FOOTER_SIZE);
    append_bytes(result, shell);
    append_bytes(result, compressed);
    append_bytes(result, vm_encrypted);
    append_bytes(result, target_vm_encrypted);
    append_bytes(result, serialize_footer(footer));
    return result;
}

Unpacked unpack(std::span<const uint8_t> file) {
    auto footer_opt = parse_footer(file);
    if (!footer_opt.has_value()) {
        throw Error("protected executable has no Tajimari footer");
    }
    Footer footer = footer_opt.value();
    const uint64_t footer_offset = file.size() - FOOTER_SIZE;

    if (footer.payload_offset > footer_offset ||
        footer.payload_size > footer_offset - footer.payload_offset) {
        throw Error("archive payload extends beyond file data");
    }
    if (footer.vm_offset > footer_offset ||
        footer.vm_size > footer_offset - footer.vm_offset) {
        throw Error("archive VM blob extends beyond file data");
    }
    if (footer.target_vm_offset > footer_offset ||
        footer.target_vm_size > footer_offset - footer.target_vm_offset) {
        throw Error("archive target VM blob extends beyond file data");
    }

    constexpr uint16_t known_flags = FLAG_COMPRESSED | FLAG_ANTI_DEBUG |
                                     FLAG_VM | FLAG_TARGET_VM;
    if ((footer.flags & static_cast<uint16_t>(~known_flags)) != 0) {
        throw Error("archive footer contains unknown flags");
    }
    if ((footer.flags & FLAG_VM) != 0 && footer.vm_size == 0) {
        throw Error("VM flag set but no VM blob is present");
    }
    if ((footer.flags & FLAG_VM) == 0 && footer.vm_size != 0) {
        throw Error("VM blob present but VM flag is not set");
    }
    if ((footer.flags & FLAG_TARGET_VM) != 0 && footer.target_vm_size == 0) {
        throw Error("target VM flag set but no target VM blob is present");
    }
    if ((footer.flags & FLAG_TARGET_VM) == 0 && footer.target_vm_size != 0) {
        throw Error("target VM blob present but target VM flag is not set");
    }
    if (regions_overlap(footer.payload_offset, footer.payload_size,
                        footer.vm_offset, footer.vm_size)) {
        throw Error("archive payload and VM blob overlap");
    }
    if (regions_overlap(footer.payload_offset, footer.payload_size,
                        footer.target_vm_offset, footer.target_vm_size)) {
        throw Error("archive payload and target VM blob overlap");
    }
    if (regions_overlap(footer.vm_offset, footer.vm_size,
                        footer.target_vm_offset, footer.target_vm_size)) {
        throw Error("archive VM guard and target VM blobs overlap");
    }

    crypto::ChaCha20 payload_cipher(footer.key, region_nonce(footer.nonce, 0));

    std::vector<uint8_t> payload(
        file.begin() + static_cast<size_t>(footer.payload_offset),
        file.begin() + static_cast<size_t>(footer.payload_offset + footer.payload_size));
    payload_cipher.xor_stream(payload);

    if ((footer.flags & FLAG_COMPRESSED) != 0) {
        payload = compress::lzss_decompress(payload, footer.original_size);
    } else if (payload.size() != footer.original_size) {
        throw Error("uncompressed archive payload size does not match footer");
    }

    if (fnv1a64(payload) != footer.fnv_hash) {
        throw Error("payload integrity check failed");
    }

    if ((footer.flags & FLAG_VM) != 0) {
        if (footer.vm_size == 0) {
            throw Error("VM flag set but no VM blob is present");
        }
        std::vector<uint8_t> vm_blob(
            file.begin() + static_cast<size_t>(footer.vm_offset),
            file.begin() + static_cast<size_t>(footer.vm_offset + footer.vm_size));
        crypto::ChaCha20 vm_cipher(footer.key, region_nonce(footer.nonce, 1));
        vm_cipher.xor_stream(vm_blob);

        vm::Program program = vm::parse_blob(vm_blob);
        if (program.register_count < 8) {
            throw Error("VM guard expects at least eight registers");
        }

        std::vector<uint64_t> registers(program.register_count, 0);
        uint64_t base_address = reinterpret_cast<uint64_t>(payload.data());
        registers[0] = base_address;
        registers[1] = payload.size();
        registers[5] = footer.fnv_hash;

        vm::MemoryWindow window{payload.data(), payload.size(), base_address};
        // The guard executes roughly 18 VM instructions per payload byte.
        uint64_t step_budget =
            payload.size() * 24ULL + program.instructions.size() * 2ULL + 128ULL;
        uint64_t guard_result = vm::execute(program, registers, &window, step_budget);
        if (guard_result != 0) {
            throw Error("virtualized integrity guard rejected the payload");
        }
    }

    std::vector<uint8_t> target_vm_blob;
    if ((footer.flags & FLAG_TARGET_VM) != 0) {
        if (footer.target_vm_size == 0) {
            throw Error("target VM flag set but no target VM blob is present");
        }
        target_vm_blob.assign(
            file.begin() + static_cast<size_t>(footer.target_vm_offset),
            file.begin() + static_cast<size_t>(footer.target_vm_offset +
                                                footer.target_vm_size));
        crypto::ChaCha20 target_cipher(
            footer.key, region_nonce(footer.nonce, 2));
        target_cipher.xor_stream(target_vm_blob);
        // Validate the serialized target function VM bundle during unpack.
        targetvm::parse_bundle(target_vm_blob);
    }

    return Unpacked{footer, std::move(payload), std::move(target_vm_blob)};
}

}  // namespace tajimari::pack
