#include "tajimari/archive.hpp"

#include <utility>
#include <vector>

#include "tajimari/archive_internal.hpp"
#include "tajimari/base.hpp"
#include "tajimari/compress.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::pack {

namespace {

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

}  // namespace

std::vector<uint8_t> serialize_footer(const Footer& footer) {
    const uint32_t magic_mask = read_u32(footer.nonce, 8, "archive footer nonce");
    std::vector<uint8_t> bytes;
    bytes.reserve(FOOTER_SIZE);
    append_u32(bytes, footer.magic ^ magic_mask);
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
    detail::crypt_region(payload_bytes, key, nonce, 0);

    std::vector<uint8_t> vm_encrypted;
    if (options.virtualize) {
        vm_encrypted = vm::assemble_script(GUARD_SCRIPT, vm_seed);
        detail::crypt_region(vm_encrypted, key, nonce, 1);
    }

    std::vector<uint8_t> target_vm_encrypted;
    if (options.target_vm_blob.has_value() && !options.target_vm_blob->empty()) {
        target_vm_encrypted = *options.target_vm_blob;
        detail::crypt_region(target_vm_encrypted, key, nonce, 2);
    }

    Footer footer;
    footer.magic = PACK_MAGIC;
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
    footer.key = detail::xor_key(
        key, detail::derive_key_mask(crypto::sha256(shell), nonce));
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

}  // namespace tajimari::pack
