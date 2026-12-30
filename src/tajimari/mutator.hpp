#pragma once

#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"

namespace tajimari::mutator {

// Relocation applied to mutated native code when placed at its runtime
// execution address (either in a dynamically allocated RWX/JIT buffer or in
// an in-place injected executable section).
enum class RelocKind : uint8_t {
    // Patch a 64-bit absolute address slot at `code_offset` with
    // `host_base + target_image_offset`.
    Abs64 = 1,
    // Patch a 64-bit page-aligned address slot at `code_offset` with
    // `(host_base + target_image_offset) & ~0xFFFULL` (for ARM64 ADRP).
    Abs64Page = 2,
    // Patch a 32-bit PC-relative displacement at `code_offset` (relative to
    // `code_base + code_offset + 4`) targeting `host_base + target_image_offset`.
    Rel32 = 3,
};

struct MutatedReloc {
    uint32_t code_offset = 0;
    RelocKind kind = RelocKind::Abs64;
    uint64_t target_image_offset = 0;
};

struct MutatedFunction {
    uint64_t image_offset = 0;
    uint32_t original_size = 0;
    std::vector<uint8_t> code;
    std::vector<MutatedReloc> relocs;
};

// Applies relocations to a mutated function buffer once `host_base` (the
// loaded target image's base address) and `code_base` (the runtime address of
// the mutated code buffer) are known. Header-only so tajimari_stub never links
// the heavy mutator compiler.
inline void apply_mutated_relocs(std::span<uint8_t> code_buf,
                                 std::span<const MutatedReloc> relocs,
                                 uint64_t host_base,
                                 uint64_t code_base) {
    for (const MutatedReloc& r : relocs) {
        const uint64_t target = host_base + r.target_image_offset;
        if (r.kind == RelocKind::Abs64 || r.kind == RelocKind::Abs64Page) {
            if (r.code_offset + 8 > code_buf.size()) {
                throw Error("mutated function Abs64 relocation out of bounds");
            }
            const uint64_t value =
                r.kind == RelocKind::Abs64Page ? (target & ~0xFFFULL) : target;
            std::memcpy(code_buf.data() + r.code_offset, &value, sizeof(value));
        } else if (r.kind == RelocKind::Rel32) {
            if (r.code_offset + 4 > code_buf.size()) {
                throw Error("mutated function Rel32 relocation out of bounds");
            }
            const int64_t delta = static_cast<int64_t>(target) -
                                  static_cast<int64_t>(code_base + r.code_offset + 4);
            if (delta < INT32_MIN || delta > INT32_MAX) {
                throw Error("mutated function Rel32 relocation out of 32-bit range");
            }
            const int32_t disp = static_cast<int32_t>(delta);
            std::memcpy(code_buf.data() + r.code_offset, &disp, sizeof(disp));
        }
    }
}

// Mutates a single native function (ARM64 or x86-64) with MBA arithmetic
// identities, constant splitting, flag-preserving opaque predicates, junk
// instructions, PC-relative relocation, and basic-block shuffling.
MutatedFunction mutate_native_function(std::span<const uint8_t> target,
                                       const binary::BinaryInfo& info,
                                       uint64_t func_address,
                                       uint64_t func_size,
                                       uint64_t seed);

// Best-effort scan of a function's decoded relative branches, returning all
// targets that land outside [func_address, func_address + func_size). Used to
// detect split/shared chunks whose branches enter another function's interior.
std::vector<uint64_t> collect_external_branch_targets(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    uint64_t func_address,
    uint64_t func_size);

// Ultra-mode IR mutation pass: applies MBA arithmetic expansion, immediate
// splitting, and flag-preserving opaque predicates to a TJVM assembly script
// before randomized TJVM v2 bytecode assembly.
std::string mutate_vm_script(const std::string& script, uint64_t seed);

}  // namespace tajimari::mutator
