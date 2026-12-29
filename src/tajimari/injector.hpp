#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "tajimari/binary.hpp"
#include "tajimari/mutator.hpp"

namespace tajimari::injector {

struct InPlaceResult {
    std::vector<uint8_t> image;
    uint64_t injected_va = 0;
    uint64_t injected_file_offset = 0;
    size_t injected_code_bytes = 0;
    size_t mutated_functions_count = 0;
};

// Injects mutated native functions directly into a new executable section/segment
// inside a Mach-O 64-bit, ELF 64-bit, or PE 64-bit executable or shared library
// (.dylib / .so / .dll). Patches original function entries with direct
// PC-relative jumps, rewrites mutated code relocations to ASLR-invariant
// PC-relative form, scrubs original function bodies, and optionally embeds an
// obfuscated watermark record. Zero runtime shell and zero temp files required.
InPlaceResult inject_mutated_functions(
    std::span<const uint8_t> original_image,
    const binary::BinaryInfo& info,
    const std::vector<mutator::MutatedFunction>& mutated_functions,
    uint64_t scrub_seed,
    std::span<const uint8_t> watermark = {});

}  // namespace tajimari::injector
