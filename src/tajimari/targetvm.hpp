#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "tajimari/binary.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::targetvm {

// Maps an image-relative target function address to a VM instruction entry
// index inside the shared translated program.
struct BundleEntry {
    uint64_t image_offset = 0;   // target virtual address - image_base
    uint32_t vm_entry = 0;       // VM instruction index for the function start
};

struct ParsedBundle {
    vm::Program program;
    std::vector<BundleEntry> entries;
};

// Result of translating all user functions in executable code sections into
// VM bytecode. The VM registers are laid out according to the target ABI:
//   ARM64: VM r0..r30 = x0..x30, r31 = SP, r32 = host image base;
//   scratch registers follow r32.
struct Translation {
    vm::Program program;
    std::vector<uint8_t> blob;          // encrypted-ready serialized bundle
    uint64_t entry_address = 0;
    uint32_t entry_instruction = 0;
    std::string architecture;
    std::vector<BundleEntry> functions;
};

// Serializes a target VM bundle (program + function entry map).
std::vector<uint8_t> serialize_bundle(const vm::Program& program,
                                      const std::vector<BundleEntry>& entries);

// Parses and validates a target VM bundle.
ParsedBundle parse_bundle(std::span<const uint8_t> blob);

// Decodes every user code section instruction by instruction, translates it
// into one shared stack VM program, records every directly called user
// function's VM entry index, and serializes the randomized bundle.
// Throws Error if a user section contains an instruction outside the supported
// subset or the entry point cannot be found.
Translation translate_entry(std::span<const uint8_t> target,
                           const binary::BinaryInfo& info,
                           uint64_t seed = 0);

}  // namespace tajimari::targetvm
