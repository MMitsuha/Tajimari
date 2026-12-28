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
    // Every decoded instruction address mapped to its VM instruction index.
    // Used by the native call bridge so indirect calls into virtualized code
    // (including function pointers and non-discovered functions) re-enter the
    // VM even after the original machine code has been scrubbed.
    std::vector<BundleEntry> instruction_map;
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
    std::vector<BundleEntry> instruction_map;
    // File-offset byte ranges (offset, length) inside .text/__text that hold
    // read-only inline data such as compiler-emitted switch jump tables and
    // must remain readable after scrub_user_code().
    std::vector<std::pair<uint64_t, uint64_t>> preserved_ranges;
};

// Serializes a target VM bundle (program + function entry map + optional
// per-instruction address map).
std::vector<uint8_t> serialize_bundle(
    const vm::Program& program, const std::vector<BundleEntry>& entries,
    const std::vector<BundleEntry>& instruction_map = {});

// Overwrites the executable user code sections (.text / __text) of an
// on-disk target image with deterministic pseudo-random bytes, erasing the
// original native code once it has been virtualized into TJVM bytecode.
// Non-user sections (headers, stubs, imports, data, unwind metadata) are left
// untouched.
void scrub_user_code(
    std::span<uint8_t> target, const binary::BinaryInfo& info, uint64_t seed,
    std::span<const std::pair<uint64_t, uint64_t>> preserved_ranges = {});

// Discovers static initializer functions listed in format-specific init
// metadata (Mach-O __init_offsets / __mod_init_func). Returned values are
// image-relative offsets matching the target VM address map.
std::vector<uint64_t> init_function_offsets(std::span<const uint8_t> payload,
                                            const binary::BinaryInfo& info);

// Removes loader-visible init-section metadata while leaving the init data
// readable for init_function_offsets(). Called after the user code is
// scrubbed so the OS loader will not execute scrambled initializer code;
// the runtime instead executes initializers through the target VM before
// entering main().
void neutralize_init_arrays(std::span<uint8_t> payload,
                            const binary::BinaryInfo& info);

// Repairs ELF COPY relocations after a PIE payload has been dlopen()'d by a
// host process that already defines the same symbols (for example, a C++
// shell with its own std::cout copy relocation). glibc can leave the loaded
// payload's copy slot zeroed in that situation; this helper resolves the
// canonical definition with dlsym(RTLD_DEFAULT) and copies it into place.
void fixup_loaded_elf_copy_relocations(std::span<const uint8_t> payload,
                                       const binary::BinaryInfo& info,
                                       uint64_t host_base);

// Import protection: erases the plaintext imported library/symbol name
// strings recorded in BinaryInfo::import_name_ranges from an already-loaded
// target image. The dynamic loader has resolved all imports by this point
// (RTLD_NOW / LoadLibrary), so the target keeps running through its bound IAT
// / GOT while memory scanners no longer find imported names.
void wipe_import_names(const binary::BinaryInfo& info, uint64_t host_base);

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
