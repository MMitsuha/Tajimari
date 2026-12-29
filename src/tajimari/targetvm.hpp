#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "tajimari/binary.hpp"
#include "tajimari/mutator.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::targetvm {

enum class ProtectionMode : uint8_t {
    Native = 0,
    Virtualization = 1,
    Mutation = 2,
    Ultra = 3,
};

struct FunctionRule {
    uint64_t address = 0;
    ProtectionMode mode = ProtectionMode::Virtualization;
    bool lock_to_key = false;
};

constexpr uint16_t ENTRY_FLAG_ULTRA = 1U << 0;

// Maps an image-relative target function address to a VM instruction entry
// index inside one of the bundle's translated VM programs.
struct BundleEntry {
    uint64_t image_offset = 0;   // target virtual address - image_base
    uint32_t vm_entry = 0;       // VM instruction index for the function start
    uint32_t byte_size = 0;      // original machine-code byte size (TJMB v3/v4)
    uint16_t vm_index = 0;       // VM program index (TJMB v4 multi-VM)
    uint16_t flags = 0;          // ENTRY_FLAG_* metadata
};

struct LockedFunction {
    uint64_t image_offset = 0;
    uint32_t original_size = 0;
    std::array<uint8_t, 12> nonce{};
    // ChaCha20-encrypted TJMB sub-bundle; key = SHA256("TJ-lock-v1" || code_key || image_offset).
    std::vector<uint8_t> encrypted_bundle;
};

struct FunctionInfo {
    std::string name;
    std::string section;
    uint64_t address = 0;        // target virtual address
    uint64_t image_offset = 0;   // address - image_base
    uint64_t size = 0;           // byte span inside .text / __text
    bool is_entry = false;       // main / program entry point
    bool is_initializer = false; // static constructor / init table function
    bool is_exported = false;
    bool can_hook_native = false;  // large enough for native->VM/mutated trampoline
};

struct ParsedBundle {
    vm::Program program;                     // primary VM program (vm_index == 0)
    std::vector<vm::Program> extra_programs; // additional heterogeneous VMs (vm_index 1..N-1)
    std::vector<BundleEntry> entries;
    // Every decoded instruction address mapped to its VM instruction index.
    std::vector<BundleEntry> instruction_map;
    // Native code-mutated functions (ProtectionMode::Mutation).
    std::vector<mutator::MutatedFunction> mutated_functions;
    // License-locked VM functions (decrypted at runtime after valid serial check).
    std::vector<LockedFunction> locked_functions;
    // True when only a user-selected subset of functions was protected.
    bool selective = false;

    const vm::Program& vm_for(uint16_t index) const {
        return index == 0 ? program : extra_programs.at(static_cast<size_t>(index - 1));
    }
    vm::Program& vm_for(uint16_t index) {
        return index == 0 ? program : extra_programs.at(static_cast<size_t>(index - 1));
    }
    size_t vm_count() const {
        return (program.instructions.empty() && extra_programs.empty())
                   ? 0
                   : (1 + extra_programs.size());
    }
};

// Result of translating/mutating user functions in executable code sections.
struct Translation {
    vm::Program program;
    std::vector<vm::Program> extra_programs;
    std::vector<uint8_t> blob;          // encrypted-ready serialized bundle
    uint64_t entry_address = 0;
    uint32_t entry_instruction = 0;
    std::string architecture;
    std::vector<BundleEntry> functions;
    std::vector<BundleEntry> instruction_map;
    std::vector<mutator::MutatedFunction> mutated_functions;
    std::vector<LockedFunction> locked_functions;
    // File-offset byte ranges (offset, length) inside .text/__text that hold
    // read-only inline data such as switch jump tables and must remain intact.
    std::vector<std::pair<uint64_t, uint64_t>> preserved_ranges;
    // True when translated via selective function protection.
    bool selective = false;
    // File-offset byte ranges (offset, length) to scrub in selective mode.
    std::vector<std::pair<uint64_t, uint64_t>> scrub_ranges;
};

struct TranslateOptions {
    uint64_t seed = 0;
    // Number of independent heterogeneous VM instances to partition functions
    // across (1 = single shared VM, 2..8 = multi-VM).
    uint32_t vm_count = 1;
    // Default mode when `rules` is empty (full binary protection).
    ProtectionMode default_mode = ProtectionMode::Virtualization;
    // Optional 32-byte code_key derived from license secret/private seed used
    // to encrypt Lock-to-Key functions. Never stored in the protected binary.
    std::optional<std::array<uint8_t, 32>> lock_key;
    // Per-function protection rules (Mutation / Virtualization / Ultra / Lock-to-Key).
    std::vector<FunctionRule> rules;
};

// Minimum function byte size needed for a native->VM/mutated entry trampoline.
size_t min_native_hook_size(binary::Architecture arch);

// Discovers all user functions in .text / __text sections with symbol names,
// byte spans, and metadata for selective function protection and inspection.
std::vector<FunctionInfo> discover_functions(std::span<const uint8_t> target,
                                             const binary::BinaryInfo& info);

// Best-effort C++ Itanium ABI symbol demangler (strips Mach-O leading '_').
std::string demangle_symbol(const std::string& name);

// Derives the per-function 32-byte ChaCha20 key for a Lock-to-Key function.
std::array<uint8_t, 32> derive_locked_function_key(
    const std::array<uint8_t, 32>& code_key, uint64_t image_offset);

// Serializes a target VM bundle. Emits TJMB v2 (full) or v3 (simple selective)
// for backward compatibility, or TJMB v4 when mutated functions, locked
// functions, or multiple heterogeneous VMs are present.
std::vector<uint8_t> serialize_bundle(
    const vm::Program& program, const std::vector<BundleEntry>& entries,
    const std::vector<BundleEntry>& instruction_map = {},
    bool selective = false);

std::vector<uint8_t> serialize_bundle_v4(const ParsedBundle& bundle);

// Overwrites the executable user code sections (.text / __text) of an
// on-disk target image with deterministic pseudo-random bytes.
void scrub_user_code(
    std::span<uint8_t> target, const binary::BinaryInfo& info, uint64_t seed,
    std::span<const std::pair<uint64_t, uint64_t>> preserved_ranges = {});

// Overwrites only specific file-offset byte ranges (offset, length) in `target`.
void scrub_code_ranges(
    std::span<uint8_t> target,
    std::span<const std::pair<uint64_t, uint64_t>> ranges, uint64_t seed,
    std::span<const std::pair<uint64_t, uint64_t>> preserved_ranges = {});

// Discovers static initializer functions listed in format-specific init metadata.
std::vector<uint64_t> init_function_offsets(std::span<const uint8_t> payload,
                                            const binary::BinaryInfo& info);

// Removes loader-visible init-section metadata while keeping table data readable.
void neutralize_init_arrays(std::span<uint8_t> payload,
                            const binary::BinaryInfo& info);

// Repairs ELF COPY relocations after a PIE payload is dlopen()'d.
void fixup_loaded_elf_copy_relocations(std::span<const uint8_t> payload,
                                       const binary::BinaryInfo& info,
                                       uint64_t host_base);

// Applies PE64 base relocations (IMAGE_REL_BASED_DIR64 / HIGHLOW) to a
// manually mapped PE image buffer relocated from `original_image_base` to
// `host_base`. Returns the number of applied relocation entries.
size_t apply_pe_base_relocations(std::span<uint8_t> mapped_image,
                                 uint64_t original_image_base,
                                 uint64_t host_base);

// Erases plaintext imported library/symbol names from a loaded image.
void wipe_import_names(const binary::BinaryInfo& info, uint64_t host_base);

// Parses and validates a TJMB v2, v3, or v4 target VM bundle.
ParsedBundle parse_bundle(std::span<const uint8_t> blob);

// Backward-compatible entry point (full or simple selective virtualization).
Translation translate_entry(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    uint64_t seed = 0,
    std::span<const uint64_t> selected_functions = {});

// Full VMProtect-style multi-mode entry point supporting per-function Mutation,
// Virtualization, Ultra, Lock-to-Key, and heterogeneous Multi-VM instances.
Translation translate_with_options(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    const TranslateOptions& options);

}  // namespace tajimari::targetvm
