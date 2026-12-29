#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/targetvm.hpp"

namespace tajimari::packager {

struct PackRequest {
    std::string input_path;
    std::string output_path;
    std::string shell_path;
    std::string symbols_path;

    bool compress = true;
    bool virtualize_guard = true;
    bool target_vm = true;
    bool anti_debug = false;
    bool anti_vm = false;
    bool memory_protection = false;
    bool import_protection = false;
    bool string_protection = false;
    bool resource_protection = false;
    bool in_place = false;

    std::optional<uint64_t> seed;
    std::optional<std::array<uint8_t, 32>> license_secret;
    std::optional<std::array<uint8_t, 32>> license_public_key;
    // Optional 32-byte code_key used to encrypt Lock-to-Key functions.
    // Auto-derived from license_secret when using HMAC licensing.
    std::optional<std::array<uint8_t, 32>> lock_key;
    // SHA-256 hashes of revoked serial numbers rejected at runtime (REVOKED).
    std::vector<std::array<uint8_t, 32>> revoked_serial_hashes;
    // Optional embedded watermark bytes (identifiable via `watermark scan`).
    std::vector<uint8_t> watermark;
    std::vector<std::pair<std::string, std::string>> virtual_files;
    // Selective function protection (VMProtect-style).
    std::vector<uint64_t> selected_function_addresses;
    std::vector<std::string> selected_function_names;
    std::vector<std::string> mutate_function_names;
    std::vector<std::string> ultra_function_names;
    std::vector<std::string> lock_function_names;
    // Explicit per-function rules (used by GUI and .tjproj projects).
    std::vector<targetvm::FunctionRule> function_rules;
    // Full-binary default mode (Virtualization or Ultra) and heterogeneous VM count (1..8).
    targetvm::ProtectionMode default_vm_mode = targetvm::ProtectionMode::Virtualization;
    uint32_t vm_count = 1;
};

struct PackResult {
    std::string input_path;
    std::string output_path;
    binary::BinaryInfo target_info;
    pack::Footer footer;
    size_t original_size = 0;
    size_t output_file_size = 0;
    size_t target_vm_instructions = 0;
    size_t target_vm_functions = 0;
    size_t mutated_functions = 0;
    size_t locked_functions = 0;
    size_t vm_instances = 0;
    bool selective_vm = false;
    bool in_place = false;
    uint64_t injected_section_va = 0;
    size_t injected_code_bytes = 0;
    size_t string_ranges_count = 0;
    size_t resource_ranges_count = 0;
    size_t virtual_files_count = 0;
    std::vector<std::string> warnings;
};

struct InspectResult {
    uint64_t file_size = 0;
    bool is_protected = false;
    std::optional<pack::Footer> footer;
    runtime::Config runtime_config;
    binary::BinaryInfo binary_info;
    std::vector<targetvm::FunctionInfo> functions;
    std::optional<targetvm::ParsedBundle> target_vm_bundle;
    std::vector<std::string> warnings;
};

using ProgressCallback = std::function<void(int percent, const std::string& stage)>;

std::string default_pack_output(const std::string& input_path);
std::string find_default_stub(const std::string& reference_executable);
std::vector<std::string> flags_list(uint16_t flags);
std::string flags_text(uint16_t flags);

PackResult pack_executable(const PackRequest& request,
                           std::span<const uint8_t> fallback_shell = {},
                           const ProgressCallback& progress = nullptr);

InspectResult inspect_bytes(std::span<const uint8_t> bytes,
                            const std::string& symbols_path = {});
InspectResult inspect_file(const std::string& path,
                           const std::string& symbols_path = {});

}  // namespace tajimari::packager
