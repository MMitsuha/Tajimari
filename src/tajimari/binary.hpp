#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace tajimari::binary {

enum class Format {
    Unknown,
    PE,
    ELF,
    MachO,
};

enum class Architecture {
    Unknown,
    X86_32,
    X86_64,
    ARM_32,
    ARM_64,
};

struct Section {
    std::string name;
    uint64_t address = 0;
    uint64_t size = 0;
    uint64_t file_offset = 0;
    uint64_t file_size = 0;
    uint32_t flags = 0;
    bool executable = false;
    bool readable = false;
    bool writable = false;
};

struct Import {
    std::string library;
    std::string name;
    uint32_t ordinal = 0;
    bool by_ordinal = false;
};

struct Export {
    std::string name;
    uint64_t address = 0;
};

struct BinaryInfo {
    Format format = Format::Unknown;
    Architecture architecture = Architecture::Unknown;
    bool is_64 = false;
    bool is_executable = false;
    uint64_t entry_point = 0;
    // User-level main entry when it can be identified (Mach-O LC_MAIN or a
    // symbol named main). Used by target VM execution.
    uint64_t main_entry_point = 0;
    uint64_t image_base = 0;
    uint64_t file_size = 0;
    std::vector<Section> sections;
    std::vector<Import> imports;
    std::vector<Export> exports;
};

std::string format_name(Format format);
std::string architecture_name(Architecture architecture);

// Detects and parses PE, ELF, and Mach-O images. Both thin and universal
// (fat) Mach-O files are accepted; for a fat image the first architecture is
// analyzed. The parser only reads metadata and never mutates the image.
BinaryInfo parse_binary(std::span<const uint8_t> data);

}  // namespace tajimari::binary
