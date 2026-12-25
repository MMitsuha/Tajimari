#include "tajimari/binary.hpp"

#include <algorithm>
#include <limits>

#include "tajimari/base.hpp"

namespace tajimari::binary {

namespace {

inline std::string read_cstring(std::span<const uint8_t> data, size_t offset,
                                const std::string& context, size_t max_length = 1024) {
    if (offset >= data.size()) {
        throw Error("string offset out of bounds while reading " + context);
    }
    const size_t limit = std::min(max_length, data.size() - offset);
    std::string result;
    result.reserve(limit);
    for (size_t i = 0; i < limit; ++i) {
        uint8_t byte = data[offset + i];
        if (byte == 0) {
            return result;
        }
        result.push_back(static_cast<char>(byte));
    }
    throw Error("unterminated string while reading " + context);
}

inline std::string read_cstring_in_window(std::span<const uint8_t> data,
                                          size_t window_offset, size_t index,
                                          size_t window_size,
                                          const std::string& context) {
    require_range(data, window_offset, window_size, "string window while reading " + context);
    if (index >= window_size) {
        throw Error("string index out of bounds while reading " + context);
    }
    const size_t limit = std::min<size_t>(1024, window_size - index);
    std::string result;
    for (size_t i = 0; i < limit; ++i) {
        uint8_t byte = data[window_offset + index + i];
        if (byte == 0) {
            return result;
        }
        result.push_back(static_cast<char>(byte));
    }
    throw Error("unterminated string while reading " + context);
}

inline Architecture architecture_from_machine(uint32_t machine) {
    switch (machine) {
        case 0x014c: return Architecture::X86_32;   // IMAGE_FILE_MACHINE_I386
        case 0x8664: return Architecture::X86_64;   // IMAGE_FILE_MACHINE_AMD64
        case 0x01c0: return Architecture::ARM_32;   // IMAGE_FILE_MACHINE_ARM
        case 0xaa64: return Architecture::ARM_64;   // IMAGE_FILE_MACHINE_ARM64
        case 3: return Architecture::X86_32;        // EM_386
        case 62: return Architecture::X86_64;       // EM_X86_64
        case 40: return Architecture::ARM_32;       // EM_ARM
        case 183: return Architecture::ARM_64;      // EM_AARCH64
        case 7: return Architecture::X86_32;        // CPU_TYPE_X86
        case 7 | 0x01000000: return Architecture::X86_64;
        case 12: return Architecture::ARM_32;       // CPU_TYPE_ARM
        case 12 | 0x01000000: return Architecture::ARM_64;
        default: return Architecture::Unknown;
    }
}

inline std::string trim_macho_name(std::span<const uint8_t> data, size_t offset) {
    require_range(data, offset, 16, "Mach-O section name");
    std::string name;
    for (size_t i = 0; i < 16; ++i) {
        uint8_t byte = data[offset + i];
        if (byte == 0) {
            break;
        }
        name.push_back(static_cast<char>(byte));
    }
    return name;
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

class PEContext {
public:
    PEContext(std::span<const uint8_t> data, const BinaryInfo& info)
        : data_(data), info_(info) {}

    size_t rva_to_offset(uint32_t rva, const std::string& context) const {
        for (const Section& section : info_.sections) {
            uint64_t section_rva = section.address - info_.image_base;
            uint64_t section_limit = std::max(section.size, section.file_size);
            if (rva >= section_rva && rva < section_rva + section_limit) {
                uint64_t delta = rva - section_rva;
                if (delta >= section.file_size) {
                    throw Error("RVA outside raw section data while reading " + context);
                }
                uint64_t offset = section.file_offset + delta;
                if (offset >= data_.size()) {
                    throw Error("RVA file offset out of bounds while reading " + context);
                }
                return static_cast<size_t>(offset);
            }
        }
        throw Error("RVA " + hex_u64(rva) + " not found in any section while reading " + context);
    }

private:
    std::span<const uint8_t> data_;
    const BinaryInfo& info_;
};

void parse_pe(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 64, "PE DOS header");
    if (read_u16(data, 0, "PE DOS magic") != 0x5A4D) {
        throw Error("missing PE DOS signature");
    }

    uint32_t nt_offsets = read_u32(data, 0x3C, "PE e_lfanew");
    require_range(data, nt_offsets, 24, "PE NT header");
    if (read_u32(data, nt_offsets, "PE signature") != 0x00004550U) {
        throw Error("missing PE NT signature");
    }

    uint16_t machine = read_u16(data, nt_offsets + 4, "PE COFF machine");
    uint16_t section_count = read_u16(data, nt_offsets + 6, "PE section count");
    uint16_t optional_size = read_u16(data, nt_offsets + 20, "PE optional header size");
    uint32_t characteristics = read_u32(data, nt_offsets + 22, "PE COFF characteristics");

    if (optional_size == 0) {
        throw Error("PE has no optional header");
    }

    size_t optional_offset = nt_offsets + 24;
    require_range(data, optional_offset, optional_size, "PE optional header");
    uint16_t magic = read_u16(data, optional_offset, "PE optional magic");

    bool pe64 = magic == 0x20B;
    if (!pe64 && magic != 0x10B) {
        throw Error("unsupported PE optional header magic");
    }

    if (optional_size < 32) {
        throw Error("PE optional header is too small");
    }

    info.format = Format::PE;
    info.is_64 = pe64;
    info.architecture = architecture_from_machine(machine);
    info.is_executable = (characteristics & 0x2000U) == 0;  // IMAGE_FILE_DLL
    info.file_size = data.size();

    uint64_t entry_rva = read_u32(data, optional_offset + 16, "PE entry RVA");
    uint64_t image_base = pe64
        ? read_u64(data, optional_offset + 24, "PE image base")
        : read_u32(data, optional_offset + 28, "PE image base");
    info.image_base = image_base;
    info.entry_point = image_base + entry_rva;

    uint32_t directory_count_offset = pe64 ? 108 : 92;
    if (optional_size < directory_count_offset + 4) {
        throw Error("PE optional header too small for data directories");
    }
    uint32_t directory_count = read_u32(data, optional_offset + directory_count_offset,
                                        "PE directory count");
    directory_count = std::min<uint32_t>(directory_count, 16);
    const uint32_t directories_bytes = directory_count * 8U;
    if (optional_size < directory_count_offset + 4U + directories_bytes) {
        throw Error("PE optional header is too small for data directories");
    }

    uint32_t export_rva = 0;
    uint32_t export_size = 0;
    uint32_t import_rva = 0;
    uint32_t import_size = 0;

    size_t directories_offset = optional_offset + directory_count_offset + 4;
    if (directory_count > 0) {
        require_range(data, directories_offset, static_cast<size_t>(directory_count) * 8,
                      "PE data directories");
    }
    if (directory_count > 0) {
        export_rva = read_u32(data, directories_offset, "PE export directory RVA");
        export_size = read_u32(data, directories_offset + 4, "PE export directory size");
    }
    if (directory_count > 1) {
        import_rva = read_u32(data, directories_offset + 8, "PE import directory RVA");
        import_size = read_u32(data, directories_offset + 12, "PE import directory size");
    }

    size_t section_table_offset = optional_offset + optional_size;
    require_range(data, section_table_offset,
                  static_cast<size_t>(section_count) * 40, "PE section table");

    for (uint16_t i = 0; i < section_count; ++i) {
        size_t base = section_table_offset + static_cast<size_t>(i) * 40;
        require_range(data, base, 40, "PE section header");

        std::string name;
        for (size_t j = 0; j < 8; ++j) {
            uint8_t byte = data[base + j];
            if (byte == 0) {
                break;
            }
            name.push_back(static_cast<char>(byte));
        }

        uint32_t virtual_size = read_u32(data, base + 8, "PE section virtual size");
        uint32_t virtual_address = read_u32(data, base + 12, "PE section virtual address");
        uint32_t raw_size = read_u32(data, base + 16, "PE section raw size");
        uint32_t raw_offset = read_u32(data, base + 20, "PE section raw offset");
        uint32_t flags = read_u32(data, base + 36, "PE section characteristics");

        if (raw_size > 0 && raw_offset + static_cast<uint64_t>(raw_size) > data.size()) {
            throw Error("PE section raw data extends past end of file");
        }

        Section section;
        section.name = name;
        section.address = image_base + virtual_address;
        section.size = virtual_size;
        section.file_offset = raw_offset;
        section.file_size = raw_size;
        section.flags = flags;
        section.executable = (flags & 0x20000000U) != 0;  // IMAGE_SCN_MEM_EXECUTE
        section.readable = (flags & 0x40000000U) != 0;    // IMAGE_SCN_MEM_READ
        section.writable = (flags & 0x80000000U) != 0;    // IMAGE_SCN_MEM_WRITE
        info.sections.push_back(std::move(section));
    }

    PEContext context(data, info);

    auto file_offset_to_rva = [&](size_t file_offset, uint32_t& rva) -> bool {
        for (const Section& section : info.sections) {
            if (section.file_size == 0 || file_offset < section.file_offset ||
                file_offset >= section.file_offset + section.file_size) {
                continue;
            }
            uint64_t delta = (section.address - image_base) +
                             (file_offset - section.file_offset);
            if (delta <= 0xFFFFFFFFULL) {
                rva = static_cast<uint32_t>(delta);
                return true;
            }
        }
        return false;
    };

    // Imports -------------------------------------------------------------
    if (import_rva != 0 && import_size >= 20) {
        size_t descriptor_offset = context.rva_to_offset(import_rva, "PE import descriptor");
        size_t descriptor_limit = descriptor_offset + import_size;
        descriptor_limit = std::min(descriptor_limit, data.size());

        for (size_t offset = descriptor_offset;
             offset + 20 <= descriptor_limit; offset += 20) {
            uint32_t original_thunk = read_u32(data, offset, "PE import thunk RVA");
            uint32_t timestamp = read_u32(data, offset + 4, "PE import timestamp");
            uint32_t forwarder_chain = read_u32(data, offset + 8, "PE import forwarder chain");
            uint32_t name_rva = read_u32(data, offset + 12, "PE import library RVA");
            uint32_t first_thunk = read_u32(data, offset + 16, "PE import IAT RVA");

            (void)timestamp;
            (void)forwarder_chain;

            if (original_thunk == 0 && first_thunk == 0 && name_rva == 0) {
                break;
            }

            std::string library;
            if (name_rva != 0) {
                size_t name_offset = context.rva_to_offset(name_rva, "PE import library name");
                library = read_cstring(data, name_offset, "PE import library name", 512);
                uint32_t range_rva = 0;
                if (!library.empty() &&
                    file_offset_to_rva(name_offset, range_rva)) {
                    info.import_name_ranges.push_back(
                        AddressRange{range_rva, library.size() + 1});
                }
            }

            uint32_t thunk_rva = original_thunk != 0 ? original_thunk : first_thunk;
            if (thunk_rva != 0) {
                size_t thunk_offset = context.rva_to_offset(thunk_rva, "PE import thunk table");
                const size_t thunk_size = pe64 ? 8U : 4U;
                size_t max_entries = 100000;
                for (size_t entry = 0; entry < max_entries; ++entry) {
                    size_t entry_offset = thunk_offset + entry * thunk_size;
                    if (entry_offset + thunk_size > data.size()) {
                        throw Error("PE import thunk table out of bounds");
                    }
                    uint64_t thunk = pe64
                        ? read_u64(data, entry_offset, "PE import thunk")
                        : read_u32(data, entry_offset, "PE import thunk");
                    if (thunk == 0) {
                        break;
                    }

                    Import imported;
                    imported.library = library;
                    bool by_ordinal = pe64
                        ? ((thunk >> 63) & 1ULL) != 0
                        : (thunk & 0x80000000U) != 0;
                    if (by_ordinal) {
                        imported.by_ordinal = true;
                        imported.ordinal = static_cast<uint32_t>(thunk & 0xFFFFU);
                    } else {
                        uint64_t name_rva64 = pe64
                            ? (thunk & 0x7FFFFFFFFFFFFFFFULL)
                            : thunk;
                        if (name_rva64 > 0xFFFFFFFFULL) {
                            throw Error("PE imported name RVA is out of range");
                        }
                        size_t name_offset = context.rva_to_offset(
                            static_cast<uint32_t>(name_rva64),
                            "PE imported name RVA");
                        if (name_offset + 2 > data.size()) {
                            throw Error("PE imported name structure out of bounds");
                        }
                        imported.name = read_cstring(data, name_offset + 2,
                                                     "PE imported function name", 512);
                        uint32_t range_rva = 0;
                        if (file_offset_to_rva(name_offset + 2, range_rva)) {
                            info.import_name_ranges.push_back(
                                AddressRange{range_rva, imported.name.size() + 1});
                        }
                    }
                    info.imports.push_back(std::move(imported));
                }
            }
        }
    }

    // Exports -------------------------------------------------------------
    if (export_rva != 0 && export_size >= 40) {
        size_t export_offset = context.rva_to_offset(export_rva, "PE export directory");
        require_range(data, export_offset, 40, "PE export directory");

        uint32_t number_of_functions = read_u32(data, export_offset + 20, "PE export function count");
        uint32_t number_of_names = read_u32(data, export_offset + 24, "PE export name count");
        uint32_t functions_rva = read_u32(data, export_offset + 28, "PE export addresses table RVA");
        uint32_t names_rva = read_u32(data, export_offset + 32, "PE export names table RVA");
        uint32_t ordinals_rva = read_u32(data, export_offset + 36, "PE export ordinal table RVA");

        if (number_of_names > 100000 || number_of_functions > 100000) {
            throw Error("PE export directory contains an unreasonable number of entries");
        }

        if (number_of_names > 0 && names_rva != 0 && ordinals_rva != 0) {
            size_t names_offset = context.rva_to_offset(names_rva, "PE export names table");
            size_t ordinals_offset = context.rva_to_offset(ordinals_rva, "PE export ordinals table");

            for (uint32_t i = 0; i < number_of_names; ++i) {
                uint32_t name_rva = read_u32(data, names_offset + i * 4, "PE export name RVA");
                uint16_t ordinal_index = read_u16(data, ordinals_offset + i * 2, "PE export ordinal index");
                if (ordinal_index >= number_of_functions) {
                    continue;
                }
                size_t name_offset = context.rva_to_offset(name_rva, "PE export name");
                std::string name = read_cstring(data, name_offset, "PE export name", 512);

                Export exported;
                exported.name = name;
                if (functions_rva != 0) {
                    size_t functions_offset = context.rva_to_offset(functions_rva, "PE export address table");
                    uint32_t function_rva = read_u32(data, functions_offset + ordinal_index * 4,
                                                    "PE export function RVA");
                    uint64_t absolute = image_base + function_rva;
                    // A forwarded export stores its target string inside the export
                    // directory rather than pointing at executable code.
                    if (function_rva >= export_rva && function_rva < export_rva + export_size) {
                        size_t forwarder_offset = context.rva_to_offset(function_rva,
                                                                      "PE forwarded export");
                        std::string forwarder = read_cstring(data, forwarder_offset,
                                                             "PE forwarded export", 512);
                        (void)forwarder;
                    }
                    exported.address = absolute;
                }
                info.exports.push_back(std::move(exported));
            }
        }
    }
    for (const Export& exported : info.exports) {
        if (exported.name == "main" || exported.name == "_main" ||
            exported.name == "wmain" || exported.name == "WinMain") {
            info.main_entry_point = exported.address;
            break;
        }
    }

    // COFF symbol table (debug/unstripped PE images): recover function
    // boundaries and a main() entry when the symbol table is present.
    uint32_t symbol_table_offset = read_u32(data, nt_offsets + 12,
                                            "PE symbol table offset");
    uint32_t symbol_count = read_u32(data, nt_offsets + 16,
                                     "PE symbol count");
    if (symbol_table_offset != 0 && symbol_count > 0 &&
        symbol_count <= 200000) {
        uint64_t table_size = static_cast<uint64_t>(symbol_count) * 18ULL;
        if (symbol_table_offset <= data.size() &&
            table_size <= data.size() - symbol_table_offset) {
            uint64_t string_table_offset =
                static_cast<uint64_t>(symbol_table_offset) + table_size;
            uint32_t string_table_size = 0;
            bool has_string_table = false;
            if (string_table_offset + 4 <= data.size()) {
                string_table_size = read_u32(
                    data, static_cast<size_t>(string_table_offset),
                    "PE symbol string table size");
                has_string_table =
                    string_table_size >= 4 &&
                    string_table_size <= data.size() - string_table_offset;
            }
            for (uint32_t i = 0; i < symbol_count; ++i) {
                size_t offset = static_cast<size_t>(symbol_table_offset) +
                                static_cast<size_t>(i) * 18U;
                std::string name;
                if (read_u32(data, offset, "PE symbol name offset") == 0) {
                    uint32_t name_offset = read_u32(data, offset + 4,
                                                    "PE symbol long name");
                    if (has_string_table && name_offset < string_table_size) {
                        name = read_cstring_in_window(
                            data, static_cast<size_t>(string_table_offset),
                            name_offset, string_table_size, "PE symbol name");
                    }
                } else {
                    for (size_t j = 0; j < 8; ++j) {
                        uint8_t byte = data[offset + j];
                        if (byte == 0) break;
                        name.push_back(static_cast<char>(byte));
                    }
                }
                uint32_t value = read_u32(data, offset + 8, "PE symbol value");
                int16_t section_number = static_cast<int16_t>(
                    read_u16(data, offset + 12, "PE symbol section"));
                uint16_t type = read_u16(data, offset + 14, "PE symbol type");
                uint8_t storage_class = data[offset + 16];
                uint8_t aux_count = data[offset + 17];
                if (section_number > 0 &&
                    static_cast<size_t>(section_number) <= info.sections.size() &&
                    storage_class != 0) {
                    uint64_t address =
                        info.sections[static_cast<size_t>(section_number - 1)]
                            .address +
                        value;
                    if ((type & 0x20U) != 0 ||
                        name == "main" || name == "_main" ||
                        name == "wmain" || name == "WinMain" ||
                        name == "wWinMain") {
                        info.function_addresses.push_back(address);
                    }
                    if (info.main_entry_point == 0 &&
                        (name == "main" || name == "_main" ||
                         name == "wmain" || name == "WinMain" ||
                         name == "wWinMain")) {
                        info.main_entry_point = address;
                    }
                }
                i += aux_count;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

void parse_elf(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 52, "ELF header");
    if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
        throw Error("missing ELF signature");
    }

    uint8_t elf_class = data[4];
    uint8_t elf_data = data[5];
    if (elf_class != 1 && elf_class != 2) {
        throw Error("unsupported ELF class");
    }
    if (elf_data != 1) {
        throw Error("only little-endian ELF images are supported");
    }

    bool elf64 = elf_class == 2;
    require_range(data, 0, elf64 ? 64 : 52, "ELF header");

    uint16_t e_type = read_u16(data, 16, "ELF file type");
    uint16_t e_machine = read_u16(data, 18, "ELF machine");
    uint64_t entry = elf64 ? read_u64(data, 24, "ELF entry") : read_u32(data, 24, "ELF entry");
    uint64_t phoff = elf64 ? read_u64(data, 32, "ELF program header offset")
                           : read_u32(data, 28, "ELF program header offset");
    uint64_t shoff = elf64 ? read_u64(data, 40, "ELF section header offset")
                           : read_u32(data, 32, "ELF section header offset");
    uint16_t phentsize = read_u16(data, elf64 ? 54 : 42, "ELF program header entry size");
    uint16_t phnum = read_u16(data, elf64 ? 56 : 44, "ELF program header count");
    uint16_t shentsize = read_u16(data, elf64 ? 58 : 46, "ELF section header entry size");
    uint16_t shnum = read_u16(data, elf64 ? 60 : 48, "ELF section header count");
    uint16_t shstrndx = read_u16(data, elf64 ? 62 : 50, "ELF section name table index");

    info.format = Format::ELF;
    info.is_64 = elf64;
    info.architecture = architecture_from_machine(e_machine);
    info.is_executable = e_type == 2 || e_type == 3;  // ET_EXEC / ET_DYN
    info.entry_point = entry;
    info.file_size = data.size();

    uint64_t base = std::numeric_limits<uint64_t>::max();
    if (phoff != 0 && phnum > 0) {
        const uint16_t expected_phentsize = elf64 ? 56 : 32;
        if (phentsize < expected_phentsize) {
            throw Error("ELF program header entry size is too small");
        }
        require_range(data, phoff, static_cast<size_t>(phnum) * phentsize,
                      "ELF program headers");
        for (uint16_t i = 0; i < phnum; ++i) {
            size_t base_offset = static_cast<size_t>(phoff) + static_cast<size_t>(i) * phentsize;
            require_range(data, base_offset, phentsize, "ELF program header");
            uint32_t type = read_u32(data, base_offset, "ELF segment type");
            if (type == 1) {  // PT_LOAD
                uint64_t vaddr = elf64
                    ? read_u64(data, base_offset + 16, "ELF segment address")
                    : read_u32(data, base_offset + 8, "ELF segment address");
                base = std::min(base, vaddr);
            }
        }
    }
    info.image_base = base == std::numeric_limits<uint64_t>::max() ? 0 : base;

    const size_t section_size = elf64 ? 64 : 40;
    std::vector<uint64_t> section_offsets;
    std::vector<uint64_t> section_sizes;
    std::vector<uint32_t> section_types;
    std::vector<uint32_t> section_links;
    std::vector<uint64_t> section_ent_sizes;
    std::vector<uint64_t> section_addresses;

    if (shoff != 0 && shnum > 0) {
        if (shentsize < section_size) {
            throw Error("ELF section header entry size is too small");
        }
        require_range(data, shoff, static_cast<size_t>(shnum) * shentsize,
                      "ELF section headers");

        auto read_sh = [&](uint16_t index, const std::string& context) {
            size_t offset = static_cast<size_t>(shoff) + static_cast<size_t>(index) * shentsize;
            require_range(data, offset, section_size, "ELF section header");
            return offset;
        };

        // Resolve the string table first (SHN_UNDEF means no section names).
        size_t string_table_offset = 0;
        size_t string_table_size = 0;
        bool has_section_names = false;
        if (shstrndx != 0 && shstrndx < shnum) {
            size_t header_offset = read_sh(shstrndx, "ELF string table section");
            string_table_offset = elf64
                ? read_u64(data, header_offset + 24, "ELF string table offset")
                : read_u32(data, header_offset + 16, "ELF string table offset");
            string_table_size = elf64
                ? read_u64(data, header_offset + 32, "ELF string table size")
                : read_u32(data, header_offset + 20, "ELF string table size");
            require_range(data, string_table_offset, string_table_size,
                          "ELF section name table");
            has_section_names = string_table_size > 0;
        }

        for (uint16_t i = 0; i < shnum; ++i) {
            size_t header_offset = read_sh(i, "ELF section header");

            uint32_t name_index = read_u32(data, header_offset, "ELF section name index");
            uint32_t type = read_u32(data, header_offset + 4, "ELF section type");
            uint32_t flags = elf64
                ? static_cast<uint32_t>(read_u64(data, header_offset + 8, "ELF section flags"))
                : read_u32(data, header_offset + 8, "ELF section flags");
            uint64_t address = elf64
                ? read_u64(data, header_offset + 16, "ELF section address")
                : read_u32(data, header_offset + 12, "ELF section address");
            uint64_t file_offset = elf64
                ? read_u64(data, header_offset + 24, "ELF section offset")
                : read_u32(data, header_offset + 16, "ELF section offset");
            uint64_t size = elf64
                ? read_u64(data, header_offset + 32, "ELF section size")
                : read_u32(data, header_offset + 20, "ELF section size");
            uint32_t link = elf64
                ? read_u32(data, header_offset + 40, "ELF section link")
                : read_u32(data, header_offset + 24, "ELF section link");
            uint64_t entsize = elf64
                ? read_u64(data, header_offset + 56, "ELF section entry size")
                : read_u32(data, header_offset + 36, "ELF section entry size");

            std::string name;
            if (has_section_names) {
                name = read_cstring_in_window(data, string_table_offset,
                                              name_index, string_table_size,
                                              "ELF section name");
            }

            Section section;
            section.name = name;
            section.address = address;
            section.size = size;
            section.file_offset = file_offset;
            section.file_size = size;
            section.flags = flags;
            section.executable = (flags & 4U) != 0;   // SHF_EXECINSTR
            section.readable = (flags & 2U) != 0;     // SHF_ALLOC
            section.writable = (flags & 1U) != 0;     // SHF_WRITE
            info.sections.push_back(std::move(section));

            section_offsets.push_back(file_offset);
            section_sizes.push_back(size);
            section_types.push_back(type);
            section_links.push_back(link);
            section_ent_sizes.push_back(entsize);
            section_addresses.push_back(address);
        }
    }

    auto get_string_table = [&](uint32_t section_index,
                                uint64_t& offset, uint64_t& size) -> bool {
        if (section_index >= section_types.size()) {
            return false;
        }
        offset = section_offsets[section_index];
        size = section_sizes[section_index];
        require_range(data, offset, size, "ELF linked string table");
        return true;
    };

    // Dynamic and regular symbol tables: undefined dynamic symbols become
    // imports, global/weak defined functions become exports.
    for (size_t s = 0; s < section_types.size(); ++s) {
        if (section_types[s] != 11 && section_types[s] != 2) {  // DYNSYM/SYMTAB
            continue;
        }
        bool is_dynsym = section_types[s] == 11;

        size_t sym_size = elf64 ? 24 : 16;
        size_t stride = static_cast<size_t>(
            section_ent_sizes[s] >= sym_size ? section_ent_sizes[s] : sym_size);

        uint64_t str_offset = 0;
        uint64_t str_size = 0;
        bool has_strings = get_string_table(section_links[s], str_offset, str_size);

        uint64_t table_offset = section_offsets[s];
        uint64_t table_size = section_sizes[s];
        if (stride == 0 || table_size < sym_size) {
            continue;
        }
        size_t count = static_cast<size_t>(table_size / stride);
        if (count > 200000) {
            throw Error("ELF dynamic symbol table is unreasonably large");
        }
        require_range(data, table_offset, static_cast<size_t>(count) * stride,
                      "ELF dynamic symbol table");

        for (size_t i = 0; i < count; ++i) {
            size_t offset = static_cast<size_t>(table_offset) + i * stride;
            uint32_t name_index = read_u32(data, offset, "ELF symbol name index");
            uint8_t info_byte = read_u8(data, offset + 4, "ELF symbol info");
            uint16_t section_index = read_u16(data, offset + 6, "ELF symbol section index");
            uint64_t value = elf64 ? read_u64(data, offset + 8, "ELF symbol value")
                                   : read_u32(data, offset + 8, "ELF symbol value");

            if (!has_strings || name_index == 0) {
                continue;
            }
            std::string name = read_cstring_in_window(data, str_offset, name_index,
                                                      str_size, "ELF symbol name");
            if (name.empty()) {
                continue;
            }

            uint8_t bind = static_cast<uint8_t>(info_byte >> 4);  // STB_LOCAL=0 etc.
            uint8_t type = static_cast<uint8_t>(info_byte & 0xF); // STT_*

            if (section_index != 0 && value != 0 && type == 2) {  // STT_FUNC
                info.function_addresses.push_back(value);
            }

            if (section_index == 0 && is_dynsym) {
                Import imported;
                imported.library = "ELF";
                imported.name = name;
                if (section_links[s] < section_addresses.size()) {
                    uint64_t str_address = section_addresses[section_links[s]];
                    if (str_address >= info.image_base) {
                        uint64_t range_offset =
                            (str_address - info.image_base) + name_index;
                        info.import_name_ranges.push_back(
                            AddressRange{range_offset, name.size() + 1});
                    }
                }
                info.imports.push_back(std::move(imported));
            } else if (section_index != 0 && (bind == 1 || bind == 2) &&
                       (type == 2 || type == 0)) {
                Export exported;
                exported.name = name;
                exported.address = value;
                info.exports.push_back(std::move(exported));
            }
        }
    }

    for (const Export& exported : info.exports) {
        if (exported.name == "main" || exported.name == "_main") {
            info.main_entry_point = exported.address;
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

void parse_macho_symtab(std::span<const uint8_t> data, BinaryInfo& info,
                        bool is64, uint32_t symoff, uint32_t nsyms,
                        uint32_t stroff, uint32_t strsize,
                        uint64_t string_table_address) {
    if (nsyms == 0 || stroff == 0) {
        return;
    }
    require_range(data, stroff, strsize, "Mach-O symbol strings");
    size_t entry_size = is64 ? 16 : 12;
    if (static_cast<uint64_t>(nsyms) * entry_size > data.size()) {
        throw Error("Mach-O symbol table out of bounds");
    }
    if (nsyms > 200000) {
        throw Error("Mach-O symbol table is unreasonably large");
    }
    require_range(data, symoff, static_cast<size_t>(nsyms) * entry_size,
                  "Mach-O symbol table");

    for (uint32_t i = 0; i < nsyms; ++i) {
        size_t offset = static_cast<size_t>(symoff) + static_cast<size_t>(i) * entry_size;
        uint32_t str_index = read_u32(data, offset, "Mach-O symbol string index");
        uint8_t n_type = read_u8(data, offset + 4, "Mach-O symbol type");
        uint64_t value = is64 ? read_u64(data, offset + 8, "Mach-O symbol value")
                              : read_u32(data, offset + 8, "Mach-O symbol value");

        if (str_index >= strsize) {
            continue;
        }
        std::string name = read_cstring_in_window(data, static_cast<size_t>(stroff),
                                                  str_index, strsize,
                                                  "Mach-O symbol name");
        if (name.empty()) {
            continue;
        }

        uint8_t type_section = static_cast<uint8_t>(n_type & 0x0E);
        bool external = (n_type & 0x01) != 0;  // N_EXT

        if (type_section == 0x0E && value != 0) {  // N_SECT
            info.function_addresses.push_back(value);
        }

        if (type_section == 0 && value == 0) {  // N_UNDF
            Import imported;
            imported.library = "Mach-O";
            imported.name = name;
            if (string_table_address != 0 &&
                string_table_address >= info.image_base) {
                uint64_t range_offset =
                    (string_table_address - info.image_base) + str_index;
                info.import_name_ranges.push_back(
                    AddressRange{range_offset, name.size() + 1});
            }
            info.imports.push_back(std::move(imported));
        } else if (external && type_section == 0x0E) {  // N_SECT
            Export exported;
            exported.name = name;
            exported.address = value;
            info.exports.push_back(std::move(exported));
        }
    }
}

void parse_macho(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 4, "Mach-O header");
    uint32_t magic = read_u32(data, 0, "Mach-O magic");

    // Universal (fat) Mach-O header is stored in big-endian byte order.
    if (data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE) {
        require_range(data, 4, 4, "Mach-O fat header");
        uint32_t fat_count = read_be32(data, 4, "Mach-O fat architecture count");
        if (fat_count == 0) {
            throw Error("universal Mach-O contains no architectures");
        }
        require_range(data, 8, static_cast<size_t>(fat_count) * 20, "Mach-O fat architectures");
        // fat_arch: cputype(0), cpusubtype(4), offset(8), size(12), align(16), all big-endian.
        uint64_t offset = read_be32(data, 8 + 8, "Mach-O fat slice offset");
        uint64_t size = read_be32(data, 8 + 12, "Mach-O fat slice size");
        if (offset + size > data.size()) {
            throw Error("Mach-O fat slice extends past end of file");
        }
        BinaryInfo slice = parse_binary(data.subspan(static_cast<size_t>(offset),
                                                    static_cast<size_t>(size)));
        info = std::move(slice);
        info.file_size = data.size();
        return;
    }

    bool is64 = magic == 0xFEEDFACF;
    if (!is64 && magic != 0xFEEDFACE) {
        throw Error("unsupported Mach-O magic");
    }

    size_t header_size = is64 ? 32 : 28;
    require_range(data, 0, header_size, "Mach-O header");

    uint32_t cputype = read_u32(data, 4, "Mach-O CPU type");
    uint32_t file_type = read_u32(data, 12, "Mach-O file type");
    uint32_t ncmds = read_u32(data, 16, "Mach-O load command count");
    uint32_t sizeofcmds = read_u32(data, 20, "Mach-O load command byte count");

    require_range(data, header_size, sizeofcmds, "Mach-O load commands");

    info.format = Format::MachO;
    info.is_64 = is64;
    info.architecture = architecture_from_machine(cputype);
    info.is_executable = file_type == 2;  // MH_EXECUTE
    info.file_size = data.size();

    if (ncmds > 200000) {
        throw Error("Mach-O contains an unreasonable number of load commands");
    }

    uint64_t base = 0;
    bool base_found = false;
    uint64_t entry_offset = 0;
    bool has_main_entry = false;

    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    bool has_symtab = false;
    uint32_t function_starts_offset = 0;
    uint32_t function_starts_size = 0;
    bool has_function_starts = false;
    uint64_t linkedit_vmaddr = 0;
    uint64_t linkedit_fileoff = 0;
    bool has_linkedit = false;

    const uint64_t commands_end =
        static_cast<uint64_t>(header_size) + sizeofcmds;
    size_t command_offset = header_size;
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (static_cast<uint64_t>(command_offset) + 8 > commands_end) {
            throw Error("Mach-O load command exceeds sizeofcmds");
        }
        require_range(data, command_offset, 8, "Mach-O load command header");
        uint32_t cmd = read_u32(data, command_offset, "Mach-O load command id");
        uint32_t cmdsize = read_u32(data, command_offset + 4, "Mach-O load command size");
        if (cmdsize < 8) {
            throw Error("Mach-O load command has invalid size");
        }
        if (static_cast<uint64_t>(command_offset) + cmdsize > commands_end) {
            throw Error("Mach-O load command exceeds sizeofcmds");
        }
        require_range(data, command_offset, cmdsize, "Mach-O load command body");

        if (cmd == 0x19U) {  // LC_SEGMENT_64
            if (cmdsize < 72) {
                throw Error("Mach-O LC_SEGMENT_64 command is too small");
            }
            uint64_t vmaddr = read_u64(data, command_offset + 24, "Mach-O segment address");
            uint64_t filesize = read_u64(data, command_offset + 48, "Mach-O segment file size");
            uint64_t fileoff = read_u64(data, command_offset + 40, "Mach-O segment file offset");
            uint32_t initprot = read_u32(data, command_offset + 60, "Mach-O segment protection");
            uint32_t nsects = read_u32(data, command_offset + 64, "Mach-O segment section count");
            size_t sections_offset = command_offset + 72;
            if (static_cast<uint64_t>(nsects) * 80 > cmdsize - 72) {
                throw Error("Mach-O segment section list exceeds load command size");
            }
            if (trim_macho_name(data, command_offset + 8) == "__LINKEDIT") {
                linkedit_vmaddr = vmaddr;
                linkedit_fileoff = fileoff;
                has_linkedit = true;
            }
            // __PAGEZERO has fileoff 0 and filesize 0; the executable image base
            // is the first segment that actually carries file-backed content.
            if (!base_found && fileoff == 0 && filesize > 0) {
                base = vmaddr;
                base_found = true;
            }
            for (uint32_t s = 0; s < nsects; ++s) {
                size_t sec = sections_offset + static_cast<size_t>(s) * 80;
                Section section;
                section.header_offset = sec;
                section.name = trim_macho_name(data, sec);
                section.address = read_u64(data, sec + 32, "Mach-O section address");
                section.size = read_u64(data, sec + 40, "Mach-O section size");
                uint32_t offset = read_u32(data, sec + 48, "Mach-O section offset");
                uint32_t flags = read_u32(data, sec + 64, "Mach-O section flags");
                uint32_t section_type = flags & 0xFFU;
                bool zerofill = section_type == 0x1U ||   // S_ZEROFILL
                                section_type == 0xCU ||   // S_GB_ZEROFILL
                                section_type == 0x12U;    // S_THREAD_LOCAL_ZEROFILL
                section.file_offset = offset;
                section.file_size = zerofill ? 0 : section.size;
                section.flags = flags;
                section.executable = (initprot & 4U) != 0 ||
                                     (flags & 0x80000000U) != 0 ||
                                     (flags & 0x00000400U) != 0;
                section.readable = (initprot & 1U) != 0;
                section.writable = (initprot & 2U) != 0;
                if (!zerofill && offset + section.file_size > data.size()) {
                    throw Error("Mach-O section data extends past end of file");
                }
                info.sections.push_back(std::move(section));
            }
        } else if (cmd == 0x1U) {  // LC_SEGMENT (32-bit)
            if (cmdsize < 56) {
                throw Error("Mach-O LC_SEGMENT command is too small");
            }
            uint32_t vmaddr = read_u32(data, command_offset + 24, "Mach-O segment address");
            uint32_t filesize = read_u32(data, command_offset + 36, "Mach-O segment file size");
            uint32_t fileoff = read_u32(data, command_offset + 32, "Mach-O segment file offset");
            uint32_t initprot = read_u32(data, command_offset + 44, "Mach-O segment protection");
            uint32_t nsects = read_u32(data, command_offset + 48, "Mach-O segment section count");
            size_t sections_offset = command_offset + 56;
            if (static_cast<uint64_t>(nsects) * 68 > cmdsize - 56) {
                throw Error("Mach-O segment section list exceeds load command size");
            }
            if (trim_macho_name(data, command_offset + 8) == "__LINKEDIT") {
                linkedit_vmaddr = vmaddr;
                linkedit_fileoff = fileoff;
                has_linkedit = true;
            }
            if (!base_found && fileoff == 0 && filesize > 0) {
                base = vmaddr;
                base_found = true;
            }
            for (uint32_t s = 0; s < nsects; ++s) {
                size_t sec = sections_offset + static_cast<size_t>(s) * 68;
                Section section;
                section.header_offset = sec;
                section.name = trim_macho_name(data, sec);
                section.address = read_u32(data, sec + 32, "Mach-O section address");
                section.size = read_u32(data, sec + 36, "Mach-O section size");
                uint32_t offset = read_u32(data, sec + 40, "Mach-O section offset");
                uint32_t flags = read_u32(data, sec + 56, "Mach-O section flags");
                uint32_t section_type = flags & 0xFFU;
                bool zerofill = section_type == 0x1U ||   // S_ZEROFILL
                                section_type == 0xCU ||   // S_GB_ZEROFILL
                                section_type == 0x12U;    // S_THREAD_LOCAL_ZEROFILL
                section.file_offset = offset;
                section.file_size = zerofill ? 0 : section.size;
                section.flags = flags;
                section.executable = (initprot & 4U) != 0 ||
                                     (flags & 0x80000000U) != 0 ||
                                     (flags & 0x00000400U) != 0;
                section.readable = (initprot & 1U) != 0;
                section.writable = (initprot & 2U) != 0;
                if (!zerofill && offset + section.file_size > data.size()) {
                    throw Error("Mach-O section data extends past end of file");
                }
                info.sections.push_back(std::move(section));
            }
        } else if (cmd == 0x80000028U) {  // LC_MAIN
            if (cmdsize < 24) {
                throw Error("Mach-O LC_MAIN command is too small");
            }
            require_range(data, command_offset, 24, "Mach-O LC_MAIN command");
            entry_offset = read_u64(data, command_offset + 8, "Mach-O entry offset");
            has_main_entry = true;
        } else if (cmd == 0x2U) {  // LC_SYMTAB
            if (cmdsize < 24) {
                throw Error("Mach-O LC_SYMTAB command is too small");
            }
            require_range(data, command_offset, 24, "Mach-O LC_SYMTAB command");
            symoff = read_u32(data, command_offset + 8, "Mach-O symbol table offset");
            nsyms = read_u32(data, command_offset + 12, "Mach-O symbol count");
            stroff = read_u32(data, command_offset + 16, "Mach-O string table offset");
            strsize = read_u32(data, command_offset + 20, "Mach-O string table size");
            has_symtab = true;
        } else if (cmd == 0x26U) {  // LC_FUNCTION_STARTS (ULEB128 deltas)
            if (cmdsize < 16) {
                throw Error("Mach-O LC_FUNCTION_STARTS command is too small");
            }
            require_range(data, command_offset, 16,
                          "Mach-O LC_FUNCTION_STARTS command");
            function_starts_offset =
                read_u32(data, command_offset + 8,
                         "Mach-O function starts offset");
            function_starts_size =
                read_u32(data, command_offset + 12,
                         "Mach-O function starts size");
            has_function_starts = true;
        }

        command_offset += cmdsize;
    }

    info.image_base = base_found ? base : 0;
    info.entry_point = has_main_entry ? info.image_base + entry_offset : info.image_base;
    if (has_main_entry) {
        info.main_entry_point = info.entry_point;
    }

    if (has_symtab) {
        uint64_t string_table_address = 0;
        if (has_linkedit && stroff >= linkedit_fileoff) {
            string_table_address =
                linkedit_vmaddr + (stroff - linkedit_fileoff);
        }
        parse_macho_symtab(data, info, is64, symoff, nsyms, stroff, strsize,
                           string_table_address);
    }
    if (has_function_starts && function_starts_size != 0) {
        require_range(data, function_starts_offset, function_starts_size,
                      "Mach-O function starts table");
        size_t cursor = function_starts_offset;
        const size_t limit =
            static_cast<size_t>(function_starts_offset) + function_starts_size;
        uint64_t address = 0;
        while (cursor < limit) {
            uint64_t delta = 0;
            unsigned shift = 0;
            bool terminated = false;
            for (int i = 0; i < 10 && cursor < limit; ++i) {
                uint8_t byte = data[cursor++];
                delta |= static_cast<uint64_t>(byte & 0x7FU) << shift;
                if ((byte & 0x80U) == 0) {
                    terminated = true;
                    break;
                }
                shift += 7U;
            }
            if (!terminated || delta == 0) {
                break;
            }
            address += delta;
            info.function_addresses.push_back(info.image_base + address);
        }
    }
}

}  // namespace

std::string format_name(Format format) {
    switch (format) {
        case Format::PE: return "PE";
        case Format::ELF: return "ELF";
        case Format::MachO: return "Mach-O";
        default: return "unknown";
    }
}

std::string architecture_name(Architecture architecture) {
    switch (architecture) {
        case Architecture::X86_32: return "x86-32";
        case Architecture::X86_64: return "x86-64";
        case Architecture::ARM_32: return "arm-32";
        case Architecture::ARM_64: return "arm-64";
        default: return "unknown";
    }
}

BinaryInfo parse_binary(std::span<const uint8_t> data) {
    if (data.size() >= 2 && read_u16(data, 0, "DOS magic") == 0x5A4D) {
        BinaryInfo info;
        parse_pe(data, info);
        return info;
    }
    if (data.size() >= 4 && data[0] == 0x7F && data[1] == 'E' &&
        data[2] == 'L' && data[3] == 'F') {
        BinaryInfo info;
        parse_elf(data, info);
        return info;
    }
    if (data.size() >= 4) {
        uint32_t magic = read_u32(data, 0, "Mach-O magic");
        if (magic == 0xFEEDFACF || magic == 0xFEEDFACE ||
            (data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE)) {
            BinaryInfo info;
            parse_macho(data, info);
            return info;
        }
    }
    throw Error("unsupported executable format (expected PE, ELF, or Mach-O)");
}

}  // namespace tajimari::binary
