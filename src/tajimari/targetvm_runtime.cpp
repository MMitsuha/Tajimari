#include "tajimari/targetvm.hpp"

#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <vector>

#if !defined(_WIN32)
#include <dlfcn.h>
#endif

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::targetvm {

namespace {

constexpr uint32_t BUNDLE_MAGIC = 0x424D4A54U;  // little-endian bytes "TJMB"
constexpr uint16_t BUNDLE_VERSION_V2 = 2;
constexpr uint16_t BUNDLE_VERSION_V3 = 3;
constexpr uint16_t BUNDLE_VERSION_V4 = 4;
constexpr uint16_t BUNDLE_FLAG_SELECTIVE = 1U << 0;
constexpr size_t BUNDLE_HEADER_SIZE_V2 = 18;
constexpr size_t BUNDLE_HEADER_SIZE_V3 = 20;
constexpr size_t BUNDLE_HEADER_SIZE_V4 = 28;
constexpr size_t BUNDLE_ENTRY_SIZE_V2 = 12;
constexpr size_t BUNDLE_ENTRY_SIZE_V3 = 16;
constexpr size_t BUNDLE_ENTRY_SIZE_V4 = 20;
constexpr size_t BUNDLE_INSN_SIZE_V4 = 16;
constexpr size_t MAX_FUNCTION_ENTRIES = 100000;
constexpr size_t MAX_INSTRUCTION_ENTRIES = 500000;
constexpr size_t MAX_VM_PROGRAMS = 16;
constexpr size_t MAX_MUTATED_FUNCTIONS = 50000;
constexpr size_t MAX_LOCKED_FUNCTIONS = 50000;
constexpr size_t MAX_MUTATED_CODE_BYTES = 16U * 1024U * 1024U;

std::vector<BundleEntry> read_bundle_entries(std::span<const uint8_t> blob,
                                             size_t& cursor, uint32_t count,
                                             bool with_size,
                                             const std::string& context) {
    const size_t entry_size =
        with_size ? BUNDLE_ENTRY_SIZE_V3 : BUNDLE_ENTRY_SIZE_V2;
    require_range(blob, cursor, static_cast<size_t>(count) * entry_size,
                  context);
    std::vector<BundleEntry> entries;
    entries.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        BundleEntry entry;
        entry.image_offset = read_u64(blob, cursor, "bundle entry image offset");
        entry.vm_entry = read_u32(blob, cursor + 8, "bundle entry VM index");
        if (with_size) {
            entry.byte_size = read_u32(blob, cursor + 12, "bundle entry byte size");
        }
        cursor += entry_size;
        entries.push_back(entry);
    }
    return entries;
}

bool is_macho_init_section(const binary::Section& section) {
    uint32_t type = section.flags & 0xFFU;
    return section.name == "__init_offsets" || type == 0x16U ||
           section.name == "__mod_init_func" || type == 0x09U;
}

bool is_fat_macho(std::span<const uint8_t> payload) {
    return payload.size() >= 4 && payload[0] == 0xCA && payload[1] == 0xFE &&
           payload[2] == 0xBA && payload[3] == 0xBE;
}

bool is_pe_init_section(const std::string& name) {
    return name.rfind(".CRT$XC", 0) == 0 || name.rfind(".CRT$XI", 0) == 0 ||
           name == ".ctors" || name == ".init_array";
}

void append_pointer_table_offsets(std::span<const uint8_t> payload,
                                  const binary::Section& section, bool is_64,
                                  uint64_t image_base, bool subtract_base,
                                  const char* label,
                                  std::vector<uint64_t>& out) {
    uint64_t stride = is_64 ? 8U : 4U;
    if (section.file_size < stride || section.file_offset > payload.size() ||
        section.file_size > payload.size() - section.file_offset) {
        return;
    }
    for (uint64_t pos = 0; pos + stride <= section.file_size; pos += stride) {
        size_t at = static_cast<size_t>(section.file_offset + pos);
        uint64_t value = is_64 ? read_u64(payload, at, label)
                               : static_cast<uint64_t>(read_u32(payload, at, label));
        if (value == 0) {
            continue;
        }
        if (subtract_base && value >= image_base) {
            value -= image_base;
        }
        out.push_back(value);
    }
}

ParsedBundle parse_bundle_v4(std::span<const uint8_t> blob) {
    require_range(blob, 0, BUNDLE_HEADER_SIZE_V4, "target VM bundle v4 header");
    const uint16_t flags = read_u16(blob, 6, "bundle v4 flags");
    const uint32_t vm_prog_count = read_u32(blob, 8, "bundle v4 VM program count");
    const uint32_t entry_count = read_u32(blob, 12, "bundle v4 entry count");
    const uint32_t insn_count = read_u32(blob, 16, "bundle v4 instruction count");
    const uint32_t mutated_count = read_u32(blob, 20, "bundle v4 mutated count");
    const uint32_t locked_count = read_u32(blob, 24, "bundle v4 locked count");

    if (vm_prog_count > MAX_VM_PROGRAMS ||
        entry_count > MAX_FUNCTION_ENTRIES ||
        insn_count > MAX_INSTRUCTION_ENTRIES ||
        mutated_count > MAX_MUTATED_FUNCTIONS ||
        locked_count > MAX_LOCKED_FUNCTIONS) {
        throw Error("target VM bundle v4 count exceeds limit");
    }

    size_t cursor = BUNDLE_HEADER_SIZE_V4;
    ParsedBundle result;
    result.selective = (flags & BUNDLE_FLAG_SELECTIVE) != 0;

    // 1. Entries (20 bytes each)
    require_range(blob, cursor, static_cast<size_t>(entry_count) * BUNDLE_ENTRY_SIZE_V4,
                  "bundle v4 entries");
    result.entries.reserve(entry_count);
    for (uint32_t i = 0; i < entry_count; ++i) {
        BundleEntry e;
        e.image_offset = read_u64(blob, cursor, "v4 entry offset");
        e.vm_entry = read_u32(blob, cursor + 8, "v4 entry pc");
        e.byte_size = read_u32(blob, cursor + 12, "v4 entry size");
        e.vm_index = read_u16(blob, cursor + 16, "v4 entry vm_index");
        e.flags = read_u16(blob, cursor + 18, "v4 entry flags");
        cursor += BUNDLE_ENTRY_SIZE_V4;
        result.entries.push_back(e);
    }

    // 2. Instruction map (16 bytes each)
    require_range(blob, cursor, static_cast<size_t>(insn_count) * BUNDLE_INSN_SIZE_V4,
                  "bundle v4 instruction map");
    result.instruction_map.reserve(insn_count);
    for (uint32_t i = 0; i < insn_count; ++i) {
        BundleEntry e;
        e.image_offset = read_u64(blob, cursor, "v4 insn offset");
        e.vm_entry = read_u32(blob, cursor + 8, "v4 insn pc");
        e.vm_index = read_u16(blob, cursor + 12, "v4 insn vm_index");
        e.flags = read_u16(blob, cursor + 14, "v4 insn flags");
        cursor += BUNDLE_INSN_SIZE_V4;
        result.instruction_map.push_back(e);
    }

    // 3. Mutated native functions
    result.mutated_functions.reserve(mutated_count);
    for (uint32_t i = 0; i < mutated_count; ++i) {
        require_range(blob, cursor, 20, "bundle v4 mutated header");
        mutator::MutatedFunction mf;
        mf.image_offset = read_u64(blob, cursor, "mutated offset");
        mf.original_size = read_u32(blob, cursor + 8, "mutated orig size");
        const uint32_t code_sz = read_u32(blob, cursor + 12, "mutated code size");
        const uint32_t reloc_cnt = read_u32(blob, cursor + 16, "mutated reloc count");
        cursor += 20;
        if (code_sz == 0 || code_sz > MAX_MUTATED_CODE_BYTES || reloc_cnt > 100000) {
            throw Error("mutated function bounds invalid");
        }
        require_range(blob, cursor, code_sz, "mutated code bytes");
        mf.code.assign(blob.data() + cursor, blob.data() + cursor + code_sz);
        cursor += code_sz;

        require_range(blob, cursor, static_cast<size_t>(reloc_cnt) * 16, "mutated relocs");
        mf.relocs.reserve(reloc_cnt);
        for (uint32_t r = 0; r < reloc_cnt; ++r) {
            mutator::MutatedReloc rel;
            rel.code_offset = read_u32(blob, cursor, "reloc code offset");
            rel.kind = static_cast<mutator::RelocKind>(read_u8(blob, cursor + 4, "reloc kind"));
            rel.target_image_offset = read_u64(blob, cursor + 8, "reloc target offset");
            cursor += 16;
            mf.relocs.push_back(rel);
        }
        result.mutated_functions.push_back(std::move(mf));
    }

    // 4. Lock-to-Key encrypted sub-bundles
    result.locked_functions.reserve(locked_count);
    for (uint32_t i = 0; i < locked_count; ++i) {
        require_range(blob, cursor, 28, "bundle v4 locked header");
        LockedFunction lf;
        lf.image_offset = read_u64(blob, cursor, "locked offset");
        lf.original_size = read_u32(blob, cursor + 8, "locked orig size");
        std::memcpy(lf.nonce.data(), blob.data() + cursor + 12, 12);
        const uint32_t enc_sz = read_u32(blob, cursor + 24, "locked payload size");
        cursor += 28;
        if (enc_sz == 0 || enc_sz > MAX_MUTATED_CODE_BYTES) {
            throw Error("locked function payload invalid");
        }
        require_range(blob, cursor, enc_sz, "locked payload");
        lf.encrypted_bundle.assign(blob.data() + cursor, blob.data() + cursor + enc_sz);
        cursor += enc_sz;
        result.locked_functions.push_back(std::move(lf));
    }

    // 5. VM programs (0..MAX_VM_PROGRAMS)
    for (uint32_t v = 0; v < vm_prog_count; ++v) {
        const uint32_t prog_sz = read_u32(blob, cursor, "v4 vm program size");
        cursor += 4;
        require_range(blob, cursor, prog_sz, "v4 vm program");
        vm::Program prog = vm::parse_blob(blob.subspan(cursor, prog_sz));
        cursor += prog_sz;
        if (v == 0) {
            result.program = std::move(prog);
        } else {
            result.extra_programs.push_back(std::move(prog));
        }
    }

    if (cursor != blob.size()) {
        throw Error("target VM bundle v4 has trailing bytes");
    }

    // Validate entry & instruction indices against their target VM program.
    for (const BundleEntry& e : result.entries) {
        if (e.vm_index >= vm_prog_count ||
            e.vm_entry >= result.vm_for(e.vm_index).instructions.size()) {
            throw Error("bundle v4 function entry out of range");
        }
    }
    for (const BundleEntry& e : result.instruction_map) {
        if (e.vm_index >= vm_prog_count ||
            e.vm_entry >= result.vm_for(e.vm_index).instructions.size()) {
            throw Error("bundle v4 instruction entry out of range");
        }
    }

    return result;
}

}  // namespace

std::array<uint8_t, 32> derive_locked_function_key(
    const std::array<uint8_t, 32>& code_key, uint64_t image_offset) {
    const std::string label = TAJIMARI_OBFSTR("TJ-lock-fn-v1:");
    std::vector<uint8_t> input;
    input.reserve(label.size() + 32 + 8);
    append_bytes(input, std::span<const uint8_t>(
                            reinterpret_cast<const uint8_t*>(label.data()),
                            label.size()));
    append_bytes(input, code_key);
    append_u64(input, image_offset);
    return crypto::sha256(input);
}

ParsedBundle parse_bundle(std::span<const uint8_t> blob) {
    require_range(blob, 0, BUNDLE_HEADER_SIZE_V2, "target VM bundle header");
    volatile uint32_t magic_mask = 0x73B591E3U;
    const uint32_t expected_magic = (BUNDLE_MAGIC ^ 0x73B591E3U) ^ magic_mask;
    if (read_u32(blob, 0, "bundle magic") != expected_magic) {
        throw Error("invalid target VM bundle magic");
    }
    const uint16_t version = read_u16(blob, 4, "bundle version");
    if (version == BUNDLE_VERSION_V4) {
        return parse_bundle_v4(blob);
    }
    if (version != BUNDLE_VERSION_V2 && version != BUNDLE_VERSION_V3) {
        throw Error("unsupported target VM bundle version");
    }
    const bool is_v3 = version == BUNDLE_VERSION_V3;
    uint16_t flags = 0;
    size_t cursor = 6;
    if (is_v3) {
        require_range(blob, 0, BUNDLE_HEADER_SIZE_V3, "target VM bundle v3 header");
        flags = read_u16(blob, 6, "bundle flags");
        cursor = 8;
    }
    uint32_t program_size = read_u32(blob, cursor, "bundle program size");
    uint32_t entry_count = read_u32(blob, cursor + 4, "bundle function entry count");
    uint32_t instruction_count =
        read_u32(blob, cursor + 8, "bundle instruction entry count");
    cursor += 12;

    if (entry_count > MAX_FUNCTION_ENTRIES) {
        throw Error("target VM bundle has too many function entries");
    }
    if (instruction_count > MAX_INSTRUCTION_ENTRIES) {
        throw Error("target VM bundle has too many instruction entries");
    }

    std::vector<BundleEntry> entries =
        read_bundle_entries(blob, cursor, entry_count, is_v3,
                            "target VM bundle entries");
    std::vector<BundleEntry> instruction_map = read_bundle_entries(
        blob, cursor, instruction_count, false,
        "target VM bundle instruction map");

    require_range(blob, cursor, program_size, "bundle VM program");
    ParsedBundle result;
    result.selective = is_v3 && ((flags & BUNDLE_FLAG_SELECTIVE) != 0);
    result.program = vm::parse_blob(blob.subspan(cursor, program_size));
    cursor += program_size;
    if (cursor != blob.size()) {
        throw Error("target VM bundle has trailing bytes");
    }

    const size_t instruction_total = result.program.instructions.size();
    for (const BundleEntry& entry : entries) {
        if (entry.vm_entry >= instruction_total) {
            throw Error("bundle function VM entry index is out of range");
        }
    }
    for (const BundleEntry& entry : instruction_map) {
        if (entry.vm_entry >= instruction_total) {
            throw Error("bundle instruction VM entry index is out of range");
        }
    }
    result.entries = std::move(entries);
    result.instruction_map = std::move(instruction_map);
    return result;
}

std::vector<uint64_t> init_function_offsets(std::span<const uint8_t> payload,
                                            const binary::BinaryInfo& info) {
    std::vector<uint64_t> offsets;
    if (info.format == binary::Format::ELF) {
        bool executable_type =
            payload.size() >= 18 && payload[0] == 0x7F && payload[1] == 'E' &&
            payload[2] == 'L' && payload[3] == 'F' &&
            read_u16(payload, 16, "ELF type") == 2;  // ET_EXEC
        bool subtract_base = executable_type || info.image_base != 0;
        for (const binary::Section& section : info.sections) {
            if (section.name == ".init_array") {
                append_pointer_table_offsets(payload, section, info.is_64,
                                             info.image_base, subtract_base,
                                             "ELF init pointer", offsets);
            }
        }
        return offsets;
    }
    if (info.format == binary::Format::PE) {
        for (const binary::Section& section : info.sections) {
            if (is_pe_init_section(section.name)) {
                append_pointer_table_offsets(payload, section, info.is_64,
                                             info.image_base, true,
                                             "PE init pointer", offsets);
            }
        }
        return offsets;
    }
    if (info.format != binary::Format::MachO || is_fat_macho(payload)) {
        return offsets;
    }
    for (const binary::Section& section : info.sections) {
        if (!is_macho_init_section(section) || section.file_size == 0 ||
            section.file_offset > payload.size() ||
            section.file_size > payload.size() - section.file_offset) {
            continue;
        }
        uint32_t type = section.flags & 0xFFU;
        if (section.name == "__init_offsets" || type == 0x16U) {
            for (uint64_t pos = 0; pos + 4 <= section.file_size; pos += 4) {
                uint32_t value = read_u32(
                    payload, static_cast<size_t>(section.file_offset + pos),
                    "Mach-O init offset");
                if (value != 0) {
                    offsets.push_back(static_cast<uint64_t>(value));
                }
            }
        } else {
            append_pointer_table_offsets(payload, section, info.is_64,
                                         info.image_base, true,
                                         "Mach-O init pointer", offsets);
        }
    }
    return offsets;
}

void fixup_loaded_elf_copy_relocations(std::span<const uint8_t> payload,
                                       const binary::BinaryInfo& info,
                                       uint64_t host_base) {
#if !defined(_WIN32)
    if (info.format != binary::Format::ELF || !info.is_64) {
        return;
    }
    if (payload.size() < 64 || payload[0] != 0x7F || payload[1] != 'E' ||
        payload[2] != 'L' || payload[3] != 'F' || payload[4] != 2 ||
        payload[5] != 1) {
        return;
    }
    uint64_t shoff = read_u64(payload, 40, "ELF section header offset");
    uint16_t shentsize = read_u16(payload, 58, "ELF section header size");
    uint16_t shnum = read_u16(payload, 60, "ELF section count");
    uint16_t shstrndx = read_u16(payload, 62, "ELF section string index");
    if (shentsize < 64 || shoff > payload.size() ||
        static_cast<uint64_t>(shentsize) * shnum > payload.size() - shoff ||
        shstrndx >= shnum) {
        return;
    }
    auto section_at = [&](uint16_t index) -> uint64_t {
        return shoff + static_cast<uint64_t>(index) * shentsize;
    };
    uint64_t shstr_hdr = section_at(shstrndx);
    if (shstr_hdr + 64 > payload.size()) {
        return;
    }
    uint64_t shstr_off = read_u64(payload, static_cast<size_t>(shstr_hdr + 24),
                                  "ELF section string offset");
    uint64_t shstr_size = read_u64(payload, static_cast<size_t>(shstr_hdr + 32),
                                   "ELF section string size");
    if (shstr_off > payload.size() || shstr_size > payload.size() - shstr_off) {
        return;
    }
    auto read_cstr = [&](uint64_t table_off, uint64_t table_size,
                         uint32_t name_off) -> std::string {
        if (name_off >= table_size) {
            return {};
        }
        const char* text = reinterpret_cast<const char*>(
            payload.data() + table_off + name_off);
        size_t limit = static_cast<size_t>(table_size - name_off);
        size_t len = 0;
        while (len < limit && text[len] != '\0') {
            ++len;
        }
        return std::string(text, len);
    };

    uint64_t dynsym_off = 0, dynsym_size = 0, dynsym_entsize = 24;
    uint64_t dynstr_off = 0, dynstr_size = 0;
    bool have_dynsym = false;
    for (uint16_t i = 0; i < shnum; ++i) {
        uint64_t hdr = section_at(i);
        if (hdr + 64 > payload.size() ||
            read_u32(payload, static_cast<size_t>(hdr + 4), "ELF section type") != 11U) {
            continue;  // SHT_DYNSYM
        }
        uint64_t offset = read_u64(payload, static_cast<size_t>(hdr + 24), "ELF dynsym offset");
        uint64_t size = read_u64(payload, static_cast<size_t>(hdr + 32), "ELF dynsym size");
        uint64_t entsize = read_u64(payload, static_cast<size_t>(hdr + 56), "ELF dynsym entry size");
        uint32_t link = read_u32(payload, static_cast<size_t>(hdr + 40), "ELF dynsym string link");
        if (link >= shnum || offset > payload.size() ||
            size > payload.size() - offset || entsize < 24) {
            continue;
        }
        uint64_t linked = section_at(static_cast<uint16_t>(link));
        if (linked + 64 > payload.size()) {
            continue;
        }
        uint64_t str_off = read_u64(payload, static_cast<size_t>(linked + 24), "ELF dynstr offset");
        uint64_t str_size = read_u64(payload, static_cast<size_t>(linked + 32), "ELF dynstr size");
        if (str_off > payload.size() || str_size > payload.size() - str_off) {
            continue;
        }
        dynsym_off = offset;
        dynsym_size = size;
        dynsym_entsize = entsize;
        dynstr_off = str_off;
        dynstr_size = str_size;
        have_dynsym = true;
        break;
    }
    if (!have_dynsym) {
        return;
    }

    for (uint16_t i = 0; i < shnum; ++i) {
        uint64_t hdr = section_at(i);
        if (hdr + 64 > payload.size()) {
            continue;
        }
        uint32_t type = read_u32(payload, static_cast<size_t>(hdr + 4),
                                 "ELF relocation section type");
        if (type != 4U && type != 9U) {  // SHT_RELA / SHT_REL
            continue;
        }
        std::string sec_name = read_cstr(
            shstr_off, shstr_size,
            read_u32(payload, static_cast<size_t>(hdr), "ELF section name offset"));
        if (sec_name != ".rela.dyn" && sec_name != ".rel.dyn") {
            continue;
        }
        uint64_t offset = read_u64(payload, static_cast<size_t>(hdr + 24), "ELF relocation offset");
        uint64_t size = read_u64(payload, static_cast<size_t>(hdr + 32), "ELF relocation size");
        uint64_t entsize = read_u64(payload, static_cast<size_t>(hdr + 56), "ELF relocation entry size");
        uint64_t min_entry = type == 4U ? 24U : 16U;
        if (entsize < min_entry || offset > payload.size() ||
            size > payload.size() - offset) {
            continue;
        }
        for (uint64_t pos = 0; pos + min_entry <= size; pos += entsize) {
            size_t at = static_cast<size_t>(offset + pos);
            uint64_t rel_off = read_u64(payload, at, "ELF relocation offset");
            uint64_t rel_info = read_u64(payload, at + 8, "ELF relocation info");
            uint32_t rel_type = static_cast<uint32_t>(rel_info & 0xFFFFFFFFULL);
            uint32_t sym_idx = static_cast<uint32_t>(rel_info >> 32);
            // R_X86_64_COPY == 5 and R_AARCH64_COPY == 1024.
            if (rel_type != 5U && rel_type != 1024U) {
                continue;
            }
            uint64_t sym_at = static_cast<uint64_t>(sym_idx) * dynsym_entsize;
            if (sym_at + 24 > dynsym_size) {
                continue;
            }
            size_t sym_entry = static_cast<size_t>(dynsym_off + sym_at);
            uint32_t name_off = read_u32(payload, sym_entry, "ELF symbol name offset");
            uint64_t sym_size = read_u64(payload, sym_entry + 16, "ELF symbol size");
            if (sym_size == 0 || sym_size > (1U << 20)) {
                continue;
            }
            std::string name_copy = read_cstr(dynstr_off, dynstr_size, name_off);
            if (name_copy.empty()) {
                continue;
            }
            void* source = ::dlsym(RTLD_DEFAULT, name_copy.c_str());
            if (source == nullptr || rel_off < info.image_base) {
                continue;
            }
            uint64_t dst_off = rel_off - info.image_base;
            if (dst_off > UINT64_MAX - host_base) {
                continue;
            }
            void* destination = reinterpret_cast<void*>(
                static_cast<uintptr_t>(host_base + dst_off));
            platform::MemoryWriteScope scope;
            if (!platform::begin_memory_write(
                    destination, static_cast<size_t>(sym_size), &scope)) {
                continue;
            }
            std::memcpy(destination, source, static_cast<size_t>(sym_size));
            platform::end_memory_write(scope);
        }
    }
#else
    (void)payload;
    (void)info;
    (void)host_base;
#endif
}

size_t apply_pe_base_relocations(std::span<uint8_t> mapped_image,
                                 uint64_t original_image_base,
                                 uint64_t host_base) {
    if (mapped_image.size() < 0x40 || mapped_image[0] != 'M' ||
        mapped_image[1] != 'Z') {
        return 0;
    }
    const uint32_t nt_off = read_u32(mapped_image, 0x3C, "PE e_lfanew");
    if (nt_off > mapped_image.size() || mapped_image.size() - nt_off < 0x108 ||
        read_u32(mapped_image, nt_off, "PE sig") != 0x00004550U) {
        return 0;
    }
    const uint16_t opt_magic =
        read_u16(mapped_image, nt_off + 24, "PE optional magic");
    if (opt_magic != 0x20BU) {  // PE32+ (64-bit)
        return 0;
    }
    // DataDirectory[5] (BASERELOC) sits at OptionalHeader + 112 + 5*8 = nt_off + 24 + 152.
    const uint32_t num_rva_sizes =
        read_u32(mapped_image, nt_off + 24 + 108, "PE num_rva_sizes");
    if (num_rva_sizes <= 5) {
        return 0;
    }
    const uint32_t reloc_rva =
        read_u32(mapped_image, nt_off + 24 + 152, "PE reloc RVA");
    const uint32_t reloc_size =
        read_u32(mapped_image, nt_off + 24 + 156, "PE reloc size");
    if (reloc_rva == 0 || reloc_size == 0 ||
        reloc_rva > mapped_image.size() ||
        reloc_size > mapped_image.size() - reloc_rva) {
        return 0;
    }
    const int64_t delta =
        static_cast<int64_t>(host_base) - static_cast<int64_t>(original_image_base);
    if (delta == 0) {
        return 0;
    }

    size_t applied = 0;
    size_t cursor = reloc_rva;
    const size_t end = reloc_rva + reloc_size;
    while (cursor + 8 <= end) {
        const uint32_t page_rva = read_u32(mapped_image, cursor, "reloc page");
        const uint32_t block_size = read_u32(mapped_image, cursor + 4, "reloc block");
        if (block_size < 8 || cursor + block_size > end) {
            break;
        }
        const size_t count = (block_size - 8) / 2;
        for (size_t i = 0; i < count; ++i) {
            const uint16_t entry =
                read_u16(mapped_image, cursor + 8 + i * 2, "reloc entry");
            const uint16_t type = entry >> 12;
            const uint32_t offset = page_rva + (entry & 0x0FFFU);
            if (type == 10U) {  // IMAGE_REL_BASED_DIR64
                if (offset + 8 <= mapped_image.size()) {
                    uint64_t val = 0;
                    std::memcpy(&val, mapped_image.data() + offset, 8);
                    val = static_cast<uint64_t>(static_cast<int64_t>(val) + delta);
                    std::memcpy(mapped_image.data() + offset, &val, 8);
                    ++applied;
                }
            } else if (type == 3U) {  // IMAGE_REL_BASED_HIGHLOW
                if (offset + 4 <= mapped_image.size()) {
                    uint32_t val = 0;
                    std::memcpy(&val, mapped_image.data() + offset, 4);
                    val = static_cast<uint32_t>(
                        static_cast<int64_t>(val) + delta);
                    std::memcpy(mapped_image.data() + offset, &val, 4);
                    ++applied;
                }
            }
        }
        cursor += block_size;
    }
    return applied;
}

void wipe_import_names(const binary::BinaryInfo& info, uint64_t host_base) {
    for (const binary::AddressRange& range : info.import_name_ranges) {
        if (range.size == 0 || range.size > (1U << 20) ||
            range.offset > UINT64_MAX - host_base) {
            continue;
        }
        void* address = reinterpret_cast<void*>(
            static_cast<uintptr_t>(host_base + range.offset));
        platform::MemoryWriteScope scope;
        if (!platform::begin_memory_write(
                address, static_cast<size_t>(range.size), &scope)) {
            continue;
        }
        std::memset(address, 0, static_cast<size_t>(range.size));
        platform::end_memory_write(scope);
    }
}

}  // namespace tajimari::targetvm
