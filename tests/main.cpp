#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <iostream>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>
#if !defined(_WIN32)
#include <sys/mman.h>
#include <unistd.h>
#endif

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/compress.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/ed25519.hpp"
#include "tajimari/injector.hpp"
#include "tajimari/license.hpp"
#include "tajimari/mutator.hpp"
#include "tajimari/packager.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/project.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/symbols.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace {

using tajimari::Error;
using Arch = tajimari::binary::Architecture;

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw Error("test assertion failed: " + message);
    }
}

template <typename Fn>
void expect_throws(Fn&& fn, const std::string& message) {
    bool threw = false;
    try {
        fn();
    } catch (const Error&) {
        threw = true;
    }
    check(threw, message);
}

template <typename T>
void set_le(std::vector<uint8_t>& data, size_t offset, T value) {
    for (size_t i = 0; i < sizeof(T); ++i) {
        data[offset + i] = static_cast<uint8_t>(value >> (i * 8));
    }
}

void set_u16(std::vector<uint8_t>& data, size_t offset, uint16_t value) {
    set_le(data, offset, value);
}

void set_u32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
    set_le(data, offset, value);
}

void set_u64(std::vector<uint8_t>& data, size_t offset, uint64_t value) {
    set_le(data, offset, value);
}

void set_be32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        data[offset + i] = static_cast<uint8_t>(value >> (24 - i * 8));
    }
}

template <typename T>
void append_le(std::vector<uint8_t>& out, T value) {
    for (size_t i = 0; i < sizeof(T); ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFFU));
    }
}

void write_bytes(std::vector<uint8_t>& data, size_t offset, const std::string& text) {
    std::memcpy(data.data() + offset, text.data(), text.size());
}

bool range_is_byte(const std::vector<uint8_t>& buf, size_t offset, size_t len, uint8_t val) {
    return std::all_of(buf.begin() + static_cast<std::ptrdiff_t>(offset),
                       buf.begin() + static_cast<std::ptrdiff_t>(offset + len),
                       [val](uint8_t b) { return b == val; });
}

template <typename Container>
std::string to_hex(const Container& bytes) {
    return tajimari::license::hex_encode(
        std::span<const uint8_t>(bytes.data(), bytes.size()));
}

std::vector<uint8_t> arm64_words(std::initializer_list<uint32_t> words) {
    std::vector<uint8_t> code;
    code.reserve(words.size() * 4);
    for (uint32_t word : words) {
        append_le(code, word);
    }
    return code;
}

std::vector<uint64_t> regs_with(std::initializer_list<std::pair<size_t, uint64_t>> entries) {
    size_t max_index = 0;
    for (const auto& [idx, _] : entries) {
        max_index = std::max(max_index, idx);
    }
    std::vector<uint64_t> regs(entries.size() == 0 ? 0 : max_index + 1, 0);
    for (const auto& [idx, val] : entries) {
        regs[idx] = val;
    }
    return regs;
}

tajimari::binary::BinaryInfo make_synthetic_info(Arch architecture,
                                                 std::span<const uint8_t> code,
                                                 uint64_t entry) {
    tajimari::binary::BinaryInfo info;
    info.format = tajimari::binary::Format::MachO;
    info.architecture = architecture;
    info.is_64 = true;
    info.is_executable = true;
    info.entry_point = entry;
    info.image_base = entry;
    info.file_size = code.size();
    tajimari::binary::Section section;
    section.name = ".text";
    section.address = entry;
    section.size = code.size();
    section.file_offset = 0;
    section.file_size = code.size();
    section.executable = true;
    section.readable = true;
    info.sections.push_back(section);
    return info;
}

uint64_t run_translated_code(Arch architecture,
                             const std::vector<uint8_t>& code,
                             std::vector<uint64_t> registers = {}) {
    auto info = make_synthetic_info(architecture, code, 0x1000);
    auto translation = tajimari::targetvm::translate_entry(code, info, 61);
    if (registers.size() < translation.program.register_count) {
        registers.resize(translation.program.register_count, 0);
    }
    return tajimari::vm::execute(translation.program, registers, nullptr, 500000);
}

uint64_t run_arm64(std::initializer_list<uint32_t> words,
                   std::vector<uint64_t> registers = {}) {
    return run_translated_code(Arch::ARM_64, arm64_words(words), std::move(registers));
}

uint64_t run_x86(const std::vector<uint8_t>& code,
                 std::vector<uint64_t> registers = {}) {
    return run_translated_code(Arch::X86_64, code, std::move(registers));
}

tajimari::vm::Program assemble_and_parse(const char* script, uint64_t seed) {
    return tajimari::vm::parse_blob(tajimari::vm::assemble_script(script, seed));
}

uint64_t run_vm_script(const char* script, uint64_t seed = 71,
                       std::span<const uint64_t> regs = {},
                       tajimari::vm::MemoryWindow* window = nullptr,
                       size_t limit = 100000) {
    return tajimari::vm::execute(assemble_and_parse(script, seed), regs, window, limit);
}

// --- Synthetic binary fixture builders ---

std::vector<uint8_t> make_pe64_base(uint64_t image_base) {
    std::vector<uint8_t> data(0x800, 0);
    data[0] = 'M';
    data[1] = 'Z';
    set_u32(data, 0x3C, 0x80);
    set_u32(data, 0x80, 0x00004550U);

    const size_t nt = 0x80;
    set_u16(data, nt + 4, 0x8664);     // AMD64
    set_u16(data, nt + 6, 1);          // one section
    set_u16(data, nt + 20, 240);       // PE32+ optional header size
    set_u32(data, nt + 22, 0);         // not a DLL

    const size_t opt = nt + 24;
    set_u16(data, opt, 0x20B);
    set_u32(data, opt + 16, 0x1000);       // entry RVA
    set_u64(data, opt + 24, image_base);   // image base
    set_u32(data, opt + 108, 16);          // number of data directories
    set_u32(data, opt + 112 + 8, 0x1200);  // import directory RVA
    set_u32(data, opt + 112 + 12, 40);     // import directory size

    const size_t sec = opt + 240;
    write_bytes(data, sec, ".text");
    set_u32(data, sec + 8, 0x400);         // virtual size
    set_u32(data, sec + 12, 0x1000);       // virtual address
    set_u32(data, sec + 16, 0x400);        // raw size
    set_u32(data, sec + 20, 0x400);        // raw offset
    set_u32(data, sec + 36, 0x60000020U);  // code | exec | read
    return data;
}

std::vector<uint8_t> make_pe_fixture() {
    auto data = make_pe64_base(0x400000);
    // Import descriptor at RVA 0x1200 -> raw offset 0x600.
    set_u32(data, 0x600, 0x1220);  // OriginalFirstThunk
    set_u32(data, 0x60C, 0x1240);  // library name RVA
    set_u32(data, 0x610, 0x1260);  // FirstThunk
    write_bytes(data, 0x640, "KERNEL32.dll\0");
    set_u32(data, 0x620, 0x1280);
    set_u16(data, 0x680, 0);
    write_bytes(data, 0x682, "ExitProcess\0");
    return data;
}

std::vector<uint8_t> make_pe64_import_fixture() {
    auto data = make_pe64_base(0x140000000ULL);
    set_u32(data, 0x600, 0x1220);  // OriginalFirstThunk
    set_u32(data, 0x60C, 0x1240);  // library name RVA
    set_u32(data, 0x610, 0x1220);  // FirstThunk
    // 64-bit thunk table at raw 0x620: two names then an ordinal.
    set_u64(data, 0x620, 0x1280);
    set_u64(data, 0x628, 0x1290);
    set_u64(data, 0x630, 0x8000000000000005ULL);
    write_bytes(data, 0x640, "KERNEL32.dll\0");
    write_bytes(data, 0x682, "ExitProcess\0");
    write_bytes(data, 0x692, "Sleep\0");
    return data;
}

void write_elf64_header(std::vector<uint8_t>& data, uint16_t e_type,
                        uint16_t e_machine, uint64_t entry, uint64_t phoff,
                        uint16_t phnum, uint64_t shoff, uint16_t shnum,
                        uint16_t shstrndx) {
    data[0] = 0x7F;
    data[1] = 'E';
    data[2] = 'L';
    data[3] = 'F';
    data[4] = 2;  // ELF64
    data[5] = 1;  // little-endian
    set_u16(data, 16, e_type);
    set_u16(data, 18, e_machine);
    set_u64(data, 24, entry);
    set_u64(data, 32, phoff);
    set_u64(data, 40, shoff);
    set_u16(data, 54, 56);
    set_u16(data, 56, phnum);
    set_u16(data, 58, 64);
    set_u16(data, 60, shnum);
    set_u16(data, 62, shstrndx);
}

void write_elf64_phdr(std::vector<uint8_t>& data, size_t at, uint32_t type,
                      uint32_t flags, uint64_t offset, uint64_t vaddr,
                      uint64_t filesz, uint64_t memsz, uint64_t align) {
    set_u32(data, at, type);
    set_u32(data, at + 4, flags);
    set_u64(data, at + 8, offset);
    set_u64(data, at + 16, vaddr);
    set_u64(data, at + 32, filesz);
    set_u64(data, at + 40, memsz);
    set_u64(data, at + 48, align);
}

void write_elf64_shdr(std::vector<uint8_t>& data, size_t at, uint32_t name,
                      uint32_t type, uint64_t flags, uint64_t addr,
                      uint64_t offset, uint64_t size, uint32_t link = 0,
                      uint64_t entsize = 0) {
    set_u32(data, at, name);
    set_u32(data, at + 4, type);
    set_u64(data, at + 8, flags);
    set_u64(data, at + 16, addr);
    set_u64(data, at + 24, offset);
    set_u64(data, at + 32, size);
    set_u32(data, at + 40, link);
    set_u64(data, at + 56, entsize);
}

std::vector<uint8_t> make_elf_fixture() {
    const std::string shstr("\0.text\0.shstrtab\0", 17);
    const size_t shstr_offset = 248;
    const size_t text_offset = 265;
    std::vector<uint8_t> data(text_offset + 32, 0);

    write_elf64_header(data, 2 /* ET_EXEC */, 62 /* EM_X86_64 */, 0x401000,
                       64, 1, 120, 2, 1);
    write_elf64_phdr(data, 64, 1 /* PT_LOAD */, 5 /* R|X */, 0, 0x400000,
                     data.size(), data.size(), 0x1000);
    write_elf64_shdr(data, 120, 1, 1, 6, 0x401000, text_offset, 32, 0, 16);
    write_elf64_shdr(data, 184, 7, 3, 0, 0, shstr_offset, shstr.size());
    write_bytes(data, shstr_offset, shstr);
    return data;
}

std::vector<uint8_t> make_elf_import_fixture() {
    const std::string shstr("\0.text\0.dynsym\0.dynstr\0.shstrtab\0", 33);
    const size_t text_offset = 0x400;
    const size_t dynsym_offset = 0x420;
    const size_t dynstr_offset = 0x460;
    const size_t shstr_offset = 0x480;
    std::vector<uint8_t> data(0x4C0, 0);

    write_elf64_header(data, 3 /* ET_DYN */, 62 /* EM_X86_64 */, 0x1000,
                       0, 0, 64, 5, 4);
    write_elf64_shdr(data, 64 + 64 * 1, 1, 1, 6, 0x1000, text_offset, 16);
    write_elf64_shdr(data, 64 + 64 * 2, 7, 11, 2, 0x1100, dynsym_offset, 48, 3, 24);
    write_elf64_shdr(data, 64 + 64 * 3, 15, 3, 2, 0x1200, dynstr_offset, 16);
    write_elf64_shdr(data, 64 + 64 * 4, 23, 3, 0, 0, shstr_offset, shstr.size());

    // dynsym[1]: undefined global function "printf".
    set_u32(data, dynsym_offset + 24, 1);
    data[dynsym_offset + 24 + 4] = 0x12;  // STB_GLOBAL | STT_FUNC
    write_bytes(data, dynstr_offset, std::string("\0printf\0puts\0", 13));
    write_bytes(data, shstr_offset, shstr);
    return data;
}

void write_macho_header(std::vector<uint8_t>& data, uint32_t ncmds, uint32_t sizeofcmds) {
    set_u32(data, 0, 0xFEEDFACF);   // MH_MAGIC_64
    set_u32(data, 4, 0x0100000C);   // CPU_TYPE_ARM64
    set_u32(data, 12, 2);           // MH_EXECUTE
    set_u32(data, 16, ncmds);
    set_u32(data, 20, sizeofcmds);
}

void write_macho_segment(std::vector<uint8_t>& data, size_t at, uint32_t cmdsize,
                         const char* name, uint64_t vmaddr, uint64_t vmsize,
                         uint64_t fileoff, uint64_t filesize, uint32_t initprot,
                         uint32_t nsects) {
    set_u32(data, at, 0x19);  // LC_SEGMENT_64
    set_u32(data, at + 4, cmdsize);
    write_bytes(data, at + 8, name);
    set_u64(data, at + 24, vmaddr);
    set_u64(data, at + 32, vmsize);
    set_u64(data, at + 40, fileoff);
    set_u64(data, at + 48, filesize);
    set_u32(data, at + 56, 7);
    set_u32(data, at + 60, initprot);
    set_u32(data, at + 64, nsects);
}

void write_macho_section(std::vector<uint8_t>& data, size_t at, const char* sectname,
                         const char* segname, uint64_t addr, uint64_t size,
                         uint32_t offset, uint32_t flags) {
    write_bytes(data, at, sectname);
    write_bytes(data, at + 16, segname);
    set_u64(data, at + 32, addr);
    set_u64(data, at + 40, size);
    set_u32(data, at + 48, offset);
    set_u32(data, at + 64, flags);
}

void write_macho_main(std::vector<uint8_t>& data, size_t at, uint64_t entryoff) {
    set_u32(data, at, 0x80000028U);  // LC_MAIN
    set_u32(data, at + 4, 24);
    set_u64(data, at + 8, entryoff);
}

std::vector<uint8_t> make_macho_fixture() {
    std::vector<uint8_t> data(208, 0);
    write_macho_header(data, 2, 176);
    write_macho_segment(data, 32, 152, "__TEXT", 0x100000000, 208, 0, 208, 5, 1);
    write_macho_section(data, 104, ".text", "__TEXT", 0x100000100, 64, 0, 0x80000000U);
    write_macho_main(data, 184, 0x100);
    return data;
}

std::vector<uint8_t> make_fat_macho_fixture() {
    auto thin = make_macho_fixture();
    std::vector<uint8_t> fat(28, 0);
    set_be32(fat, 0, 0xCAFEBABEU);
    set_be32(fat, 4, 1);
    set_be32(fat, 8, 0x0100000C);  // ARM64
    set_be32(fat, 16, 28);
    set_be32(fat, 20, static_cast<uint32_t>(thin.size()));
    fat.insert(fat.end(), thin.begin(), thin.end());
    return fat;
}

std::vector<uint8_t> make_macho_zerofill_fixture() {
    std::vector<uint8_t> data(288, 0);
    write_macho_header(data, 2, 256);
    write_macho_segment(data, 32, 232, "__TEXT", 0x100000000, 0x2000, 0, 288, 5, 2);
    write_macho_section(data, 104, ".text", "__TEXT", 0x100000100, 64, 0, 0x80000000U);
    write_macho_section(data, 184, "__bss", "__DATA", 0x100001000, 0x1000, 0x4000, 0x1);
    write_macho_main(data, 264, 0x100);
    return data;
}

std::vector<uint8_t> make_macho_import_fixture() {
    std::vector<uint8_t> data(0x400, 0);
    write_macho_header(data, 3, 152 + 72 + 24);
    write_macho_segment(data, 32, 152, "__TEXT", 0x100000000, 0x2000, 0, 0x400, 5, 1);
    write_macho_section(data, 104, ".text", "__TEXT", 0x100000100, 0x100, 0x100, 0x80000000U);
    write_macho_segment(data, 184, 72, "__LINKEDIT", 0x100001000, 0x1000, 0x200, 0x200, 1, 0);

    // LC_SYMTAB at 256.
    set_u32(data, 256, 0x2);
    set_u32(data, 260, 24);
    set_u32(data, 264, 0x300);  // symoff
    set_u32(data, 268, 2);      // nsyms
    set_u32(data, 272, 0x200);  // stroff
    set_u32(data, 276, 0x20);   // strsize

    write_bytes(data, 0x201, "_printf");
    write_bytes(data, 0x210, "_main");
    set_u32(data, 0x300, 1);
    data[0x304] = 0x01;  // N_EXT | N_UNDF
    set_u32(data, 0x310, 16);
    data[0x314] = 0x0F;  // N_EXT | N_SECT
    data[0x315] = 1;
    set_u64(data, 0x318, 0x100000100);
    return data;
}

std::vector<uint8_t> make_stripped_elf_fixture(
    uint16_t e_type, uint16_t e_machine, uint64_t image_base,
    uint64_t text_vaddr, uint64_t text_size, uint64_t entry,
    const std::vector<uint8_t>& start_code, bool with_sections = true,
    uint64_t rodata_vaddr = 0, uint64_t rodata_size = 0) {
    const size_t ph_offset = 64;
    const size_t sh_offset = 120;
    const size_t shstr_offset = 0x180;
    const size_t text_offset = 0x400;
    const size_t start_offset = static_cast<size_t>(entry - text_vaddr);
    const size_t total_size = std::max<size_t>(
        text_offset + static_cast<size_t>(text_size),
        text_offset + start_offset + start_code.size());
    std::vector<uint8_t> data(total_size, 0);

    write_elf64_header(data, e_type, e_machine, entry, ph_offset, 1, 0, 0, 0);
    if (with_sections) {
        write_elf64_phdr(data, ph_offset, 1, 5, text_offset, text_vaddr,
                         text_size, text_size, 0x1000);
        const std::string shstr("\0.text\0.rodata\0.shstrtab\0", 25);
        const uint16_t section_count = rodata_size > 0 ? 4 : 3;
        const uint16_t shstr_index = section_count - 1;
        set_u64(data, 40, sh_offset);
        set_u16(data, 60, section_count);
        set_u16(data, 62, shstr_index);

        write_elf64_shdr(data, sh_offset + 64, 1, 1, 6, text_vaddr, text_offset, text_size);
        if (rodata_size > 0) {
            write_elf64_shdr(data, sh_offset + 128, 7, 1, 2, rodata_vaddr, text_offset, rodata_size);
        }
        write_elf64_shdr(data, sh_offset + static_cast<size_t>(shstr_index) * 64,
                         15, 3, 0, 0, shstr_offset, shstr.size());
        write_bytes(data, shstr_offset, shstr);
        std::copy(start_code.begin(), start_code.end(),
                  data.begin() + static_cast<std::ptrdiff_t>(text_offset + start_offset));
    } else {
        size_t file_start = static_cast<size_t>(entry - image_base);
        if (file_start + start_code.size() > data.size()) {
            data.resize(file_start + start_code.size(), 0);
        }
        write_elf64_phdr(data, ph_offset, 1, 5, 0, image_base,
                         data.size(), data.size(), 0x1000);
        std::copy(start_code.begin(), start_code.end(),
                  data.begin() + static_cast<std::ptrdiff_t>(file_start));
    }
    return data;
}

// --- Code snippet builders ---

std::vector<uint8_t> make_x86_arithmetic() {
    // mov rax, 5; mov rbx, 7; add rax, rbx; sub rax, 3; ret
    std::vector<uint8_t> code = {0x48, 0xB8};
    append_le<uint64_t>(code, 5);
    code.insert(code.end(), {0x48, 0xBB});
    append_le<uint64_t>(code, 7);
    code.insert(code.end(), {0x48, 0x03, 0xC3, 0x48, 0x83, 0xE8, 0x03, 0xC3});
    return code;
}

std::vector<uint8_t> make_x86_branch() {
    // mov eax, 2; sub eax, 2; je <ret>; mov eax, 99; ret
    return {0xB8, 0x02, 0, 0, 0, 0x83, 0xE8, 0x02, 0x74, 0x05,
            0xB8, 0x63, 0, 0, 0, 0xC3};
}

std::vector<uint8_t> make_x86_signed_branch() {
    // mov eax, 0xffffffff; cmp eax, 0; jl <ret>; mov eax, 2; ret
    return {0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83, 0xF8, 0x00, 0x7C, 0x05,
            0xB8, 0x02, 0, 0, 0, 0xC3};
}

std::vector<uint8_t> make_arm64_arithmetic() {
    return arm64_words({
        0xD28000E0U,  // movz x0, #7
        0xD28000E1U,  // movz x1, #3
        0x91000400U,  // add x0, x0, #1
        0xD65F03C0U,  // ret
    });
}

std::vector<uint8_t> make_arm64_multifunction() {
    return arm64_words({
        0xD28000A0U,  // movz x0, #5 (main)
        0x94000002U,  // bl helper (+2 instructions)
        0xD65F03C0U,  // ret
        0xD28000E0U,  // movz x0, #7 (helper)
        0xD65F03C0U,  // ret
    });
}

struct TestNativeBridge : tajimari::vm::NativeBridge {
    const tajimari::vm::Program* program = nullptr;
    std::unordered_map<uint64_t, uint32_t>* entries = nullptr;

    void invoke(uint64_t host_address, std::vector<uint64_t>& registers) const override {
        uint64_t offset = host_address - image_base;
        auto it = entries->find(offset);
        if (it == entries->end()) {
            throw Error("test bridge cannot resolve native address");
        }
        registers[0] = tajimari::vm::execute_from(
            *program, it->second, registers, nullptr, 1000, this);
    }
};

// --- Test cases ---

void test_import_name_metadata_and_wiping() {
    {
        auto info = tajimari::binary::parse_binary(make_pe_fixture());
        check(info.import_name_ranges.size() == 2, "PE records import name ranges");
        check(info.import_name_ranges[0].offset == 0x1240 &&
                  info.import_name_ranges[0].size == 13,
              "PE library name range");
        check(info.import_name_ranges[1].offset == 0x1282 &&
                  info.import_name_ranges[1].size == 12,
              "PE function name range");

        std::vector<uint8_t> loaded(0x1400, 0xCC);
        write_bytes(loaded, 0x1240, "KERNEL32.dll");
        write_bytes(loaded, 0x1282, "ExitProcess");
        tajimari::targetvm::wipe_import_names(
            info, reinterpret_cast<uint64_t>(loaded.data()));
        check(range_is_byte(loaded, 0x1240, 13, 0) &&
                  range_is_byte(loaded, 0x1282, 12, 0),
              "PE import names wiped in memory");
        check(loaded[0x1240 - 1] == 0xCC && loaded[0x1282 + 12] == 0xCC,
              "PE wipe stays inside recorded ranges");
    }
    {
        auto info = tajimari::binary::parse_binary(make_pe64_import_fixture());
        check(info.import_name_ranges.size() == 3,
              "PE64 records library and named import ranges");
        check(info.import_name_ranges[0].offset == 0x1240, "PE64 library range offset");
        check(info.import_name_ranges[1].offset == 0x1282 &&
                  info.import_name_ranges[1].size == 12,
              "PE64 first function range");
        check(info.import_name_ranges[2].offset == 0x1292 &&
                  info.import_name_ranges[2].size == 6,
              "PE64 second function range");
    }
    {
        auto info = tajimari::binary::parse_binary(make_elf_import_fixture());
        check(info.imports.size() == 1 && info.imports[0].name == "printf",
              "ELF import parsed from dynsym");
        check(info.import_name_ranges.size() == 1 &&
                  info.import_name_ranges[0].offset == 0x1201 &&
                  info.import_name_ranges[0].size == 7,
              "ELF records dynstr import range");
        std::vector<uint8_t> loaded(0x1400, 0xAA);
        write_bytes(loaded, 0x1201, "printf");
        tajimari::targetvm::wipe_import_names(
            info, reinterpret_cast<uint64_t>(loaded.data()));
        check(loaded[0x1200] == 0xAA && loaded[0x1208] == 0xAA &&
                  range_is_byte(loaded, 0x1201, 7, 0),
              "ELF import name wiped in memory");
    }
    {
        auto info = tajimari::binary::parse_binary(make_macho_import_fixture());
        check(info.imports.size() == 1 && info.imports[0].name == "_printf",
              "Mach-O import parsed from symtab");
        check(info.import_name_ranges.size() == 1 &&
                  info.import_name_ranges[0].offset == 0x1001 &&
                  info.import_name_ranges[0].size == 8,
              "Mach-O records strtab import range");
        std::vector<uint8_t> loaded(0x2000, 0x55);
        write_bytes(loaded, 0x1001, "_printf");
        tajimari::targetvm::wipe_import_names(
            info, reinterpret_cast<uint64_t>(loaded.data()));
        check(loaded[0x1000] == 0x55 && loaded[0x1009] == 0x55 &&
                  range_is_byte(loaded, 0x1001, 8, 0),
              "Mach-O import name wiped in memory");
    }
}

void test_binary_parsers() {
    using Format = tajimari::binary::Format;

    auto pe = make_pe_fixture();
    auto pe_info = tajimari::binary::parse_binary(pe);
    check(pe_info.format == Format::PE, "PE detected");
    check(pe_info.architecture == Arch::X86_64, "PE architecture");
    check(pe_info.is_executable && pe_info.entry_point == 0x401000, "PE entry");
    check(pe_info.sections.size() == 1 && pe_info.sections[0].name == ".text" &&
              pe_info.sections[0].executable,
          "PE section metadata");
    check(pe_info.imports.size() == 1 &&
              pe_info.imports[0].library == "KERNEL32.dll" &&
              pe_info.imports[0].name == "ExitProcess",
          "PE import metadata");

    auto elf = make_elf_fixture();
    auto elf_info = tajimari::binary::parse_binary(elf);
    check(elf_info.format == Format::ELF && elf_info.architecture == Arch::X86_64 &&
              elf_info.is_executable && elf_info.entry_point == 0x401000,
          "ELF header metadata");
    check(elf_info.sections.size() == 2 && elf_info.sections[0].name == ".text" &&
              elf_info.sections[0].executable &&
              elf_info.sections[1].name == ".shstrtab",
          "ELF sections");

    auto macho_info = tajimari::binary::parse_binary(make_macho_fixture());
    check(macho_info.format == Format::MachO &&
              macho_info.architecture == Arch::ARM_64 &&
              macho_info.is_executable &&
              macho_info.image_base == 0x100000000ULL &&
              macho_info.entry_point == 0x100000100ULL,
          "Mach-O header metadata");
    check(macho_info.sections.size() == 1 && macho_info.sections[0].name == ".text" &&
              macho_info.sections[0].executable,
          "Mach-O section metadata");

    auto fat_info = tajimari::binary::parse_binary(make_fat_macho_fixture());
    check(fat_info.format == Format::MachO && fat_info.architecture == Arch::ARM_64 &&
              fat_info.entry_point == 0x100000100ULL,
          "fat Mach-O parsed");

    auto zerofill_info = tajimari::binary::parse_binary(make_macho_zerofill_fixture());
    check(zerofill_info.sections.size() == 2 &&
              zerofill_info.sections[1].name == "__bss" &&
              zerofill_info.sections[1].file_size == 0,
          "Mach-O zerofill section has no file bytes");

    auto pe64_info = tajimari::binary::parse_binary(make_pe64_import_fixture());
    check(pe64_info.format == Format::PE && pe64_info.is_64 &&
              pe64_info.imports.size() == 3 &&
              pe64_info.imports[0].name == "ExitProcess" &&
              pe64_info.imports[1].name == "Sleep" &&
              pe64_info.imports[2].by_ordinal && pe64_info.imports[2].ordinal == 5,
          "PE64 64-bit thunk table and ordinal import");

    auto elf_no_names = make_elf_fixture();
    set_u16(elf_no_names, 62, 0);  // e_shstrndx = SHN_UNDEF
    auto elf_no_names_info = tajimari::binary::parse_binary(elf_no_names);
    check(elf_no_names_info.format == Format::ELF &&
              elf_no_names_info.sections.size() == 2 &&
              elf_no_names_info.sections[0].name.empty(),
          "ELF without shstrtab leaves names empty");

    auto bad_macho = make_macho_fixture();
    set_u32(bad_macho, 32 + 4, 40);  // LC_SEGMENT_64 cmdsize < 72
    expect_throws([&] { (void)tajimari::binary::parse_binary(bad_macho); },
                  "Mach-O undersized segment command rejected");

    auto bad_macho_range = make_macho_fixture();
    set_u32(bad_macho_range, 32 + 4, 400);  // extends past sizeofcmds
    expect_throws([&] { (void)tajimari::binary::parse_binary(bad_macho_range); },
                  "Mach-O command past sizeofcmds rejected");

    auto small_optional = make_pe_fixture();
    set_u16(small_optional, 0x80 + 20, 96);  // no room for data directories
    expect_throws([&] { (void)tajimari::binary::parse_binary(small_optional); },
                  "PE optional header without data directories rejected");

    expect_throws([] { (void)tajimari::binary::parse_binary(std::span<const uint8_t>{}); },
                  "empty input rejected");

    std::vector<uint8_t> truncated_pe = pe;
    truncated_pe.resize(0x89);
    expect_throws([&] { (void)tajimari::binary::parse_binary(truncated_pe); },
                  "truncated PE rejected");
}

void test_compression() {
    std::vector<uint8_t> empty;
    auto empty_compressed = tajimari::compress::lzss_compress(empty);
    check(tajimari::compress::lzss_decompress(empty_compressed, 0).empty(),
          "empty compression round-trip");

    std::vector<uint8_t> repeated(400);
    for (size_t i = 0; i < repeated.size(); ++i) {
        repeated[i] = static_cast<uint8_t>("Tajimari payload pattern "[i % 25]);
    }
    auto compressed = tajimari::compress::lzss_compress(repeated);
    check(compressed.size() < repeated.size(), "repetitive data compresses");
    check(tajimari::compress::lzss_decompress(compressed, repeated.size()) == repeated,
          "repetitive compression round-trip");

    std::vector<uint8_t> random_data(1024);
    uint64_t state = 123456789ULL;
    for (uint8_t& byte : random_data) {
        byte = static_cast<uint8_t>(tajimari::splitmix64(state) & 0xFF);
    }
    auto random_compressed = tajimari::compress::lzss_compress(random_data);
    check(tajimari::compress::lzss_decompress(random_compressed, random_data.size()) ==
              random_data,
          "random compression round-trip");

    expect_throws([&] {
        (void)tajimari::compress::lzss_decompress(compressed, repeated.size() + 1);
    }, "wrong expected size rejected");

    std::vector<uint8_t> with_trailing = compressed;
    with_trailing.push_back(0xAA);
    expect_throws([&] {
        (void)tajimari::compress::lzss_decompress(with_trailing, repeated.size());
    }, "trailing compressed bytes rejected");

    expect_throws([&] {
        (void)tajimari::compress::lzss_decompress(compressed, 1ULL << 40);
    }, "impossible uncompressed size rejected");
}

void test_crypto() {
    tajimari::crypto::Key key = tajimari::seeded_bytes<32>(42);
    tajimari::crypto::Nonce nonce = tajimari::seeded_bytes<12>(99);

    std::vector<uint8_t> original(257);
    for (size_t i = 0; i < original.size(); ++i) {
        original[i] = static_cast<uint8_t>("ChaCha20 stream"[i % 15]);
    }

    std::vector<uint8_t> encrypted = original;
    tajimari::crypto::encrypt_bytes(encrypted, key, nonce);
    check(encrypted != original, "encryption changes data");
    std::vector<uint8_t> decrypted = encrypted;
    tajimari::crypto::decrypt_bytes(decrypted, key, nonce);
    check(decrypted == original, "ChaCha20 round-trip");

    // RFC 8439 block reference: key 00..1f, nonce 000000090000004a00000000.
    tajimari::crypto::Key rfc_key{};
    for (size_t i = 0; i < rfc_key.size(); ++i) rfc_key[i] = static_cast<uint8_t>(i);
    tajimari::crypto::Nonce rfc_nonce{0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    std::vector<uint8_t> keystream(128, 0);
    tajimari::crypto::encrypt_bytes(keystream, rfc_key, rfc_nonce);
    check(to_hex(keystream) ==
              "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
              "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
              "0a88837739d7bf4ef8ccacb0ea2bb9d69d56c394aa351dfda5bf459f0a2e9fe8"
              "e721f89255f9c486bf21679c683d4f9c5cf2fa27865526005b06ca374c86af3b",
          "ChaCha20 RFC 8439 block vector");

    // SHA-256 reference vector for "abc".
    std::vector<uint8_t> abc = {'a', 'b', 'c'};
    check(to_hex(tajimari::crypto::sha256(abc)) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 reference vector");

    // HMAC-SHA256 RFC 4231 reference vector.
    const std::string mac_key = "key";
    const std::string mac_msg = "The quick brown fox jumps over the lazy dog";
    auto mac = tajimari::crypto::hmac_sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(mac_key.data()), mac_key.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(mac_msg.data()), mac_msg.size()));
    check(to_hex(mac) ==
              "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
          "HMAC-SHA256 matches RFC 4231 test vector");
}

const char* GUARD_SCRIPT = R"(
mov r2, 0xcbf29ce484222325
mov r3, 0
mov r7, 0x100000001b3
loop:
cmp r3, r1
je done
load8 r4, r0, r3
xor r2, r4
mul r2, r7
add r3, 1
jmp loop
done:
cmp r2, r5
je ok
mov r6, 1
ret r6
ok:
mov r6, 0
ret r6
)";

void test_vm() {
    const char* arithmetic_script = R"(
mov r0, 5
mov r1, 7
add r0, r1
sub r0, 3
xor r0, 1
shl r0, 1
shr r0, 1
mul r0, 3
mov r2, 24
cmp r0, r2
je equal
mov r3, 1
ret r3
equal:
mov r3, 0
ret r3
)";
    auto blob = tajimari::vm::assemble_script(arithmetic_script, 7);
    auto program = tajimari::vm::parse_blob(blob);
    check(program.register_count == 4 && !program.instructions.empty(),
          "VM program header and instructions");
    check(tajimari::vm::execute(program, {}) == 0, "VM arithmetic and branch result");
    check(tajimari::vm::serialize_program(program) == blob,
          "VM blob serialization round-trip");

    auto other_blob = tajimari::vm::assemble_script(arithmetic_script, 8);
    check(other_blob != blob, "VM handler randomization changes bytecode");
    check(tajimari::vm::execute(tajimari::vm::parse_blob(other_blob), {}) == 0,
          "randomized VM program still executes");

    // Native semantic handler paths for bitwise/logical/rotate/sign-shift ops.
    check(run_vm_script(R"(
mov r0, 0xF0
and r0, 0x3C
or r0, 0x0F
nor r0, 0xF0
ret r0
)", 19) == 0xFFFFFFFFFFFFFF00ULL, "native handler and/or/nor semantics");
    check(run_vm_script(R"(
mov r0, 0xFF
rol r0, 8
ror r0, 4
mov r1, 0x0F0F
nand r0, r1
sar r0, 4
ret r0
)", 19) == 0xFFFFFFFFFFFFFF0FULL, "native handler nand/rotate/sar semantics");

    // Call/return stack.
    check(run_vm_script("mov r0, 4\ncall twice\nret r0\ntwice:\nadd r0, r0\nret\n", 11) == 8,
          "VM call/ret semantics");

    // Memory store/load and 32-bit width.
    std::vector<uint8_t> memory_bytes(8, 0);
    uint64_t base = reinterpret_cast<uint64_t>(memory_bytes.data());
    tajimari::vm::MemoryWindow window{memory_bytes.data(), memory_bytes.size(), base};
    std::array<uint64_t, 1> memory_registers{base};
    check(run_vm_script(R"(
mov r2, 0
mov r3, 0x12345678
store32 r0, r3, r2
mov r4, 0
load32 r5, r0, r4
cmp r5, r3
je equal
mov r6, 1
ret r6
equal:
mov r6, 0
ret r6
)", 13, memory_registers, &window) == 0, "VM store/load semantics");
    check(memory_bytes[0] == 0x78 && memory_bytes[1] == 0x56 &&
              memory_bytes[2] == 0x34 && memory_bytes[3] == 0x12,
          "VM little-endian store");

    // Virtualized FNV-1a integrity guard.
    auto guard_program = assemble_and_parse(GUARD_SCRIPT, 17);
    std::vector<uint8_t> payload = {0, 1, 2, 3, 255, 42, 7};
    uint64_t payload_base = reinterpret_cast<uint64_t>(payload.data());
    tajimari::vm::MemoryWindow payload_window{payload.data(), payload.size(), payload_base};
    uint64_t expected_hash = tajimari::fnv1a64(payload);

    std::vector<uint64_t> registers(guard_program.register_count, 0);
    registers[0] = payload_base;
    registers[1] = payload.size();
    registers[5] = expected_hash;
    check(tajimari::vm::execute(guard_program, registers, &payload_window, 1024) == 0,
          "VM integrity guard accepts intact payload");
    registers[5] = expected_hash ^ 1;
    check(tajimari::vm::execute(guard_program, registers, &payload_window, 1024) == 1,
          "VM integrity guard rejects tampered hash");

    // Bounds checking and error handling.
    std::vector<uint64_t> bad_size = registers;
    bad_size[1] = payload.size() + 100;
    bad_size[5] = expected_hash;
    expect_throws([&] {
        (void)tajimari::vm::execute(guard_program, bad_size, &payload_window, 1024);
    }, "VM memory window bounds enforced");
    expect_throws([] {
        (void)run_vm_script("loop:\njmp loop\n", 19, {}, nullptr, 50);
    }, "VM step budget enforced");
    expect_throws([] {
        (void)run_vm_script("pop r0\nret r0\n", 21, {}, nullptr, 50);
    }, "VM stack underflow detected");

    // Blob corruption checks.
    auto truncated = blob;
    truncated.pop_back();
    expect_throws([&] { (void)tajimari::vm::parse_blob(truncated); },
                  "truncated VM blob rejected");
    auto trailing = blob;
    trailing.push_back(0);
    expect_throws([&] { (void)tajimari::vm::parse_blob(trailing); },
                  "trailing bytes in VM blob rejected");
    auto bad_magic = blob;
    bad_magic[0] ^= 1;
    expect_throws([&] { (void)tajimari::vm::parse_blob(bad_magic); },
                  "invalid VM magic rejected");

    // TJVM encoding: handler slots, rolling keys, randomized stream direction,
    // split immediates, and full round-trip for every operand kind.
    const char* coverage_script = R"(
mov r0, 0x123456789abcdef0
add r0, r1
callnative 0x1234
callnativereg r1
extop 5
load64 r2, r0, r3
store16 r2, r3, r0
loop:
cmp r0, r1
je loop
call loop
ret
)";
    bool saw_forward = false;
    bool saw_backward = false;
    for (uint64_t encoding_seed = 1; encoding_seed <= 24; ++encoding_seed) {
        auto encoded = tajimari::vm::assemble_script(coverage_script, encoding_seed);
        auto decoded = tajimari::vm::parse_blob(encoded);
        check(tajimari::vm::serialize_program(decoded) == encoded,
              "TJVM blob round-trips for all operand kinds");
        check(decoded.handlers.size() == 250,
              "parsed program exposes the opaque handler slot registry");
        (decoded.backward_direction ? saw_backward : saw_forward) = true;
    }
    check(saw_forward && saw_backward,
          "randomized bytecode direction covers forward and backward streams");

    // Every single-byte mutation of a TJVM blob must be rejected.
    auto tamper_blob = tajimari::vm::assemble_script("mov r0, 1\nret r0\n", 31);
    for (size_t offset = 0; offset < tamper_blob.size(); ++offset) {
        auto mutated = tamper_blob;
        mutated[offset] ^= 0x5A;
        expect_throws([&] { (void)tajimari::vm::parse_blob(mutated); },
                      "tampered TJVM blobs are rejected");
    }

    // Memory sealing keeps execution semantics while obfuscating the decoded
    // instruction array and handler descriptor table in memory.
    auto seal_source = assemble_and_parse("mov r0, 40\nadd r0, 2\nret r0\n", 47);
    check(tajimari::vm::execute(seal_source, {}) == 42,
          "unsealed program executes before sealing");
    auto sealed = seal_source;
    tajimari::vm::seal_program(sealed, 0x123456789ABCDEF1ULL);
    check(sealed.instruction_key != 0, "sealed program records its key state");
    check(sealed.instructions[0].immediate != seal_source.instructions[0].immediate ||
              static_cast<uint8_t>(sealed.instructions[0].kind) !=
                  static_cast<uint8_t>(seal_source.instructions[0].kind),
          "sealing obfuscates decoded instruction fields");
    check(tajimari::vm::execute(sealed, {}) == 42,
          "sealed program executes transparently");
    expect_throws([&] { (void)tajimari::vm::serialize_program(sealed); },
                  "serializing a sealed program is rejected");
}

void test_archive() {
    std::vector<uint8_t> shell(256);
    for (size_t i = 0; i < shell.size(); ++i) shell[i] = static_cast<uint8_t>(i);

    std::vector<uint8_t> target(501);
    for (size_t i = 0; i < 500; ++i) {
        target[i] = static_cast<uint8_t>("Tajimari executable payload "[i % 28]);
    }
    target[500] = 0;

    tajimari::pack::PackOptions options;
    options.compress = true;
    options.virtualize = true;
    options.anti_debug = false;
    options.seed = 12345;

    auto packed = tajimari::pack::create_pack(shell, target, options);
    auto footer_opt = tajimari::pack::parse_footer(packed);
    check(footer_opt.has_value(), "pack footer present");
    const auto& footer = footer_opt.value();
    check(footer.payload_offset == shell.size() &&
              footer.original_size == target.size() &&
              (footer.flags & tajimari::pack::FLAG_COMPRESSED) &&
              (footer.flags & tajimari::pack::FLAG_VM) &&
              !(footer.flags & tajimari::pack::FLAG_ANTI_DEBUG),
          "archive footer fields and flags");
    check(footer.key != tajimari::seeded_bytes<32>(12345),
          "archive key is wrapped rather than stored raw");

    auto unpacked = tajimari::pack::unpack(packed);
    check(unpacked.payload == target &&
              unpacked.footer.fnv_hash == tajimari::fnv1a64(target),
          "archive payload round-trip and hash");

    // Determinism with an explicit seed.
    check(tajimari::pack::create_pack(shell, target, options) == packed,
          "seeded packing is deterministic");

    const size_t footer_base = packed.size() - tajimari::pack::FOOTER_SIZE;
    auto expect_mutated_unpack_fails = [&](auto mutate, const char* msg) {
        auto mutated = packed;
        mutate(mutated);
        expect_throws([&] { (void)tajimari::pack::unpack(mutated); }, msg);
    };
    expect_mutated_unpack_fails([](auto& b) { b[0] ^= 0x5A; },
                                "shell-bound archive key rejects shell tampering");
    expect_mutated_unpack_fails(
        [&](auto& b) { b[static_cast<size_t>(footer.payload_offset)] ^= 0x5A; },
        "corrupted payload rejected");
    expect_mutated_unpack_fails(
        [&](auto& b) { b[footer_base + 64] ^= 1; },
        "corrupted footer hash rejected");
    expect_mutated_unpack_fails(
        [&](auto& b) {
            uint16_t flags = static_cast<uint16_t>(
                (b[footer_base + 6] | (b[footer_base + 7] << 8)) & ~tajimari::pack::FLAG_VM);
            set_u16(b, footer_base + 6, flags);
        },
        "VM blob without VM flag rejected");
    expect_mutated_unpack_fails(
        [&](auto& b) { b[footer_base + 7] |= 0x80; },
        "unknown archive flags rejected");

    // No VM / no compression paths.
    tajimari::pack::PackOptions plain;
    plain.compress = false;
    plain.virtualize = false;
    plain.anti_debug = true;
    plain.seed = 54321;
    auto plain_packed = tajimari::pack::create_pack(shell, target, plain);
    auto plain_footer = tajimari::pack::parse_footer(plain_packed);
    check(plain_footer.has_value() &&
              plain_footer->flags == tajimari::pack::FLAG_ANTI_DEBUG &&
              plain_footer->payload_size == target.size(),
          "plain pack footer and flags");
    check(tajimari::pack::unpack(plain_packed).payload == target,
          "plain archive round-trip");
    check(!tajimari::pack::parse_footer(shell).has_value(), "no footer detected");
}

void test_footer_corruption_offsets() {
    std::vector<uint8_t> shell(64, 1);
    std::vector<uint8_t> target = {1, 2, 3, 4, 5};
    tajimari::pack::PackOptions options;
    options.virtualize = false;
    options.compress = false;
    options.seed = 77;
    auto bad = tajimari::pack::create_pack(shell, target, options);
    set_u64(bad, bad.size() - tajimari::pack::FOOTER_SIZE + 8, 100000);
    expect_throws([&] { (void)tajimari::pack::unpack(bad); },
                  "footer payload offset bounds checked");
}

void test_target_vm_archive() {
    auto arm_code = make_arm64_arithmetic();
    auto arm_info = make_synthetic_info(Arch::ARM_64, arm_code, 0x1000);
    auto translation = tajimari::targetvm::translate_entry(arm_code, arm_info, 129);

    std::vector<uint8_t> shell(128, 3);
    tajimari::pack::PackOptions options;
    options.compress = true;
    options.virtualize = true;
    options.seed = 4567;
    options.target_vm_blob = translation.blob;

    auto packed = tajimari::pack::create_pack(shell, arm_code, options);
    // Payload and target VM regions must not share a ChaCha20 keystream.
    {
        tajimari::pack::PackOptions clear_opts = options;
        clear_opts.compress = false;
        clear_opts.virtualize = false;
        auto clear_pack = tajimari::pack::create_pack(shell, arm_code, clear_opts);
        auto clear_footer = tajimari::pack::parse_footer(clear_pack);
        check(clear_footer.has_value(), "nonce test footer");
        bool keystream_reused = true;
        size_t common = std::min(arm_code.size(), translation.blob.size());
        for (size_t i = 0; i < common; ++i) {
            uint8_t p = clear_pack[static_cast<size_t>(clear_footer->payload_offset) + i];
            uint8_t t = clear_pack[static_cast<size_t>(clear_footer->target_vm_offset) + i];
            if ((p ^ t) != (arm_code[i] ^ translation.blob[i])) {
                keystream_reused = false;
                break;
            }
        }
        check(!keystream_reused,
              "archive regions use distinct ChaCha20 nonces/keystreams");
    }

    auto footer_opt = tajimari::pack::parse_footer(packed);
    check(footer_opt.has_value(), "target VM pack footer");
    const auto& footer = footer_opt.value();
    check((footer.flags & tajimari::pack::FLAG_TARGET_VM) &&
              footer.target_vm_size == translation.blob.size() &&
              footer.target_vm_offset >= footer.vm_offset + footer.vm_size,
          "target VM footer metadata");

    auto unpacked = tajimari::pack::unpack(packed);
    check(unpacked.payload == arm_code && unpacked.target_vm_blob == translation.blob,
          "target VM archive payload and blob round-trip");

    auto corrupted = packed;
    corrupted[static_cast<size_t>(footer.target_vm_offset)] ^= 0x40;
    expect_throws([&] { (void)tajimari::pack::unpack(corrupted); },
                  "corrupted target VM blob rejected");
}

void test_target_machine_translation() {
    auto arm_code = make_arm64_arithmetic();
    auto arm_info = make_synthetic_info(Arch::ARM_64, arm_code, 0x1000);
    auto arm_tr = tajimari::targetvm::translate_entry(arm_code, arm_info, 31);
    check(arm_tr.architecture == "arm64" && !arm_tr.program.instructions.empty(),
          "ARM64 translation");
    check(tajimari::vm::execute(arm_tr.program, {}, nullptr, 100) == 8 &&
              tajimari::vm::execute_from(arm_tr.program, arm_tr.entry_instruction, {}, nullptr, 100) == 8,
          "ARM64 translated arithmetic and execute_from");
    auto arm_bundle = tajimari::targetvm::parse_bundle(arm_tr.blob);
    check(arm_bundle.entries.size() == 1 &&
              arm_bundle.program.instructions.size() == arm_tr.program.instructions.size() &&
              !arm_tr.instruction_map.empty() &&
              arm_bundle.instruction_map.size() == arm_tr.instruction_map.size(),
          "ARM64 bundle and instruction map round-trip");

    // Scrubbing destroys original user code while translated program still runs.
    auto scrubbed = arm_code;
    tajimari::targetvm::scrub_user_code(scrubbed, arm_info, 1234);
    check(scrubbed != arm_code &&
              tajimari::vm::execute(arm_tr.program, {}, nullptr, 100) == 8,
          "scrub_user_code rewrites user code while translated program runs");

    // x86-64 arithmetic, JE branch, and signed JL branch.
    auto x86_code = make_x86_arithmetic();
    auto x86_tr = tajimari::targetvm::translate_entry(
        x86_code, make_synthetic_info(Arch::X86_64, x86_code, 0x1000), 37);
    check(x86_tr.architecture == "x86-64" &&
              tajimari::vm::execute(x86_tr.program, {}, nullptr, 200) == 9 &&
              tajimari::vm::execute_from(x86_tr.program, x86_tr.entry_instruction, {}, nullptr, 200) == 9,
          "x86-64 translated arithmetic and execute_from");

    auto branch_code = make_x86_branch();
    auto branch_tr = tajimari::targetvm::translate_entry(
        branch_code, make_synthetic_info(Arch::X86_64, branch_code, 0x2000), 41);
    check(tajimari::vm::execute(branch_tr.program, {}, nullptr, 200) == 0,
          "x86-64 JE branch semantics");

    auto signed_code = make_x86_signed_branch();
    auto signed_tr = tajimari::targetvm::translate_entry(
        signed_code, make_synthetic_info(Arch::X86_64, signed_code, 0x3000), 43);
    check(static_cast<uint32_t>(tajimari::vm::execute(signed_tr.program, {}, nullptr, 200)) ==
              0xFFFFFFFFu,
          "x86-64 signed JL branch semantics");

    // Multi-function ARM64 bundle: main calls helper through native bridge.
    auto multi_code = make_arm64_multifunction();
    auto multi_info = make_synthetic_info(Arch::ARM_64, multi_code, 0x1000);
    auto multi_tr = tajimari::targetvm::translate_entry(multi_code, multi_info, 47);
    check(multi_tr.functions.size() == 2,
          "ARM64 multi-function bundle discovers main + helper");
    auto multi_bundle = tajimari::targetvm::parse_bundle(multi_tr.blob);
    check(multi_bundle.entries.size() == 2, "multi-function bundle entries");
    std::unordered_map<uint64_t, uint32_t> entry_map;
    for (const auto& entry : multi_bundle.entries) {
        entry_map[entry.image_offset] = entry.vm_entry;
    }
    check(entry_map.count(0) == 1 && entry_map.count(0xc) == 1,
          "main and helper entries mapped");

    TestNativeBridge bridge;
    bridge.program = &multi_bundle.program;
    bridge.entries = &entry_map;
    bridge.image_base = multi_info.image_base;
    check(tajimari::vm::execute_from(multi_bundle.program, multi_tr.entry_instruction,
                                     {}, nullptr, 2000, &bridge) == 7,
          "virtualized main calls virtualized helper through native bridge");
}

void test_translator_extended_instructions() {
    constexpr uint32_t RET = 0xD65F03C0;

    // ARM64 CBZ/CBNZ W.
    auto cbz_w = arm64_words({0x34000040, 0xD2800C60, RET});
    check(run_translated_code(Arch::ARM_64, cbz_w, {0}) == 0, "ARM64 CBZ W taken");
    check(run_translated_code(Arch::ARM_64, cbz_w, {5}) == 99, "ARM64 CBZ W not taken");
    auto cbnz_w = arm64_words({0x35000040, 0xD2800C60, RET});
    check(run_translated_code(Arch::ARM_64, cbnz_w, {5}) == 5, "ARM64 CBNZ W taken");
    check(run_translated_code(Arch::ARM_64, cbnz_w, {0}) == 99, "ARM64 CBNZ W not taken");

    // ARM64 CSEL/CSINC W and CSET alias.
    check(run_arm64({0xD28000E8, 0xD28000C9, 0x6B08013F, 0x1A880120, RET}) == 7,
          "ARM64 CSEL W picks fallback operand");
    check(run_arm64({0xD28000E8, 0xD28000C9, 0x6B08011F, 0x1A880520, RET}) == 6,
          "ARM64 CSINC W picks incremented operand");
    check(run_arm64({0xD28000E8, 0x6B08011F, 0x1A9F07E0, RET}) == 0,
          "ARM64 CSET alias");

    // ARM64 MUL/MADD/MSUB.
    check(run_arm64({0xD28000C0, 0xD28000E1, 0x1B017C02, 0xAA0203E0, RET}) == 42,
          "ARM64 MUL W");
    check(run_arm64({0xD28000C7, 0xD28000ED, 0xD2800021, 0x9B0D04E2, 0xAA0203E0, RET}) == 43,
          "ARM64 MADD X");
    check(run_arm64({0xD28000C7, 0xD28000ED, 0xD2800021, 0x9B0D84E2, 0xAA0203E0, RET}) ==
              static_cast<uint64_t>(-41LL),
          "ARM64 MSUB X");

    // ARM64 bitfield instructions: UBFX, LSR, SBFIZ, SXTB.
    check(run_arm64({0xD3441E88, 0xAA0803E0, RET}, regs_with({{20, 0xAB}})) == 0xA,
          "ARM64 UBFX");
    check(run_arm64({0x531C7E88, 0xAA0803E0, RET}, regs_with({{20, 0x12345678}})) == 1,
          "ARM64 LSR W");
    check(run_arm64({0xD37CFE88, 0xAA0803E0, RET}, regs_with({{20, 0xF123456789ABCDEFULL}})) == 0xF,
          "ARM64 LSR X");
    check(run_arm64({0x937E7DAD, 0xAA0D03E0, RET}, regs_with({{13, 0x40000000}})) == 0x100000000ULL,
          "ARM64 SBFIZ positive");
    check(run_arm64({0x937E7DAD, 0xAA0D03E0, RET}, regs_with({{13, 0x80000000}})) ==
              0xFFFFFFFE00000000ULL,
          "ARM64 SBFIZ negative");
    check(run_arm64({0x13001EE5, 0xAA0503E0, RET}, regs_with({{23, 0x80}})) == 0xFFFFFF80ULL,
          "ARM64 SXTB W");

    // ARM64 ADD extended register operand (UXTB) and UDIV.
    check(run_arm64({0x0B29014A, 0xAA0A03E0, RET}, regs_with({{9, 0x1234}, {10, 100}})) == 152,
          "ARM64 ADD UXTB");
    auto udiv_x = arm64_words({0x9ACD0862, 0xAA0203E0, RET});
    check(run_translated_code(Arch::ARM_64, udiv_x, regs_with({{3, 100}, {13, 7}})) == 14,
          "ARM64 UDIV X");
    check(run_translated_code(Arch::ARM_64, udiv_x, regs_with({{3, 100}, {13, 0}})) == 0,
          "ARM64 UDIV by zero yields zero");

    // ARM64 STP/LDP W, post-index LDRB, logical imm EOR/ORR W, LDRSW.
    std::vector<uint8_t> stack_memory(64, 0);
    check(run_arm64({0x2902ABE8, 0x2942ABE0, 0x0B0A0000, RET},
                    regs_with({{8, 0x11223344}, {10, 0x55667788},
                               {31, reinterpret_cast<uint64_t>(stack_memory.data())}})) ==
              0x6688AACCULL,
          "ARM64 STP/LDP W");

    std::vector<uint8_t> bytes = {'A', 'B', 0};
    check(run_arm64({0x38401588, 0x38401589, 0x0B090100, RET},
                    regs_with({{12, reinterpret_cast<uint64_t>(bytes.data())}})) == 131,
          "ARM64 post-index LDRB");

    check(run_arm64({0x52000000, RET}, {0x10}) == 0x11, "ARM64 EOR W immediate");
    check(run_arm64({0x32001C41, 0xAA0103E0, RET}, regs_with({{2, 0x100}})) == 0x1FF,
          "ARM64 ORR W immediate");

    std::vector<uint8_t> word_memory(64, 0);
    set_u32(word_memory, 0x10, 0xFFFFFFFEU);
    check(run_arm64({0xB98013E9, 0xAA0903E0, RET},
                    regs_with({{31, reinterpret_cast<uint64_t>(word_memory.data())}})) ==
              0xFFFFFFFFFFFFFFFEULL,
          "ARM64 LDRSW sign-extends");

    // x86-64 IMUL (two-operand and immediate), CMOVcc, SETcc, byte CMP/TEST.
    std::vector<uint8_t> imul = {0x48, 0xB8};
    append_le<uint64_t>(imul, 6);
    imul.insert(imul.end(), {0x48, 0xB9});
    append_le<uint64_t>(imul, 7);
    imul.insert(imul.end(), {0x48, 0x0F, 0xAF, 0xC1, 0xC3});
    check(run_x86(imul) == 42, "x86-64 IMUL r64, r/m64");

    std::vector<uint8_t> imul_imm = {0x48, 0xB8};
    append_le<uint64_t>(imul_imm, 7);
    imul_imm.insert(imul_imm.end(), {0x48, 0x69, 0xC0, 0x06, 0, 0, 0, 0xC3});
    check(run_x86(imul_imm) == 42, "x86-64 IMUL imm32");

    std::vector<uint8_t> cmov = {0x48, 0xB8};
    append_le<uint64_t>(cmov, 6);
    cmov.insert(cmov.end(), {0x48, 0xB9});
    append_le<uint64_t>(cmov, 7);
    cmov.insert(cmov.end(), {0x48, 0x39, 0xC8, 0x48, 0x0F, 0x4C, 0xC1, 0xC3});
    check(run_x86(cmov) == 7, "x86-64 CMOVL");

    check(run_x86({0x31, 0xC0, 0x85, 0xC0, 0x0F, 0x94, 0xC0, 0xC3}) == 1,
          "x86-64 SETE on equal test");
    check(run_x86({0xB8, 0x05, 0, 0, 0, 0x85, 0xC0, 0x0F, 0x94, 0xC0,
                   0x0F, 0xB6, 0xC0, 0xC3}) == 0,
          "x86-64 SETE on nonzero test");
    check(run_x86({0xB8, 0x30, 0x01, 0, 0, 0xB9, 0x30, 0, 0, 0, 0x38, 0xC8,
                   0x0F, 0x95, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 0,
          "x86-64 CMP byte ignores upper bits");
    check(run_x86({0xB8, 0x31, 0x01, 0, 0, 0xB9, 0x30, 0, 0, 0, 0x38, 0xC8,
                   0x0F, 0x95, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 1,
          "x86-64 CMP byte detects low-byte difference");
    check(run_x86({0xB8, 0, 0x01, 0, 0, 0xB9, 0, 0x01, 0, 0, 0x84, 0xC8,
                   0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 1,
          "x86-64 TEST byte ignores upper bits");
    check(run_x86({0xB8, 0x10, 0, 0, 0, 0xF6, 0xC0, 0x01,
                   0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 1,
          "x86-64 TEST byte immediate (F6)");
}

void test_flag_semantics_and_translator_fixes() {
    constexpr uint32_t RET = 0xD65F03C0;

    // VM flag and arithmetic ops.
    check(run_vm_script("mov r0, 5\nmov r1, 0\nsubf32 r0, 10\njlt taken\njmp done\ntaken:\nmov r1, 2\ndone:\nret r1\n") == 2,
          "VM subf32 borrow condition");
    check(run_vm_script("mov r0, 0xffffffff\nmov r1, 0\naddf32 r0, 1\njcs carry\njmp done\ncarry:\nmov r1, 2\ndone:\nret r1\n") == 2,
          "VM addf32 ARM carry condition");
    check(run_vm_script("mov r0, 0xffffffff\nmov r1, 0\naddf32 r0, 1\nadcf32 r1, 0\nret r1\n") == 1,
          "VM adcf32 carry chain");
    check(run_vm_script("mov r0, 0\nmov r1, 5\nsubf32 r0, 1\nsbbf32 r1, 0\nret r1\n") == 4,
          "VM sbbf32 borrow chain");
    check(run_vm_script("mov r1, 0x80\nmov r0, 1\nandf8 r1, -1\njmi negative\njmp done\nnegative:\nmov r0, 2\ndone:\nret r0\n") == 2,
          "VM andf8 sign flag");
    check(run_vm_script("mov r0, 1\nmov r1, 1\ncmp r0, r1\npushflags\nmov r2, 2\ncmp r2, r0\npopflags\nje equal\nmov r3, 0\nret r3\nequal:\nmov r3, 1\nret r3\n") == 1,
          "VM pushflags/popflags preserves flags");
    check(run_vm_script("mov r0, 0\nmov r1, 7\nmov r2, 0\ncmp r1, r1\nudiv32 r1, r2\nje equal\nmov r0, 1\nret r0\nequal:\nmov r0, 2\nret r0\n") == 2,
          "VM udiv32 preserves flags and handles zero divisor");

    expect_throws([] { (void)run_vm_script("trap\n", 73, {}, nullptr, 10); },
                  "VM trap instruction raises an error");
    tajimari::vm::Program invalid_empty;
    invalid_empty.register_count = 1;
    invalid_empty.entry = 1;
    expect_throws([&] { (void)tajimari::vm::serialize_program(invalid_empty); },
                  "empty VM program with nonzero entry rejected");

    // ARM64 SUBS/ADDS/B.LO/TBZ/UDIV flag semantics.
    check(run_arm64({0x528000A8, 0x71002908, 0x1A9F27E0, RET}) == 1, "ARM64 SUBS borrow flag");
    check(run_arm64({0x12800008, 0x31000508, 0x1A9F37E0, RET}) == 1, "ARM64 ADDS carry flag");
    check(run_arm64({0x528000A8, 0x71002908, 0x54000063, 0x52800000, RET, 0x52800020, RET}) == 1,
          "ARM64 B.LO after SUBS");
    check(run_arm64({0x52800028, 0x52800029, 0x6B09011F, 0x36000068, 0x1A9F17E0, RET, 0x52800000, RET}) == 1,
          "ARM64 TBZ preserves flags");
    check(run_arm64({0x528000E8, 0x52800009, 0x71001D1F, 0x1AC9090A, 0x1A9F17E0, RET}) == 1,
          "ARM64 UDIV preserves flags");

    // x86: ADC/SBB, signed byte compare/TEST, SAR/ROR, 16-bit imms, NOT/OF, PUSH/POP RSP.
    check(run_x86({0xB8, 5, 0, 0, 0, 0x83, 0xE8, 10, 0xB9, 100, 0, 0, 0,
                   0x83, 0xD1, 0, 0x89, 0xC8, 0xC3}) == 101,
          "x86-64 ADC immediate carries");
    check(run_x86({0xB8, 5, 0, 0, 0, 0x83, 0xE8, 10, 0xB9, 100, 0, 0, 0,
                   0x83, 0xD9, 0, 0x89, 0xC8, 0xC3}) == 99,
          "x86-64 SBB immediate borrows");
    check(run_x86({0xB8, 0xFF, 0, 0, 0, 0x3C, 1, 0x7C, 5, 0xB8, 0, 0, 0, 0, 0xC3}) == 0xFF,
          "x86-64 CMP AL signed JL");
    check(run_x86({0xB8, 0x80, 0, 0, 0, 0x84, 0xC0, 0x78, 5, 0xB8, 0, 0, 0, 0, 0xC3}) == 0x80,
          "x86-64 TEST byte JS");
    check(run_x86({0xB8, 0x80, 0, 0, 0, 0xC0, 0xF8, 1, 0x0F, 0xB6, 0xC0, 0xC3}) == 0xC0,
          "x86-64 SAR byte sign-extends");
    check(run_x86({0xB8, 0x78, 0x56, 0x34, 0x12, 0xC1, 0xC8, 8, 0xC3}) == 0x78123456ULL,
          "x86-64 ROR 32-bit");
    check(run_x86({0x66, 0xC7, 0xC0, 0x34, 0x12, 0xC3}) == 0x1234,
          "x86-64 C7 16-bit immediate");
    check(run_x86({0x66, 0xB8, 0x34, 0x12, 0x66, 0x81, 0xC0, 0x11, 0x11, 0xC3}) == 0x2345,
          "x86-64 81 16-bit immediate");
    check(run_x86({0x31, 0xC0, 0xF7, 0xD0, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 1,
          "x86-64 NOT preserves flags");
    check(run_x86({0xB8, 0xFF, 0xFF, 0xFF, 0x7F, 0x83, 0xC0, 1, 0x70, 5,
                   0xB8, 0, 0, 0, 0, 0xC3}) == 0x80000000ULL,
          "x86-64 ADD overflow JO");

    std::vector<uint8_t> stack_buffer(128, 0);
    uint64_t rsp_top = reinterpret_cast<uint64_t>(stack_buffer.data() + 64);
    check(run_x86({0x54, 0x58, 0xC3}, regs_with({{4, rsp_top}})) == rsp_top,
          "x86-64 PUSH RSP pushes old RSP");
    set_u16(stack_buffer, 64, 0x1234);
    check(run_x86({0x5C, 0x48, 0x89, 0xE0, 0xC3}, regs_with({{4, rsp_top}})) == 0x1234,
          "x86-64 POP RSP loads stack value");

    // ARM64 CSINV, CSNEG, EXTR, ADR, LDRSH/LDRH.
    check(run_arm64({0xD28000E8, 0xD28000A9, 0x6B08011F, 0x5A880120, RET}) == 5,
          "ARM64 CSINV takes Rn on condition true");
    check(run_arm64({0xD28000E8, 0xD28000A9, 0x6B09011F, 0x5A880120, RET}) == 0xFFFFFFF8ULL,
          "ARM64 CSINV inverts Rm");
    check(run_arm64({0xD28000E8, 0xD28000A9, 0x6B09011F, 0x5A880520, RET}) == 0xFFFFFFF9ULL,
          "ARM64 CSNEG negates Rm");
    check(run_arm64({0x93C22020, RET},
                    regs_with({{1, 0x1122334455667788ULL}, {2, 0xAABBCCDDEEFF0011ULL}})) ==
              0x1111223344556677ULL,
          "ARM64 EXTR X");
    check(run_arm64({0x13822020, RET},
                    regs_with({{1, 0x11223344}, {2, 0xAABBCCDD}})) == 0xDD112233ULL,
          "ARM64 EXTR W");
    check(run_arm64({0x10000080, RET}, regs_with({{32, 0x5000}})) == 0x5010, "ARM64 ADR");
    std::vector<uint8_t> half_memory(16, 0);
    set_u16(half_memory, 2, 0xFFFE);
    auto half_regs = regs_with({{1, reinterpret_cast<uint64_t>(half_memory.data())}});
    check(run_arm64({0x79800420, RET}, half_regs) == 0xFFFFFFFFFFFFFFFEULL, "ARM64 LDRSH X");
    check(run_arm64({0x79400420, RET}, half_regs) == 0xFFFE, "ARM64 LDRH W");

    // x86 additional TJVM instructions: sign extensions, XCHG, INC, MUL/IMUL/DIV/IDIV.
    check(run_x86({0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0x98, 0xC3}) == 0xFFFFFFFFFFFFFFFFULL,
          "x86-64 CDQE");
    check(run_x86({0x66, 0xB8, 0x00, 0x80, 0x98, 0xC3}) == 0xFFFF8000ULL, "x86-64 CWDE");
    check(run_x86({0xB8, 0, 0, 0, 0x80, 0x99, 0x89, 0xD0, 0xC3}) == 0xFFFFFFFFULL,
          "x86-64 CDQ");
    check(run_x86({0xB0, 0x7F, 0xC3}) == 0x7F, "x86-64 MOV r8, imm8");
    check(run_x86({0xB8, 5, 0, 0, 0, 0xB9, 7, 0, 0, 0, 0x91, 0xC3}) == 7,
          "x86-64 XCHG rAX, r");
    check(run_x86({0xB0, 0xFF, 0xFE, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 0,
          "x86-64 INC r8");
    check(run_x86({0x66, 0xB8, 7, 0, 0x66, 0x69, 0xC0, 6, 0, 0xC3}) == 42,
          "x86-64 IMUL 16-bit immediate");
    check(run_x86({0xB8, 7, 0, 0, 0, 0xB9, 6, 0, 0, 0, 0xF7, 0xE1, 0xC3}) == 42,
          "x86-64 MUL 32-bit");
    check(run_x86({0xB8, 0, 0, 0, 0x40, 0xB9, 4, 0, 0, 0, 0xF7, 0xE9,
                   0x70, 5, 0xB8, 1, 0, 0, 0, 0xC3}) == 0,
          "x86-64 IMUL overflow flags");
    check(run_x86({0xB8, 0xE8, 0x03, 0, 0, 0x31, 0xD2, 0xB9, 7, 0, 0, 0,
                   0xF7, 0xF1, 0x01, 0xD0, 0xC3}) == 148,
          "x86-64 DIV 32-bit");
    check(run_x86({0xB8, 0x9C, 0xFF, 0xFF, 0xFF, 0x99, 0xB9, 7, 0, 0, 0,
                   0xF7, 0xF9, 0x89, 0xD0, 0xC3}) == 0xFFFFFFFEULL,
          "x86-64 IDIV 32-bit");
    check(run_x86({0xB8, 100, 0, 0, 0, 0xB9, 7, 0, 0, 0, 0xF6, 0xF1, 0xC3}) == 0x020E,
          "x86-64 DIV 8-bit");

    // ARM64 scalar floating point, shifted ADD, STP/LDP D, CCMP, FCMP, LDR D.
    check(run_arm64({0x1E622820, 0x9E780000, RET},
                    regs_with({{42, 0x3FF0000000000000ULL}, {44, 0x4000000000000000ULL}})) == 3,
          "ARM64 scalar FP add/convert");
    check(run_arm64({0x1E6F1000, 0x1E601001, 0x1E612800, 0x9E780000, RET}) == 3,
          "ARM64 FMOV immediate double");
    check(run_arm64({0x1E2F1000, 0x1E205001, 0x1E212800, 0x1E380000, RET}) == 3,
          "ARM64 FMOV immediate single");
    check(run_arm64({0x0B000408, 0x0B080500, RET}, {5}) == 45, "ARM64 shifted ADD");

    uint64_t pair_memory[8] = {};
    check(run_arm64({0xD10043FF, 0x6D0007E0, 0x6D400FE2, 0x1E632840, 0x9E780000, RET},
                    regs_with({{31, reinterpret_cast<uintptr_t>(pair_memory) + 64},
                               {40, 0x3FF0000000000000ULL},
                               {42, 0x4000000000000000ULL}})) == 3,
          "ARM64 STP/LDP D pair");

    check(run_arm64({0xF100001F, 0xFA401824, 0x1A9F17E0, RET}, {5, 0}) == 1,
          "ARM64 CCMP condition true");
    check(run_arm64({0xF100001F, 0xFA401824, 0x1A9F17E0, RET}, {0, 5}) == 1,
          "ARM64 CCMP nzcv true path");
    check(run_arm64({0xF100001F, 0xFA401820, 0x1A9F17E0, RET}, {0, 5}) == 0,
          "ARM64 CCMP nzcv false path");
    check(run_arm64({0x1E612000, 0x54000060, 0x52800000, RET, 0x52800020, RET},
                    regs_with({{40, 0x4000000000000000ULL}, {42, 0x4000000000000000ULL}})) == 1,
          "ARM64 FCMP equal branch");

    std::vector<uint8_t> fp_memory(16, 0);
    set_u64(fp_memory, 0, 0x4004000000000000ULL);  // 2.5
    check(run_arm64({0xFD400020, 0x9E780000, RET},
                    regs_with({{1, reinterpret_cast<uint64_t>(fp_memory.data())}})) == 2,
          "ARM64 LDR D + convert");

    // x86 SSE scalar floating point (register and memory sources).
    check(run_x86({0xB8, 1, 0, 0, 0, 0xF3, 0x0F, 0x2A, 0xC0,
                   0xF3, 0x0F, 0x2A, 0xC8, 0xF3, 0x0F, 0x58, 0xC1,
                   0xF3, 0x0F, 0x2C, 0xC0, 0xC3}) == 2,
          "x86-64 SSE addss conversion round-trip");

    uint32_t floats[2] = {0x41100000U, 0x40800000U};  // 9.0f, 4.0f
    auto fregs = regs_with({{6, reinterpret_cast<uint64_t>(floats)}});
    check(run_x86({0xF3, 0x0F, 0x10, 0x06, 0xF3, 0x0F, 0x5C, 0x46, 0x04,
                   0xF3, 0x0F, 0x2C, 0xC0, 0xC3}, fregs) == 5,
          "x86-64 SSE subss memory source");
    check(run_x86({0xF3, 0x0F, 0x51, 0x06, 0xF3, 0x0F, 0x2C, 0xC0, 0xC3}, fregs) == 3,
          "x86-64 SSE sqrtss memory source");

    uint64_t doubles[2] = {0x4059000000000000ULL, 0x4010000000000000ULL};  // 100.0, 4.0
    check(run_x86({0xF2, 0x0F, 0x10, 0x06, 0xF2, 0x0F, 0x5A, 0x46, 0x08,
                   0xF3, 0x0F, 0x2C, 0xC0, 0xC3},
                  regs_with({{6, reinterpret_cast<uint64_t>(doubles)}})) == 4,
          "x86-64 SSE cvtsd2ss memory source");

    // x86 8-bit high-byte registers, shift flags, and INC CF preservation.
    check(run_x86({0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC6, 0xC4, 0x12, 0xC3}) == 0xFFFF12FFULL,
          "x86-64 MOV AH, imm8");
    check(run_x86({0xB8, 0x78, 0x56, 0x34, 0x12, 0x88, 0xE0, 0xC3}) == 0x12345656ULL,
          "x86-64 MOV AL, AH");
    check(run_x86({0xB8, 0, 0, 0, 0x80, 0xC1, 0xE0, 1, 0x72, 5,
                   0xB8, 1, 0, 0, 0, 0xC3}) == 0,
          "x86-64 SHL sets CF");
    check(run_x86({0xB8, 5, 0, 0, 0, 0x83, 0xE8, 10, 0xFE, 0xC0, 0x72, 5,
                   0xB8, 0, 0, 0, 0, 0xC3}) == 0xFFFFFFFCULL,
          "x86-64 INC preserves CF");
}

void test_license_and_runtime_config() {
    std::array<uint8_t, 32> secret{};
    for (size_t i = 0; i < secret.size(); ++i) {
        secret[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    const std::string hwid = tajimari::license::current_hwid();
    check(!hwid.empty(), "hardware identifier is non-empty");

    tajimari::license::SerialSpec spec;
    spec.user_name = "alice";
    spec.email = "a@example.com";
    spec.required_hwid = hwid;
    spec.user_data = {0x01, 0x02, 0xFE};
    const std::string serial = tajimari::license::create_serial(spec, secret);
    check(serial.rfind("TJ1.", 0) == 0, "serial has Tajimari prefix");

    tajimari::license::Date build_date{2026, 6, 1};
    tajimari::license::SerialData data;
    check(tajimari::license::verify_serial(serial, secret, hwid, build_date, 0, data),
          "valid serial verifies");
    check(data.state == tajimari::license::kSerialOk,
          "valid serial state is ok");
    check(data.user_name == "alice" && data.email == "a@example.com" &&
              data.user_data == spec.user_data,
          "serial user fields and data preserved");

    check(!tajimari::license::verify_serial(serial, secret, "other-hwid", build_date, 0, data),
          "wrong hwid rejects serial");
    check((data.state & tajimari::license::kSerialHwidMismatch) != 0,
          "wrong hwid sets kSerialHwidMismatch");

    auto wrong_secret = secret;
    wrong_secret[0] ^= 0x80;
    check(!tajimari::license::verify_serial(serial, wrong_secret, hwid, build_date, 0, data),
          "wrong secret rejects serial");
    check((data.state & tajimari::license::kSerialInvalid) != 0,
          "wrong secret reports kSerialInvalid");

    std::string tampered = serial;
    tampered[tampered.size() - 5] = tampered[tampered.size() - 5] == 'A' ? 'B' : 'A';
    check(!tajimari::license::verify_serial(tampered, secret, hwid, build_date, 0, data),
          "tampered serial rejected");

    auto expired_spec = spec;
    expired_spec.expire = {2000, 1, 1};
    expired_spec.max_build = {2000, 1, 1};
    expired_spec.running_time = 1;
    const std::string restricted = tajimari::license::create_serial(expired_spec, secret);
    check(!tajimari::license::verify_serial(restricted, secret, hwid, build_date, 10, data),
          "restricted serial rejected");
    check((data.state & tajimari::license::kSerialExpired) != 0,
          "expired serial reports kSerialExpired");
    check((data.state & tajimari::license::kSerialBuildExpired) != 0,
          "max-build expired serial reports kSerialBuildExpired");
    check((data.state & tajimari::license::kSerialTimeLimitExceeded) != 0,
          "running-time serial reports kSerialTimeLimitExceeded");

    // Runtime config trailer round-trip.
    tajimari::runtime::Config config;
    config.has_license_secret = true;
    config.license_secret = secret;
    config.has_license_public_key = true;
    config.license_public_key.fill(0x5A);
    config.build_date = build_date;
    config.virtual_files.push_back({"greeting.txt", {'h', 'e', 'l', 'l', 'o', '\n'}});
    std::vector<uint8_t> payload = {0x7F, 'E', 'L', 'F', 1, 2, 3};
    auto combined = tajimari::runtime::append_config(payload, config);
    check(combined.size() > payload.size(), "runtime trailer appended");
    auto extracted = tajimari::runtime::extract_config(combined);
    check(extracted.payload == payload &&
              extracted.config.has_license_secret &&
              extracted.config.license_secret == secret &&
              extracted.config.has_license_public_key &&
              extracted.config.license_public_key == config.license_public_key &&
              extracted.config.virtual_files.size() == 1 &&
              extracted.config.virtual_files[0].name == "greeting.txt" &&
              extracted.config.virtual_files[0].data == config.virtual_files[0].data,
          "runtime trailer round-trips secret, public key, and virtual files");

    // RFC 8032 Ed25519 test vector 1 (empty message) and TJE1 serial round-trip.
    {
        std::vector<uint8_t> seed_bytes;
        check(tajimari::license::hex_decode(
                  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                  seed_bytes) && seed_bytes.size() == 32,
              "Ed25519 RFC seed decodes");
        tajimari::ed25519::Seed seed{};
        std::memcpy(seed.data(), seed_bytes.data(), seed.size());
        auto public_key = tajimari::ed25519::public_key_from_seed(seed);
        check(to_hex(public_key) ==
                  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
              "Ed25519 public key matches RFC 8032 vector");
        auto empty_sig = tajimari::ed25519::sign({}, seed, public_key);
        check(to_hex(empty_sig) ==
                  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
              "Ed25519 signature matches RFC 8032 vector");
        check(tajimari::ed25519::verify({}, empty_sig, public_key),
              "Ed25519 signature verifies");
        std::vector<uint8_t> wrong_message = {1};
        check(!tajimari::ed25519::verify(wrong_message, empty_sig, public_key),
              "Ed25519 rejects modified message");

        std::string ed_serial = tajimari::license::create_serial_ed25519(spec, seed);
        check(ed_serial.rfind("TJE1.", 0) == 0, "Ed25519 serial has TJE1 prefix");
        check(tajimari::license::verify_serial_ed25519(
                  ed_serial, public_key, hwid, build_date, 0, data) &&
                  data.user_name == "alice" && data.user_data == spec.user_data,
              "Ed25519 serial verifies and preserves fields");
        auto other_public = public_key;
        other_public[0] ^= 1;
        check(!tajimari::license::verify_serial_ed25519(
                  ed_serial, other_public, hwid, build_date, 0, data),
              "Ed25519 serial rejects wrong public key");
        std::string wrong_ed = ed_serial;
        wrong_ed[wrong_ed.size() - 3] = wrong_ed[wrong_ed.size() - 3] == 'A' ? 'B' : 'A';
        check(!tajimari::license::verify_serial_ed25519(
                  wrong_ed, public_key, hwid, build_date, 0, data),
              "Ed25519 serial rejects tampering");
    }

    // String scanner and payload string protection.
    {
        std::vector<uint8_t> image = {
            0x7F, 'E', 'L', 'F', 0, 0, 0, 0,
            'h', 'e', 'l', 'l', 'o', ' ', 'w', 'o', 'r', 'l', 'd', 0,
            0x01, 0x02, 'a', 'b', 'c', 0,
            'z', 'z', 'z', 'z', 0};
        tajimari::binary::BinaryInfo image_info;
        image_info.format = tajimari::binary::Format::ELF;
        tajimari::binary::Section rodata;
        rodata.name = ".rodata";
        rodata.file_offset = 8;
        rodata.file_size = rodata.size = image.size() - 8;
        rodata.readable = true;
        image_info.sections.push_back(rodata);

        auto string_ranges = tajimari::runtime::find_string_ranges(image, image_info);
        check(string_ranges.size() == 2 &&
                  string_ranges[0].offset == 8 && string_ranges[0].size == 12 &&
                  string_ranges[1].offset == 26 && string_ranges[1].size == 5,
              "string scanner finds long literals");
        tajimari::runtime::Config cfg;
        cfg.has_payload_key = true;
        cfg.payload_key.fill(0x41);
        cfg.string_ranges = string_ranges;
        auto protected_image = image;
        tajimari::runtime::apply_payload_protection(protected_image, cfg);
        check(protected_image != image &&
                  std::string(protected_image.begin() + 8, protected_image.begin() + 26) !=
                      std::string(image.begin() + 8, image.begin() + 26),
              "string protection hides literal bytes");
        tajimari::runtime::apply_payload_protection(protected_image, cfg);
        check(protected_image == image, "string protection round-trips");
    }

    // Resource scanner and PE .rsrc protection.
    {
        std::vector<uint8_t> pe(64, 0xAB);
        tajimari::binary::BinaryInfo pe_info;
        pe_info.format = tajimari::binary::Format::PE;
        tajimari::binary::Section rsrc;
        rsrc.name = ".rsrc";
        rsrc.file_offset = 16;
        rsrc.file_size = 32;
        pe_info.sections.push_back(rsrc);

        auto ranges = tajimari::runtime::find_resource_ranges(pe, pe_info);
        check(ranges.size() == 1 && ranges[0].offset == 16 && ranges[0].size == 32,
              "resource scanner finds PE .rsrc section");
        tajimari::runtime::Config cfg;
        cfg.has_payload_key = true;
        cfg.payload_key.fill(0x22);
        cfg.resource_ranges = ranges;
        auto protected_pe = pe;
        tajimari::runtime::apply_payload_protection(protected_pe, cfg);
        check(protected_pe[16] != 0xAB || protected_pe[17] != 0xAB,
              "resource protection encrypts .rsrc contents");
        tajimari::runtime::apply_payload_protection(protected_pe, cfg);
        check(protected_pe == pe, "resource protection round-trips");
    }

    // PE .CRT$XCU initializer discovery and neutralization.
    {
        std::vector<uint8_t> pe(0x200, 0);
        tajimari::binary::BinaryInfo pe_info;
        pe_info.format = tajimari::binary::Format::PE;
        pe_info.is_64 = true;
        pe_info.image_base = 0x140000000ULL;
        tajimari::binary::Section crt;
        crt.name = ".CRT$XCU";
        crt.file_offset = 0x100;
        crt.file_size = crt.size = 0x20;
        pe_info.sections.push_back(crt);
        set_u64(pe, 0x100, 0x140001000ULL);
        set_u64(pe, 0x108, 0);
        set_u64(pe, 0x110, 0x140001200ULL);
        auto init_offsets = tajimari::targetvm::init_function_offsets(pe, pe_info);
        check(init_offsets.size() == 2 && init_offsets[0] == 0x1000 &&
                  init_offsets[1] == 0x1200,
              "PE CRT initializer pointers discovered");
        tajimari::targetvm::neutralize_init_arrays(pe, pe_info);
        check(range_is_byte(pe, 0x100, 0x20, 0), "PE CRT initializer sections neutralized");
    }
}

void test_atomics_simd_and_jump_tables() {
    // 1. ARM64 atomics: DMB, LDADDAL, CASAL (hit/miss), CASPAL (128-bit),
    // LDAXR + CLREX + STLXR (fails), LDAXR + STLXR (succeeds), LDAR.
    {
        alignas(16) uint64_t buf[2] = {10, 20};
        uint64_t res = run_arm64({
            0xD5033BBF, 0xD28000A1, 0xF8E10002, 0xD28001E3, 0xD2800544,
            0xC8E3FC04, 0xD2800C65, 0xC8E5FC04, 0xD2800546, 0xD2800287,
            0xD2800C88, 0xD2801909, 0x4866FC08, 0xC85FFC0A, 0xD5033F5F,
            0xD280612B, 0xC80CFC0B, 0xC85FFC0D, 0xC80EFC0B, 0xC8DFFC0F,
            0x8B030040, 0x8B050000, 0x8B0C0000, 0x8B0E0000, 0x8B0F0000,
            0xD65F03C0}, {reinterpret_cast<uint64_t>(buf)});
        check(res == 845 && buf[0] == 777 && buf[1] == 200,
              "ARM64 atomics (LDADDAL/CASAL/CASPAL/LDAXR/CLREX/STLXR/LDAR)");
    }

    // 2. ARM64 NEON, FCSEL, LD1 post-index, RORV W.
    {
        alignas(16) int32_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        uint64_t res = run_arm64({
            0x52800021, 0x52800042, 0x6B02003F, 0x1E601001, 0x1E621002,
            0x1E621C20, 0x1E620C22, 0x1E622800, 0x9E780003, 0x4CDFA004,
            0x4EA58484, 0x4EB1B884, 0x0E043C84, 0x52824685, 0x52800086,
            0x1AC62CA5, 0x12001CA5, 0x8B040060, 0x8B050000, 0xD65F03C0},
            {reinterpret_cast<uint64_t>(data)});
        check(res == 6 + 36 + 35,
              "ARM64 FCSEL, LD1 post-index, NEON ADD/ADDV, RORV W");
    }

    // 3-5. ARM64 UMULH/SMADDL flags, ADC/SBC chains, FMAXNM + NEON NEG/ABS/CMTST.
    check(run_arm64({
        0x528000A0, 0x7100281F, 0xD2FFFFE1, 0x9BC17C22, 0x9B200803,
        0xD28009A4, 0xD2800C85, 0x9A84A0A0, 0x8B030000, 0xD65F03C0}) ==
              (0xFFFE000100000000ULL + 102ULL),
          "ARM64 UMULH and SMADDL preserve architectural flags");
    check(run_arm64({
        0x92800001, 0xD2800022, 0xAB020023, 0xD2800144, 0x9A1F0085,
        0xEB0203E6, 0xD2800287, 0xDA1F00E0, 0x8B050000, 0xD65F03C0}) == 30,
          "ARM64 ADDS+ADC and SUBS+SBC chains");
    check(run_arm64({
        0xD2EFFF01, 0x9E670020, 0x1E611001, 0x1E616802, 0x9E780040,
        0x4F0004A3, 0x6EA0B864, 0x4EA0B884, 0x4EA48C65, 0x0E043C81,
        0x0E043CA2, 0x12000042, 0x8B010000, 0x8B020000, 0xD65F03C0}) == 9,
          "ARM64 scalar FMAXNM and NEON NEG/ABS/CMTST");

    // 6. x86-64 atomics: MFENCE, LOCK XADD, LOCK CMPXCHG, LOCK CMPXCHG16B, LOCK BTS, BSWAP, POPCNT.
    {
        alignas(16) uint64_t buf[2] = {10, 20};
        uint64_t res = run_x86({
            0x0F, 0xAE, 0xF0, 0x48, 0xC7, 0xC0, 0x05, 0x00, 0x00, 0x00,
            0xF0, 0x48, 0x0F, 0xC1, 0x07, 0x49, 0x89, 0xC0, 0x48, 0xC7,
            0xC0, 0x0F, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC1, 0x2A, 0x00,
            0x00, 0x00, 0xF0, 0x48, 0x0F, 0xB1, 0x0F, 0x41, 0x0F, 0x94,
            0xC1, 0x45, 0x0F, 0xB6, 0xC9, 0x48, 0xC7, 0xC0, 0x63, 0x00,
            0x00, 0x00, 0xF0, 0x48, 0x0F, 0xB1, 0x0F, 0x49, 0x89, 0xC2,
            0x48, 0xC7, 0xC0, 0x2A, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC2,
            0x14, 0x00, 0x00, 0x00, 0x48, 0xC7, 0xC3, 0x64, 0x00, 0x00,
            0x00, 0x48, 0xC7, 0xC1, 0xC8, 0x00, 0x00, 0x00, 0xF0, 0x48,
            0x0F, 0xC7, 0x0F, 0x41, 0x0F, 0x94, 0xC3, 0x45, 0x0F, 0xB6,
            0xDB, 0xF0, 0x48, 0x0F, 0xBA, 0x2F, 0x02, 0x0F, 0x92, 0xC1,
            0x0F, 0xB6, 0xC9, 0xB8, 0x04, 0x03, 0x02, 0x01, 0x0F, 0xC8,
            0x25, 0xFF, 0x00, 0x00, 0x00, 0xF3, 0x48, 0x0F, 0xB8, 0xF3,
            0x4C, 0x01, 0xC0, 0x4C, 0x01, 0xC8, 0x4C, 0x01, 0xD0, 0x4C,
            0x01, 0xD8, 0x48, 0x01, 0xC8, 0x48, 0x01, 0xF0, 0x48, 0x03,
            0x07, 0x48, 0x03, 0x47, 0x08, 0xC3},
            regs_with({{7, reinterpret_cast<uint64_t>(buf)}}));
        check(res == 359 && buf[0] == 100 && buf[1] == 200,
              "x86-64 atomics (MFENCE/XADD/CMPXCHG/CMPXCHG16B/BTS/BSWAP/POPCNT)");
    }

    // 7. x86-64 unaligned LOCK XADD exercises alignment-safe mutex fallback.
    {
        uint8_t raw[32] = {};
        uint64_t initial = 10;
        std::memcpy(raw + 1, &initial, sizeof(initial));
        uint64_t old_val = run_x86(
            {0x48, 0xC7, 0xC0, 5, 0, 0, 0, 0xF0, 0x48, 0x0F, 0xC1, 0x07, 0xC3},
            regs_with({{7, reinterpret_cast<uint64_t>(raw + 1)}}));
        uint64_t after = 0;
        std::memcpy(&after, raw + 1, sizeof(after));
        check(old_val == 10 && after == 15,
              "x86-64 unaligned LOCK XADD updates safely without UB");
    }

    // 8. x86-64 PSHUFD upper lanes and PACKSSDW flag preservation.
    {
        alignas(16) int32_t lanes[4] = {10, 20, 30, 40};
        uint64_t res = run_x86(
            {0xF3, 0x0F, 0x6F, 0x07, 0x66, 0x0F, 0x70, 0xC8, 0x1B,
             0x66, 0x0F, 0xFE, 0xC1, 0xF3, 0x0F, 0x7F, 0x07,
             0x8B, 0x47, 0x0C, 0x03, 0x47, 0x08, 0xC3},
            regs_with({{7, reinterpret_cast<uint64_t>(lanes)}}));
        check(res == 100 && lanes[0] == 50 && lanes[1] == 50 &&
                  lanes[2] == 50 && lanes[3] == 50,
              "x86-64 PSHUFD preserves lanes 2 and 3");
    }
    check(run_x86({0xB8, 5, 0, 0, 0, 0x83, 0xF8, 10,
                   0x66, 0x0F, 0x6E, 0xC0, 0x66, 0x0F, 0x6E, 0xC8,
                   0x66, 0x0F, 0x6B, 0xC1, 0x0F, 0x9C, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 1,
          "x86-64 PACKSSDW preserves EFLAGS");

    // 9. scrub_user_code preserves inline jump-table ranges while scrubbing code.
    {
        std::vector<uint8_t> image(128, 0xAA);
        tajimari::binary::BinaryInfo info;
        info.format = tajimari::binary::Format::ELF;
        tajimari::binary::Section text;
        text.name = ".text";
        text.address = text.file_offset = 0x20;
        text.file_size = text.size = 64;
        text.executable = text.readable = true;
        info.sections.push_back(text);

        std::vector<std::pair<uint64_t, uint64_t>> preserved = {{0x30, 0x10}};
        auto scrubbed = image;
        tajimari::targetvm::scrub_user_code(scrubbed, info, 42, preserved);
        check(range_is_byte(scrubbed, 0x30, 0x10, 0xAA),
              "preserved inline jump-table bytes remain intact");
        check((scrubbed[0x20] != 0xAA || scrubbed[0x21] != 0xAA) &&
                  (scrubbed[0x40] != 0xAA || scrubbed[0x41] != 0xAA),
              "non-preserved code bytes around table are scrubbed");
    }

    // 10. x86-64 SSE MOVMSKPS/MOVMSKPD, SSE4.1 PTEST, and ARM64 fixed-point FP conversions.
    {
        struct alignas(16) Masks { float f[4]; double d[2]; };
        Masks m{{-1.0f, 2.0f, -3.0f, 4.0f}, {1.0, -2.0}};
        check(run_x86({0xF3, 0x0F, 0x6F, 0x07, 0xF3, 0x0F, 0x6F, 0x4F, 0x10,
                       0x0F, 0x50, 0xC0, 0x66, 0x0F, 0x50, 0xC9,
                       0xC1, 0xE1, 0x04, 0x09, 0xC8, 0xC3},
                      regs_with({{7, reinterpret_cast<uint64_t>(&m)}})) == 0x25ULL,
              "x86-64 MOVMSKPS and MOVMSKPD extract sign bits");
    }
    {
        const std::vector<uint8_t> ptest_code = {
            0x66, 0x0F, 0x6E, 0xC7, 0x66, 0x0F, 0x6E, 0xCE,
            0x66, 0x0F, 0x38, 0x17, 0xC1, 0x0F, 0x94, 0xC0,
            0x0F, 0x92, 0xC1, 0x0F, 0xB6, 0xC0, 0x0F, 0xB6, 0xC9,
            0xC1, 0xE1, 0x01, 0x09, 0xC8, 0xC3};
        auto run_ptest = [&](uint32_t dst, uint32_t src) {
            return run_x86(ptest_code, regs_with({{6, src}, {7, dst}}));
        };
        check(run_ptest(0x0FU, 0xF0U) == 1ULL, "x86-64 PTEST sets ZF when (dst & src)==0");
        check(run_ptest(0xFFU, 0x0FU) == 2ULL, "x86-64 PTEST sets CF when (~dst & src)==0");
        check(run_ptest(0x00U, 0x00U) == 3ULL, "x86-64 PTEST sets ZF and CF for zero");
        check(run_ptest(0x03U, 0x06U) == 0ULL, "x86-64 PTEST clears ZF and CF");
    }
    check(run_arm64({0x1E42F800U, 0x1E58F400U, 0xD65F03C0U}, {51}) == 102ULL,
          "ARM64 scalar fixed-point SCVTF and FCVTZS #fbits");
}

void test_stripped_elf_main_recovery() {
    auto check_elf_main = [](const std::vector<uint8_t>& elf, uint64_t expected,
                             const char* label) {
        check(tajimari::binary::parse_binary(elf).main_entry_point == expected, label);
    };

    // 1. x86-64 PIE glibc 2.34+ _start with endbr64, RIP-rel lea, GOT-indirect call.
    {
        const uint64_t entry = 0x1530;
        const uint64_t expected_main = 0x10C0;
        std::vector<uint8_t> code = {
            0xF3, 0x0F, 0x1E, 0xFA, 0x31, 0xED, 0x49, 0x89, 0xD1, 0x5E,
            0x48, 0x89, 0xE2, 0x48, 0x83, 0xE4, 0xF0, 0x50, 0x54,
            0x45, 0x31, 0xC0, 0x31, 0xC9, 0x48, 0x8D, 0x3D};
        int32_t disp = static_cast<int32_t>(
            static_cast<int64_t>(expected_main) - static_cast<int64_t>(entry + code.size() + 4));
        append_le(code, static_cast<uint32_t>(disp));
        code.insert(code.end(), {0xFF, 0x15, 0x6F, 0x2A, 0x00, 0x00, 0xF4});
        check_elf_main(
            make_stripped_elf_fixture(3, 62, 0, 0x1000, 0x800, entry, code),
            expected_main,
            "stripped x86-64 PIE ELF recovers main from endbr64/lea/indirect call");
    }

    // 2. x86-64 non-PIE _start variants (mov edi imm32, mov rdi imm32, movabs rdi imm64).
    auto make_x86_exec_start = [](std::vector<uint8_t> prefix, uint64_t imm, bool is64) {
        if (is64) append_le<uint64_t>(prefix, imm);
        else append_le<uint32_t>(prefix, static_cast<uint32_t>(imm));
        prefix.insert(prefix.end(), {0xE8, 0x10, 0, 0, 0, 0xF4});
        return make_stripped_elf_fixture(2, 62, 0x400000, 0x401000, 0x800, 0x401100, prefix);
    };
    check_elf_main(make_x86_exec_start({0x31, 0xED, 0xBF}, 0x00401234U, false),
                   0x00401234ULL, "stripped x86-64 ET_EXEC recovers main from mov edi, imm32");
    check_elf_main(make_x86_exec_start({0x48, 0xC7, 0xC7}, 0x00401300U, false),
                   0x00401300ULL, "stripped x86-64 ET_EXEC recovers main from mov rdi, imm32");
    check_elf_main(make_x86_exec_start({0x48, 0xBF}, 0x00401400ULL, true),
                   0x00401400ULL, "stripped x86-64 ET_EXEC recovers main from movabs rdi, imm64");

    // 3. Rejects GOT-indirect mov rdi, [rip+disp32] and non-executable targets.
    check_elf_main(
        make_stripped_elf_fixture(3, 62, 0, 0x1000, 0x800, 0x1100,
                                  {0x48, 0x8B, 0x3D, 0, 0x10, 0, 0,
                                   0xFF, 0x15, 0x10, 0x10, 0, 0, 0xF4}),
        0, "stripped x86-64 ELF does not treat GOT load as main");
    {
        std::vector<uint8_t> code = {0x48, 0x8D, 0x3D};
        append_le<uint32_t>(code, static_cast<uint32_t>(0x2000 - 0x1107));
        code.insert(code.end(), {0xE8, 0x10, 0, 0, 0, 0xF4});
        check_elf_main(
            make_stripped_elf_fixture(3, 62, 0, 0x1000, 0x800, 0x1100, code, true, 0x2000, 0x100),
            0, "stripped x86-64 ELF rejects non-executable main target");
    }

    // 4. Sectionless ELF falls back to PT_LOAD segments.
    {
        const uint64_t entry = 0x1500;
        const uint64_t expected_main = 0x1200;
        std::vector<uint8_t> code = {0x48, 0x8D, 0x3D};
        int32_t disp = static_cast<int32_t>(
            static_cast<int64_t>(expected_main) - static_cast<int64_t>(entry + 7));
        append_le(code, static_cast<uint32_t>(disp));
        code.insert(code.end(), {0xE8, 0x10, 0, 0, 0, 0xF4});
        check_elf_main(make_stripped_elf_fixture(3, 62, 0, 0, 0, entry, code, false),
                       expected_main, "sectionless stripped x86-64 ELF recovers main via PT_LOAD");
    }

    // 5-6. ARM64 _start: bti c + adrp/add, GOT rejection, adr, and movz/movk.
    check_elf_main(
        make_stripped_elf_fixture(3, 183, 0, 0x1000, 0x1200, 0x2000,
                                  arm64_words({0xD503245FU, 0xD280001DU, 0xD280001EU,
                                               0xAA0003E5U, 0xF94003E1U, 0x910023E2U,
                                               0xF0FFFFE0U, 0x91060000U, 0x94000010U})),
        0x1180ULL, "stripped ARM64 ELF recovers main from bti c + adrp/add + bl");
    check_elf_main(
        make_stripped_elf_fixture(3, 183, 0, 0x1000, 0x1200, 0x2000,
                                  arm64_words({0xF0FFFFE0U, 0xF9401000U, 0x94000010U})),
        0, "stripped ARM64 ELF does not treat GOT load as main");
    check_elf_main(
        make_stripped_elf_fixture(3, 183, 0, 0x1000, 0x1200, 0x2000,
                                  arm64_words({0x10FFF800U, 0x94000010U})),
        0x1F00ULL, "stripped ARM64 ELF recovers main from adr x0 + bl");
    check_elf_main(
        make_stripped_elf_fixture(2, 183, 0x400000, 0x401000, 0x800, 0x401100,
                                  arm64_words({0xD2824000U, 0xF2A00800U, 0x94000010U})),
        0x401200ULL, "stripped ARM64 ELF recovers main from movz/movk + bl");
}

void test_platform_memory_query() {
    uint64_t local = 7;
    tajimari::platform::MemoryRegionInfo info;
    check(tajimari::platform::query_memory_region(&local, &info),
          "stack variable lies in a mapped region");
    uint64_t address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&local));
    check(info.readable && info.writable &&
              address >= info.base && address - info.base < info.size,
          "queried stack region is rw and contains variable");
    check(!tajimari::platform::query_memory_region(nullptr, &info),
          "null address is not mapped");
    check(!tajimari::platform::query_memory_region(&local, nullptr),
          "null region output is rejected");

#if !defined(_WIN32)
    // Concurrent begin_memory_write / end_memory_write on a read-only page must
    // keep the page writable until the last writer releases its scope.
    if (long page_size_value = ::sysconf(_SC_PAGESIZE); page_size_value > 0) {
        size_t page_size = static_cast<size_t>(page_size_value);
        void* mapping = ::mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(mapping != MAP_FAILED, "mmap read-only test page");
        auto* words = static_cast<uint64_t*>(mapping);
        std::memset(mapping, 0, page_size);
        check(::mprotect(mapping, page_size, PROT_READ) == 0,
              "protect test page read-only");

        constexpr size_t kThreads = 8;
        constexpr uint64_t kIters = 100;
        std::atomic<bool> failed{false};
        std::vector<std::thread> workers;
        workers.reserve(kThreads);
        for (size_t t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t]() {
                for (uint64_t i = 1; i <= kIters; ++i) {
                    tajimari::platform::MemoryWriteScope scope;
                    if (!tajimari::platform::begin_memory_write(
                            &words[t], sizeof(uint64_t), &scope)) {
                        failed.store(true);
                        return;
                    }
                    words[t] = (static_cast<uint64_t>(t) << 32) | i;
                    tajimari::platform::end_memory_write(scope);
                }
            });
        }
        for (std::thread& w : workers) w.join();
        check(!failed.load(),
              "concurrent begin_memory_write on read-only page succeeds");
        for (size_t t = 0; t < kThreads; ++t) {
            check(words[t] == ((static_cast<uint64_t>(t) << 32) | kIters),
                  "concurrent read-only page writes preserved");
        }
        tajimari::platform::MemoryRegionInfo after_info;
        check(tajimari::platform::query_memory_region(mapping, &after_info) &&
                  after_info.readable && !after_info.writable,
              "read-only protection restored after all write scopes end");
        ::munmap(mapping, page_size);
    }
#endif

#if defined(__linux__) && defined(MADV_GUARD_INSTALL)
    if (long page_size_value = ::sysconf(_SC_PAGESIZE); page_size_value > 0) {
        size_t page_size = static_cast<size_t>(page_size_value);
        void* mapping = ::mmap(nullptr, page_size * 2, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapping != MAP_FAILED) {
            auto* bytes = static_cast<uint8_t*>(mapping);
            std::memset(bytes, 0x5A, page_size);
            if (::madvise(bytes + page_size, page_size, MADV_GUARD_INSTALL) == 0) {
                std::vector<uint8_t> out(page_size, 0);
                size_t got_ok = tajimari::platform::safe_read_memory(bytes, out.data(), page_size);
                size_t got_guard = tajimari::platform::safe_read_memory(bytes + page_size, out.data(), page_size);
                ::munmap(mapping, page_size * 2);
                check(got_ok == page_size && out[0] == 0x5A && out[page_size - 1] == 0x5A,
                      "safe_read_memory reads readable page before guard page");
                check(got_guard == 0,
                      "safe_read_memory stops cleanly at MADV_GUARD_INSTALL page");
            } else {
                ::munmap(mapping, page_size * 2);
            }
        }
    }
#endif
}

void test_selective_virtualization() {
    // 1. Symbol demangling (C++ Itanium ABI & plain C symbols).
    check(tajimari::targetvm::demangle_symbol("_main") == "_main",
          "plain C symbol left untouched by demangle_symbol");
    check(tajimari::targetvm::demangle_symbol("plain") == "plain",
          "unprefixed symbol left untouched by demangle_symbol");
#if !defined(_WIN32)
    check(tajimari::targetvm::demangle_symbol("_Z13fib_recursivei") == "fib_recursive(int)",
          "demangle_symbol decodes Itanium C++ symbol");
    check(tajimari::targetvm::demangle_symbol("__Z13fib_recursivei") == "fib_recursive(int)",
          "demangle_symbol decodes Mach-O double-underscore C++ symbol");
#endif

    // 2. Mach-O symtab parses named FunctionSymbol entries.
    {
        auto macho_info = tajimari::binary::parse_binary(make_macho_import_fixture());
        bool found_main = false;
        for (const auto& sym : macho_info.functions) {
            if (sym.name == "_main" && sym.address == 0x100000100ULL && sym.is_exported) {
                found_main = true;
            }
        }
        check(found_main, "Mach-O LC_SYMTAB populates named FunctionSymbol");
    }

    // 3. Function discovery, selective ARM64 translation, TJMB v3 round-trip, and selective scrub.
    {
        const auto code = arm64_words({
            // main @ 0x1000 (16 bytes): movz x0, #5; bl +12 (0x1010); nop; ret
            0xD28000A0U, 0x94000003U, 0xD503201FU, 0xD65F03C0U,
            // helper @ 0x1010 (16 bytes): movz x0, #42; nop; nop; ret
            0xD2800540U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
        });
        auto info = make_synthetic_info(Arch::ARM_64, code, 0x1000);
        info.functions.push_back({"_main", 0x1000, 16, true});
        info.functions.push_back({"__Z6helperv", 0x1010, 16, true});
        info.functions.push_back({"ltmp0", 0x1004, 4, false});

        auto discovered = tajimari::targetvm::discover_functions(code, info);
        check(discovered.size() == 2,
              "discover_functions returns 2 real functions and skips ltmp local labels");
        check(discovered[0].address == 0x1000 && discovered[0].size == 16 &&
                  discovered[0].is_entry && discovered[0].can_hook_native,
              "discovered main metadata");
        check(discovered[1].address == 0x1010 && discovered[1].size == 16 &&
                  !discovered[1].is_entry && discovered[1].can_hook_native &&
                  discovered[1].name == "__Z6helperv",
              "discovered helper metadata");

        // Full translation produces backward-compatible TJMB v2.
        auto full_tr = tajimari::targetvm::translate_entry(code, info, 77);
        check(!full_tr.selective, "full translation is non-selective");
        auto full_bundle = tajimari::targetvm::parse_bundle(full_tr.blob);
        check(!full_bundle.selective && full_bundle.entries.size() == 2,
              "full translation emits TJMB v2 bundle");
        check(full_tr.blob.size() >= 6 && full_tr.blob[4] == 2 && full_tr.blob[5] == 0,
              "full translation blob header version is 2");

        // Selective translation of helper only (leaving main native) produces TJMB v3.
        const uint64_t selected[] = {0x1010ULL};
        auto sel_tr = tajimari::targetvm::translate_entry(code, info, 77, selected);
        check(sel_tr.selective && sel_tr.functions.size() == 1 &&
                  sel_tr.functions[0].image_offset == 0x10 &&
                  sel_tr.functions[0].byte_size == 16 &&
                  sel_tr.scrub_ranges.size() == 1 &&
                  sel_tr.scrub_ranges[0].first == 0x10 &&
                  sel_tr.scrub_ranges[0].second == 16,
              "selective translation translates only helper and computes exact scrub range");
        check(sel_tr.blob.size() >= 6 && sel_tr.blob[4] == 3 && sel_tr.blob[5] == 0,
              "selective translation blob header version is 3");

        auto sel_bundle = tajimari::targetvm::parse_bundle(sel_tr.blob);
        check(sel_bundle.selective && sel_bundle.entries.size() == 1 &&
                  sel_bundle.entries[0].image_offset == 0x10 &&
                  sel_bundle.entries[0].byte_size == 16,
              "TJMB v3 bundle round-trips selective flag and entry byte_size");
        check(tajimari::vm::execute_from(sel_bundle.program, sel_bundle.entries[0].vm_entry,
                                         {}, nullptr, 500) == 42,
              "selectively virtualized helper executes to 42");

        // Selective scrubbing overwrites helper while keeping main untouched.
        auto scrubbed = code;
        tajimari::targetvm::scrub_code_ranges(scrubbed, sel_tr.scrub_ranges, 999);
        check(std::equal(code.begin(), code.begin() + 16, scrubbed.begin()),
              "unselected main bytes remain intact after scrub_code_ranges");
        check(!std::equal(code.begin() + 16, code.end(), scrubbed.begin() + 16),
              "selected helper bytes are scrubbed by scrub_code_ranges");

        // Selecting an unmapped address fails cleanly.
        const uint64_t bad_selected[] = {0x9999ULL};
        expect_throws([&] {
            (void)tajimari::targetvm::translate_entry(code, info, 77, bad_selected);
        }, "selecting non-existent function address throws");
    }

    // 4. Tail-branch from selected function to unselected native function (ARM64 + x86-64).
    struct TailReturnBridge : tajimari::vm::NativeBridge {
        uint64_t expected_offset = 0;
        uint64_t return_value = 0;
        mutable bool invoked = false;

        void invoke(uint64_t host_address, std::vector<uint64_t>& registers) const override {
            check(host_address == image_base + expected_offset,
                  "tail-branch bridge called expected unselected function offset");
            invoked = true;
            registers[0] = return_value;
        }
    };

    {
        const auto arm_tail = arm64_words({
            // fn_a @ 0x1000: b 0x1010 (+16 bytes); nop; nop; ret
            0x14000004U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
            // fn_b @ 0x1010: movz x0, #99; nop; nop; ret
            0xD2800C60U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
        });
        auto info = make_synthetic_info(Arch::ARM_64, arm_tail, 0x1000);
        info.functions.push_back({"fn_a", 0x1000, 16, true});
        info.functions.push_back({"fn_b", 0x1010, 16, true});

        const uint64_t selected[] = {0x1000ULL};
        auto tr = tajimari::targetvm::translate_entry(arm_tail, info, 81, selected);
        TailReturnBridge bridge;
        bridge.image_base = info.image_base;
        bridge.expected_offset = 0x10;
        bridge.return_value = 99;
        uint64_t out = tajimari::vm::execute_from(
            tr.program, tr.entry_instruction, {}, nullptr, 1000, &bridge);
        check(bridge.invoked && out == 99,
              "ARM64 tail-branch exiting selected function invokes native bridge");
    }

    {
        std::vector<uint8_t> x86_tail = {
            // fn_a @ 0x1000 (16 bytes): jmp +11 (0x1010); 10x nop; ret
            0xE9, 0x0B, 0x00, 0x00, 0x00,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3,
            // fn_b @ 0x1010 (16 bytes): mov eax, 99; ret; 10x nop
            0xB8, 99, 0, 0, 0, 0xC3,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        };
        auto info = make_synthetic_info(Arch::X86_64, x86_tail, 0x1000);
        info.functions.push_back({"fn_a", 0x1000, 16, true});
        info.functions.push_back({"fn_b", 0x1010, 16, true});

        const uint64_t selected[] = {0x1000ULL};
        auto tr = tajimari::targetvm::translate_entry(x86_tail, info, 83, selected);
        TailReturnBridge bridge;
        bridge.image_base = info.image_base;
        bridge.expected_offset = 0x10;
        bridge.return_value = 99;
        std::vector<uint64_t> regs(tr.program.register_count, 0);
        regs[4] = 0x10000;  // synthetic RSP
        uint64_t out = tajimari::vm::execute_from(
            tr.program, tr.entry_instruction, regs, nullptr, 1000, &bridge);
        check(bridge.invoked && out == 99,
              "x86-64 tail-branch exiting selected function invokes native bridge");
    }
}

void test_mutator_ultra_multivm_v4() {
    // 1. ARM64 native code mutation (MBA, constant splitting, opaque predicates, relocs).
    {
        const auto code = arm64_words({
            // fn @ 0x1000 (28 bytes):
            // movz x0, #10; movz x1, #32; add x0, x0, x1; sub x0, x0, #2;
            // eor x0, x0, #1; bl +16 (0x1024); ret
            0xD2800140U, 0xD2800401U, 0x8B010000U, 0xD1000800U,
            0xD2400000U, 0x94000004U, 0xD65F03C0U,
        });
        auto info = make_synthetic_info(Arch::ARM_64, code, 0x1000);
        auto m1 = tajimari::mutator::mutate_native_function(code, info, 0x1000, code.size(), 101);
        auto m2 = tajimari::mutator::mutate_native_function(code, info, 0x1000, code.size(), 101);
        auto m3 = tajimari::mutator::mutate_native_function(code, info, 0x1000, code.size(), 202);
        check(m1.code.size() > code.size(), "ARM64 mutator expands instruction stream");
        check(m1.code == m2.code, "ARM64 mutator is deterministic for same seed");
        check(m1.code != m3.code, "ARM64 mutator varies with different seed");
        check(!m1.relocs.empty(), "ARM64 mutator emits relocations for BL target");

        // Verify apply_mutated_relocs patches Abs64, Abs64Page, and Rel32 accurately.
        std::vector<uint8_t> buf(32, 0);
        const std::vector<tajimari::mutator::MutatedReloc> relocs = {
            {0, tajimari::mutator::RelocKind::Abs64, 0x1234ULL},
            {8, tajimari::mutator::RelocKind::Abs64Page, 0x2567ULL},
            {16, tajimari::mutator::RelocKind::Rel32, 0x3000ULL},
        };
        tajimari::mutator::apply_mutated_relocs(buf, relocs, 0x100000000ULL, 0x100002000ULL);
        uint64_t v0 = 0, v1 = 0;
        int32_t v2 = 0;
        std::memcpy(&v0, buf.data() + 0, 8);
        std::memcpy(&v1, buf.data() + 8, 8);
        std::memcpy(&v2, buf.data() + 16, 4);
        check(v0 == 0x100001234ULL, "Abs64 reloc patched");
        check(v1 == 0x100002000ULL, "Abs64Page reloc page-aligned");
        check(v2 == static_cast<int32_t>(0x100003000LL - (0x100002000LL + 16 + 4)),
              "Rel32 reloc patched");

        // Out-of-bounds reloc throws cleanly.
        const std::vector<tajimari::mutator::MutatedReloc> bad_reloc = {
            {28, tajimari::mutator::RelocKind::Abs64, 0x100ULL},
        };
        expect_throws([&] {
            tajimari::mutator::apply_mutated_relocs(buf, bad_reloc, 0x100000000ULL, 0x100002000ULL);
        }, "out-of-bounds mutated reloc rejected");
    }

    // 2. x86-64 native code mutation (MBA, constant splitting, Rel32 CALL relocation).
    {
        std::vector<uint8_t> x86_fn = {
            0xB8, 0x0A, 0x00, 0x00, 0x00,  // mov eax, 10
            0x01, 0xC8,                    // add eax, ecx
            0x29, 0xD0,                    // sub eax, edx
            0x31, 0xD8,                    // xor eax, ebx
            0xE8, 0x20, 0x00, 0x00, 0x00,  // call +0x20
            0xC3,                          // ret
        };
        auto info = make_synthetic_info(Arch::X86_64, x86_fn, 0x1000);
        auto m1 = tajimari::mutator::mutate_native_function(x86_fn, info, 0x1000, x86_fn.size(), 303);
        auto m2 = tajimari::mutator::mutate_native_function(x86_fn, info, 0x1000, x86_fn.size(), 404);
        check(m1.code.size() > x86_fn.size(), "x86-64 mutator expands instruction stream");
        check(m1.code != m2.code, "x86-64 mutator varies with seed");
        bool has_call_reloc = false;
        for (const auto& r : m1.relocs) {
            if (r.kind == tajimari::mutator::RelocKind::Abs64 ||
                r.kind == tajimari::mutator::RelocKind::Rel32) {
                has_call_reloc = true;
            }
        }
        check(has_call_reloc, "x86-64 mutator emits relocation for external CALL");
    }

    // 3. Ultra-mode VM IR mutation preserves exact semantics for both register & stack forms.
    {
        const std::string script =
            "mov r0, 17\n"
            "mov r1, 25\n"
            "add r0, r1\n"
            "push r0\n"
            "push 9\n"
            "sub\n"
            "pop r0\n"
            "xor r0, 7\n"
            "ret r0\n";
        const std::string mutated = tajimari::mutator::mutate_vm_script(script, 777);
        check(mutated.size() > script.size(), "Ultra IR mutator expands VM script");
        auto orig_prog = tajimari::vm::parse_blob(tajimari::vm::assemble_script(script, 11));
        auto ultra_prog = tajimari::vm::parse_blob(tajimari::vm::assemble_script(mutated, 11));
        check(ultra_prog.instructions.size() > orig_prog.instructions.size(),
              "Ultra IR produces more VM instructions");
        const uint64_t expected = tajimari::vm::execute(orig_prog, {}, nullptr, 2000);
        const uint64_t actual = tajimari::vm::execute(ultra_prog, {}, nullptr, 4000);
        check(expected == ((17 + 25 - 9) ^ 7) && actual == expected,
              "Ultra mutated VM script computes exact same result");
    }

    // 4. Multi-VM + Mutation + Ultra + Lock-to-Key TJMB v4 round-trip & decryption.
    {
        const auto code = arm64_words({
            // fn0 @ 0x1000 (16 B): movz x0, #11; nop; nop; ret
            0xD2800160U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
            // fn1 @ 0x1010 (16 B): movz x0, #22; nop; nop; ret
            0xD28002C0U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
            // fn2 @ 0x1020 (16 B): movz x0, #33; nop; nop; ret
            0xD2800420U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
            // fn3 @ 0x1030 (16 B): movz x0, #44; nop; nop; ret
            0xD2800580U, 0xD503201FU, 0xD503201FU, 0xD65F03C0U,
        });
        auto info = make_synthetic_info(Arch::ARM_64, code, 0x1000);
        info.functions.push_back({"main", 0x1000, 16, true});
        info.functions.push_back({"fn_virt", 0x1010, 16, true});
        info.functions.push_back({"fn_ultra", 0x1020, 16, true});
        info.functions.push_back({"fn_locked", 0x1030, 16, true});

        const std::array<uint8_t, 32> code_key = tajimari::seeded_bytes<32>(909);
        tajimari::targetvm::TranslateOptions opts;
        opts.seed = 5150;
        opts.vm_count = 3;
        opts.lock_key = code_key;
        opts.rules = {
            {0x1000, tajimari::targetvm::ProtectionMode::Mutation, false},
            {0x1010, tajimari::targetvm::ProtectionMode::Virtualization, false},
            {0x1020, tajimari::targetvm::ProtectionMode::Ultra, false},
            {0x1030, tajimari::targetvm::ProtectionMode::Ultra, true},
        };
        auto tr = tajimari::targetvm::translate_with_options(code, info, opts);
        check(tr.blob.size() >= 6 && tr.blob[4] == 4 && tr.blob[5] == 0,
              "translate_with_options emits TJMB v4");
        auto bundle = tajimari::targetvm::parse_bundle(tr.blob);
        check(bundle.selective, "TJMB v4 preserves selective flag");
        check(bundle.mutated_functions.size() == 1 &&
                  bundle.mutated_functions[0].image_offset == 0x0,
              "TJMB v4 preserves mutated function");
        check(bundle.entries.size() == 2, "TJMB v4 preserves 2 unlocked VM entries");
        check(bundle.vm_count() >= 2, "TJMB v4 carries multiple heterogeneous VM instances");
        check(bundle.locked_functions.size() == 1 &&
                  bundle.locked_functions[0].image_offset == 0x30,
              "TJMB v4 preserves locked function");

        bool saw_ultra_flag = false;
        for (const auto& entry : bundle.entries) {
            const auto& prog = bundle.vm_for(entry.vm_index);
            const uint64_t val =
                tajimari::vm::execute_from(prog, entry.vm_entry, {}, nullptr, 2000);
            if (entry.image_offset == 0x10) {
                check(val == 22, "Multi-VM virtualized fn1 returns 22");
            } else if (entry.image_offset == 0x20) {
                check(val == 33, "Multi-VM ultra fn2 returns 33");
                if ((entry.flags & tajimari::targetvm::ENTRY_FLAG_ULTRA) != 0) {
                    saw_ultra_flag = true;
                }
            }
        }
        check(saw_ultra_flag, "TJMB v4 preserves ENTRY_FLAG_ULTRA");

        // Decrypt locked sub-bundle with right code_key -> returns 44.
        const auto& lf = bundle.locked_functions[0];
        std::vector<uint8_t> plain = lf.encrypted_bundle;
        const auto fn_key =
            tajimari::targetvm::derive_locked_function_key(code_key, lf.image_offset);
        tajimari::crypto::decrypt_bytes(plain, fn_key, lf.nonce);
        auto sub = tajimari::targetvm::parse_bundle(plain);
        check(sub.entries.size() == 1 &&
                  tajimari::vm::execute_from(sub.program, sub.entries[0].vm_entry,
                                             {}, nullptr, 2000) == 44,
              "Locked sub-bundle decrypts and executes to 44 with valid code_key");

        // Wrong code_key fails sub-bundle parse.
        std::array<uint8_t, 32> wrong_key = code_key;
        wrong_key[0] ^= 0xFF;
        std::vector<uint8_t> bad_plain = lf.encrypted_bundle;
        const auto bad_fn_key =
            tajimari::targetvm::derive_locked_function_key(wrong_key, lf.image_offset);
        tajimari::crypto::decrypt_bytes(bad_plain, bad_fn_key, lf.nonce);
        expect_throws([&] { (void)tajimari::targetvm::parse_bundle(bad_plain); },
                      "Wrong code_key fails locked sub-bundle decryption");
    }

    // 5. JIT threaded-code VM Load8/16/32/64 & Store8/16/32/64 (host + bounds-checked + sealed).
    {
        const std::string mem_script =
            "mov r1, 0x0102030405060708\n"
            "mov r9, 0\n"
            "store64 r0, r1, r9\n"
            "mov r2, 0xAABBCCDD\n"
            "mov r10, 8\n"
            "store32 r0, r2, r10\n"
            "mov r3, 0xBEEF\n"
            "mov r11, 12\n"
            "store16 r0, r3, r11\n"
            "mov r4, 0x5A\n"
            "mov r12, 14\n"
            "store8 r0, r4, r12\n"
            "load64 r5, r0, r9\n"
            "load32 r6, r0, r10\n"
            "load16 r7, r0, r11\n"
            "load8 r8, r0, r12\n"
            "add r5, r6\n"
            "add r5, r7\n"
            "add r5, r8\n"
            "ret r5\n";
        const uint64_t expected =
            0x0102030405060708ULL + 0xAABBCCDDULL + 0xBEEFULL + 0x5AULL;
        auto prog = tajimari::vm::parse_blob(tajimari::vm::assemble_script(mem_script, 1337));

        // Direct host-memory threaded-JIT path (memory == nullptr).
        alignas(8) std::array<uint8_t, 32> host_buf{};
        std::vector<uint64_t> regs(prog.register_count, 0);
        regs[0] = reinterpret_cast<uint64_t>(host_buf.data());
        check(tajimari::vm::execute(prog, regs, nullptr, 500) == expected,
              "JIT threaded Load/Store64/32/16/8 matches expected on direct host memory");
        check(host_buf[14] == 0x5A && host_buf[12] == 0xEF && host_buf[13] == 0xBE,
              "JIT threaded stores wrote exact bytes");

        // Sealed (--memory-protection) path on direct host memory.
        auto sealed = prog;
        tajimari::vm::seal_program(sealed, 424242);
        host_buf.fill(0);
        check(tajimari::vm::execute(sealed, regs, nullptr, 500) == expected,
              "Sealed JIT threaded Load/Store matches expected");

        // Bounds-checked VM memory buffer path (memory != nullptr).
        std::vector<uint8_t> sandbox(32, 0);
        tajimari::vm::MemoryWindow win{sandbox.data(), sandbox.size()};
        std::vector<uint64_t> sb_regs(prog.register_count, 0);
        sb_regs[0] = 0;
        check(tajimari::vm::execute(prog, sb_regs, &win, 500) == expected,
              "Bounds-checked Load/Store matches expected");
    }

    // 6. PE64 base relocation processor (IMAGE_REL_BASED_DIR64).
    {
        std::vector<uint8_t> pe(0x3000, 0);
        pe[0] = 'M'; pe[1] = 'Z';
        set_u32(pe, 0x3C, 0x80);
        pe[0x80] = 'P'; pe[0x81] = 'E';
        set_u16(pe, 0x84, 0x8664);       // AMD64
        set_u16(pe, 0x86, 1);            // NumberOfSections
        set_u16(pe, 0x94, 0xF0);         // SizeOfOptionalHeader
        const size_t opt = 0x98;
        set_u16(pe, opt, 0x20B);         // PE32+
        set_u64(pe, opt + 24, 0x140000000ULL);
        set_u32(pe, opt + 108, 16);      // NumberOfRvaAndSizes
        // DataDirectory[5] = BaseReloc @ RVA 0x2000, size 12
        set_u32(pe, opt + 112 + 5 * 8, 0x2000);
        set_u32(pe, opt + 112 + 5 * 8 + 4, 12);
        // Target pointer at RVA 0x1010
        set_u64(pe, 0x1010, 0x140001234ULL);
        // Base relocation block at RVA 0x2000: page RVA 0x1000, block size 12,
        // entry 0 = (IMAGE_REL_BASED_DIR64=10 << 12) | 0x010, entry 1 = 0 (padding)
        set_u32(pe, 0x2000, 0x1000);
        set_u32(pe, 0x2004, 12);
        set_u16(pe, 0x2008, static_cast<uint16_t>((10U << 12) | 0x010U));
        set_u16(pe, 0x200A, 0);

        const size_t applied = tajimari::targetvm::apply_pe_base_relocations(
            pe, 0x140000000ULL, 0x140200000ULL);
        uint64_t relocated = 0;
        std::memcpy(&relocated, pe.data() + 0x1010, 8);
        check(applied == 1 && relocated == 0x140201234ULL,
              "apply_pe_base_relocations shifts DIR64 pointer by image delta");
    }
}

void test_lock_revocation_symbols_project_and_injector() {
    // 1. License v2 code_key & SHA-256 serial revocation blacklist + TJRT v4 round-trip.
    {
        const tajimari::ed25519::Seed priv = tajimari::seeded_bytes<32>(112233);
        const tajimari::ed25519::PublicKey pub = tajimari::ed25519::public_key_from_seed(priv);
        const auto expected_code_key = tajimari::license::derive_code_key(priv);

        tajimari::license::SerialSpec spec;
        spec.user_name = "Alice";
        spec.email = "alice@example.com";
        const std::string serial = tajimari::license::create_serial_ed25519(spec, priv);

        tajimari::license::SerialData ok_data;
        check(tajimari::license::verify_serial_ed25519(
                  serial, pub, "hwid-1", {2026, 1, 1}, 0, ok_data) &&
                  ok_data.state == tajimari::license::kSerialOk &&
                  ok_data.has_code_key && ok_data.code_key == expected_code_key,
              "v2 Ed25519 serial yields exact derived code_key");

        const auto revoked_hash = tajimari::license::serial_hash(serial);
        const std::array<std::array<uint8_t, 32>, 1> blacklist = {revoked_hash};
        tajimari::license::SerialData rev_data;
        check(!tajimari::license::verify_serial_ed25519(
                  serial, pub, "hwid-1", {2026, 1, 1}, 0, rev_data, blacklist) &&
                  (rev_data.state & tajimari::license::kSerialRevoked) != 0 &&
                  !rev_data.has_code_key &&
                  std::all_of(rev_data.code_key.begin(), rev_data.code_key.end(),
                              [](uint8_t b) { return b == 0; }),
              "revoked serial returns kSerialRevoked and zeroes code_key");

        // TJRT v4 serialization round-trip with revocation list, watermark, and memory_crc.
        tajimari::runtime::Config cfg;
        cfg.has_license_public_key = true;
        cfg.license_public_key = pub;
        cfg.build_date = {2026, 12, 29};
        cfg.revoked_serial_hashes.push_back(revoked_hash);
        cfg.watermark = {'A', 'C', 'M', 'E', '-', '2', '0', '2', '6'};
        cfg.memory_crc_enabled = true;
        std::vector<uint8_t> dummy_payload = {1, 2, 3, 4};
        auto with_trailer = tajimari::runtime::append_config(dummy_payload, cfg);
        auto extracted = tajimari::runtime::extract_config(with_trailer);
        const auto& parsed = extracted.config;
        check(extracted.payload == dummy_payload &&
                  parsed.has_license_public_key && parsed.license_public_key == pub &&
                  parsed.revoked_serial_hashes.size() == 1 &&
                  parsed.revoked_serial_hashes[0] == revoked_hash &&
                  parsed.watermark == cfg.watermark && parsed.memory_crc_enabled,
              "TJRT v4 round-trips revoked hashes, obfuscated watermark, and memory_crc_enabled");
    }

    const std::string temp_dir = tajimari::platform::make_temp_directory();
    struct TempGuard {
        std::string dir;
        ~TempGuard() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } guard{temp_dir};

    // 2. External symbol loaders: Apple ld64 .map, GNU ld .map, MSVC .map, and MSF 7.0 .pdb.
    {
        auto pe_info = tajimari::binary::parse_binary(make_pe_fixture());
        auto load_map_str = [&](const std::string& filename, const std::string& content) {
            const std::string p = (std::filesystem::path(temp_dir) / filename).string();
            tajimari::platform::write_file(
                p, std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(content.data()),
                                            content.size()));
            return tajimari::symbols::load_external_symbols(p, pe_info);
        };
        auto s_ld64 = load_map_str(
            "ld64.map", "# Symbols:\n0x00401000\t0x00000010\t[  1] _ld64_helper\n");
        auto s_gnu = load_map_str(
            "gnu.map", "0x0000000000401020                gnu_helper\n");
        auto s_msvc = load_map_str(
            "msvc.map", " 0001:00000030       msvc_helper              0000000000401030 f   obj.obj\n");
        check(s_ld64.size() == 1 && s_ld64[0].name == "_ld64_helper" &&
                  s_gnu.size() == 1 && s_gnu[0].name == "gnu_helper" &&
                  s_msvc.size() == 1 && s_msvc[0].name == "msvc_helper",
              "linker .map loader parses ld64, GNU ld, and MSVC formats");
        std::vector<tajimari::binary::FunctionSymbol> all_syms;
        all_syms.insert(all_syms.end(), s_ld64.begin(), s_ld64.end());
        all_syms.insert(all_syms.end(), s_gnu.begin(), s_gnu.end());
        all_syms.insert(all_syms.end(), s_msvc.begin(), s_msvc.end());
        const size_t merged = tajimari::symbols::merge_external_symbols(pe_info, all_syms);
        check(merged == 3, "merge_external_symbols merges all 3 external symbols");

        // Synthetic MSF 7.0 .pdb (block_size=512, streams 0..4, DBI=stream 3, SymRecs=stream 4).
        constexpr uint32_t kBlk = 512;
        std::vector<uint8_t> pdb(kBlk * 6, 0);
        static constexpr char kMagic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0";
        std::memcpy(pdb.data(), kMagic, 32);
        set_u32(pdb, 32, kBlk);   // block_size
        set_u32(pdb, 40, 6);      // num_blocks
        // Build stream 4 (CodeView S_PUB32 + S_GPROC32 records).
        std::vector<uint8_t> s4;
        // S_PUB32 (0x110E): flags(4) + off(4) + seg(2) + "pdb_pub\0"(8) => rec_len = 2 + 18 = 20
        append_le<uint16_t>(s4, 20);
        append_le<uint16_t>(s4, 0x110EU);
        append_le<uint32_t>(s4, 0);
        append_le<uint32_t>(s4, 0x40);  // offset inside section 1 (.text @ 0x401000)
        append_le<uint16_t>(s4, 1);     // seg 1
        for (char c : std::string("pdb_pub")) s4.push_back(static_cast<uint8_t>(c));
        s4.push_back(0);
        // S_GPROC32 (0x1110): 35-byte header + "pdb_proc\0"(9) => rec_len = 2 + 44 = 46
        append_le<uint16_t>(s4, 46);
        append_le<uint16_t>(s4, 0x1110U);
        const size_t proc_body = s4.size();
        s4.resize(proc_body + 35, 0);
        set_u32(s4, proc_body + 12, 32);    // code_len
        set_u32(s4, proc_body + 28, 0x60);  // offset
        set_u16(s4, proc_body + 32, 1);     // seg 1
        for (char c : std::string("pdb_proc")) s4.push_back(static_cast<uint8_t>(c));
        s4.push_back(0);

        // Stream 3 (DBI header, 64 bytes, sym_record_stream = 4 at offset 20).
        std::vector<uint8_t> s3(64, 0);
        set_u16(s3, 20, 4);

        // Stream directory (5 streams: 0,1,2 empty; 3 in blk 4; 4 in blk 5).
        std::vector<uint8_t> dir;
        append_le<uint32_t>(dir, 5);
        append_le<uint32_t>(dir, 0);
        append_le<uint32_t>(dir, 0);
        append_le<uint32_t>(dir, 0);
        append_le<uint32_t>(dir, static_cast<uint32_t>(s3.size()));
        append_le<uint32_t>(dir, static_cast<uint32_t>(s4.size()));
        append_le<uint32_t>(dir, 4);  // stream 3 block
        append_le<uint32_t>(dir, 5);  // stream 4 block

        set_u32(pdb, 44, static_cast<uint32_t>(dir.size()));  // dir_bytes
        set_u32(pdb, 52, 2);                                  // block_map_addr = block 2
        set_u32(pdb, 2 * kBlk, 3);                            // dir lives in block 3
        std::memcpy(pdb.data() + 3 * kBlk, dir.data(), dir.size());
        std::memcpy(pdb.data() + 4 * kBlk, s3.data(), s3.size());
        std::memcpy(pdb.data() + 5 * kBlk, s4.data(), s4.size());

        const std::string pdb_path = (std::filesystem::path(temp_dir) / "test.pdb").string();
        tajimari::platform::write_file(pdb_path, pdb);
        auto pdb_syms = tajimari::symbols::load_external_symbols(pdb_path, pe_info);
        check(pdb_syms.size() == 2 &&
                  pdb_syms[0].name == "pdb_pub" && pdb_syms[0].address == 0x401040 &&
                  pdb_syms[1].name == "pdb_proc" && pdb_syms[1].address == 0x401060 &&
                  pdb_syms[1].size == 32,
              "MSF 7.0 PDB parser extracts S_PUB32 and S_GPROC32 symbols");
    }

    // 3. .tjproj project save/load round-trip & watermark spec parser.
    {
        tajimari::packager::PackRequest req;
        req.input_path = "/tmp/app";
        req.output_path = "/tmp/app_prot";
        req.symbols_path = "/tmp/app.dSYM";
        req.compress = true;
        req.anti_debug = true;
        req.anti_vm = true;
        req.memory_protection = true;
        req.import_protection = true;
        req.string_protection = true;
        req.vm_count = 4;
        req.default_vm_mode = tajimari::targetvm::ProtectionMode::Ultra;
        req.seed = 4242;
        req.license_public_key = tajimari::seeded_bytes<32>(71);
        req.lock_key = tajimari::seeded_bytes<32>(72);
        req.revoked_serial_hashes.push_back(tajimari::seeded_bytes<32>(73));
        req.watermark = tajimari::project::parse_watermark_spec("hex:cafebabe01");
        req.virtual_files.push_back({"cfg.json", "/tmp/cfg.json"});
        req.function_rules.push_back(
            {0x100001000ULL, tajimari::targetvm::ProtectionMode::Mutation, false});
        req.function_rules.push_back(
            {0x100001200ULL, tajimari::targetvm::ProtectionMode::Ultra, true});

        const std::string proj_path = (std::filesystem::path(temp_dir) / "sample.tjproj").string();
        tajimari::project::save_project(proj_path, req);
        auto loaded = tajimari::project::load_project(proj_path);
        check(loaded.input_path == req.input_path &&
                  loaded.output_path == req.output_path &&
                  loaded.symbols_path == req.symbols_path &&
                  loaded.anti_debug == req.anti_debug &&
                  loaded.memory_protection == req.memory_protection &&
                  loaded.vm_count == req.vm_count &&
                  loaded.default_vm_mode == req.default_vm_mode &&
                  loaded.seed == req.seed &&
                  loaded.license_public_key == req.license_public_key &&
                  loaded.lock_key == req.lock_key &&
                  loaded.revoked_serial_hashes == req.revoked_serial_hashes &&
                  loaded.watermark == req.watermark &&
                  loaded.virtual_files.size() == 1 &&
                  loaded.function_rules.size() == 2 &&
                  loaded.function_rules[0].address == 0x100001000ULL &&
                  loaded.function_rules[1].lock_to_key,
              ".tjproj save/load round-trips full PackRequest");
    }

    // 4. Cross-platform In-Place Injector on synthetic ELF64 & PE64 + watermark scan.
    {
        const auto wm = tajimari::project::parse_watermark_spec("WM-InPlace-Unit");

        // Synthetic ELF64 (ET_EXEC, PT_LOAD + PT_NOTE, 16-byte x86-64 function @ 0x401000).
        std::vector<uint8_t> elf(0x2000, 0);
        elf[0] = 0x7F; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
        elf[4] = 2; elf[5] = 1; elf[6] = 1;
        set_u16(elf, 16, 2);      // ET_EXEC
        set_u16(elf, 18, 62);     // EM_X86_64
        set_u32(elf, 20, 1);
        set_u64(elf, 24, 0x401000);  // e_entry
        set_u64(elf, 32, 64);        // e_phoff
        set_u64(elf, 40, 0x1800);    // e_shoff
        set_u16(elf, 52, 64);        // e_ehsize
        set_u16(elf, 54, 56);        // e_phentsize
        set_u16(elf, 56, 2);         // e_phnum (PT_LOAD + PT_NOTE)
        set_u16(elf, 58, 64);        // e_shentsize
        set_u16(elf, 60, 3);         // e_shnum (null, .text, .shstrtab)
        set_u16(elf, 62, 2);         // e_shstrndx
        // PHDR 0: PT_LOAD @ 0x400000, offset 0, size 0x2000, R|X
        set_u32(elf, 64, 1); set_u32(elf, 68, 5);
        set_u64(elf, 72, 0); set_u64(elf, 80, 0x400000); set_u64(elf, 88, 0x400000);
        set_u64(elf, 96, 0x2000); set_u64(elf, 104, 0x2000); set_u64(elf, 112, 0x1000);
        // PHDR 1: PT_NOTE (convertible)
        set_u32(elf, 120, 4); set_u32(elf, 124, 4);
        // .text @ file 0x1000, VA 0x401000
        const uint8_t fn_bytes[16] = {
            0xB8, 0x2A, 0x00, 0x00, 0x00, 0x01, 0xC8, 0xC3,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        };
        std::memcpy(elf.data() + 0x1000, fn_bytes, 16);
        // .shstrtab @ file 0x1400
        write_bytes(elf, 0x1401, ".text");
        write_bytes(elf, 0x1407, ".shstrtab");
        // SHDR 1 (.text)
        const size_t sh1 = 0x1800 + 64;
        set_u32(elf, sh1 + 0, 1); set_u32(elf, sh1 + 4, 1); set_u64(elf, sh1 + 8, 6);
        set_u64(elf, sh1 + 16, 0x401000); set_u64(elf, sh1 + 24, 0x1000); set_u64(elf, sh1 + 32, 16);
        // SHDR 2 (.shstrtab)
        const size_t sh2 = 0x1800 + 128;
        set_u32(elf, sh2 + 0, 7); set_u32(elf, sh2 + 4, 3);
        set_u64(elf, sh2 + 24, 0x1400); set_u64(elf, sh2 + 32, 32);

        auto elf_info = tajimari::binary::parse_binary(elf);
        auto mf = tajimari::mutator::mutate_native_function(elf, elf_info, 0x401000, 16, 55);
        auto inj = tajimari::injector::inject_mutated_functions(elf, elf_info, {mf}, 55, wm);
        check(tajimari::read_u32(inj.image, 120, "phdr1") == 1 &&
                  tajimari::read_u32(inj.image, 124, "phdr1 flags") == 5,
              "ELF64 in-place injector converts PT_NOTE to executable PT_LOAD");
        check(inj.image[0x1000] == 0xE9 && inj.image[0x1005] == 0xCC,
              "ELF64 original entry patched with JMP rel32 and body scrubbed with INT3");
        auto scan = tajimari::project::scan_watermark(inj.image, wm);
        check(scan.found && scan.matched_expected,
              "ELF64 in-place embedded watermark scanned and matched");

        // Synthetic PE64 (.text @ RVA 0x1000, raw 0x400)
        auto pe = make_pe64_import_fixture();
        set_u32(pe, 0x98 + 32, 0x1000);  // SectionAlignment
        set_u32(pe, 0x98 + 36, 0x200);   // FileAlignment
        set_u32(pe, 0x98 + 56, 0x2000);  // SizeOfImage
        set_u32(pe, 0x98 + 60, 0x400);   // SizeOfHeaders
        std::memcpy(pe.data() + 0x400, fn_bytes, 16);
        auto pe_info = tajimari::binary::parse_binary(pe);
        auto pmf = tajimari::mutator::mutate_native_function(
            pe, pe_info, pe_info.image_base + 0x1000, 16, 66);
        auto pinj = tajimari::injector::inject_mutated_functions(pe, pe_info, {pmf}, 66, wm);
        check(pinj.image.size() > pe.size() &&
                  tajimari::read_u16(pinj.image, 0x86, "PE nsec") == 2,
              "PE64 in-place injector appends .tjm section");
        check(pinj.image[0x400] == 0xE9 && pinj.image[0x405] == 0xCC,
              "PE64 original entry patched with JMP rel32 and scrubbed");
        auto pscan = tajimari::project::scan_watermark(pinj.image, wm);
        check(pscan.found && pscan.matched_expected,
              "PE64 in-place embedded watermark scanned and matched");
    }
}

void test_windows_pe64_pdb_x86_and_demangle() {
    // 1. PE64 .pdata RUNTIME_FUNCTION + UNW_FLAG_CHAININFO parsing & merging.
    {
        std::vector<uint8_t> pe(0x1200, 0);
        pe[0] = 'M';
        pe[1] = 'Z';
        set_u32(pe, 0x3C, 0x80);
        set_u32(pe, 0x80, 0x00004550U);
        const size_t nt = 0x80;
        set_u16(pe, nt + 4, 0x8664);  // AMD64
        set_u16(pe, nt + 6, 3);       // .text, .rdata, .pdata
        set_u16(pe, nt + 20, 240);    // PE32+ optional header size
        const size_t opt = nt + 24;
        set_u16(pe, opt, 0x20B);
        set_u32(pe, opt + 16, 0x1000);             // AddressOfEntryPoint
        set_u64(pe, opt + 24, 0x140000000ULL);     // ImageBase
        set_u32(pe, opt + 32, 0x1000);             // SectionAlignment
        set_u32(pe, opt + 36, 0x200);              // FileAlignment
        set_u32(pe, opt + 56, 0x4000);             // SizeOfImage
        set_u32(pe, opt + 60, 0x400);              // SizeOfHeaders
        set_u32(pe, opt + 108, 16);                // NumberOfRvaAndSizes
        // DataDirectory[3] = Exception Directory (.pdata @ RVA 0x3000, 3 entries = 36 B)
        set_u32(pe, opt + 112 + 3 * 8, 0x3000);
        set_u32(pe, opt + 112 + 3 * 8 + 4, 36);

        const size_t sec0 = opt + 240;
        write_bytes(pe, sec0, ".text");
        set_u32(pe, sec0 + 8, 0x400);
        set_u32(pe, sec0 + 12, 0x1000);
        set_u32(pe, sec0 + 16, 0x400);
        set_u32(pe, sec0 + 20, 0x400);
        set_u32(pe, sec0 + 36, 0x60000020U);

        const size_t sec1 = sec0 + 40;
        write_bytes(pe, sec1, ".rdata");
        set_u32(pe, sec1 + 8, 0x400);
        set_u32(pe, sec1 + 12, 0x2000);
        set_u32(pe, sec1 + 16, 0x400);
        set_u32(pe, sec1 + 20, 0x800);
        set_u32(pe, sec1 + 36, 0x40000040U);

        const size_t sec2 = sec1 + 40;
        write_bytes(pe, sec2, ".pdata");
        set_u32(pe, sec2 + 8, 0x200);
        set_u32(pe, sec2 + 12, 0x3000);
        set_u32(pe, sec2 + 16, 0x200);
        set_u32(pe, sec2 + 20, 0xC00);
        set_u32(pe, sec2 + 36, 0x40000040U);

        // .rdata @ raw 0x800 (RVA 0x2000):
        // UNWIND_INFO #0 @ RVA 0x2000 (v1, flags=0, prolog=4, codes=0)
        pe[0x800] = 0x01;
        pe[0x801] = 0x04;
        // UNWIND_INFO #1 @ RVA 0x2010 (v1, UNW_FLAG_CHAININFO=0x04 -> byte0=0x21,
        // prolog=0, codes=0, chained parent RF = {0x1000, 0x1040, 0x2000})
        pe[0x810] = static_cast<uint8_t>(1U | (0x04U << 3));
        set_u32(pe, 0x814, 0x1000);
        set_u32(pe, 0x818, 0x1040);
        set_u32(pe, 0x81C, 0x2000);
        // UNWIND_INFO #2 @ RVA 0x2030 (v2 with 1 UWOP_EPILOG slot for injector test too)
        pe[0x830] = 0x02;  // version 2, flags 0
        pe[0x831] = 0x04;  // prolog_size = 4
        pe[0x832] = 0x02;  // count_of_codes = 2 (1 UWOP_EPILOG + 1 UWOP_ALLOC_SMALL)
        pe[0x833] = 0x00;
        pe[0x834] = 0x04;  // epilog offset
        pe[0x835] = 0x06;  // UWOP_EPILOG (op=6)
        pe[0x836] = 0x04;  // prolog offset
        pe[0x837] = 0x32;  // UWOP_ALLOC_SMALL (op=2, info=3)

        // .pdata @ raw 0xC00 (RVA 0x3000):
        // RF0: primary [0x1000, 0x1040) -> UW 0x2000
        set_u32(pe, 0xC00, 0x1000);
        set_u32(pe, 0xC04, 0x1040);
        set_u32(pe, 0xC08, 0x2000);
        // RF1: contiguous chained chunk [0x1040, 0x1070) -> UW 0x2010 (chains to 0x1000)
        set_u32(pe, 0xC0C, 0x1040);
        set_u32(pe, 0xC10, 0x1070);
        set_u32(pe, 0xC14, 0x2010);
        // RF2: independent primary [0x1100, 0x1120) -> UW 0x2030
        set_u32(pe, 0xC18, 0x1100);
        set_u32(pe, 0xC1C, 0x1120);
        set_u32(pe, 0xC20, 0x2030);

        auto info = tajimari::binary::parse_binary(pe);
        check(info.functions.size() == 2,
              "PE64 .pdata merges contiguous UNW_FLAG_CHAININFO chunk into root primary");
        bool saw_merged = false;
        bool saw_second = false;
        for (const auto& f : info.functions) {
            if (f.address == 0x140001000ULL && f.size == 0x70) saw_merged = true;
            if (f.address == 0x140001100ULL && f.size == 0x20) saw_second = true;
        }
        check(saw_merged && saw_second,
              "PE64 .pdata records exact merged 0x70 and independent 0x20 function sizes");

        // 2. PE64 inject_pe64 .pdata preservation, v2 UWOP_EPILOG stripping, and GUARD_CF clear.
        set_u16(pe, opt + 70, 0x4160U);  // DllCharacteristics with GUARD_CF (0x4000)
        const uint8_t fn2_code[32] = {
            0x48, 0x83, 0xEC, 0x28,        // sub rsp, 0x28 (4B prolog matching prolog_size=4)
            0xB8, 0x2A, 0x00, 0x00, 0x00,  // mov eax, 42
            0x01, 0xC8,                    // add eax, ecx
            0x48, 0x83, 0xC4, 0x28,        // add rsp, 0x28
            0xC3,                          // ret
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        };
        std::memcpy(pe.data() + 0x500, fn2_code, sizeof(fn2_code));  // RVA 0x1100 -> raw 0x500
        auto pe_info2 = tajimari::binary::parse_binary(pe);
        auto mf2 = tajimari::mutator::mutate_native_function(
            pe, pe_info2, 0x140001100ULL, 32, 919);
        auto inj2 = tajimari::injector::inject_mutated_functions(pe, pe_info2, {mf2}, 919, {});
        const uint16_t dll_chars_after =
            tajimari::read_u16(inj2.image, opt + 70, "dll chars after");
        check((dll_chars_after & 0x4000U) == 0,
              "inject_pe64 clears IMAGE_DLLCHARACTERISTICS_GUARD_CF");
        const uint32_t new_pdata_rva =
            tajimari::read_u32(inj2.image, opt + 136, "new pdata rva");
        const uint32_t new_pdata_sz =
            tajimari::read_u32(inj2.image, opt + 140, "new pdata sz");
        const uint32_t tjm_rva = static_cast<uint32_t>(inj2.injected_va - 0x140000000ULL);
        check(new_pdata_rva >= tjm_rva && new_pdata_sz == 48U,
              "inject_pe64 rebuilds sorted combined .pdata (3 orig + 1 .tjm = 48 B)");
        const size_t new_pdata_foff =
            static_cast<size_t>(inj2.injected_file_offset + (new_pdata_rva - tjm_rva));
        uint32_t prev_begin = 0;
        bool saw_tjm_rf = false;
        for (size_t k = 0; k < 4; ++k) {
            const uint32_t b = tajimari::read_u32(inj2.image, new_pdata_foff + k * 12, "rf b");
            const uint32_t e = tajimari::read_u32(inj2.image, new_pdata_foff + k * 12 + 4, "rf e");
            const uint32_t u = tajimari::read_u32(inj2.image, new_pdata_foff + k * 12 + 8, "rf u");
            check(b >= prev_begin && b < e, "rebuilt .pdata entries are sorted and valid");
            prev_begin = b;
            if (b >= tjm_rva) {
                saw_tjm_rf = true;
                check(u >= tjm_rva, "remapped .tjm UNWIND_INFO resides in .tjm");
                const size_t uw_foff =
                    static_cast<size_t>(inj2.injected_file_offset + (u - tjm_rva));
                check((inj2.image[uw_foff] & 0x07U) == 1U && inj2.image[uw_foff + 2] == 1U,
                      "remapped UNWIND_INFO converted to v1 with UWOP_EPILOG stripped");
            }
        }
        check(saw_tjm_rf, "rebuilt .pdata includes relocated .tjm RUNTIME_FUNCTION");
    }

    // 3. PDB per-module DBI stream S_LPROC32 + S_GPROC32_ID parsing.
    {
        const std::string temp_dir = tajimari::platform::make_temp_directory();
        struct TempGuard {
            std::string dir;
            ~TempGuard() {
                std::error_code ec;
                std::filesystem::remove_all(dir, ec);
            }
        } guard{temp_dir};

        auto pe_info = tajimari::binary::parse_binary(make_pe_fixture());
        constexpr uint32_t kBlk = 512;
        std::vector<uint8_t> pdb(kBlk * 7, 0);
        static constexpr char kMagic[32] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0";
        std::memcpy(pdb.data(), kMagic, 32);
        set_u32(pdb, 32, kBlk);
        set_u32(pdb, 40, 7);

        // Stream 4: global S_PUB32 with mangled name at 0x401080 (size 0).
        std::vector<uint8_t> s4;
        const std::string pub_name = "?static_helper@@YAHXZ";
        append_le<uint16_t>(s4, static_cast<uint16_t>(2 + 10 + pub_name.size() + 1));
        append_le<uint16_t>(s4, 0x110EU);
        append_le<uint32_t>(s4, 0);
        append_le<uint32_t>(s4, 0x80);
        append_le<uint16_t>(s4, 1);
        for (char c : pub_name) s4.push_back(static_cast<uint8_t>(c));
        s4.push_back(0);

        // Stream 5: per-module CodeView stream (4B signature=4 + S_LPROC32 + S_GPROC32_ID).
        std::vector<uint8_t> s5;
        append_le<uint32_t>(s5, 4);  // CV_SIGNATURE_C13
        auto append_proc32 = [&](uint16_t kind, uint32_t off, uint32_t len,
                                 const std::string& name) {
            append_le<uint16_t>(s5, static_cast<uint16_t>(2 + 35 + name.size() + 1));
            append_le<uint16_t>(s5, kind);
            const size_t body = s5.size();
            s5.resize(body + 35, 0);
            set_u32(s5, body + 12, len);
            set_u32(s5, body + 28, off);
            set_u16(s5, body + 32, 1);
            for (char c : name) s5.push_back(static_cast<uint8_t>(c));
            s5.push_back(0);
        };
        append_proc32(0x110FU, 0x80, 48, "static_helper");       // S_LPROC32
        append_proc32(0x1147U, 0xC0, 64, "mod_gproc_id_func");   // S_GPROC32_ID

        // Stream 3: DBI header (64 B) + 1 ModInfo entry pointing to stream 5.
        std::vector<uint8_t> mod_info(64, 0);
        set_u16(mod_info, 34, 5);  // module_sym_stream = 5
        set_u32(mod_info, 36, static_cast<uint32_t>(s5.size()));
        const std::string mod_name = "unit.obj";
        for (char c : mod_name) mod_info.push_back(static_cast<uint8_t>(c));
        mod_info.push_back(0);
        for (char c : mod_name) mod_info.push_back(static_cast<uint8_t>(c));
        mod_info.push_back(0);
        while ((mod_info.size() & 3U) != 0) mod_info.push_back(0);

        std::vector<uint8_t> s3(64, 0);
        set_u16(s3, 20, 4);  // sym_record_stream = 4
        set_u32(s3, 24, static_cast<uint32_t>(mod_info.size()));
        s3.insert(s3.end(), mod_info.begin(), mod_info.end());

        std::vector<uint8_t> dir;
        append_le<uint32_t>(dir, 6);
        append_le<uint32_t>(dir, 0);
        append_le<uint32_t>(dir, 0);
        append_le<uint32_t>(dir, 0);
        append_le<uint32_t>(dir, static_cast<uint32_t>(s3.size()));
        append_le<uint32_t>(dir, static_cast<uint32_t>(s4.size()));
        append_le<uint32_t>(dir, static_cast<uint32_t>(s5.size()));
        append_le<uint32_t>(dir, 4);  // stream 3 block
        append_le<uint32_t>(dir, 5);  // stream 4 block
        append_le<uint32_t>(dir, 6);  // stream 5 block

        set_u32(pdb, 44, static_cast<uint32_t>(dir.size()));
        set_u32(pdb, 52, 2);
        set_u32(pdb, 2 * kBlk, 3);
        std::memcpy(pdb.data() + 3 * kBlk, dir.data(), dir.size());
        std::memcpy(pdb.data() + 4 * kBlk, s3.data(), s3.size());
        std::memcpy(pdb.data() + 5 * kBlk, s4.data(), s4.size());
        std::memcpy(pdb.data() + 6 * kBlk, s5.data(), s5.size());

        const std::string pdb_path = (std::filesystem::path(temp_dir) / "mod_test.pdb").string();
        tajimari::platform::write_file(pdb_path, pdb);
        auto syms = tajimari::symbols::load_external_symbols(pdb_path, pe_info);
        bool saw_static = false;
        bool saw_gproc_id = false;
        for (const auto& sym : syms) {
            if (sym.address == 0x401080ULL && sym.name == "static_helper" && sym.size == 48) {
                saw_static = true;
            }
            if (sym.address == 0x4010C0ULL && sym.name == "mod_gproc_id_func" && sym.size == 64) {
                saw_gproc_id = true;
            }
        }
        check(saw_static && saw_gproc_id,
              "PDB module stream recovers S_LPROC32 (preferring clean name+size) and S_GPROC32_ID");
    }

    // 4. x86-64 CPUID, XGETBV, RDTSC/RDTSCP, INT 0x29, and GS: translation & execution.
    {
        // CPUID leaf 0: xor eax, eax; xor ecx, ecx; cpuid; ret
        const std::vector<uint8_t> cpuid_code = {0x31, 0xC0, 0x31, 0xC9, 0x0F, 0xA2, 0xC3};
        const uint64_t max_leaf = run_x86(cpuid_code);
#if defined(__x86_64__) || defined(_M_X64)
        check(max_leaf >= 1, "x86-64 CPUID leaf 0 returns valid max basic leaf");
#else
        check(max_leaf == 0, "x86-64 CPUID returns safe 0 fallback on non-x86 host");
#endif

        // XGETBV XCR0: xor ecx, ecx; xgetbv; ret
        const std::vector<uint8_t> xgetbv_code = {0x31, 0xC9, 0x0F, 0x01, 0xD0, 0xC3};
        const uint64_t xcr0 = run_x86(xgetbv_code);
#if defined(__x86_64__) || defined(_M_X64)
        check(xcr0 == 0 || (xcr0 & 1ULL) != 0,
              "x86-64 XGETBV returns valid XCR0 mask (or 0 if OSXSAVE disabled)");
#else
        check(xcr0 == 0, "x86-64 XGETBV returns safe 0 fallback on non-x86 host");
#endif

        // RDTSC: rdtsc; shl rdx, 32; or rax, rdx; ret
        const std::vector<uint8_t> rdtsc_code = {
            0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0, 0xC3,
        };
        const uint64_t t1 = run_x86(rdtsc_code);
        const uint64_t t2 = run_x86(rdtsc_code);
#if defined(__x86_64__) || defined(_M_X64)
        check(t1 != 0 && t2 >= t1, "x86-64 RDTSC returns monotonic non-zero ticks");
#else
        check(t1 == 0 && t2 == 0, "x86-64 RDTSC returns 0 fallback on non-x86 host");
#endif

        // INT 0x29 (__fastfail): translates cleanly and traps when executed.
        const std::vector<uint8_t> int29_code = {0xB9, 0x05, 0x00, 0x00, 0x00, 0xCD, 0x29, 0xC3};
        expect_throws([&] { (void)run_x86(int29_code); },
                      "x86-64 INT 0x29 translates to VM trap");

        // GS: segment override (`mov rax, gs:[0x30]` + `add rax, gs:[rcx]`):
        alignas(16) std::array<uint64_t, 16> fake_teb{};
        fake_teb[2] = 0x1111222233334444ULL;  // offset 0x10
        fake_teb[6] = 0x0000111122223333ULL;  // offset 0x30
        const std::vector<uint8_t> gs_code = {
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00,  // mov rax, gs:[0x30]
            0x65, 0x48, 0x03, 0x01,                                // add rax, gs:[rcx]
            0xC3,                                                  // ret
        };
        const uint64_t gs_sum = run_x86(
            gs_code,
            regs_with({{1, 0x10ULL},
                       {26, reinterpret_cast<uint64_t>(fake_teb.data())}}));
        check(gs_sum == fake_teb[6] + fake_teb[2],
              "x86-64 GS: segment loads read via TEB/TLS base register r26");
    }

    // 5. demangle_symbol (MSVC dbghelp on _WIN32 + plain C pass-through everywhere).
    check(tajimari::targetvm::demangle_symbol("locked_secret_compute") == "locked_secret_compute",
          "demangle_symbol leaves plain C symbol unchanged");
#ifdef _WIN32
    {
        const std::string dem = tajimari::targetvm::demangle_symbol("?add_values@math@@YAHHH@Z");
        check(dem.find("math::add_values") != std::string::npos,
              "Windows demangle_symbol undecorates MSVC C++ symbol: " + dem);
    }
#endif
}

void test_elf_eh_frame_and_mutator_guards() {
    // 1. Stripped ELF64 .eh_frame parsing (CIE "zR" + "zPLR", pcrel|sdata4 FDEs,
    //    and .plt FDE filtering so indirectly-called functions keep exact sizes).
    {
        const std::string shstr("\0.plt\0.text\0.eh_frame\0.shstrtab\0", 32);
        const size_t plt_off = 0x800;
        const size_t text_off = 0x1000;
        const size_t eh_off = 0x2000;
        const size_t shstr_off = 0x2200;
        const size_t sh_off = 0x2300;
        std::vector<uint8_t> elf(sh_off + 5 * 64, 0);

        write_elf64_header(elf, 2 /* ET_EXEC */, 62 /* EM_X86_64 */, 0x401000,
                           64, 1, sh_off, 5, 4);
        write_elf64_phdr(elf, 64, 1 /* PT_LOAD */, 5 /* R|X */, 0, 0x400000,
                         elf.size(), elf.size(), 0x1000);
        // Section 0: NULL
        // Section 1: .plt (name @ 1)
        write_elf64_shdr(elf, sh_off + 1 * 64, 1, 1, 6, 0x400800, plt_off, 0x40);
        // Section 2: .text (name @ 6)
        write_elf64_shdr(elf, sh_off + 2 * 64, 6, 1, 6, 0x401000, text_off, 0x100);
        // Section 3: .eh_frame (name @ 12)
        write_elf64_shdr(elf, sh_off + 3 * 64, 12, 1, 2, 0x402000, eh_off, 0x100);
        // Section 4: .shstrtab (name @ 22)
        write_elf64_shdr(elf, sh_off + 4 * 64, 22, 3, 0, 0, shstr_off, shstr.size());
        write_bytes(elf, shstr_off, shstr);

        // Populate .eh_frame records.
        std::vector<uint8_t> eh;
        auto push_record = [&](const std::vector<uint8_t>& body) -> size_t {
            const size_t start = eh.size();
            append_le(eh, static_cast<uint32_t>(body.size()));
            eh.insert(eh.end(), body.begin(), body.end());
            return start;
        };
        auto push_fde = [&](size_t cie_off, uint64_t pc_begin, uint32_t pc_range) {
            const size_t fde_start = eh.size();
            const size_t id_off = fde_start + 4;
            const size_t pc_field_off = fde_start + 8;
            const uint64_t pc_field_va = 0x402000ULL + pc_field_off;
            std::vector<uint8_t> body;
            append_le(body, static_cast<uint32_t>(id_off - cie_off));
            append_le(body, static_cast<int32_t>(
                                static_cast<int64_t>(pc_begin) -
                                static_cast<int64_t>(pc_field_va)));
            append_le(body, static_cast<int32_t>(pc_range));
            push_record(body);
        };

        // CIE 1: version=1, aug="zR", code_align=1, data_align=-8, ra=16, fde_enc=0x1B
        std::vector<uint8_t> cie1;
        append_le(cie1, uint32_t{0});  // cie_id == 0
        cie1.push_back(1);             // version
        cie1.insert(cie1.end(), {'z', 'R', '\0'});
        cie1.push_back(1);     // code alignment factor (ULEB128)
        cie1.push_back(0x78);  // data alignment factor -8 (SLEB128)
        cie1.push_back(16);    // return address register
        cie1.push_back(1);     // augmentation data length
        cie1.push_back(0x1B);  // DW_EH_PE_pcrel | DW_EH_PE_sdata4
        const size_t cie1_off = push_record(cie1);

        push_fde(cie1_off, 0x400800ULL, 0x40U);  // .plt FDE (must be ignored)
        push_fde(cie1_off, 0x401000ULL, 0x30U);  // fn1 @ 0x401000 (48 B)
        push_fde(cie1_off, 0x401030ULL, 0x20U);  // fn2 @ 0x401030 (32 B, indirect target)

        // CIE 2: C++ personality + LSDA + FDE encoding ("zPLR")
        std::vector<uint8_t> cie2;
        append_le(cie2, uint32_t{0});
        cie2.push_back(1);
        cie2.insert(cie2.end(), {'z', 'P', 'L', 'R', '\0'});
        cie2.push_back(1);
        cie2.push_back(0x78);
        cie2.push_back(16);
        cie2.push_back(7);     // aug len: 1 (p_enc) + 4 (p_ptr) + 1 (lsda) + 1 (fde)
        cie2.push_back(0x9B);  // DW_EH_PE_indirect | DW_EH_PE_pcrel | DW_EH_PE_sdata4
        append_le(cie2, int32_t{0x1234});  // dummy personality pointer
        cie2.push_back(0x1B);              // LSDA encoding
        cie2.push_back(0x1B);              // FDE encoding
        const size_t cie2_off = push_record(cie2);

        push_fde(cie2_off, 0x401060ULL, 0x24U);  // fn3 @ 0x401060 (36 B)
        append_le(eh, uint32_t{0});              // zero terminator
        std::memcpy(elf.data() + eh_off, eh.data(), eh.size());
        set_u64(elf, sh_off + 3 * 64 + 32, eh.size());

        // Put simple valid x86-64 code in fn1/fn2/fn3 (plus a cold jump into fn1's interior).
        elf[text_off + 0x00] = 0xC3;
        elf[text_off + 0x30] = 0xC3;
        // fn3 @ 0x401060: jmp 0x401014 (rel32 = 0x401014 - 0x401065 = -0x51)
        elf[text_off + 0x60] = 0xE9;
        set_u32(elf, text_off + 0x61, static_cast<uint32_t>(-0x51));

        const auto info = tajimari::binary::parse_binary(elf);
        std::unordered_map<uint64_t, uint64_t> parsed_sizes;
        for (const auto& f : info.functions) {
            parsed_sizes[f.address] = f.size;
        }
        check(parsed_sizes.count(0x400800ULL) == 0,
              "ELF .eh_frame parser filters out synthetic .plt FDEs");
        check(parsed_sizes[0x401000ULL] == 0x30U &&
                  parsed_sizes[0x401030ULL] == 0x20U &&
                  parsed_sizes[0x401060ULL] == 0x24U,
              "ELF .eh_frame parser recovers exact FDE addresses and sizes for zR and zPLR");

        const auto discovered = tajimari::targetvm::discover_functions(elf, info);
        std::unordered_map<uint64_t, uint64_t> disc_sizes;
        for (const auto& f : discovered) {
            disc_sizes[f.address] = f.size;
        }
        check(disc_sizes[0x401000ULL] == 0x30U &&
                  disc_sizes[0x401030ULL] == 0x20U &&
                  disc_sizes[0x401060ULL] == 0x24U,
              "discover_functions preserves exact .eh_frame bounds on stripped ELF");

        const auto ext_targets = tajimari::mutator::collect_external_branch_targets(
            elf, info, 0x401060ULL, 0x24U);
        check(ext_targets.size() == 1 && ext_targets[0] == 0x401014ULL,
              "collect_external_branch_targets detects external jump into another function's interior");
    }

    // 2. x86-64 mutator indirect jump, intra-function RIP, and REX.W+0x66 guards.
    {
        // Switch-table style `jmp rax` (FF E0) must be rejected.
        const std::vector<uint8_t> jmp_reg = {
            0x48, 0x8D, 0x05, 0x10, 0x01, 0x00, 0x00,  // lea rax, [rip + 0x110]
            0xFF, 0xE0,                                // jmp rax
        };
        auto info_jmp = make_synthetic_info(Arch::X86_64, jmp_reg, 0x1000);
        expect_throws(
            [&] {
                (void)tajimari::mutator::mutate_native_function(
                    jmp_reg, info_jmp, 0x1000, jmp_reg.size(), 701);
            },
            "x86-64 mutator rejects non-RIP indirect jump (FF E0)");

        // External GOT/IAT `jmp qword ptr [rip + 0x100]` (FF 25) stays supported.
        const std::vector<uint8_t> jmp_got = {
            0xFF, 0x25, 0x00, 0x01, 0x00, 0x00,  // jmp qword ptr [rip + 0x100]
            0x90, 0x90,
        };
        auto info_got = make_synthetic_info(Arch::X86_64, jmp_got, 0x1000);
        const auto mf_got = tajimari::mutator::mutate_native_function(
            jmp_got, info_got, 0x1000, jmp_got.size(), 702);
        check(!mf_got.relocs.empty() &&
                  mf_got.relocs[0].kind == tajimari::mutator::RelocKind::Rel32,
              "x86-64 mutator accepts RIP-relative GOT/IAT indirect jump (FF 25)");

        // Intra-function `lea rax, [rip + 1]` pointing inside (0x1000, 0x1010) must be rejected.
        const std::vector<uint8_t> intra_rip = {
            0x48, 0x8D, 0x05, 0x01, 0x00, 0x00, 0x00,  // lea rax, [rip + 1] -> 0x1008
            0xC3, 0x90, 0x90,
        };
        auto info_intra = make_synthetic_info(Arch::X86_64, intra_rip, 0x1000);
        expect_throws(
            [&] {
                (void)tajimari::mutator::mutate_native_function(
                    intra_rip, info_intra, 0x1000, intra_rip.size(), 703);
            },
            "x86-64 mutator rejects intra-function RIP-relative reference");

        // Self-entry `lea rax, [rip - 7]` pointing to 0x1000 (trampoline entry) is allowed.
        const std::vector<uint8_t> self_entry_rip = {
            0x48, 0x8D, 0x05, 0xF9, 0xFF, 0xFF, 0xFF,  // lea rax, [rip - 7] -> 0x1000
            0xC3,
        };
        auto info_self = make_synthetic_info(Arch::X86_64, self_entry_rip, 0x1000);
        const auto mf_self = tajimari::mutator::mutate_native_function(
            self_entry_rip, info_self, 0x1000, self_entry_rip.size(), 704);
        check(!mf_self.relocs.empty(),
              "x86-64 mutator allows RIP-relative reference to function's own entry");

        // REX.W overrides 0x66 on C7 immediate width (4-byte imm32, not 2-byte).
        const std::vector<uint8_t> rex_w_66 = {
            0x66, 0x48, 0xC7, 0xC0, 0x78, 0x56, 0x34, 0x12,  // mov rax, 0x12345678
            0xC3,
        };
        auto info_rex = make_synthetic_info(Arch::X86_64, rex_w_66, 0x1000);
        const auto mf_rex = tajimari::mutator::mutate_native_function(
            rex_w_66, info_rex, 0x1000, rex_w_66.size(), 705);
        check(!mf_rex.code.empty(),
              "x86-64 mutator decodes REX.W + 0x66 C7 immediate as 4 bytes");
    }
}

struct TestCase {
    const char* name;
    void (*function)();
};

}  // namespace

int main() {
    const TestCase cases[] = {
        {"binary parsers", test_binary_parsers},
        {"stripped ELF main recovery", test_stripped_elf_main_recovery},
        {"import name metadata and wiping", test_import_name_metadata_and_wiping},
        {"compression", test_compression},
        {"crypto", test_crypto},
        {"vm", test_vm},
        {"archive", test_archive},
        {"target machine translation", test_target_machine_translation},
        {"selective function virtualization", test_selective_virtualization},
        {"translator extended instructions", test_translator_extended_instructions},
        {"flag semantics and translator fixes", test_flag_semantics_and_translator_fixes},
        {"atomics, SIMD, and inline jump tables", test_atomics_simd_and_jump_tables},
        {"target VM archive", test_target_vm_archive},
        {"footer corruption offsets", test_footer_corruption_offsets},
        {"license and runtime config", test_license_and_runtime_config},
        {"platform memory query", test_platform_memory_query},
        {"mutator, ultra, multi-VM, TJMB v4, threaded JIT, PE64 reloc",
         test_mutator_ultra_multivm_v4},
        {"lock-to-key, revocation, symbols, project, in-place injector",
         test_lock_revocation_symbols_project_and_injector},
        {"windows PE64 .pdata, PDB module stream, x86-64 ExtOps/GS, demangle",
         test_windows_pe64_pdb_x86_and_demangle},
        {"ELF .eh_frame FDEs and x86-64 mutator safety guards",
         test_elf_eh_frame_and_mutator_guards},
    };

    int failures = 0;
    for (const TestCase& test : cases) {
        try {
            test.function();
            std::cout << "[PASS] " << test.name << "\n";
        } catch (const std::exception& error) {
            std::cout << "[FAIL] " << test.name << ": " << error.what() << "\n";
            ++failures;
        }
    }

    std::cout << (failures == 0 ? "All tests passed.\n" : "Tests failed.\n");
    return failures == 0 ? 0 : 1;
}
