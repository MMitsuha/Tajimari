#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <string>
#include <thread>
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
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace {

using tajimari::Error;

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw Error("test assertion failed: " + message);
    }
}

void set_u16(std::vector<uint8_t>& data, size_t offset, uint16_t value) {
    data[offset] = static_cast<uint8_t>(value & 0xFF);
    data[offset + 1] = static_cast<uint8_t>(value >> 8);
}

void set_u32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        data[offset + i] = static_cast<uint8_t>(value >> (i * 8));
    }
}

void set_u64(std::vector<uint8_t>& data, size_t offset, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        data[offset + i] = static_cast<uint8_t>(value >> (i * 8));
    }
}

void set_be32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        data[offset + i] = static_cast<uint8_t>(value >> (24 - i * 8));
    }
}

void write_bytes(std::vector<uint8_t>& data, size_t offset, const std::string& text) {
    for (size_t i = 0; i < text.size(); ++i) {
        data[offset + i] = static_cast<uint8_t>(text[i]);
    }
}

std::vector<uint8_t> make_pe_fixture() {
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
    set_u64(data, opt + 24, 0x400000);     // image base
    set_u32(data, opt + 108, 16);          // number of data directories
    // Export directory is empty; import directory points into the raw section.
    set_u32(data, opt + 112, 0);
    set_u32(data, opt + 112 + 4, 0);
    set_u32(data, opt + 112 + 8, 0x1200);
    set_u32(data, opt + 112 + 12, 40);

    const size_t section_table = opt + 240;
    write_bytes(data, section_table, ".text");
    set_u32(data, section_table + 8, 0x400);       // virtual size
    set_u32(data, section_table + 12, 0x1000);     // virtual address
    set_u32(data, section_table + 16, 0x400);      // raw size
    set_u32(data, section_table + 20, 0x400);      // raw offset
    set_u32(data, section_table + 36, 0x60000020U); // code | exec | read

    // Import descriptor at RVA 0x1200 -> raw offset 0x600.
    set_u32(data, 0x600, 0x1220);      // OriginalFirstThunk
    set_u32(data, 0x604, 0);
    set_u32(data, 0x608, 0);
    set_u32(data, 0x60C, 0x1240);      // library name RVA
    set_u32(data, 0x610, 0x1260);      // FirstThunk

    // Terminating second descriptor at 0x614 (already zero).
    write_bytes(data, 0x640, "KERNEL32.dll\0");

    // Thunk table at raw offset 0x620.
    set_u32(data, 0x620, 0x1280);
    set_u32(data, 0x624, 0);

    // IMAGE_IMPORT_BY_NAME at raw offset 0x680.
    set_u16(data, 0x680, 0);
    write_bytes(data, 0x682, "ExitProcess\0");

    return data;
}

std::vector<uint8_t> make_elf_fixture() {
    std::string shstr;
    shstr.push_back(0);
    shstr += ".text";
    shstr.push_back(0);
    shstr += ".shstrtab";
    shstr.push_back(0);
    const size_t name_text = 1;
    const size_t name_shstr = 7;

    const size_t shstr_offset = 248;
    const size_t text_offset = 265;
    std::vector<uint8_t> data(text_offset + 32, 0);

    data[0] = 0x7F;
    data[1] = 'E';
    data[2] = 'L';
    data[3] = 'F';
    data[4] = 2;  // ELF64
    data[5] = 1;  // little-endian
    set_u16(data, 16, 2);            // ET_EXEC
    set_u16(data, 18, 62);           // EM_X86_64
    set_u64(data, 24, 0x401000);     // entry
    set_u64(data, 32, 64);           // program header offset
    set_u64(data, 40, 120);          // section header offset
    set_u16(data, 54, 56);           // program header entry size
    set_u16(data, 56, 1);            // one program header
    set_u16(data, 58, 64);           // section header entry size
    set_u16(data, 60, 2);            // two sections
    set_u16(data, 62, 1);            // shstrtab index

    // Program header at 64.
    set_u32(data, 64, 1);            // PT_LOAD
    set_u32(data, 68, 5);            // PF_R | PF_X
    set_u64(data, 72, 0);            // p_offset
    set_u64(data, 80, 0x400000);     // p_vaddr
    set_u64(data, 96, data.size());  // p_filesz
    set_u64(data, 104, data.size()); // p_memsz
    set_u64(data, 112, 0x1000);      // p_align

    // Section .text at 120.
    set_u32(data, 120, static_cast<uint32_t>(name_text));
    set_u32(data, 124, 1);           // SHT_PROGBITS
    set_u64(data, 128, 6);           // SHF_ALLOC | SHF_EXECINSTR
    set_u64(data, 136, 0x401000);
    set_u64(data, 144, text_offset);
    set_u64(data, 152, 32);
    set_u64(data, 176, 16);          // entsize (unused)

    // Section .shstrtab at 184.
    set_u32(data, 184, static_cast<uint32_t>(name_shstr));
    set_u32(data, 188, 3);           // SHT_STRTAB
    set_u64(data, 192, 0);
    set_u64(data, 200, 0);
    set_u64(data, 208, shstr_offset);
    set_u64(data, 216, shstr.size());

    write_bytes(data, shstr_offset, shstr);
    return data;
}

std::vector<uint8_t> make_macho_fixture() {
    std::vector<uint8_t> data(208, 0);

    set_u32(data, 0, 0xFEEDFACF);        // MH_MAGIC_64
    set_u32(data, 4, 0x0100000C);        // CPU_TYPE_ARM64
    set_u32(data, 8, 0);
    set_u32(data, 12, 2);                // MH_EXECUTE
    set_u32(data, 16, 2);                // two load commands
    set_u32(data, 20, 176);              // sizeofcmds = 152 + 24
    set_u32(data, 24, 0);
    set_u32(data, 28, 0);

    const size_t segment = 32;
    set_u32(data, segment, 0x19);        // LC_SEGMENT_64
    set_u32(data, segment + 4, 152);
    write_bytes(data, segment + 8, "__TEXT");
    set_u64(data, segment + 24, 0x100000000);  // vmaddr
    set_u64(data, segment + 32, 208);          // vmsize
    set_u64(data, segment + 40, 0);            // fileoff
    set_u64(data, segment + 48, 208);          // filesize
    set_u32(data, segment + 56, 7);            // maxprot
    set_u32(data, segment + 60, 5);            // initprot: R | X
    set_u32(data, segment + 64, 1);            // nsects
    set_u32(data, segment + 68, 0);

    const size_t section = segment + 72;
    write_bytes(data, section, ".text");
    write_bytes(data, section + 16, "__TEXT");
    set_u64(data, section + 32, 0x100000100);
    set_u64(data, section + 40, 64);
    set_u32(data, section + 48, 0);
    set_u32(data, section + 64, 0x80000000U);  // S_ATTR_PURE_INSTRUCTIONS

    const size_t main_command = 184;
    set_u32(data, main_command, 0x80000028U);  // LC_MAIN
    set_u32(data, main_command + 4, 24);
    set_u64(data, main_command + 8, 0x100);
    set_u64(data, main_command + 16, 0);
    return data;
}

std::vector<uint8_t> make_fat_macho_fixture() {
    auto thin = make_macho_fixture();
    std::vector<uint8_t> fat(28, 0);
    fat[0] = 0xCA;
    fat[1] = 0xFE;
    fat[2] = 0xBA;
    fat[3] = 0xBE;
    set_be32(fat, 4, 1);                // one architecture
    set_be32(fat, 8, 0x0100000C);       // ARM64
    set_be32(fat, 12, 0);
    set_be32(fat, 16, 28);              // slice offset
    set_be32(fat, 20, static_cast<uint32_t>(thin.size()));
    set_be32(fat, 24, 0);
    fat.insert(fat.end(), thin.begin(), thin.end());
    return fat;
}

std::vector<uint8_t> make_macho_zerofill_fixture() {
    std::vector<uint8_t> data(288, 0);

    set_u32(data, 0, 0xFEEDFACF);        // MH_MAGIC_64
    set_u32(data, 4, 0x0100000C);        // CPU_TYPE_ARM64
    set_u32(data, 8, 0);
    set_u32(data, 12, 2);                // MH_EXECUTE
    set_u32(data, 16, 2);                // two load commands
    set_u32(data, 20, 256);              // sizeofcmds = 232 + 24
    set_u32(data, 24, 0);
    set_u32(data, 28, 0);

    const size_t segment = 32;
    set_u32(data, segment, 0x19);        // LC_SEGMENT_64
    set_u32(data, segment + 4, 232);     // 72 + 2 * 80
    write_bytes(data, segment + 8, "__TEXT");
    set_u64(data, segment + 24, 0x100000000);  // vmaddr
    set_u64(data, segment + 32, 0x2000);       // vmsize
    set_u64(data, segment + 40, 0);            // fileoff
    set_u64(data, segment + 48, 288);          // filesize
    set_u32(data, segment + 56, 7);            // maxprot
    set_u32(data, segment + 60, 5);            // initprot: R | X
    set_u32(data, segment + 64, 2);            // nsects
    set_u32(data, segment + 68, 0);

    const size_t text_section = segment + 72;
    write_bytes(data, text_section, ".text");
    write_bytes(data, text_section + 16, "__TEXT");
    set_u64(data, text_section + 32, 0x100000100);
    set_u64(data, text_section + 40, 64);
    set_u32(data, text_section + 48, 0);
    set_u32(data, text_section + 64, 0x80000000U);  // S_ATTR_PURE_INSTRUCTIONS

    const size_t bss_section = text_section + 80;
    write_bytes(data, bss_section, "__bss");
    write_bytes(data, bss_section + 16, "__DATA");
    set_u64(data, bss_section + 32, 0x100001000);
    set_u64(data, bss_section + 40, 0x1000);
    set_u32(data, bss_section + 48, 0x4000);  // offset past EOF for zerofill
    set_u32(data, bss_section + 64, 0x1);     // S_ZEROFILL

    const size_t main_command = 32 + 232;
    set_u32(data, main_command, 0x80000028U);  // LC_MAIN
    set_u32(data, main_command + 4, 24);
    set_u64(data, main_command + 8, 0x100);
    set_u64(data, main_command + 16, 0);
    return data;
}

std::vector<uint8_t> make_pe64_import_fixture() {
    std::vector<uint8_t> data(0x800, 0);
    data[0] = 'M';
    data[1] = 'Z';
    set_u32(data, 0x3C, 0x80);
    set_u32(data, 0x80, 0x00004550U);

    const size_t nt = 0x80;
    set_u16(data, nt + 4, 0x8664);     // AMD64
    set_u16(data, nt + 6, 1);          // one section
    set_u16(data, nt + 20, 240);       // PE32+ optional header size
    set_u32(data, nt + 22, 0);

    const size_t opt = nt + 24;
    set_u16(data, opt, 0x20B);
    set_u32(data, opt + 16, 0x1000);          // entry RVA
    set_u64(data, opt + 24, 0x140000000ULL);  // image base
    set_u32(data, opt + 108, 16);             // data directories
    // Import directory at RVA 0x1200, size 40.
    set_u32(data, opt + 112 + 8, 0x1200);
    set_u32(data, opt + 112 + 12, 40);

    const size_t section_table = opt + 240;
    write_bytes(data, section_table, ".text");
    set_u32(data, section_table + 8, 0x400);
    set_u32(data, section_table + 12, 0x1000);
    set_u32(data, section_table + 16, 0x400);
    set_u32(data, section_table + 20, 0x400);
    set_u32(data, section_table + 36, 0x60000020U);

    // Descriptor at raw 0x600 (RVA 0x1200).
    set_u32(data, 0x600, 0x1220);      // OriginalFirstThunk
    set_u32(data, 0x604, 0);
    set_u32(data, 0x608, 0);
    set_u32(data, 0x60C, 0x1240);      // library name RVA
    set_u32(data, 0x610, 0x1220);      // FirstThunk

    // 64-bit thunk table at raw 0x620: two names then an ordinal.
    set_u64(data, 0x620, 0x1280);
    set_u64(data, 0x628, 0x1290);
    set_u64(data, 0x630, 0x8000000000000005ULL);
    set_u64(data, 0x638, 0);

    write_bytes(data, 0x640, "KERNEL32.dll\0");
    set_u16(data, 0x680, 0);
    write_bytes(data, 0x682, "ExitProcess\0");
    set_u16(data, 0x690, 0);
    write_bytes(data, 0x692, "Sleep\0");
    return data;
}


std::vector<uint8_t> make_elf_import_fixture() {
    const std::string shstr = std::string("\0.text\0.dynsym\0.dynstr\0.shstrtab\0", 33);
    const size_t shstr_offset = 0x480;
    const size_t text_offset = 0x400;
    const size_t dynsym_offset = 0x420;
    const size_t dynstr_offset = 0x460;
    std::vector<uint8_t> data(0x4C0, 0);

    data[0] = 0x7F;
    data[1] = 'E';
    data[2] = 'L';
    data[3] = 'F';
    data[4] = 2;  // ELF64
    data[5] = 1;  // little-endian
    set_u16(data, 16, 3);            // ET_DYN
    set_u16(data, 18, 62);           // EM_X86_64
    set_u64(data, 24, 0x1000);       // entry
    set_u64(data, 40, 64);           // section header offset
    set_u16(data, 54, 56);           // program header entry size
    set_u16(data, 56, 0);            // no program headers
    set_u16(data, 58, 64);           // section header entry size
    set_u16(data, 60, 5);            // five sections
    set_u16(data, 62, 4);            // shstrtab index

    auto section = [&](size_t index, uint32_t name, uint32_t type,
                       uint64_t flags, uint64_t address, uint64_t offset,
                       uint64_t size, uint32_t link, uint64_t entsize) {
        size_t at = 64 + index * 64;
        set_u32(data, at, name);
        set_u32(data, at + 4, type);
        set_u64(data, at + 8, flags);
        set_u64(data, at + 16, address);
        set_u64(data, at + 24, offset);
        set_u64(data, at + 32, size);
        set_u32(data, at + 40, link);
        set_u64(data, at + 56, entsize);
    };
    section(1, 1, 1, 6, 0x1000, text_offset, 16, 0, 0);       // .text
    section(2, 7, 11, 2, 0x1100, dynsym_offset, 48, 3, 24);   // .dynsym
    section(3, 15, 3, 2, 0x1200, dynstr_offset, 16, 0, 0);    // .dynstr
    section(4, 23, 3, 0, 0, shstr_offset, shstr.size(), 0, 0); // .shstrtab

    // dynsym[1]: undefined global function "printf".
    set_u32(data, dynsym_offset + 24, 1);
    data[dynsym_offset + 24 + 4] = 0x12;  // STB_GLOBAL | STT_FUNC
    // .dynstr: "\0printf\0puts\0"
    write_bytes(data, dynstr_offset, std::string("\0printf\0puts\0", 13));
    write_bytes(data, shstr_offset, shstr);
    return data;
}

std::vector<uint8_t> make_macho_import_fixture() {
    std::vector<uint8_t> data(0x400, 0);
    set_u32(data, 0, 0xFEEDFACF);  // MH_MAGIC_64
    set_u32(data, 4, 0x0100000C);  // CPU_TYPE_ARM64
    set_u32(data, 8, 0);
    set_u32(data, 12, 2);          // MH_EXECUTE
    set_u32(data, 16, 3);          // three load commands
    set_u32(data, 20, 152 + 72 + 24);

    const size_t text_segment = 32;
    set_u32(data, text_segment, 0x19);  // LC_SEGMENT_64
    set_u32(data, text_segment + 4, 152);
    write_bytes(data, text_segment + 8, "__TEXT");
    set_u64(data, text_segment + 24, 0x100000000);
    set_u64(data, text_segment + 32, 0x2000);
    set_u64(data, text_segment + 40, 0);
    set_u64(data, text_segment + 48, 0x400);
    set_u32(data, text_segment + 56, 7);
    set_u32(data, text_segment + 60, 5);
    set_u32(data, text_segment + 64, 1);
    set_u32(data, text_segment + 68, 0);

    const size_t text_section = text_segment + 72;
    write_bytes(data, text_section, ".text");
    write_bytes(data, text_section + 16, "__TEXT");
    set_u64(data, text_section + 32, 0x100000100);
    set_u64(data, text_section + 40, 0x100);
    set_u32(data, text_section + 48, 0x100);
    set_u32(data, text_section + 64, 0x80000000U);

    const size_t linkedit_segment = 184;
    set_u32(data, linkedit_segment, 0x19);  // LC_SEGMENT_64
    set_u32(data, linkedit_segment + 4, 72);
    write_bytes(data, linkedit_segment + 8, "__LINKEDIT");
    set_u64(data, linkedit_segment + 24, 0x100001000);
    set_u64(data, linkedit_segment + 32, 0x1000);
    set_u64(data, linkedit_segment + 40, 0x200);
    set_u64(data, linkedit_segment + 48, 0x200);
    set_u32(data, linkedit_segment + 56, 7);
    set_u32(data, linkedit_segment + 60, 1);
    set_u32(data, linkedit_segment + 64, 0);
    set_u32(data, linkedit_segment + 68, 0);

    const size_t symtab_command = 256;
    set_u32(data, symtab_command, 0x2);  // LC_SYMTAB
    set_u32(data, symtab_command + 4, 24);
    set_u32(data, symtab_command + 8, 0x300);   // symoff
    set_u32(data, symtab_command + 12, 2);      // nsyms
    set_u32(data, symtab_command + 16, 0x200);  // stroff
    set_u32(data, symtab_command + 20, 0x20);   // strsize

    // String table: index 1 = "_printf", index 16 = "_main".
    write_bytes(data, 0x201, "_printf");
    write_bytes(data, 0x210, "_main");

    // Symbol 0: undefined external "_printf".
    set_u32(data, 0x300, 1);
    data[0x304] = 0x01;  // N_EXT | N_UNDF
    // Symbol 1: defined external "_main" in section 1.
    set_u32(data, 0x310, 16);
    data[0x314] = 0x0F;  // N_EXT | N_SECT
    data[0x315] = 1;
    set_u64(data, 0x318, 0x100000100);
    return data;
}

void test_import_name_metadata_and_wiping() {
    {
        auto pe = make_pe_fixture();
        auto info = tajimari::binary::parse_binary(pe);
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
        bool cleared = true;
        for (size_t i = 0; i < 13; ++i) cleared = cleared && loaded[0x1240 + i] == 0;
        for (size_t i = 0; i < 12; ++i) cleared = cleared && loaded[0x1282 + i] == 0;
        check(cleared, "PE import names wiped in memory");
        check(loaded[0x1240 - 1] == 0xCC && loaded[0x1282 + 12] == 0xCC,
              "PE wipe stays inside recorded ranges");
    }
    {
        auto pe64 = make_pe64_import_fixture();
        auto info = tajimari::binary::parse_binary(pe64);
        check(info.import_name_ranges.size() == 3,
              "PE64 records library and named import ranges");
        check(info.import_name_ranges[0].offset == 0x1240,
              "PE64 library range offset");
        check(info.import_name_ranges[1].offset == 0x1282 &&
                  info.import_name_ranges[1].size == 12,
              "PE64 first function range");
        check(info.import_name_ranges[2].offset == 0x1292 &&
                  info.import_name_ranges[2].size == 6,
              "PE64 second function range");
    }
    {
        auto elf = make_elf_import_fixture();
        auto info = tajimari::binary::parse_binary(elf);
        check(info.imports.size() == 1 && info.imports[0].name == "printf",
              "ELF import parsed from dynsym");
        check(info.import_name_ranges.size() == 1,
              "ELF records dynstr import range");
        check(info.import_name_ranges[0].offset == 0x1201 &&
                  info.import_name_ranges[0].size == 7,
              "ELF dynstr range");
        std::vector<uint8_t> loaded(0x1400, 0xAA);
        write_bytes(loaded, 0x1201, "printf");
        tajimari::targetvm::wipe_import_names(
            info, reinterpret_cast<uint64_t>(loaded.data()));
        bool cleared = loaded[0x1200] == 0xAA && loaded[0x1208] == 0xAA;
        for (size_t i = 0; i < 7; ++i) cleared = cleared && loaded[0x1201 + i] == 0;
        check(cleared, "ELF import name wiped in memory");
    }
    {
        auto macho = make_macho_import_fixture();
        auto info = tajimari::binary::parse_binary(macho);
        check(info.imports.size() == 1 && info.imports[0].name == "_printf",
              "Mach-O import parsed from symtab");
        check(info.import_name_ranges.size() == 1,
              "Mach-O records strtab import range");
        check(info.import_name_ranges[0].offset == 0x1001 &&
                  info.import_name_ranges[0].size == 8,
              "Mach-O strtab range");
        std::vector<uint8_t> loaded(0x2000, 0x55);
        write_bytes(loaded, 0x1001, "_printf");
        tajimari::targetvm::wipe_import_names(
            info, reinterpret_cast<uint64_t>(loaded.data()));
        bool cleared = loaded[0x1000] == 0x55 && loaded[0x1009] == 0x55;
        for (size_t i = 0; i < 8; ++i) cleared = cleared && loaded[0x1001 + i] == 0;
        check(cleared, "Mach-O import name wiped in memory");
    }
}

void test_binary_parsers() {
    auto pe = make_pe_fixture();
    auto pe_info = tajimari::binary::parse_binary(pe);
    check(pe_info.format == tajimari::binary::Format::PE, "PE detected");
    check(pe_info.architecture == tajimari::binary::Architecture::X86_64, "PE architecture");
    check(pe_info.is_executable, "PE executable flag");
    check(pe_info.entry_point == 0x401000, "PE entry point");
    check(pe_info.sections.size() == 1, "PE section count");
    check(pe_info.sections[0].name == ".text", "PE section name");
    check(pe_info.sections[0].executable, "PE section executable");
    check(pe_info.imports.size() == 1, "PE import count");
    check(pe_info.imports[0].library == "KERNEL32.dll", "PE import library");
    check(pe_info.imports[0].name == "ExitProcess", "PE import name");

    auto elf = make_elf_fixture();
    auto elf_info = tajimari::binary::parse_binary(elf);
    check(elf_info.format == tajimari::binary::Format::ELF, "ELF detected");
    check(elf_info.architecture == tajimari::binary::Architecture::X86_64, "ELF architecture");
    check(elf_info.is_executable, "ELF executable flag");
    check(elf_info.entry_point == 0x401000, "ELF entry point");
    check(elf_info.sections.size() == 2, "ELF section count");
    check(elf_info.sections[0].name == ".text", "ELF section name");
    check(elf_info.sections[0].executable, "ELF section executable");
    check(elf_info.sections[1].name == ".shstrtab", "ELF shstrtab name");

    auto macho = make_macho_fixture();
    auto macho_info = tajimari::binary::parse_binary(macho);
    check(macho_info.format == tajimari::binary::Format::MachO, "Mach-O detected");
    check(macho_info.architecture == tajimari::binary::Architecture::ARM_64, "Mach-O architecture");
    check(macho_info.is_executable, "Mach-O executable flag");
    check(macho_info.image_base == 0x100000000ULL, "Mach-O image base");
    check(macho_info.entry_point == 0x100000100ULL, "Mach-O entry point");
    check(macho_info.sections.size() == 1, "Mach-O section count");
    check(macho_info.sections[0].name == ".text", "Mach-O section name");
    check(macho_info.sections[0].executable, "Mach-O section executable");

    auto fat = make_fat_macho_fixture();
    auto fat_info = tajimari::binary::parse_binary(fat);
    check(fat_info.format == tajimari::binary::Format::MachO, "fat Mach-O detected");
    check(fat_info.architecture == tajimari::binary::Architecture::ARM_64, "fat Mach-O architecture");
    check(fat_info.entry_point == 0x100000100ULL, "fat Mach-O entry point");

    auto zerofill = make_macho_zerofill_fixture();
    auto zerofill_info = tajimari::binary::parse_binary(zerofill);
    check(zerofill_info.sections.size() == 2, "Mach-O zerofill section count");
    check(zerofill_info.sections[1].name == "__bss", "Mach-O zerofill section name");
    check(zerofill_info.sections[1].file_size == 0,
          "Mach-O zerofill section has no file bytes");

    bool threw = false;
    auto pe64 = make_pe64_import_fixture();
    auto pe64_info = tajimari::binary::parse_binary(pe64);
    check(pe64_info.format == tajimari::binary::Format::PE, "PE64 detected");
    check(pe64_info.is_64, "PE64 is 64-bit");
    check(pe64_info.imports.size() == 3, "PE64 reads 64-bit thunk table");
    check(pe64_info.imports[0].name == "ExitProcess", "PE64 first import");
    check(pe64_info.imports[1].name == "Sleep", "PE64 second import");
    check(pe64_info.imports[2].by_ordinal && pe64_info.imports[2].ordinal == 5,
          "PE64 ordinal import");

    auto elf_no_names = make_elf_fixture();
    set_u16(elf_no_names, 62, 0);  // e_shstrndx = SHN_UNDEF
    auto elf_no_names_info = tajimari::binary::parse_binary(elf_no_names);
    check(elf_no_names_info.format == tajimari::binary::Format::ELF,
          "ELF without shstrtab detected");
    check(elf_no_names_info.sections.size() == 2,
          "ELF without shstrtab still lists sections");
    check(elf_no_names_info.sections[0].name.empty(),
          "ELF without shstrtab leaves names empty");

    auto bad_macho = make_macho_fixture();
    set_u32(bad_macho, 32 + 4, 40);  // LC_SEGMENT_64 cmdsize < 72
    threw = false;
    try {
        tajimari::binary::parse_binary(bad_macho);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "Mach-O undersized segment command rejected");

    auto bad_macho_range = make_macho_fixture();
    set_u32(bad_macho_range, 32 + 4, 400);  // extends past sizeofcmds
    threw = false;
    try {
        tajimari::binary::parse_binary(bad_macho_range);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "Mach-O command past sizeofcmds rejected");

    auto small_optional = make_pe_fixture();
    set_u16(small_optional, 0x80 + 20, 96);  // only room for directory count
    threw = false;
    try {
        tajimari::binary::parse_binary(small_optional);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "PE optional header without data directories rejected");

    try {
        tajimari::binary::parse_binary(std::span<const uint8_t>{});
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "empty input rejected");

    std::vector<uint8_t> truncated_pe = pe;
    truncated_pe.resize(0x89);
    threw = false;
    try {
        tajimari::binary::parse_binary(truncated_pe);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "truncated PE rejected");
}

void test_compression() {
    std::vector<uint8_t> empty;
    auto empty_compressed = tajimari::compress::lzss_compress(empty);
    check(tajimari::compress::lzss_decompress(empty_compressed, 0).empty(),
          "empty compression round-trip");

    std::vector<uint8_t> repeated;
    for (int i = 0; i < 400; ++i) {
        repeated.push_back(static_cast<uint8_t>("Tajimari payload pattern "[(i % 25)]));
    }
    auto compressed = tajimari::compress::lzss_compress(repeated);
    check(compressed.size() < repeated.size(), "repetitive data compresses");
    auto restored = tajimari::compress::lzss_decompress(compressed, repeated.size());
    check(restored == repeated, "repetitive compression round-trip");

    std::vector<uint8_t> random_data(1024);
    uint64_t state = 123456789ULL;
    for (size_t i = 0; i < random_data.size(); ++i) {
        random_data[i] = static_cast<uint8_t>(tajimari::splitmix64(state) & 0xFF);
    }
    auto random_compressed = tajimari::compress::lzss_compress(random_data);
    auto random_restored = tajimari::compress::lzss_decompress(
        random_compressed, random_data.size());
    check(random_restored == random_data, "random compression round-trip");

    bool threw = false;
    try {
        tajimari::compress::lzss_decompress(compressed, repeated.size() + 1);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "wrong expected size rejected");

    std::vector<uint8_t> with_trailing = compressed;
    with_trailing.push_back(0xAA);
    threw = false;
    try {
        tajimari::compress::lzss_decompress(with_trailing, repeated.size());
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "trailing compressed bytes rejected");

    threw = false;
    try {
        tajimari::compress::lzss_decompress(compressed, 1ULL << 40);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "impossible uncompressed size rejected");
}

void test_crypto() {
    tajimari::crypto::Key key = tajimari::seeded_bytes<32>(42);
    tajimari::crypto::Nonce nonce = tajimari::seeded_bytes<12>(99);

    std::vector<uint8_t> original(257);
    for (size_t i = 0; i < original.size(); ++i) {
        original[i] = static_cast<uint8_t>("ChaCha20 stream"[(i % 15)]);
    }

    std::vector<uint8_t> encrypted = original;
    tajimari::crypto::encrypt_bytes(encrypted, key, nonce);
    check(encrypted != original, "encryption changes data");

    std::vector<uint8_t> decrypted = encrypted;
    tajimari::crypto::decrypt_bytes(decrypted, key, nonce);
    check(decrypted == original, "ChaCha20 round-trip");

    // RFC 8439 block reference: key 00..1f, nonce 000000090000004a00000000.
    tajimari::crypto::Key rfc_key{};
    for (size_t i = 0; i < rfc_key.size(); ++i) {
        rfc_key[i] = static_cast<uint8_t>(i);
    }
    tajimari::crypto::Nonce rfc_nonce{0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    std::vector<uint8_t> keystream(128, 0);
    tajimari::crypto::encrypt_bytes(keystream, rfc_key, rfc_nonce);
    static const std::string expected =
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
        "0a88837739d7bf4ef8ccacb0ea2bb9d69d56c394aa351dfda5bf459f0a2e9fe8"
        "e721f89255f9c486bf21679c683d4f9c5cf2fa27865526005b06ca374c86af3b";
    std::string actual;
    static constexpr char digits[] = "0123456789abcdef";
    for (uint8_t byte : keystream) {
        actual.push_back(digits[(byte >> 4) & 0xF]);
        actual.push_back(digits[byte & 0xF]);
    }
    check(actual == expected, "ChaCha20 RFC 8439 block vector");

    // SHA-256 reference vector for "abc".
    std::vector<uint8_t> abc = {'a', 'b', 'c'};
    auto digest = tajimari::crypto::sha256(abc);
    std::string digest_hex;
    for (uint8_t byte : digest) {
        digest_hex.push_back(digits[(byte >> 4) & 0xF]);
        digest_hex.push_back(digits[byte & 0xF]);
    }
    check(digest_hex ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 reference vector");

    {
        const std::string key = "key";
        const std::string message =
            "The quick brown fox jumps over the lazy dog";
        std::array<uint8_t, 32> mac = tajimari::crypto::hmac_sha256(
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(key.data()), key.size()),
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(message.data()),
                message.size()));
        const std::string expected_hex =
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8";
        check(tajimari::license::hex_encode(
                  std::span<const uint8_t>(mac.data(), mac.size())) ==
                  expected_hex,
              "HMAC-SHA256 matches RFC 4231 test vector");
    }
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
    // Arithmetic and branch semantics.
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
    check(program.register_count == 4, "VM register count");
    check(program.instructions.size() > 0, "VM instruction count");
    check(tajimari::vm::execute(program, {}) == 0,
          "VM arithmetic and branch result");

    // Serialization round-trip: serialize(parse(blob)) must reproduce the blob.
    auto serialized = tajimari::vm::serialize_program(program);
    check(serialized == blob, "VM blob serialization round-trip");

    // Randomization changes bytecode while preserving semantics.
    auto other_blob = tajimari::vm::assemble_script(arithmetic_script, 8);
    check(other_blob != blob, "VM handler randomization changes bytecode");
    auto other_program = tajimari::vm::parse_blob(other_blob);
    check(tajimari::vm::execute(other_program, {}) == 0,
          "randomized VM program still executes");

    // Native semantic handler paths for bitwise/logical/rotate/sign-shift ops.
    {
        auto run_script = [](const char* script) -> uint64_t {
            auto script_blob = tajimari::vm::assemble_script(script, 19);
            auto script_program = tajimari::vm::parse_blob(script_blob);
            return tajimari::vm::execute(script_program, {});
        };
        check(run_script(R"(
mov r0, 0xF0
and r0, 0x3C
or r0, 0x0F
nor r0, 0xF0
ret r0
)") == 0xFFFFFFFFFFFFFF00ULL, "native handler and/or/nor semantics");
        check(run_script(R"(
mov r0, 0xFF
rol r0, 8
ror r0, 4
mov r1, 0x0F0F
nand r0, r1
sar r0, 4
ret r0
)") == 0xFFFFFFFFFFFFFF0FULL,
              "native handler nand/rotate/sar semantics");
    }

    // Call/return stack.
    const char* call_script = R"(
mov r0, 4
call twice
ret r0
twice:
add r0, r0
ret
)";
    auto call_blob = tajimari::vm::assemble_script(call_script, 11);
    auto call_program = tajimari::vm::parse_blob(call_blob);
    check(tajimari::vm::execute(call_program, {}) == 8, "VM call/ret semantics");

    // Memory store/load and 32-bit width.
    const char* memory_script = R"(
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
)";
    auto memory_blob = tajimari::vm::assemble_script(memory_script, 13);
    auto memory_program = tajimari::vm::parse_blob(memory_blob);
    std::vector<uint8_t> memory_bytes(8, 0);
    uint64_t base = reinterpret_cast<uint64_t>(memory_bytes.data());
    tajimari::vm::MemoryWindow window{memory_bytes.data(), memory_bytes.size(), base};
    std::array<uint64_t, 1> memory_registers{base};
    check(tajimari::vm::execute(memory_program, memory_registers, &window) == 0,
          "VM store/load semantics");
    check(memory_bytes[0] == 0x78 && memory_bytes[1] == 0x56 &&
          memory_bytes[2] == 0x34 && memory_bytes[3] == 0x12,
          "VM little-endian store");

    // Virtualized FNV-1a integrity guard.
    auto guard_blob = tajimari::vm::assemble_script(GUARD_SCRIPT, 17);
    auto guard_program = tajimari::vm::parse_blob(guard_blob);
    std::vector<uint8_t> payload = {0, 1, 2, 3, 255, 42, 7};
    uint64_t payload_base = reinterpret_cast<uint64_t>(payload.data());
    tajimari::vm::MemoryWindow payload_window{
        payload.data(), payload.size(), payload_base};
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
    std::vector<uint64_t> bad_size(guard_program.register_count, 0);
    bad_size[0] = payload_base;
    bad_size[1] = payload.size() + 100;
    bad_size[5] = expected_hash;
    bool threw = false;
    try {
        tajimari::vm::execute(guard_program, bad_size, &payload_window, 1024);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "VM memory window bounds enforced");

    const char* infinite_loop = "loop:\njmp loop\n";
    auto loop_program = tajimari::vm::parse_blob(
        tajimari::vm::assemble_script(infinite_loop, 19));
    threw = false;
    try {
        tajimari::vm::execute(loop_program, {}, nullptr, 50);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "VM step budget enforced");

    const char* underflow_script = "pop r0\nret r0\n";
    auto underflow_program = tajimari::vm::parse_blob(
        tajimari::vm::assemble_script(underflow_script, 21));
    threw = false;
    try {
        tajimari::vm::execute(underflow_program, {}, nullptr, 50);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "VM stack underflow detected");

    // Blob corruption checks.
    std::vector<uint8_t> truncated = blob;
    truncated.pop_back();
    threw = false;
    try {
        tajimari::vm::parse_blob(truncated);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "truncated VM blob rejected");

    std::vector<uint8_t> trailing = blob;
    trailing.push_back(0);
    threw = false;
    try {
        tajimari::vm::parse_blob(trailing);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "trailing bytes in VM blob rejected");

    std::vector<uint8_t> bad_magic = blob;
    bad_magic[0] ^= 1;
    threw = false;
    try {
        tajimari::vm::parse_blob(bad_magic);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "invalid VM magic rejected");

    // VMP-style encoding: handler slots, rolling keys, randomized stream
    // direction, split immediates, and full round-trip for every operand kind.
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
              "VMP-style blob round-trips for all operand kinds");
        check(decoded.handlers.size() == 250,
              "parsed program exposes the opaque handler slot registry");
        if (decoded.backward_direction) {
            saw_backward = true;
        } else {
            saw_forward = true;
        }
    }
    check(saw_forward && saw_backward,
          "randomized bytecode direction covers forward and backward streams");

    // Every single-byte mutation of a VMP-style blob must be rejected.
    std::vector<uint8_t> tamper_blob =
        tajimari::vm::assemble_script("mov r0, 1\nret r0\n", 31);
    bool all_rejected = true;
    for (size_t offset = 0; offset < tamper_blob.size(); ++offset) {
        std::vector<uint8_t> mutated = tamper_blob;
        mutated[offset] ^= 0x5A;
        bool rejected = false;
        try {
            (void)tajimari::vm::parse_blob(mutated);
        } catch (const Error&) {
            rejected = true;
        }
        if (!rejected) {
            all_rejected = false;
            break;
        }
    }
    check(all_rejected, "tampered VMP-style blobs are rejected");

    // Memory sealing keeps execution semantics while obfuscating the decoded
    // instruction array and handler descriptor table in memory.
    auto seal_source = tajimari::vm::parse_blob(
        tajimari::vm::assemble_script("mov r0, 40\nadd r0, 2\nret r0\n", 47));
    check(tajimari::vm::execute(seal_source, {}) == 42,
          "unsealed program executes before sealing");
    auto sealed = seal_source;
    tajimari::vm::seal_program(sealed, 0x123456789ABCDEF1ULL);
    check(sealed.instruction_key != 0, "sealed program records its key state");
    check(sealed.instructions[0].immediate !=
              seal_source.instructions[0].immediate ||
              static_cast<uint8_t>(sealed.instructions[0].kind) !=
                  static_cast<uint8_t>(seal_source.instructions[0].kind),
          "sealing obfuscates decoded instruction fields");
    check(tajimari::vm::execute(sealed, {}) == 42,
          "sealed program executes transparently");
    bool serialize_sealed_rejected = false;
    try {
        (void)tajimari::vm::serialize_program(sealed);
    } catch (const Error&) {
        serialize_sealed_rejected = true;
    }
    check(serialize_sealed_rejected, "serializing a sealed program is rejected");
}

void test_archive() {
    std::vector<uint8_t> shell(256);
    for (size_t i = 0; i < shell.size(); ++i) {
        shell[i] = static_cast<uint8_t>(i);
    }

    std::vector<uint8_t> target;
    for (int i = 0; i < 500; ++i) {
        target.push_back(static_cast<uint8_t>("Tajimari executable payload "[(i % 28)]));
    }
    target.push_back(0);

    tajimari::pack::PackOptions options;
    options.compress = true;
    options.virtualize = true;
    options.anti_debug = false;
    options.seed = 12345;

    auto packed = tajimari::pack::create_pack(shell, target, options);
    auto footer_opt = tajimari::pack::parse_footer(packed);
    check(footer_opt.has_value(), "pack footer present");
    const auto& footer = footer_opt.value();
    check(footer.payload_offset == shell.size(), "payload offset");
    check(footer.original_size == target.size(), "original size");
    check(footer.flags & tajimari::pack::FLAG_COMPRESSED, "compressed flag");
    check(footer.flags & tajimari::pack::FLAG_VM, "VM flag");
    check(!(footer.flags & tajimari::pack::FLAG_ANTI_DEBUG), "anti-debug flag");
    check(footer.key != tajimari::seeded_bytes<32>(12345),
          "archive key is wrapped rather than stored raw");

    auto unpacked = tajimari::pack::unpack(packed);
    check(unpacked.payload == target, "archive payload round-trip");
    check(unpacked.footer.fnv_hash == tajimari::fnv1a64(target), "archive hash");

    // The key is bound to the shell image: mutating a shell byte while keeping
    // a valid footer must break key unwrapping.
    {
        std::vector<uint8_t> shell_changed = packed;
        shell_changed[0] ^= 0x5A;
        bool threw = false;
        try {
            (void)tajimari::pack::unpack(shell_changed);
        } catch (const Error&) {
            threw = true;
        }
        check(threw, "shell-bound archive key rejects shell tampering");
    }

    // Determinism with an explicit seed.
    auto packed2 = tajimari::pack::create_pack(shell, target, options);
    check(packed == packed2, "seeded packing is deterministic");

    // Corruption of payload bytes must be rejected.
    std::vector<uint8_t> corrupted = packed;
    corrupted[static_cast<size_t>(footer.payload_offset)] ^= 0x5A;
    bool threw = false;
    try {
        tajimari::pack::unpack(corrupted);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "corrupted payload rejected");

    // Corruption of the footer hash must be rejected.
    std::vector<uint8_t> bad_hash = packed;
    size_t footer_base = bad_hash.size() - tajimari::pack::FOOTER_SIZE;
    bad_hash[footer_base + 64] ^= 1;
    threw = false;
    try {
        tajimari::pack::unpack(bad_hash);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "corrupted footer hash rejected");

    // A VM blob present without the VM flag is rejected as inconsistent.
    {
        std::vector<uint8_t> inconsistent = packed;
        size_t base = inconsistent.size() - tajimari::pack::FOOTER_SIZE;
        uint16_t flags = static_cast<uint16_t>(
            inconsistent[base + 6] | (inconsistent[base + 7] << 8));
        flags = static_cast<uint16_t>(flags & ~tajimari::pack::FLAG_VM);
        inconsistent[base + 6] = static_cast<uint8_t>(flags & 0xFF);
        inconsistent[base + 7] = static_cast<uint8_t>(flags >> 8);
        threw = false;
        try {
            (void)tajimari::pack::unpack(inconsistent);
        } catch (const Error&) {
            threw = true;
        }
        check(threw, "VM blob without VM flag rejected");
    }
    {
        std::vector<uint8_t> unknown_flags = packed;
        size_t base = unknown_flags.size() - tajimari::pack::FOOTER_SIZE;
        unknown_flags[base + 7] |= 0x80;
        threw = false;
        try {
            (void)tajimari::pack::unpack(unknown_flags);
        } catch (const Error&) {
            threw = true;
        }
        check(threw, "unknown archive flags rejected");
    }

    // No VM / no compression paths.
    tajimari::pack::PackOptions plain;
    plain.compress = false;
    plain.virtualize = false;
    plain.anti_debug = true;
    plain.seed = 54321;
    auto plain_packed = tajimari::pack::create_pack(shell, target, plain);
    auto plain_footer = tajimari::pack::parse_footer(plain_packed);
    check(plain_footer.has_value(), "plain pack footer");
    check(plain_footer->flags == tajimari::pack::FLAG_ANTI_DEBUG,
          "plain pack flags");
    check(plain_footer->payload_size == target.size(), "plain payload size");
    auto plain_unpacked = tajimari::pack::unpack(plain_packed);
    check(plain_unpacked.payload == target, "plain archive round-trip");

    // Files without a footer return nullopt.
    check(!tajimari::pack::parse_footer(shell).has_value(), "no footer detected");
}

void test_footer_corruption_offsets() {
    std::vector<uint8_t> shell(64, 1);
    std::vector<uint8_t> target = {1, 2, 3, 4, 5};
    tajimari::pack::PackOptions options;
    options.virtualize = false;
    options.compress = false;
    options.seed = 77;
    auto packed = tajimari::pack::create_pack(shell, target, options);

    size_t base = packed.size() - tajimari::pack::FOOTER_SIZE;
    std::vector<uint8_t> bad = packed;
    set_u64(bad, base + 8, 100000);  // payload_offset beyond file
    bool threw = false;
    try {
        tajimari::pack::unpack(bad);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "footer payload offset bounds checked");
}

std::vector<uint8_t> make_x86_arithmetic() {
    // mov rax, 5; mov rbx, 7; add rax, rbx; sub rax, 3; ret
    std::vector<uint8_t> code;
    auto imm64 = [&](uint64_t value) {
        for (int i = 0; i < 8; ++i) code.push_back(static_cast<uint8_t>(value >> (i * 8)));
    };
    code.push_back(0x48); code.push_back(0xB8); imm64(5);         // mov rax, 5
    code.push_back(0x48); code.push_back(0xBB); imm64(7);         // mov rbx, 7
    code.push_back(0x48); code.push_back(0x03); code.push_back(0xC3);  // add rax, rbx
    code.push_back(0x48); code.push_back(0x83); code.push_back(0xE8); code.push_back(0x03); // sub rax, 3
    code.push_back(0xC3);                                        // ret
    return code;
}

std::vector<uint8_t> make_x86_branch() {
    // mov eax, 2; sub eax, 2; je <ret>; mov eax, 99; ret
    std::vector<uint8_t> code;
    code.push_back(0xB8); code.push_back(0x02); code.push_back(0); code.push_back(0); code.push_back(0);
    code.push_back(0x83); code.push_back(0xE8); code.push_back(0x02);
    code.push_back(0x74); code.push_back(0x05);  // je +5: current len 11 -> target 16
    code.push_back(0xB8); code.push_back(0x63); code.push_back(0); code.push_back(0); code.push_back(0);
    code.push_back(0xC3);
    return code;
}

std::vector<uint8_t> make_x86_signed_branch() {
    // mov eax, 0xffffffff; cmp eax, 0; jl <ret>; mov eax, 2; ret
    std::vector<uint8_t> code;
    code.push_back(0xB8); code.push_back(0xFF); code.push_back(0xFF);
    code.push_back(0xFF); code.push_back(0xFF);
    code.push_back(0x83); code.push_back(0xF8); code.push_back(0x00);
    code.push_back(0x7C); code.push_back(0x05);  // JL +5: current len 10 -> target 15
    code.push_back(0xB8); code.push_back(0x02); code.push_back(0); code.push_back(0); code.push_back(0);
    code.push_back(0xC3);
    return code;
}

std::vector<uint8_t> make_arm64_arithmetic() {
    std::vector<uint8_t> code;
    auto push_u32 = [&](uint32_t word) {
        for (int i = 0; i < 4; ++i) code.push_back(static_cast<uint8_t>(word >> (i * 8)));
    };
    push_u32(0xD28000E0U);  // movz x0, #7
    push_u32(0xD28000E1U);  // movz x1, #3
    push_u32(0x91000400U);  // add x0, x0, #1
    push_u32(0xD65F03C0U);  // ret
    return code;
}

std::vector<uint8_t> make_arm64_multifunction() {
    std::vector<uint8_t> code;
    auto push_u32 = [&](uint32_t word) {
        for (int i = 0; i < 4; ++i) code.push_back(static_cast<uint8_t>(word >> (i * 8)));
    };
    push_u32(0xD28000A0U);  // movz x0, #5 (main)
    push_u32(0x94000002U);  // bl helper (+2 instructions)
    push_u32(0xD65F03C0U);  // ret
    push_u32(0xD28000E0U);  // movz x0, #7 (helper)
    push_u32(0xD65F03C0U);  // ret
    return code;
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
        uint64_t result = tajimari::vm::execute_from(
            *program, it->second, registers, nullptr, 1000, this);
        registers[0] = result;
    }
};

tajimari::binary::BinaryInfo make_synthetic_info(tajimari::binary::Architecture architecture,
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

std::vector<uint8_t> arm64_words(std::initializer_list<uint32_t> words) {
    std::vector<uint8_t> code;
    for (uint32_t word : words) {
        for (int i = 0; i < 4; ++i) {
            code.push_back(static_cast<uint8_t>(word >> (i * 8)));
        }
    }
    return code;
}

uint64_t run_translated_code(tajimari::binary::Architecture architecture,
                             const std::vector<uint8_t>& code,
                             std::vector<uint64_t> registers = {}) {
    auto info = make_synthetic_info(architecture, code, 0x1000);
    auto translation = tajimari::targetvm::translate_entry(code, info, 61);
    if (registers.size() < translation.program.register_count) {
        registers.resize(translation.program.register_count, 0);
    }
    return tajimari::vm::execute(translation.program, registers, nullptr, 500000);
}

struct TestCase {
    const char* name;
    void (*function)();
};

}  // namespace

void test_target_vm_archive() {
    std::vector<uint8_t> arm_code = make_arm64_arithmetic();
    auto arm_info = make_synthetic_info(tajimari::binary::Architecture::ARM_64, arm_code, 0x1000);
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
        tajimari::pack::PackOptions unencrypted_options;
        unencrypted_options.compress = false;
        unencrypted_options.virtualize = false;
        unencrypted_options.seed = 4567;
        unencrypted_options.target_vm_blob = translation.blob;
        auto clear_pack = tajimari::pack::create_pack(
            shell, arm_code, unencrypted_options);
        auto clear_footer = tajimari::pack::parse_footer(clear_pack);
        check(clear_footer.has_value(), "nonce test footer");
        bool keystream_reused = true;
        size_t common = std::min<size_t>(arm_code.size(), translation.blob.size());
        for (size_t i = 0; i < common; ++i) {
            uint8_t payload_cipher =
                clear_pack[static_cast<size_t>(clear_footer->payload_offset) + i];
            uint8_t target_cipher =
                clear_pack[static_cast<size_t>(clear_footer->target_vm_offset) + i];
            if ((payload_cipher ^ target_cipher) !=
                (arm_code[i] ^ translation.blob[i])) {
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
    check(footer.flags & tajimari::pack::FLAG_TARGET_VM, "target VM flag");
    check(footer.target_vm_size == translation.blob.size(), "target VM blob size");
    check(footer.target_vm_offset >= footer.vm_offset + footer.vm_size,
          "target VM offset after guard");

    auto unpacked = tajimari::pack::unpack(packed);
    check(unpacked.payload == arm_code, "target VM archive payload");
    check(unpacked.target_vm_blob == translation.blob,
          "target VM archive blob round-trip");

    // Tampering the encrypted target VM blob must be rejected.
    std::vector<uint8_t> corrupted = packed;
    corrupted[static_cast<size_t>(footer.target_vm_offset)] ^= 0x40;
    bool threw = false;
    try {
        tajimari::pack::unpack(corrupted);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "corrupted target VM blob rejected");
}

void test_target_machine_translation() {
    // ARM64 entry function translated instruction-by-instruction.
    std::vector<uint8_t> arm_code = make_arm64_arithmetic();
    auto arm_info = make_synthetic_info(tajimari::binary::Architecture::ARM_64, arm_code, 0x1000);
    auto arm_translation = tajimari::targetvm::translate_entry(arm_code, arm_info, 31);
    check(arm_translation.architecture == "arm64", "ARM64 translation");
    check(arm_translation.program.instructions.size() > 0, "ARM64 VM instructions");
    check(tajimari::vm::execute(arm_translation.program, {}, nullptr, 100) == 8,
          "ARM64 translated arithmetic result");
    check(tajimari::vm::execute_from(arm_translation.program,
                                     arm_translation.entry_instruction,
                                     {}, nullptr, 100) == 8,
          "ARM64 execute_from entry semantics");
    tajimari::targetvm::ParsedBundle arm_bundle =
        tajimari::targetvm::parse_bundle(arm_translation.blob);
    check(arm_bundle.entries.size() == 1, "single-function ARM64 bundle entry");
    check(arm_bundle.program.instructions.size() == arm_translation.program.instructions.size(),
          "ARM64 bundle program size");
    check(!arm_translation.instruction_map.empty(),
          "ARM64 instruction map is populated");
    check(arm_bundle.instruction_map.size() == arm_translation.instruction_map.size(),
          "instruction map survives bundle round-trip");

    // Scrubbing destroys the original user code while the translated program
    // continues to execute the same semantics.
    {
        std::vector<uint8_t> scrubbed = arm_code;
        tajimari::targetvm::scrub_user_code(scrubbed, arm_info, 1234);
        check(scrubbed != arm_code, "scrub_user_code rewrites user code bytes");
        check(tajimari::vm::execute(arm_translation.program, {}, nullptr, 100) == 8,
              "translated program still runs after code scrub");
    }

    // x86-64 arithmetic entry function.
    std::vector<uint8_t> x86_code = make_x86_arithmetic();
    auto x86_info = make_synthetic_info(tajimari::binary::Architecture::X86_64, x86_code, 0x1000);
    auto x86_translation = tajimari::targetvm::translate_entry(x86_code, x86_info, 37);
    check(x86_translation.architecture == "x86-64", "x86-64 translation");
    check(tajimari::vm::execute(x86_translation.program, {}, nullptr, 200) == 9,
          "x86-64 translated arithmetic result");
    check(tajimari::vm::execute_from(x86_translation.program,
                                     x86_translation.entry_instruction,
                                     {}, nullptr, 200) == 9,
          "x86-64 execute_from entry semantics");

    // x86-64 conditional branch (JE after subtraction).
    std::vector<uint8_t> branch_code = make_x86_branch();
    auto branch_info = make_synthetic_info(tajimari::binary::Architecture::X86_64, branch_code, 0x2000);
    auto branch_translation = tajimari::targetvm::translate_entry(branch_code, branch_info, 41);
    check(tajimari::vm::execute(branch_translation.program, {}, nullptr, 200) == 0,
          "x86-64 JE branch semantics");

    // Signed branch after CMP 0xffffffff, 0 must take JL.
    std::vector<uint8_t> signed_code = make_x86_signed_branch();
    auto signed_info = make_synthetic_info(tajimari::binary::Architecture::X86_64, signed_code, 0x3000);
    auto signed_translation = tajimari::targetvm::translate_entry(signed_code, signed_info, 43);
    uint64_t signed_result =
        tajimari::vm::execute(signed_translation.program, {}, nullptr, 200);
    check(static_cast<uint32_t>(signed_result) == 0xFFFFFFFFu,
          "x86-64 signed JL branch semantics");

    // Multi-function ARM64 bundle: main calls helper, helper is intercepted by
    // the bridge and executed through its VM entry instead of native code.
    std::vector<uint8_t> multi_code = make_arm64_multifunction();
    auto multi_info = make_synthetic_info(tajimari::binary::Architecture::ARM_64,
                                          multi_code, 0x1000);
    auto multi_translation = tajimari::targetvm::translate_entry(multi_code, multi_info, 47);
    check(multi_translation.functions.size() == 2,
          "ARM64 multi-function bundle discovers main + helper");

    auto multi_bundle = tajimari::targetvm::parse_bundle(multi_translation.blob);
    check(multi_bundle.entries.size() == 2, "multi-function bundle entries");
    std::unordered_map<uint64_t, uint32_t> entry_map;
    for (const auto& entry : multi_bundle.entries) {
        entry_map[entry.image_offset] = entry.vm_entry;
    }
    check(entry_map.find(0) != entry_map.end(), "main entry mapped");
    check(entry_map.find(0xc) != entry_map.end(), "helper entry mapped");

    TestNativeBridge bridge;
    bridge.program = &multi_bundle.program;
    bridge.entries = &entry_map;
    bridge.image_base = multi_info.image_base;
    uint64_t multi_result = tajimari::vm::execute_from(
        multi_bundle.program,
        multi_translation.entry_instruction,
        {}, nullptr, 2000, &bridge);
    check(multi_result == 7,
          "virtualized main calls virtualized helper through native bridge");
}

void test_translator_extended_instructions() {
    using Arch = tajimari::binary::Architecture;
    constexpr uint32_t RET = 0xD65F03C0;

    // ARM64 CBZ/CBNZ W.
    std::vector<uint8_t> cbz_w = arm64_words({0x34000040, 0xD2800C60, RET});
    check(run_translated_code(Arch::ARM_64, cbz_w, {0}) == 0,
          "ARM64 CBZ W taken");
    check(run_translated_code(Arch::ARM_64, cbz_w, {5}) == 99,
          "ARM64 CBZ W not taken");
    std::vector<uint8_t> cbnz_w = arm64_words({0x35000040, 0xD2800C60, RET});
    check(run_translated_code(Arch::ARM_64, cbnz_w, {5}) == 5,
          "ARM64 CBNZ W taken");
    check(run_translated_code(Arch::ARM_64, cbnz_w, {0}) == 99,
          "ARM64 CBNZ W not taken");

    // ARM64 CSEL/CSINC W and CSET alias.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000E8,  // movz x8, #7
        0xD28000C9,  // movz x9, #6
        0x6B08013F,  // cmp w9, w8 (less, not equal)
        0x1A880120,  // csel w0, w9, w8, eq
        RET})) == 7, "ARM64 CSEL W picks fallback operand");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000E8,  // movz x8, #7
        0xD28000C9,  // movz x9, #6
        0x6B08011F,  // cmp w8, w8 (equal)
        0x1A880520,  // csinc w0, w9, w8, eq
        RET})) == 6, "ARM64 CSINC W picks incremented operand");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000E8,
        0x6B08011F,
        0x1A9F07E0,  // cset w0, ne
        RET})) == 0, "ARM64 CSET alias");

    // ARM64 MUL/MADD/MSUB.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000C0,  // movz x0, #6
        0xD28000E1,  // movz x1, #7
        0x1B017C02,  // mul w2, w0, w1
        0xAA0203E0,  // mov x0, x2
        RET})) == 42, "ARM64 MUL W");
    std::vector<uint8_t> madd_x = arm64_words({
        0xD28000C7,  // movz x7, #6
        0xD28000ED,  // movz x13, #7
        0xD2800021,  // movz x1, #1
        0x9B0D04E2,  // madd x2, x7, x13, x1
        0xAA0203E0,  // mov x0, x2
        RET});
    check(run_translated_code(Arch::ARM_64, madd_x) == 43, "ARM64 MADD X");
    std::vector<uint8_t> msub_x = arm64_words({
        0xD28000C7,
        0xD28000ED,
        0xD2800021,
        0x9B0D84E2,  // msub x2, x7, x13, x1
        0xAA0203E0,
        RET});
    check(run_translated_code(Arch::ARM_64, msub_x) ==
              static_cast<uint64_t>(-41LL), "ARM64 MSUB X");

    // ARM64 bitfield instructions: UBFX, LSR, SBFIZ, SXTB.
    std::vector<uint64_t> ubfx_regs(21, 0);
    ubfx_regs[20] = 0xAB;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD3441E88,  // ubfx x8, x20, #4, #4
        0xAA0803E0,  // mov x0, x8
        RET}), ubfx_regs) == 0xA, "ARM64 UBFX");
    std::vector<uint64_t> lsr_regs(21, 0);
    lsr_regs[20] = 0x12345678;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x531C7E88,  // lsr w8, w20, #28
        0xAA0803E0,
        RET}), lsr_regs) == 1, "ARM64 LSR W");
    lsr_regs[20] = 0xF123456789ABCDEFULL;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD37CFE88,  // lsr x8, x20, #60
        0xAA0803E0,
        RET}), lsr_regs) == 0xF, "ARM64 LSR X");
    std::vector<uint64_t> sbfiz_regs(14, 0);
    sbfiz_regs[13] = 0x40000000;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x937E7DAD,  // sbfiz x13, x13, #2, #32
        0xAA0D03E0,  // mov x0, x13
        RET}), sbfiz_regs) == 0x100000000ULL, "ARM64 SBFIZ positive");
    sbfiz_regs[13] = 0x80000000;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x937E7DAD,
        0xAA0D03E0,
        RET}), sbfiz_regs) == 0xFFFFFFFE00000000ULL, "ARM64 SBFIZ negative");
    std::vector<uint64_t> sxtb_regs(24, 0);
    sxtb_regs[23] = 0x80;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x13001EE5,  // sxtb w5, w23
        0xAA0503E0,  // mov x0, x5
        RET}), sxtb_regs) == 0xFFFFFF80ULL, "ARM64 SXTB W");

    // ARM64 ADD extended register operand (UXTB).
    std::vector<uint64_t> add_regs(11, 0);
    add_regs[10] = 100;
    add_regs[9] = 0x1234;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x0B29014A,  // add w10, w10, w9, uxtb
        0xAA0A03E0,  // mov x0, x10
        RET}), add_regs) == 152, "ARM64 ADD UXTB");

    // ARM64 UDIV including divide-by-zero semantics.
    std::vector<uint8_t> udiv_x = arm64_words({
        0x9ACD0862,  // udiv x2, x3, x13
        0xAA0203E0,  // mov x0, x2
        RET});
    std::vector<uint64_t> udiv_regs(14, 0);
    udiv_regs[3] = 100;
    udiv_regs[13] = 7;
    check(run_translated_code(Arch::ARM_64, udiv_x, udiv_regs) == 14,
          "ARM64 UDIV X");
    udiv_regs[13] = 0;
    check(run_translated_code(Arch::ARM_64, udiv_x, udiv_regs) == 0,
          "ARM64 UDIV by zero yields zero");

    // ARM64 STP/LDP W pair and 32-bit element scale.
    std::vector<uint8_t> stack_memory(64, 0);
    std::vector<uint64_t> pair_regs(32, 0);
    pair_regs[8] = 0x11223344;
    pair_regs[10] = 0x55667788;
    pair_regs[31] = reinterpret_cast<uint64_t>(stack_memory.data());
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x2902ABE8,  // stp w8, w10, [sp, #0x14]
        0x2942ABE0,  // ldp w0, w10, [sp, #0x14]
        0x0B0A0000,  // add w0, w0, w10
        RET}), pair_regs) == 0x6688AACCULL, "ARM64 STP/LDP W");

    // ARM64 post-index LDRB updates the base register.
    std::vector<uint8_t> bytes = {'A', 'B', 0};
    std::vector<uint64_t> ldrb_regs(13, 0);
    ldrb_regs[12] = reinterpret_cast<uint64_t>(bytes.data());
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x38401588,  // ldrb w8, [x12], #1
        0x38401589,  // ldrb w9, [x12], #1
        0x0B090100,  // add w0, w8, w9
        RET}), ldrb_regs) == 131, "ARM64 post-index LDRB");

    // ARM64 logical immediate EOR/ORR W and extended signed word load.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x52000000,  // eor w0, w0, #1
        RET}), {0x10}) == 0x11, "ARM64 EOR W immediate");
    std::vector<uint64_t> orr_imm_regs(3, 0);
    orr_imm_regs[2] = 0x100;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x32001C41,  // orr w1, w2, #0xff
        0xAA0103E0,  // mov x0, x1
        RET}), orr_imm_regs) == 0x1FF, "ARM64 ORR W immediate");
    std::vector<uint8_t> word_memory(64, 0);
    word_memory[0x10] = 0xFE;
    word_memory[0x11] = 0xFF;
    word_memory[0x12] = 0xFF;
    word_memory[0x13] = 0xFF;
    std::vector<uint64_t> ldrsw_regs(32, 0);
    ldrsw_regs[31] = reinterpret_cast<uint64_t>(word_memory.data());
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xB98013E9,  // ldrsw x9, [sp, #0x10]
        0xAA0903E0,  // mov x0, x9
        RET}), ldrsw_regs) == 0xFFFFFFFFFFFFFFFEULL,
        "ARM64 LDRSW sign-extends");

    // x86-64 IMUL (two-operand and immediate forms).
    auto append_u64 = [](std::vector<uint8_t>& code, uint64_t value) {
        for (int i = 0; i < 8; ++i) {
            code.push_back(static_cast<uint8_t>(value >> (i * 8)));
        }
    };
    std::vector<uint8_t> imul = {0x48, 0xB8};
    append_u64(imul, 6);
    imul.insert(imul.end(), {0x48, 0xB9});
    append_u64(imul, 7);
    imul.insert(imul.end(), {0x48, 0x0F, 0xAF, 0xC1, 0xC3});
    check(run_translated_code(Arch::X86_64, imul) == 42, "x86-64 IMUL r64, r/m64");

    std::vector<uint8_t> imul_imm = {0x48, 0xB8};
    append_u64(imul_imm, 7);
    imul_imm.insert(imul_imm.end(),
                    {0x48, 0x69, 0xC0, 0x06, 0x00, 0x00, 0x00, 0xC3});
    check(run_translated_code(Arch::X86_64, imul_imm) == 42,
          "x86-64 IMUL imm32");

    // x86-64 CMOVcc.
    std::vector<uint8_t> cmov = {0x48, 0xB8};
    append_u64(cmov, 6);
    cmov.insert(cmov.end(), {0x48, 0xB9});
    append_u64(cmov, 7);
    cmov.insert(cmov.end(), {0x48, 0x39, 0xC8,    // cmp rax, rcx
                             0x48, 0x0F, 0x4C, 0xC1,  // cmovl rax, rcx
                             0xC3});
    check(run_translated_code(Arch::X86_64, cmov) == 7, "x86-64 CMOVL");

    // x86-64 SETcc.
    check(run_translated_code(Arch::X86_64,
        {0x31, 0xC0, 0x85, 0xC0, 0x0F, 0x94, 0xC0, 0xC3}) == 1,
        "x86-64 SETE on equal test");
    check(run_translated_code(Arch::X86_64,
        {0xB8, 0x05, 0x00, 0x00, 0x00, 0x85, 0xC0,
         0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3}) == 0,
        "x86-64 SETE on nonzero test");

    // x86-64 byte CMP/TEST only observe the low byte of registers.
    check(run_translated_code(Arch::X86_64,
        {0xB8, 0x30, 0x01, 0x00, 0x00,  // mov eax, 0x130
         0xB9, 0x30, 0x00, 0x00, 0x00,  // mov ecx, 0x30
         0x38, 0xC8,                    // cmp al, cl -> equal
         0x0F, 0x95, 0xC0,              // setne al
         0x0F, 0xB6, 0xC0,              // movzx eax, al
         0xC3}) == 0, "x86-64 CMP byte ignores upper bits");
    check(run_translated_code(Arch::X86_64,
        {0xB8, 0x31, 0x01, 0x00, 0x00,  // mov eax, 0x131
         0xB9, 0x30, 0x00, 0x00, 0x00,
         0x38, 0xC8,
         0x0F, 0x95, 0xC0,
         0x0F, 0xB6, 0xC0,
         0xC3}) == 1, "x86-64 CMP byte detects low-byte difference");
    check(run_translated_code(Arch::X86_64,
        {0xB8, 0x00, 0x01, 0x00, 0x00,  // mov eax, 0x100
         0xB9, 0x00, 0x01, 0x00, 0x00,  // mov ecx, 0x100
         0x84, 0xC8,                    // test al, cl -> low bytes zero
         0x0F, 0x94, 0xC0,              // sete al
         0x0F, 0xB6, 0xC0,
         0xC3}) == 1, "x86-64 TEST byte ignores upper bits");

    // x86-64 F6 /0 TEST r/m8, imm8.
    check(run_translated_code(Arch::X86_64,
        {0xB8, 0x10, 0x00, 0x00, 0x00,  // mov eax, 0x10
         0xF6, 0xC0, 0x01,              // test al, 1 -> zero
         0x0F, 0x94, 0xC0,              // sete al
         0x0F, 0xB6, 0xC0,
         0xC3}) == 1, "x86-64 TEST byte immediate (F6)");
}

void test_flag_semantics_and_translator_fixes() {
    using Arch = tajimari::binary::Architecture;
    constexpr uint32_t RET = 0xD65F03C0;

    auto run_vm_script = [](const char* script) -> uint64_t {
        auto blob = tajimari::vm::assemble_script(script, 71);
        auto program = tajimari::vm::parse_blob(blob);
        return tajimari::vm::execute(program, {}, nullptr, 100000);
    };

    check(run_vm_script(R"(
mov r0, 5
mov r1, 0
subf32 r0, 10
jlt taken
jmp done
taken:
mov r1, 2
done:
ret r1
)") == 2, "VM subf32 borrow condition");

    check(run_vm_script(R"(
mov r0, 0xffffffff
mov r1, 0
addf32 r0, 1
jcs carry
jmp done
carry:
mov r1, 2
done:
ret r1
)") == 2, "VM addf32 ARM carry condition");

    check(run_vm_script(R"(
mov r0, 0xffffffff
mov r1, 0
addf32 r0, 1
adcf32 r1, 0
ret r1
)") == 1, "VM adcf32 carry chain");
    check(run_vm_script(R"(
mov r0, 0
mov r1, 5
subf32 r0, 1
sbbf32 r1, 0
ret r1
)") == 4, "VM sbbf32 borrow chain");
    check(run_vm_script(R"(
mov r1, 0x80
mov r0, 1
andf8 r1, -1
jmi negative
jmp done
negative:
mov r0, 2
done:
ret r0
)") == 2, "VM andf8 sign flag");
    check(run_vm_script(R"(
mov r0, 1
mov r1, 1
cmp r0, r1
pushflags
mov r2, 2
cmp r2, r0
popflags
je equal
mov r3, 0
ret r3
equal:
mov r3, 1
ret r3
)") == 1, "VM pushflags/popflags preserves flags");
    check(run_vm_script(R"(
mov r0, 0
mov r1, 7
mov r2, 0
cmp r1, r1
udiv32 r1, r2
je equal
mov r0, 1
ret r0
equal:
mov r0, 2
ret r0
)") == 2, "VM udiv32 preserves flags and handles zero divisor");

    bool threw = false;
    try {
        auto blob = tajimari::vm::assemble_script("trap\n", 73);
        auto program = tajimari::vm::parse_blob(blob);
        (void)tajimari::vm::execute(program, {}, nullptr, 10);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "VM trap instruction raises an error");

    tajimari::vm::Program invalid_empty;
    invalid_empty.register_count = 1;
    invalid_empty.entry = 1;
    threw = false;
    try {
        (void)tajimari::vm::serialize_program(invalid_empty);
    } catch (const Error&) {
        threw = true;
    }
    check(threw, "empty VM program with nonzero entry rejected");

    // ARM64 SUBS borrow, ADDS carry, branch and flag-preservation cases.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x528000A8,  // mov w8, #5
        0x71002908,  // subs w8, w8, #10 -> borrow
        0x1A9F27E0,  // cset w0, lo
        RET})) == 1, "ARM64 SUBS borrow flag");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x12800008,  // mov w8, #-1
        0x31000508,  // adds w8, w8, #1 -> carry and zero
        0x1A9F37E0,  // cset w0, hs
        RET})) == 1, "ARM64 ADDS carry flag");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x528000A8,  // mov w8, #5
        0x71002908,  // subs w8, w8, #10
        0x54000063,  // b.lo +12
        0x52800000,  // mov w0, #0
        RET,
        0x52800020,  // mov w0, #1
        RET})) == 1, "ARM64 B.LO after SUBS");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x52800028,  // mov w8, #1
        0x52800029,  // mov w9, #1
        0x6B09011F,  // cmp w8, w9 (equal)
        0x36000068,  // tbz w8, #0, +12 (not taken, flags preserved)
        0x1A9F17E0,  // cset w0, eq
        RET,
        0x52800000,
        RET})) == 1, "ARM64 TBZ preserves flags");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x528000E8,  // mov w8, #7
        0x52800009,  // mov w9, #0
        0x71001D1F,  // cmp w8, #7 (equal)
        0x1AC9090A,  // udiv w10, w8, w9 (zero divisor)
        0x1A9F17E0,  // cset w0, eq
        RET})) == 1, "ARM64 UDIV preserves flags");

    // x86: ADC/SBB carry propagation.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x05, 0x00, 0x00, 0x00,  // mov eax, 5
        0x83, 0xE8, 0x0A,              // sub eax, 10 -> CF=1
        0xB9, 0x64, 0x00, 0x00, 0x00,  // mov ecx, 100
        0x83, 0xD1, 0x00,              // adc ecx, 0
        0x89, 0xC8,                    // mov eax, ecx
        0xC3}) == 101, "x86-64 ADC immediate carries");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x05, 0x00, 0x00, 0x00,
        0x83, 0xE8, 0x0A,
        0xB9, 0x64, 0x00, 0x00, 0x00,
        0x83, 0xD9, 0x00,              // sbb ecx, 0
        0x89, 0xC8,
        0xC3}) == 99, "x86-64 SBB immediate borrows");

    // x86: signed byte compare and sign flag on byte TEST.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0xFF, 0x00, 0x00, 0x00,  // mov eax, 0xFF
        0x3C, 0x01,                    // cmp al, 1 (-1 < 1 signed)
        0x7C, 0x05,                    // jl +5
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xC3}) == 0xFF, "x86-64 CMP AL signed JL");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x80, 0x00, 0x00, 0x00,
        0x84, 0xC0,                    // test al, al -> SF=1
        0x78, 0x05,                    // js +5
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xC3}) == 0x80, "x86-64 TEST byte JS");

    // x86: arithmetic shift and 32-bit rotate semantics.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x80, 0x00, 0x00, 0x00,
        0xC0, 0xF8, 0x01,              // sar al, 1
        0x0F, 0xB6, 0xC0,              // movzx eax, al
        0xC3}) == 0xC0, "x86-64 SAR byte sign-extends");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x78, 0x56, 0x34, 0x12,
        0xC1, 0xC8, 0x08,              // ror eax, 8
        0xC3}) == 0x78123456ULL, "x86-64 ROR 32-bit");

    // x86: 16-bit immediate instruction lengths.
    check(run_translated_code(Arch::X86_64, {
        0x66, 0xC7, 0xC0, 0x34, 0x12,  // mov ax, 0x1234
        0xC3}) == 0x1234, "x86-64 C7 16-bit immediate");
    check(run_translated_code(Arch::X86_64, {
        0x66, 0xB8, 0x34, 0x12,        // mov ax, 0x1234
        0x66, 0x81, 0xC0, 0x11, 0x11,  // add ax, 0x1111
        0xC3}) == 0x2345, "x86-64 81 16-bit immediate");

    // x86: NOT preserves flags; ADD overflow sets OF for JO.
    check(run_translated_code(Arch::X86_64, {
        0x31, 0xC0,                    // xor eax, eax -> ZF=1
        0xF7, 0xD0,                    // not eax (must not change flags)
        0x0F, 0x94, 0xC0,              // sete al
        0x0F, 0xB6, 0xC0,              // movzx eax, al
        0xC3}) == 1, "x86-64 NOT preserves flags");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0xFF, 0xFF, 0xFF, 0x7F,
        0x83, 0xC0, 0x01,              // add eax, 1 -> OF=1
        0x70, 0x05,                    // jo +5
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xC3}) == 0x80000000ULL, "x86-64 ADD overflow JO");

    // x86: PUSH/POP RSP uses the old/new stack pointer correctly.
    std::vector<uint8_t> stack_buffer(128, 0);
    std::vector<uint64_t> push_regs(5, 0);
    uint64_t rsp_top =
        reinterpret_cast<uint64_t>(stack_buffer.data() + 64);
    push_regs[4] = rsp_top;
    check(run_translated_code(Arch::X86_64,
                              {0x54, 0x58, 0xC3}, push_regs) == rsp_top,
          "x86-64 PUSH RSP pushes old RSP");
    stack_buffer[64] = 0x34;
    stack_buffer[65] = 0x12;
    std::vector<uint64_t> pop_regs(5, 0);
    pop_regs[4] = rsp_top;
    check(run_translated_code(Arch::X86_64,
                              {0x5C, 0x48, 0x89, 0xE0, 0xC3},
                              pop_regs) == 0x1234,
          "x86-64 POP RSP loads stack value");

    // ARM64 additional condition selects, ADR, EXTR and halfword loads.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000E8,  // movz x8, #7
        0xD28000A9,  // movz x9, #5
        0x6B08011F,  // cmp w8, w8 (equal)
        0x5A880120,  // csinv w0, w9, w8, eq -> rn
        RET})) == 5, "ARM64 CSINV takes Rn on condition true");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000E8,
        0xD28000A9,
        0x6B09011F,  // cmp w8, w9 (not equal)
        0x5A880120,  // csinv w0, w9, w8, eq -> ~w8
        RET})) == 0xFFFFFFF8ULL, "ARM64 CSINV inverts Rm");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD28000E8,
        0xD28000A9,
        0x6B09011F,
        0x5A880520,  // csneg w0, w9, w8, eq -> -w8
        RET})) == 0xFFFFFFF9ULL, "ARM64 CSNEG negates Rm");
    std::vector<uint64_t> extr_regs(3, 0);
    extr_regs[1] = 0x1122334455667788ULL;
    extr_regs[2] = 0xAABBCCDDEEFF0011ULL;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x93C22020,  // extr x0, x1, x2, #8
        RET}), extr_regs) == 0x1111223344556677ULL, "ARM64 EXTR X");
    std::vector<uint64_t> extr32_regs(3, 0);
    extr32_regs[1] = 0x11223344;
    extr32_regs[2] = 0xAABBCCDD;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x13822020,  // extr w0, w1, w2, #8
        RET}), extr32_regs) == 0xDD112233ULL, "ARM64 EXTR W");
    std::vector<uint64_t> adr_regs(33, 0);
    adr_regs[32] = 0x5000;
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x10000080,  // adr x0, +16
        RET}), adr_regs) == 0x5010, "ARM64 ADR");
    std::vector<uint8_t> half_memory(16, 0);
    half_memory[2] = 0xFE;
    half_memory[3] = 0xFF;
    std::vector<uint64_t> half_regs(2, 0);
    half_regs[1] = reinterpret_cast<uint64_t>(half_memory.data());
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x79800420,  // ldrsh x0, [x1, #2]
        RET}), half_regs) == 0xFFFFFFFFFFFFFFFEULL,
        "ARM64 LDRSH X");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x79400420,  // ldrh w0, [x1, #2]
        RET}), half_regs) == 0xFFFE, "ARM64 LDRH W");

    // x86 additional VMP-aligned instructions.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF,  // mov eax, -1
        0x48, 0x98,                    // cdqe
        0xC3}) == 0xFFFFFFFFFFFFFFFFULL, "x86-64 CDQE");
    check(run_translated_code(Arch::X86_64, {
        0x66, 0xB8, 0x00, 0x80,        // mov ax, 0x8000
        0x98,                          // cwde
        0xC3}) == 0xFFFF8000ULL, "x86-64 CWDE");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x00, 0x00, 0x00, 0x80,  // mov eax, 0x80000000
        0x99,                          // cdq
        0x89, 0xD0,                    // mov eax, edx
        0xC3}) == 0xFFFFFFFFULL, "x86-64 CDQ");
    check(run_translated_code(Arch::X86_64, {0xB0, 0x7F, 0xC3}) == 0x7F,
          "x86-64 MOV r8, imm8");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x05, 0x00, 0x00, 0x00,
        0xB9, 0x07, 0x00, 0x00, 0x00,
        0x91,                          // xchg eax, ecx
        0xC3}) == 7, "x86-64 XCHG rAX, r");
    check(run_translated_code(Arch::X86_64, {
        0xB0, 0xFF,                    // mov al, 0xFF
        0xFE, 0xC0,                    // inc al
        0x0F, 0xB6, 0xC0,              // movzx eax, al
        0xC3}) == 0, "x86-64 INC r8");
    check(run_translated_code(Arch::X86_64, {
        0x66, 0xB8, 0x07, 0x00,        // mov ax, 7
        0x66, 0x69, 0xC0, 0x06, 0x00,  // imul ax, ax, 6
        0xC3}) == 42, "x86-64 IMUL 16-bit immediate");

    // x86 MUL/IMUL/DIV/IDIV (one-operand forms) and IMUL flags.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x07, 0x00, 0x00, 0x00,  // mov eax, 7
        0xB9, 0x06, 0x00, 0x00, 0x00,  // mov ecx, 6
        0xF7, 0xE1,                    // mul ecx -> eax=42
        0xC3}) == 42, "x86-64 MUL 32-bit");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x00, 0x00, 0x00, 0x40,  // mov eax, 0x40000000
        0xB9, 0x04, 0x00, 0x00, 0x00,  // mov ecx, 4
        0xF7, 0xE9,                    // imul ecx -> 64-bit product, OF=1
        0x70, 0x05,                    // jo +5
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0xC3}) == 0, "x86-64 IMUL overflow flags");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0xE8, 0x03, 0x00, 0x00,  // mov eax, 1000
        0x31, 0xD2,                    // xor edx, edx
        0xB9, 0x07, 0x00, 0x00, 0x00,  // mov ecx, 7
        0xF7, 0xF1,                    // div ecx -> q=142 r=6
        0x01, 0xD0,                    // add eax, edx -> 148
        0xC3}) == 148, "x86-64 DIV 32-bit");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x9C, 0xFF, 0xFF, 0xFF,  // mov eax, -100
        0x99,                          // cdq
        0xB9, 0x07, 0x00, 0x00, 0x00,  // mov ecx, 7
        0xF7, 0xF9,                    // idiv ecx -> q=-14 r=-2
        0x89, 0xD0,                    // mov eax, edx
        0xC3}) == 0xFFFFFFFEULL, "x86-64 IDIV 32-bit");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x64, 0x00, 0x00, 0x00,  // mov eax, 100
        0xB9, 0x07, 0x00, 0x00, 0x00,  // mov ecx, 7
        0xF6, 0xF1,                    // div cl -> AX = q:r = 0x0E:0x02? low AL=14 AH=2
        0xC3}) == 0x020E, "x86-64 DIV 8-bit");

    // ARM64 scalar floating point.
    std::vector<uint64_t> arm_fp_regs(45, 0);
    arm_fp_regs[42] = 0x3FF0000000000000ULL;  // v1 low = 1.0
    arm_fp_regs[44] = 0x4000000000000000ULL;  // v2 low = 2.0
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x1E622820,  // fadd d0, d1, d2
        0x9E780000,  // fcvtzs x0, d0
        RET}), arm_fp_regs) == 3, "ARM64 scalar FP add/convert");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x1E6F1000,  // fmov d0, #1.5
        0x1E601001,  // fmov d1, #2.0
        0x1E612800,  // fadd d0, d0, d1
        0x9E780000,  // fcvtzs x0, d0
        RET})) == 3, "ARM64 FMOV immediate double");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x1E2F1000,  // fmov s0, #1.5
        0x1E205001,  // fmov s1, #2.25
        0x1E212800,  // fadd s0, s0, s1
        0x1E380000,  // fcvtzs w0, s0
        RET})) == 3, "ARM64 FMOV immediate single");

    // ARM64 ADD shifted register (LSL #1) and downstream LSL.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x0B000408,  // add w8, w0, w0, lsl #1
        0x0B080500,  // add w0, w8, w8, lsl #1
        RET}), {5}) == 45, "ARM64 shifted ADD");

    // ARM64 SIMD&FP pair store/load (STP/LDP D) round-trip through memory.
    {
        std::vector<uint64_t> pair_regs(48, 0);
        uint64_t pair_memory[8] = {};
        pair_regs[31] =
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pair_memory)) + 64;
        pair_regs[40] = 0x3FF0000000000000ULL;  // v0 low = 1.0
        pair_regs[42] = 0x4000000000000000ULL;  // v1 low = 2.0
        check(run_translated_code(Arch::ARM_64, arm64_words({
            0xD10043FF,  // sub sp, sp, #16
            0x6D0007E0,  // stp d0, d1, [sp]
            0x6D400FE2,  // ldp d2, d3, [sp]
            0x1E632840,  // fadd d0, d2, d3
            0x9E780000,  // fcvtzs x0, d0
            RET}), pair_regs) == 3, "ARM64 STP/LDP D pair");
    }

    // ARM64 CCMP conditional compare (both condition-taken and nzcv paths).
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xF100001F,  // cmp x0, #0
        0xFA401824,  // ccmp x1, #0, #4, ne
        0x1A9F17E0,  // cset w0, eq
        RET}), {5, 0}) == 1, "ARM64 CCMP condition true");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xF100001F,  // cmp x0, #0
        0xFA401824,  // ccmp x1, #0, #4, ne
        0x1A9F17E0,  // cset w0, eq
        RET}), {0, 5}) == 1, "ARM64 CCMP nzcv true path");
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xF100001F,  // cmp x0, #0
        0xFA401820,  // ccmp x1, #0, #0, ne
        0x1A9F17E0,  // cset w0, eq
        RET}), {0, 5}) == 0, "ARM64 CCMP nzcv false path");
    std::vector<uint64_t> arm_fcmp_regs(43, 0);
    arm_fcmp_regs[40] = 0x4000000000000000ULL;  // v0 low = 2.0
    arm_fcmp_regs[42] = 0x4000000000000000ULL;  // v1 low = 2.0
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x1E612000,  // fcmp d0, d1
        0x54000060,  // b.eq +12
        0x52800000,  // mov w0, #0
        RET,
        0x52800020,  // mov w0, #1
        RET}), arm_fcmp_regs) == 1, "ARM64 FCMP equal branch");
    std::vector<uint8_t> fp_memory(16, 0);
    fp_memory[0] = 0x00;
    fp_memory[1] = 0x00;
    fp_memory[2] = 0x00;
    fp_memory[3] = 0x00;
    fp_memory[4] = 0x00;
    fp_memory[5] = 0x00;
    fp_memory[6] = 0x04;
    fp_memory[7] = 0x40;  // 2.5
    std::vector<uint64_t> arm_fp_ldr_regs(2, 0);
    arm_fp_ldr_regs[1] = reinterpret_cast<uint64_t>(fp_memory.data());
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xFD400020,  // ldr d0, [x1]
        0x9E780000,  // fcvtzs x0, d0
        RET}), arm_fp_ldr_regs) == 2, "ARM64 LDR D + convert");

    // x86 SSE scalar floating point.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x01, 0x00, 0x00, 0x00,        // mov eax, 1
        0xF3, 0x0F, 0x2A, 0xC0,              // cvtsi2ss xmm0, eax
        0xF3, 0x0F, 0x2A, 0xC8,              // cvtsi2ss xmm1, eax
        0xF3, 0x0F, 0x58, 0xC1,              // addss xmm0, xmm1
        0xF3, 0x0F, 0x2C, 0xC0,              // cvttss2si eax, xmm0
        0xC3}) == 2, "x86-64 SSE addss conversion round-trip");

    // Scalar single-precision SSE with memory sources: loading the source must
    // not be clobbered by the scratch register that preserves dest[63:32].
    {
        uint32_t floats[2] = {0x41100000U, 0x40800000U};  // 9.0f, 4.0f
        std::vector<uint64_t> fregs(7, 0);
        fregs[6] = reinterpret_cast<uint64_t>(floats);
        check(run_translated_code(Arch::X86_64, {
            0xF3, 0x0F, 0x10, 0x06,              // movss xmm0, [rsi]
            0xF3, 0x0F, 0x5C, 0x46, 0x04,        // subss xmm0, [rsi+4]
            0xF3, 0x0F, 0x2C, 0xC0,              // cvttss2si eax, xmm0
            0xC3}, fregs) == 5, "x86-64 SSE subss memory source");
        check(run_translated_code(Arch::X86_64, {
            0xF3, 0x0F, 0x51, 0x06,              // sqrtss xmm0, [rsi]
            0xF3, 0x0F, 0x2C, 0xC0,              // cvttss2si eax, xmm0
            0xC3}, fregs) == 3, "x86-64 SSE sqrtss memory source");
        uint64_t doubles[2] = {0x4059000000000000ULL,
                               0x4010000000000000ULL};  // 100.0, 4.0
        std::vector<uint64_t> dregs(7, 0);
        dregs[6] = reinterpret_cast<uint64_t>(doubles);
        check(run_translated_code(Arch::X86_64, {
            0xF2, 0x0F, 0x10, 0x06,              // movsd xmm0, [rsi]
            0xF2, 0x0F, 0x5A, 0x46, 0x08,        // cvtsd2ss xmm0, [rsi+8]
            0xF3, 0x0F, 0x2C, 0xC0,              // cvttss2si eax, xmm0
            0xC3}, dregs) == 4, "x86-64 SSE cvtsd2ss memory source");
    }

    // x86 8-bit high-byte registers (AH/CH/DH/BH).
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF,  // mov eax, -1
        0xC6, 0xC4, 0x12,              // mov ah, 0x12
        0xC3}) == 0xFFFF12FFULL, "x86-64 MOV AH, imm8");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x78, 0x56, 0x34, 0x12,
        0x88, 0xE0,                    // mov al, ah
        0xC3}) == 0x12345656ULL, "x86-64 MOV AL, AH");

    // x86 shift flags and INC/DEC CF preservation.
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x00, 0x00, 0x00, 0x80,  // mov eax, 0x80000000
        0xC1, 0xE0, 0x01,              // shl eax, 1 -> CF=1
        0x72, 0x05,                    // jb +5
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0xC3}) == 0, "x86-64 SHL sets CF");
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x05, 0x00, 0x00, 0x00,
        0x83, 0xE8, 0x0A,              // sub eax, 10 -> CF=1
        0xFE, 0xC0,                    // inc al must preserve CF
        0x72, 0x05,                    // jb +5
        0xB8, 0x00, 0x00, 0x00, 0x00,
        0xC3}) == 0xFFFFFFFCULL, "x86-64 INC preserves CF");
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
    check(tajimari::license::verify_serial(serial, secret, hwid, build_date, 0,
                                           data),
          "valid serial verifies");
    check(data.state == tajimari::license::SERIAL_STATE_SUCCESS,
          "valid serial state is success");
    check(data.user_name == "alice" && data.email == "a@example.com",
          "serial user fields preserved");
    check(data.user_data == spec.user_data, "serial user data preserved");

    check(!tajimari::license::verify_serial(serial, secret, "other-hwid",
                                            build_date, 0, data),
          "wrong hwid rejects serial");
    check((data.state & tajimari::license::SERIAL_STATE_FLAG_BAD_HWID) != 0,
          "wrong hwid sets BAD_HWID");

    std::array<uint8_t, 32> wrong_secret = secret;
    wrong_secret[0] ^= 0x80;
    check(!tajimari::license::verify_serial(serial, wrong_secret, hwid,
                                            build_date, 0, data),
          "wrong secret rejects serial");
    check((data.state & tajimari::license::SERIAL_STATE_FLAG_INVALID) != 0,
          "wrong secret reports INVALID");

    std::string tampered = serial;
    tampered[tampered.size() - 5] =
        tampered[tampered.size() - 5] == 'A' ? 'B' : 'A';
    check(!tajimari::license::verify_serial(tampered, secret, hwid, build_date,
                                            0, data),
          "tampered serial rejected");

    tajimari::license::SerialSpec expired_spec = spec;
    expired_spec.expire = {2000, 1, 1};
    expired_spec.max_build = {2000, 1, 1};
    expired_spec.running_time = 1;
    const std::string restricted =
        tajimari::license::create_serial(expired_spec, secret);
    check(!tajimari::license::verify_serial(restricted, secret, hwid,
                                            build_date, 10, data),
          "restricted serial rejected");
    check((data.state & tajimari::license::SERIAL_STATE_FLAG_DATE_EXPIRED) != 0,
          "expired serial reports DATE_EXPIRED");
    check((data.state &
           tajimari::license::SERIAL_STATE_FLAG_MAX_BUILD_EXPIRED) != 0,
          "max-build expired serial reports MAX_BUILD_EXPIRED");
    check((data.state &
           tajimari::license::SERIAL_STATE_FLAG_RUNNING_TIME_OVER) != 0,
          "running-time serial reports RUNNING_TIME_OVER");

    tajimari::runtime::Config config;
    config.has_license_secret = true;
    config.license_secret = secret;
    config.has_license_public_key = true;
    config.license_public_key.fill(0x5A);
    config.build_date = build_date;
    tajimari::runtime::VirtualFile file;
    file.name = "greeting.txt";
    file.data = {'h', 'e', 'l', 'l', 'o', '\n'};
    config.virtual_files.push_back(file);
    std::vector<uint8_t> payload = {0x7F, 'E', 'L', 'F', 1, 2, 3};
    std::vector<uint8_t> combined = tajimari::runtime::append_config(
        payload, config);
    check(combined.size() > payload.size(), "runtime trailer appended");
    tajimari::runtime::Extracted extracted =
        tajimari::runtime::extract_config(combined);
    check(extracted.payload == payload, "runtime trailer strips cleanly");
    check(extracted.config.has_license_secret &&
              extracted.config.license_secret == secret,
          "runtime trailer preserves license secret");
    check(extracted.config.has_license_public_key &&
              extracted.config.license_public_key == config.license_public_key,
          "runtime trailer preserves license public key");
    check(extracted.config.virtual_files.size() == 1 &&
              extracted.config.virtual_files[0].name == "greeting.txt" &&
              extracted.config.virtual_files[0].data == file.data,
          "runtime trailer preserving virtual file content");

    {
        // RFC 8032 Ed25519 test vector 1 (empty message) and public-key
        // serial round-trip.
        std::vector<uint8_t> seed_bytes;
        check(tajimari::license::hex_decode(
                  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                  seed_bytes) &&
                  seed_bytes.size() == 32,
              "Ed25519 RFC seed decodes");
        tajimari::ed25519::Seed seed{};
        std::memcpy(seed.data(), seed_bytes.data(), seed.size());
        tajimari::ed25519::PublicKey public_key =
            tajimari::ed25519::public_key_from_seed(seed);
        check(tajimari::license::hex_encode(std::span<const uint8_t>(
                  public_key.data(), public_key.size())) ==
                  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
              "Ed25519 public key matches RFC 8032 vector");
        tajimari::ed25519::Signature empty_sig =
            tajimari::ed25519::sign({}, seed, public_key);
        check(tajimari::license::hex_encode(std::span<const uint8_t>(
                  empty_sig.data(), empty_sig.size())) ==
                  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                  "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
              "Ed25519 signature matches RFC 8032 vector");
        check(tajimari::ed25519::verify({}, empty_sig, public_key),
              "Ed25519 signature verifies");
        std::vector<uint8_t> wrong_message = {1};
        check(!tajimari::ed25519::verify(wrong_message, empty_sig, public_key),
              "Ed25519 rejects modified message");

        tajimari::license::SerialSpec ed_spec = spec;
        ed_spec.required_hwid = hwid;
        std::string ed_serial =
            tajimari::license::create_serial_ed25519(ed_spec, seed);
        check(ed_serial.rfind("TJE1.", 0) == 0,
              "Ed25519 serial has TJE1 prefix");
        check(tajimari::license::verify_serial_ed25519(
                  ed_serial, public_key, hwid, build_date, 0, data),
              "Ed25519 serial verifies");
        check(data.user_name == "alice" && data.user_data == spec.user_data,
              "Ed25519 serial fields preserved");
        tajimari::ed25519::PublicKey other_public = public_key;
        other_public[0] ^= 1;
        check(!tajimari::license::verify_serial_ed25519(
                  ed_serial, other_public, hwid, build_date, 0, data),
              "Ed25519 serial rejects wrong public key");
        std::string wrong_ed = ed_serial;
        wrong_ed[wrong_ed.size() - 3] =
            wrong_ed[wrong_ed.size() - 3] == 'A' ? 'B' : 'A';
        check(!tajimari::license::verify_serial_ed25519(
                  wrong_ed, public_key, hwid, build_date, 0, data),
              "Ed25519 serial rejects tampering");
    }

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
        rodata.file_size = image.size() - 8;
        rodata.size = rodata.file_size;
        rodata.readable = true;
        image_info.sections.push_back(rodata);
        std::vector<tajimari::runtime::ByteRange> string_ranges =
            tajimari::runtime::find_string_ranges(image, image_info);
        check(string_ranges.size() == 2, "string scanner finds long literals");
        check(string_ranges[0].offset == 8 && string_ranges[0].size == 12,
              "string scanner records first literal range");
        check(string_ranges[1].offset == 26 && string_ranges[1].size == 5,
              "string scanner records second literal range");
        tajimari::runtime::Config string_config;
        string_config.has_payload_key = true;
        string_config.payload_key.fill(0x41);
        string_config.string_ranges = string_ranges;
        std::vector<uint8_t> protected_image = image;
        tajimari::runtime::apply_payload_protection(protected_image,
                                                    string_config);
        check(protected_image != image, "string protection changes payload");
        check(std::string(protected_image.begin() + 8,
                          protected_image.begin() + 26) !=
                  std::string(image.begin() + 8, image.begin() + 26),
              "protected payload hides literal bytes");
        tajimari::runtime::apply_payload_protection(protected_image,
                                                    string_config);
        check(protected_image == image, "string protection round-trips");
    }

    {
        std::vector<uint8_t> pe(64, 0xAB);
        tajimari::binary::BinaryInfo pe_info;
        pe_info.format = tajimari::binary::Format::PE;
        tajimari::binary::Section rsrc;
        rsrc.name = ".rsrc";
        rsrc.file_offset = 16;
        rsrc.file_size = 32;
        pe_info.sections.push_back(rsrc);
        auto resource_ranges =
            tajimari::runtime::find_resource_ranges(pe, pe_info);
        check(resource_ranges.size() == 1 && resource_ranges[0].offset == 16 &&
                  resource_ranges[0].size == 32,
              "resource scanner finds PE .rsrc section");
        tajimari::runtime::Config resource_config;
        resource_config.has_payload_key = true;
        resource_config.payload_key.fill(0x22);
        resource_config.resource_ranges = resource_ranges;
        std::vector<uint8_t> protected_pe = pe;
        tajimari::runtime::apply_payload_protection(protected_pe, resource_config);
        check(protected_pe[16] != 0xAB || protected_pe[17] != 0xAB,
              "resource protection encrypts .rsrc contents");
        tajimari::runtime::apply_payload_protection(protected_pe, resource_config);
        check(protected_pe == pe, "resource protection round-trips");
    }

    {
        std::vector<uint8_t> pe(0x200, 0);
        tajimari::binary::BinaryInfo pe_info;
        pe_info.format = tajimari::binary::Format::PE;
        pe_info.is_64 = true;
        pe_info.image_base = 0x140000000ULL;
        tajimari::binary::Section crt;
        crt.name = ".CRT$XCU";
        crt.file_offset = 0x100;
        crt.file_size = 0x20;
        crt.size = crt.file_size;
        pe_info.sections.push_back(crt);
        set_u64(pe, 0x100, 0x140001000ULL);  // first initializer
        set_u64(pe, 0x108, 0);               // sentinel
        set_u64(pe, 0x110, 0x140001200ULL);  // second initializer
        auto init_offsets =
            tajimari::targetvm::init_function_offsets(pe, pe_info);
        check(init_offsets.size() == 2 && init_offsets[0] == 0x1000 &&
                  init_offsets[1] == 0x1200,
              "PE CRT initializer pointers discovered");
        tajimari::targetvm::neutralize_init_arrays(pe, pe_info);
        bool zeroed = true;
        for (size_t i = 0x100; i < 0x120; ++i) {
            zeroed = zeroed && pe[i] == 0;
        }
        check(zeroed, "PE CRT initializer sections neutralized");
    }
}

void test_atomics_simd_and_jump_tables() {
    using Arch = tajimari::binary::Architecture;

    // 1. ARM64 atomics: DMB, LDADDAL, CASAL (hit/miss), CASPAL (128-bit),
    // LDAXR + CLREX + STLXR (fails), LDAXR + STLXR (succeeds), LDAR.
    {
        alignas(16) uint64_t buf[2] = {10, 20};
        std::vector<uint64_t> regs(1, 0);
        regs[0] = reinterpret_cast<uint64_t>(buf);
        uint64_t res = run_translated_code(Arch::ARM_64, arm64_words({
            0xD5033BBF, 0xD28000A1, 0xF8E10002, 0xD28001E3, 0xD2800544,
            0xC8E3FC04, 0xD2800C65, 0xC8E5FC04, 0xD2800546, 0xD2800287,
            0xD2800C88, 0xD2801909, 0x4866FC08, 0xC85FFC0A, 0xD5033F5F,
            0xD280612B, 0xC80CFC0B, 0xC85FFC0D, 0xC80EFC0B, 0xC8DFFC0F,
            0x8B030040, 0x8B050000, 0x8B0C0000, 0x8B0E0000, 0x8B0F0000,
            0xD65F03C0}), regs);
        check(res == 845, "ARM64 atomics (LDADDAL/CASAL/CASPAL/LDAXR/CLREX/STLXR/LDAR)");
        check(buf[0] == 777 && buf[1] == 200, "ARM64 atomics updated buffer");
    }

    // 2. ARM64 NEON, FCSEL, LD1 post-index, RORV W.
    {
        alignas(16) int32_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        std::vector<uint64_t> regs(1, 0);
        regs[0] = reinterpret_cast<uint64_t>(data);
        uint64_t res = run_translated_code(Arch::ARM_64, arm64_words({
            0x52800021, 0x52800042, 0x6B02003F, 0x1E601001, 0x1E621002,
            0x1E621C20, 0x1E620C22, 0x1E622800, 0x9E780003, 0x4CDFA004,
            0x4EA58484, 0x4EB1B884, 0x0E043C84, 0x52824685, 0x52800086,
            0x1AC62CA5, 0x12001CA5, 0x8B040060, 0x8B050000, 0xD65F03C0}), regs);
        check(res == 6 + 36 + 35, "ARM64 FCSEL, LD1 post-index, NEON ADD/ADDV, RORV W");
    }

    // 3. ARM64 UMULH / SMADDL preserve NZCV flags across CSEL.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x528000A0, 0x7100281F, 0xD2FFFFE1, 0x9BC17C22, 0x9B200803,
        0xD28009A4, 0xD2800C85, 0x9A84A0A0, 0x8B030000, 0xD65F03C0})) ==
          (0xFFFE000100000000ULL + 102ULL),
          "ARM64 UMULH and SMADDL preserve architectural flags");

    // 4. ARM64 ADC / SBC carry and borrow chains.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0x92800001, 0xD2800022, 0xAB020023, 0xD2800144, 0x9A1F0085,
        0xEB0203E6, 0xD2800287, 0xDA1F00E0, 0x8B050000, 0xD65F03C0})) == 30,
          "ARM64 ADDS+ADC and SUBS+SBC chains");

    // 5. ARM64 scalar FMAXNM (not misdecoded as FADD) and NEON NEG/ABS/CMTST.
    check(run_translated_code(Arch::ARM_64, arm64_words({
        0xD2EFFF01, 0x9E670020, 0x1E611001, 0x1E616802, 0x9E780040,
        0x4F0004A3, 0x6EA0B864, 0x4EA0B884, 0x4EA48C65, 0x0E043C81,
        0x0E043CA2, 0x12000042, 0x8B010000, 0x8B020000, 0xD65F03C0})) == 9,
          "ARM64 scalar FMAXNM and NEON NEG/ABS/CMTST");

    // 6. x86-64 atomics: MFENCE, LOCK XADD, LOCK CMPXCHG (hit/miss),
    // LOCK CMPXCHG16B, LOCK BTS, BSWAP, POPCNT.
    {
        alignas(16) uint64_t buf[2] = {10, 20};
        std::vector<uint64_t> regs(8, 0);
        regs[7] = reinterpret_cast<uint64_t>(buf);  // RDI
        uint64_t res = run_translated_code(Arch::X86_64, {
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
            0x07, 0x48, 0x03, 0x47, 0x08, 0xC3}, regs);
        check(res == 359, "x86-64 atomics (MFENCE/XADD/CMPXCHG/CMPXCHG16B/BTS/BSWAP/POPCNT)");
        check(buf[0] == 100 && buf[1] == 200, "x86-64 atomics updated buffer");
    }

    // 7. x86-64 unaligned LOCK XADD exercises alignment-safe mutex fallback.
    {
        uint8_t raw[32] = {};
        uint64_t initial = 10;
        std::memcpy(raw + 1, &initial, sizeof(initial));
        std::vector<uint64_t> regs(8, 0);
        regs[7] = reinterpret_cast<uint64_t>(raw + 1);
        uint64_t old_val = run_translated_code(Arch::X86_64, {
            0x48, 0xC7, 0xC0, 0x05, 0x00, 0x00, 0x00,  // mov rax, 5
            0xF0, 0x48, 0x0F, 0xC1, 0x07,              // lock xadd [rdi], rax
            0xC3}, regs);
        uint64_t after = 0;
        std::memcpy(&after, raw + 1, sizeof(after));
        check(old_val == 10 && after == 15,
              "x86-64 unaligned LOCK XADD updates safely without UB");
    }

    // 8. x86-64 PSHUFD upper lanes and PACKSSDW flag preservation.
    {
        alignas(16) int32_t lanes[4] = {10, 20, 30, 40};
        std::vector<uint64_t> regs(8, 0);
        regs[7] = reinterpret_cast<uint64_t>(lanes);
        uint64_t res = run_translated_code(Arch::X86_64, {
            0xF3, 0x0F, 0x6F, 0x07,        // movdqu xmm0, [rdi]
            0x66, 0x0F, 0x70, 0xC8, 0x1B,  // pshufd xmm1, xmm0, 0x1B
            0x66, 0x0F, 0xFE, 0xC1,        // paddd xmm0, xmm1
            0xF3, 0x0F, 0x7F, 0x07,        // movdqu [rdi], xmm0
            0x8B, 0x47, 0x0C,              // mov eax, [rdi+12]
            0x03, 0x47, 0x08,              // add eax, [rdi+8]
            0xC3}, regs);
        check(res == 100 && lanes[0] == 50 && lanes[1] == 50 &&
                  lanes[2] == 50 && lanes[3] == 50,
              "x86-64 PSHUFD preserves lanes 2 and 3");
    }
    check(run_translated_code(Arch::X86_64, {
        0xB8, 0x05, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x0A,
        0x66, 0x0F, 0x6E, 0xC0, 0x66, 0x0F, 0x6E, 0xC8,
        0x66, 0x0F, 0x6B, 0xC1, 0x0F, 0x9C, 0xC0, 0x0F,
        0xB6, 0xC0, 0xC3}) == 1,
          "x86-64 PACKSSDW preserves EFLAGS");

    // 9. scrub_user_code preserves inline jump-table ranges while scrubbing code.
    {
        std::vector<uint8_t> image(128, 0xAA);
        tajimari::binary::BinaryInfo info;
        info.format = tajimari::binary::Format::ELF;
        info.image_base = 0;
        tajimari::binary::Section text;
        text.name = ".text";
        text.address = 0x20;
        text.file_offset = 0x20;
        text.file_size = 64;
        text.size = 64;
        text.executable = true;
        text.readable = true;
        info.sections.push_back(text);
        std::vector<std::pair<uint64_t, uint64_t>> preserved = {{0x30, 0x10}};
        std::vector<uint8_t> scrubbed = image;
        tajimari::targetvm::scrub_user_code(scrubbed, info, 42, preserved);
        bool preserved_intact = true;
        for (size_t i = 0x30; i < 0x40; ++i) {
            if (scrubbed[i] != 0xAA) preserved_intact = false;
        }
        check(preserved_intact, "preserved inline jump-table bytes remain intact");
        check(scrubbed[0x20] != 0xAA || scrubbed[0x21] != 0xAA,
              "non-preserved code bytes before table are scrubbed");
        check(scrubbed[0x40] != 0xAA || scrubbed[0x41] != 0xAA,
              "non-preserved code bytes after table are scrubbed");
    }

    // 10. x86-64 SSE MOVMSKPS/MOVMSKPD, SSE4.1 PTEST, and ARM64 fixed-point FP conversions.
    {
        struct alignas(16) Masks {
            float f[4];
            double d[2];
        };
        Masks m{{-1.0f, 2.0f, -3.0f, 4.0f}, {1.0, -2.0}};
        std::vector<uint64_t> regs(8, 0);
        regs[7] = reinterpret_cast<uint64_t>(&m);
        uint64_t res = run_translated_code(Arch::X86_64, {
            0xF3, 0x0F, 0x6F, 0x07,        // movdqu xmm0, [rdi]
            0xF3, 0x0F, 0x6F, 0x4F, 0x10,  // movdqu xmm1, [rdi+16]
            0x0F, 0x50, 0xC0,              // movmskps eax, xmm0 -> 0b0101 = 5
            0x66, 0x0F, 0x50, 0xC9,        // movmskpd ecx, xmm1 -> 0b10 = 2
            0xC1, 0xE1, 0x04,              // shl ecx, 4
            0x09, 0xC8,                    // or eax, ecx -> 0x25
            0xC3}, regs);
        check(res == 0x25ULL, "x86-64 MOVMSKPS and MOVMSKPD extract sign bits");
    }
    {
        const std::vector<uint8_t> ptest_code = {
            0x66, 0x0F, 0x6E, 0xC7,        // movd xmm0, edi
            0x66, 0x0F, 0x6E, 0xCE,        // movd xmm1, esi
            0x66, 0x0F, 0x38, 0x17, 0xC1,  // ptest xmm0, xmm1
            0x0F, 0x94, 0xC0,              // sete al
            0x0F, 0x92, 0xC1,              // setc cl
            0x0F, 0xB6, 0xC0,              // movzx eax, al
            0x0F, 0xB6, 0xC9,              // movzx ecx, cl
            0xC1, 0xE1, 0x01,              // shl ecx, 1
            0x09, 0xC8,                    // or eax, ecx
            0xC3};
        auto run_ptest = [&](uint32_t dst, uint32_t src) {
            std::vector<uint64_t> regs(8, 0);
            regs[7] = dst;
            regs[6] = src;
            return run_translated_code(Arch::X86_64, ptest_code, regs);
        };
        check(run_ptest(0x0FU, 0xF0U) == 1ULL, "x86-64 PTEST sets ZF when (dst & src)==0");
        check(run_ptest(0xFFU, 0x0FU) == 2ULL, "x86-64 PTEST sets CF when (~dst & src)==0");
        check(run_ptest(0x00U, 0x00U) == 3ULL, "x86-64 PTEST sets ZF and CF for zero");
        check(run_ptest(0x03U, 0x06U) == 0ULL, "x86-64 PTEST clears ZF and CF");
    }
    {
        std::vector<uint8_t> arm_code;
        auto push_word = [&](uint32_t w) {
            for (int i = 0; i < 4; ++i) {
                arm_code.push_back(static_cast<uint8_t>((w >> (i * 8)) & 0xFFU));
            }
        };
        push_word(0x1E42F800U);  // scvtf d0, w0, #2   (51 / 4 = 12.75)
        push_word(0x1E58F400U);  // fcvtzs w0, d0, #3  (12.75 * 8 = 102)
        push_word(0xD65F03C0U);  // ret
        std::vector<uint64_t> regs(4, 0);
        regs[0] = 51;
        uint64_t res = run_translated_code(Arch::ARM_64, arm_code, regs);
        check(res == 102ULL, "ARM64 scalar fixed-point SCVTF and FCVTZS #fbits");
    }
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
    const size_t total_size =
        std::max<size_t>(text_offset + static_cast<size_t>(text_size),
                         text_offset + start_offset + start_code.size());
    std::vector<uint8_t> data(total_size, 0);

    data[0] = 0x7F;
    data[1] = 'E';
    data[2] = 'L';
    data[3] = 'F';
    data[4] = 2;  // ELF64
    data[5] = 1;  // little-endian
    set_u16(data, 16, e_type);
    set_u16(data, 18, e_machine);
    set_u64(data, 24, entry);
    set_u64(data, 32, ph_offset);
    set_u16(data, 54, 56);  // phentsize
    set_u16(data, 56, 1);   // phnum

    // PT_LOAD covering the executable region (PF_R | PF_X).
    set_u32(data, ph_offset, 1);                 // PT_LOAD
    set_u32(data, ph_offset + 4, 5);             // PF_R | PF_X
    set_u64(data, ph_offset + 8, text_offset);   // p_offset
    set_u64(data, ph_offset + 16, text_vaddr);   // p_vaddr
    set_u64(data, ph_offset + 32, text_size);    // p_filesz
    set_u64(data, ph_offset + 40, text_size);    // p_memsz
    set_u64(data, ph_offset + 48, 0x1000);       // p_align
    if (!with_sections) {
        set_u64(data, ph_offset + 8, 0);
        set_u64(data, ph_offset + 16, image_base);
        set_u64(data, ph_offset + 32, total_size);
        set_u64(data, ph_offset + 40, total_size);
    }

    if (with_sections) {
        std::string shstr;
        shstr.push_back(0);
        shstr += ".text";
        shstr.push_back(0);
        const size_t name_rodata = shstr.size();
        shstr += ".rodata";
        shstr.push_back(0);
        const size_t name_shstr = shstr.size();
        shstr += ".shstrtab";
        shstr.push_back(0);
        const uint16_t section_count = rodata_size > 0 ? 4 : 3;
        const uint16_t shstr_index = section_count - 1;

        set_u64(data, 40, sh_offset);
        set_u16(data, 58, 64);
        set_u16(data, 60, section_count);
        set_u16(data, 62, shstr_index);

        // [1] .text
        size_t text_sh = sh_offset + 64;
        set_u32(data, text_sh, 1);
        set_u32(data, text_sh + 4, 1);  // SHT_PROGBITS
        set_u64(data, text_sh + 8, 6);  // SHF_ALLOC | SHF_EXECINSTR
        set_u64(data, text_sh + 16, text_vaddr);
        set_u64(data, text_sh + 24, text_offset);
        set_u64(data, text_sh + 32, text_size);

        if (rodata_size > 0) {
            size_t ro_sh = sh_offset + 128;
            set_u32(data, ro_sh, static_cast<uint32_t>(name_rodata));
            set_u32(data, ro_sh + 4, 1);  // SHT_PROGBITS
            set_u64(data, ro_sh + 8, 2);  // SHF_ALLOC
            set_u64(data, ro_sh + 16, rodata_vaddr);
            set_u64(data, ro_sh + 24, text_offset);
            set_u64(data, ro_sh + 32, rodata_size);
        }

        size_t shstr_sh = sh_offset + static_cast<size_t>(shstr_index) * 64;
        set_u32(data, shstr_sh, static_cast<uint32_t>(name_shstr));
        set_u32(data, shstr_sh + 4, 3);  // SHT_STRTAB
        set_u64(data, shstr_sh + 24, shstr_offset);
        set_u64(data, shstr_sh + 32, shstr.size());
        write_bytes(data, shstr_offset, shstr);
    }

    if (with_sections) {
        std::copy(start_code.begin(), start_code.end(),
                  data.begin() + static_cast<std::ptrdiff_t>(text_offset + start_offset));
    } else {
        size_t file_start = static_cast<size_t>(entry - image_base);
        if (file_start + start_code.size() > data.size()) {
            data.resize(file_start + start_code.size(), 0);
            set_u64(data, ph_offset + 32, data.size());
            set_u64(data, ph_offset + 40, data.size());
        }
        std::copy(start_code.begin(), start_code.end(),
                  data.begin() + static_cast<std::ptrdiff_t>(file_start));
    }
    return data;
}

void append_le32(std::vector<uint8_t>& out, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFFU));
    }
}

void append_le64(std::vector<uint8_t>& out, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFFU));
    }
}

void test_stripped_elf_main_recovery() {
    // 1. x86-64 PIE glibc 2.34+ _start with endbr64, negative RIP-relative lea
    //    into .text.startup main, and GOT-indirect call __libc_start_main.
    {
        const uint64_t text_vaddr = 0x1000;
        const uint64_t entry = 0x1530;
        const uint64_t expected_main = 0x10C0;
        std::vector<uint8_t> code = {
            0xF3, 0x0F, 0x1E, 0xFA,  // endbr64
            0x31, 0xED,              // xor ebp, ebp
            0x49, 0x89, 0xD1,        // mov r9, rdx
            0x5E,                    // pop rsi
            0x48, 0x89, 0xE2,        // mov rdx, rsp
            0x48, 0x83, 0xE4, 0xF0,  // and rsp, -16
            0x50,                    // push rax
            0x54,                    // push rsp
            0x45, 0x31, 0xC0,        // xor r8d, r8d
            0x31, 0xC9,              // xor ecx, ecx
            0x48, 0x8D, 0x3D,        // lea rdi, [rip + disp32]
        };
        uint64_t next_pc = entry + code.size() + 4;
        int32_t disp = static_cast<int32_t>(
            static_cast<int64_t>(expected_main) - static_cast<int64_t>(next_pc));
        append_le32(code, static_cast<uint32_t>(disp));
        code.insert(code.end(), {0xFF, 0x15, 0x6F, 0x2A, 0x00, 0x00, 0xF4});
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 62 /* EM_X86_64 */, 0, text_vaddr, 0x800, entry, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == expected_main,
              "stripped x86-64 PIE ELF recovers main from endbr64/lea/indirect call");
    }

    // 2. x86-64 non-PIE _start variants: mov edi imm32, mov rdi signext imm32,
    //    and movabs rdi imm64 with direct call rel32 (__libc_start_main@PLT).
    {
        std::vector<uint8_t> code = {0x31, 0xED, 0xBF};
        append_le32(code, 0x00401234U);
        code.insert(code.end(), {0xE8, 0x10, 0x00, 0x00, 0x00, 0xF4});
        auto elf = make_stripped_elf_fixture(
            2 /* ET_EXEC */, 62, 0x400000, 0x401000, 0x800, 0x401100, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0x00401234ULL,
              "stripped x86-64 ET_EXEC recovers main from mov edi, imm32");
    }
    {
        std::vector<uint8_t> code = {0x48, 0xC7, 0xC7};
        append_le32(code, 0x00401300U);
        code.insert(code.end(), {0xE8, 0x10, 0x00, 0x00, 0x00, 0xF4});
        auto elf = make_stripped_elf_fixture(
            2 /* ET_EXEC */, 62, 0x400000, 0x401000, 0x800, 0x401100, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0x00401300ULL,
              "stripped x86-64 ET_EXEC recovers main from mov rdi, imm32");
    }
    {
        std::vector<uint8_t> code = {0x48, 0xBF};
        append_le64(code, 0x00401400ULL);
        code.insert(code.end(), {0xE8, 0x10, 0x00, 0x00, 0x00, 0xF4});
        auto elf = make_stripped_elf_fixture(
            2 /* ET_EXEC */, 62, 0x400000, 0x401000, 0x800, 0x401100, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0x00401400ULL,
              "stripped x86-64 ET_EXEC recovers main from movabs rdi, imm64");
    }

    // 3. Rejects GOT-indirect mov rdi, [rip+disp32] and non-executable targets.
    {
        std::vector<uint8_t> code = {0x48, 0x8B, 0x3D, 0x00, 0x10, 0x00, 0x00,
                                     0xFF, 0x15, 0x10, 0x10, 0x00, 0x00, 0xF4};
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 62, 0, 0x1000, 0x800, 0x1100, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0,
              "stripped x86-64 ELF does not treat GOT load as main");
    }
    {
        std::vector<uint8_t> code = {0x48, 0x8D, 0x3D};
        // Point from 0x1100+7=0x1107 to .rodata at 0x2000.
        append_le32(code, static_cast<uint32_t>(0x2000 - 0x1107));
        code.insert(code.end(), {0xE8, 0x10, 0x00, 0x00, 0x00, 0xF4});
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 62, 0, 0x1000, 0x800, 0x1100, code, true, 0x2000, 0x100);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0,
              "stripped x86-64 ELF rejects non-executable main target");
    }

    // 4. Sectionless ELF falls back to PT_LOAD segments.
    {
        const uint64_t entry = 0x1500;
        const uint64_t expected_main = 0x1200;
        std::vector<uint8_t> code = {0x48, 0x8D, 0x3D};
        int32_t disp = static_cast<int32_t>(
            static_cast<int64_t>(expected_main) - static_cast<int64_t>(entry + 7));
        append_le32(code, static_cast<uint32_t>(disp));
        code.insert(code.end(), {0xE8, 0x10, 0x00, 0x00, 0x00, 0xF4});
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 62, 0, 0, 0, entry, code, false);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == expected_main,
              "sectionless stripped x86-64 ELF recovers main via PT_LOAD");
    }

    // 5. ARM64 _start: bti c, adrp+add into x0, bl __libc_start_main.
    {
        std::vector<uint8_t> code;
        append_le32(code, 0xD503245FU);  // bti c
        append_le32(code, 0xD280001DU);  // mov x29, #0
        append_le32(code, 0xD280001EU);  // mov x30, #0
        append_le32(code, 0xAA0003E5U);  // mov x5, x0
        append_le32(code, 0xF94003E1U);  // ldr x1, [sp]
        append_le32(code, 0x910023E2U);  // add x2, sp, #8
        append_le32(code, 0xF0FFFFE0U);  // adrp x0, -0x1000 (0x2000 -> 0x1000)
        append_le32(code, 0x91060000U);  // add x0, x0, #0x180 (-> 0x1180)
        append_le32(code, 0x94000010U);  // bl __libc_start_main
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 183 /* EM_AARCH64 */, 0, 0x1000, 0x1200, 0x2000, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0x1180ULL,
              "stripped ARM64 ELF recovers main from bti c + adrp/add + bl");
    }

    // 6. ARM64 _start: GOT-indirect adrp+ldr x0 returns 0; adr and movz/movk recover main.
    {
        std::vector<uint8_t> code;
        append_le32(code, 0xF0FFFFE0U);  // adrp x0, -0x1000
        append_le32(code, 0xF9401000U);  // ldr x0, [x0, #0x20]
        append_le32(code, 0x94000010U);  // bl __libc_start_main
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 183, 0, 0x1000, 0x1200, 0x2000, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0,
              "stripped ARM64 ELF does not treat GOT load as main");
    }
    {
        std::vector<uint8_t> code;
        append_le32(code, 0x10FFF800U);  // adr x0, -0x100 (0x2000 -> 0x1F00)
        append_le32(code, 0x94000010U);  // bl __libc_start_main
        auto elf = make_stripped_elf_fixture(
            3 /* ET_DYN */, 183, 0, 0x1000, 0x1200, 0x2000, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0x1F00ULL,
              "stripped ARM64 ELF recovers main from adr x0 + bl");
    }
    {
        std::vector<uint8_t> code;
        append_le32(code, 0xD2824000U);  // movz x0, #0x1200
        append_le32(code, 0xF2A00800U);  // movk x0, #0x0040, lsl #16
        append_le32(code, 0x94000010U);  // bl __libc_start_main
        auto elf = make_stripped_elf_fixture(
            2 /* ET_EXEC */, 183, 0x400000, 0x401000, 0x800, 0x401100, code);
        auto info = tajimari::binary::parse_binary(elf);
        check(info.main_entry_point == 0x401200ULL,
              "stripped ARM64 ELF recovers main from movz/movk + bl");
    }
}

void test_platform_memory_query() {
    uint64_t local = 7;
    tajimari::platform::MemoryRegionInfo info;
    check(tajimari::platform::query_memory_region(&local, &info),
          "stack variable lies in a mapped region");
    uint64_t address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&local));
    check(info.readable, "stack region is readable");
    check(info.writable, "stack region is writable");
    check(address >= info.base && address - info.base < info.size,
          "queried region contains the addressed variable");
    check(!tajimari::platform::query_memory_region(nullptr, &info),
          "null address is not mapped");
    check(!tajimari::platform::query_memory_region(&local, nullptr),
          "null region output is rejected");

#if !defined(_WIN32)
    // Concurrent begin_memory_write / end_memory_write on a read-only page must
    // keep the page writable until the last writer releases its scope.
    {
        long page_size_value = ::sysconf(_SC_PAGESIZE);
        if (page_size_value > 0) {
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
            for (std::thread& w : workers) {
                w.join();
            }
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
    }
#endif

#if defined(__linux__) && defined(MADV_GUARD_INSTALL)
    long page_size_value = ::sysconf(_SC_PAGESIZE);
    if (page_size_value > 0) {
        size_t page_size = static_cast<size_t>(page_size_value);
        void* mapping = ::mmap(nullptr, page_size * 2, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapping != MAP_FAILED) {
            auto* bytes = static_cast<uint8_t*>(mapping);
            std::memset(bytes, 0x5A, page_size);
            if (::madvise(bytes + page_size, page_size, MADV_GUARD_INSTALL) == 0) {
                std::vector<uint8_t> out(page_size, 0);
                size_t got_ok = tajimari::platform::safe_read_memory(
                    bytes, out.data(), page_size);
                size_t got_guard = tajimari::platform::safe_read_memory(
                    bytes + page_size, out.data(), page_size);
                ::munmap(mapping, page_size * 2);
                check(got_ok == page_size && out[0] == 0x5A &&
                          out[page_size - 1] == 0x5A,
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
        {"translator extended instructions", test_translator_extended_instructions},
        {"flag semantics and translator fixes", test_flag_semantics_and_translator_fixes},
        {"atomics, SIMD, and inline jump tables", test_atomics_simd_and_jump_tables},
        {"target VM archive", test_target_vm_archive},
        {"footer corruption offsets", test_footer_corruption_offsets},
        {"license and runtime config", test_license_and_runtime_config},
        {"platform memory query", test_platform_memory_query},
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
