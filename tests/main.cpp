#include <array>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <string>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/compress.hpp"
#include "tajimari/crypto.hpp"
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

    auto unpacked = tajimari::pack::unpack(packed);
    check(unpacked.payload == target, "archive payload round-trip");
    check(unpacked.footer.fnv_hash == tajimari::fnv1a64(target), "archive hash");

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

int main() {
    const TestCase cases[] = {
        {"binary parsers", test_binary_parsers},
        {"compression", test_compression},
        {"crypto", test_crypto},
        {"vm", test_vm},
        {"archive", test_archive},
        {"target machine translation", test_target_machine_translation},
        {"translator extended instructions", test_translator_extended_instructions},
        {"target VM archive", test_target_vm_archive},
        {"footer corruption offsets", test_footer_corruption_offsets},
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
