#include "tajimari/symbols.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::symbols {

namespace {

std::filesystem::path utf8_path(std::string_view s) {
    return std::filesystem::path(std::u8string_view(
        reinterpret_cast<const char8_t*>(s.data()), s.size()));
}

std::string path_to_utf8(const std::filesystem::path& p) {
    const std::u8string u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

bool is_in_executable_text(uint64_t address, const binary::BinaryInfo& info) {
    for (const binary::Section& sec : info.sections) {
        if (!sec.executable) continue;
        const uint64_t len = sec.file_size != 0 ? sec.file_size : sec.size;
        if (address >= sec.address && address < sec.address + len) {
            return true;
        }
    }
    return false;
}

bool try_parse_hex(const std::string& token, uint64_t& out) {
    if (token.empty()) return false;
    size_t start = 0;
    if (token.size() >= 2 && token[0] == '0' &&
        (token[1] == 'x' || token[1] == 'X')) {
        start = 2;
    }
    if (start >= token.size()) return false;
    uint64_t val = 0;
    for (size_t i = start; i < token.size(); ++i) {
        const char c = token[i];
        uint64_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<uint64_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<uint64_t>(c - 'A' + 10);
        else return false;
        val = (val << 4) | d;
    }
    out = val;
    return true;
}

// ---------------------------------------------------------------------------
// 1. macOS .dSYM / Mach-O DWARF symbol loader
// ---------------------------------------------------------------------------

std::string resolve_dsym_dwarf_file(const std::string& path) {
    std::error_code ec;
    const std::filesystem::path p = utf8_path(path);
    if (!std::filesystem::is_directory(p, ec)) {
        return path;
    }
    const std::filesystem::path dwarf_dir = p / "Contents" / "Resources" / "DWARF";
    if (!std::filesystem::is_directory(dwarf_dir, ec)) {
        return {};
    }
    for (const auto& entry : std::filesystem::directory_iterator(dwarf_dir, ec)) {
        if (entry.is_regular_file(ec)) {
            return path_to_utf8(entry.path());
        }
    }
    return {};
}

std::vector<binary::FunctionSymbol> parse_dsym_symbols(
    std::span<const uint8_t> bytes, const binary::BinaryInfo& target_info) {
    const binary::BinaryInfo dsym_info = binary::parse_binary(bytes);
    std::vector<binary::FunctionSymbol> out;
    out.reserve(dsym_info.functions.size());
    for (const binary::FunctionSymbol& fn : dsym_info.functions) {
        if (fn.name.empty() || !is_in_executable_text(fn.address, target_info)) {
            continue;
        }
        out.push_back(fn);
    }
    return out;
}

// ---------------------------------------------------------------------------
// 2. Linker .map parser (Apple ld64, MSVC /MAP, GNU ld / lld)
// ---------------------------------------------------------------------------

std::vector<binary::FunctionSymbol> parse_map_symbols(
    std::span<const uint8_t> bytes, const binary::BinaryInfo& target_info) {
    const std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    std::istringstream stream(text);
    std::string line;
    bool in_ld64_symbols = false;
    std::vector<binary::FunctionSymbol> out;

    while (std::getline(stream, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.empty()) continue;

        // Apple ld64 `# Symbols:` section:
        //   0x100003E80   0x0000004C   [  1] _my_func
        if (line.rfind("# Symbols:", 0) == 0) {
            in_ld64_symbols = true;
            continue;
        }
        if (line.rfind("# Dead Stripped", 0) == 0) {
            in_ld64_symbols = false;
            continue;
        }
        if (line[0] == '#') continue;

        if (in_ld64_symbols) {
            const size_t rb = line.find(']');
            if (rb != std::string::npos) {
                std::istringstream ls(line.substr(0, rb));
                std::string addr_tok, size_tok;
                uint64_t addr = 0, sz = 0;
                if ((ls >> addr_tok >> size_tok) &&
                    try_parse_hex(addr_tok, addr) &&
                    try_parse_hex(size_tok, sz)) {
                    std::string name = line.substr(rb + 1);
                    size_t ns = 0;
                    while (ns < name.size() &&
                           (name[ns] == ' ' || name[ns] == '\t')) {
                        ++ns;
                    }
                    name.erase(0, ns);
                    if (!name.empty() && is_in_executable_text(addr, target_info)) {
                        out.push_back(binary::FunctionSymbol{name, addr, sz, false});
                    }
                }
            }
            continue;
        }

        // Tokenize general line for MSVC /MAP and GNU ld / lld .map
        std::istringstream ls(line);
        std::vector<std::string> tokens;
        std::string tok;
        while (ls >> tok) tokens.push_back(tok);
        if (tokens.size() < 2) continue;

        // MSVC /MAP: "0001:00000040  ?foo@@YAHH@Z  0000000140001040 f   obj.obj"
        if (tokens.size() >= 3 && tokens[0].size() == 13 && tokens[0][4] == ':') {
            uint64_t va = 0;
            if (try_parse_hex(tokens[2], va) &&
                is_in_executable_text(va, target_info)) {
                out.push_back(binary::FunctionSymbol{tokens[1], va, 0, false});
            }
            continue;
        }

        // GNU ld / lld: "0x0000000000001149                my_function"
        if (tokens.size() == 2 && tokens[0].rfind("0x", 0) == 0) {
            uint64_t va = 0;
            if (try_parse_hex(tokens[0], va)) {
                const uint64_t adjusted =
                    (va < target_info.image_base && target_info.image_base != 0)
                        ? (target_info.image_base + va)
                        : va;
                if (is_in_executable_text(adjusted, target_info) &&
                    tokens[1].find('=') == std::string::npos) {
                    out.push_back(binary::FunctionSymbol{tokens[1], adjusted, 0, false});
                }
            }
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// 3. Windows .pdb (MSF 7.0 + DBI + CodeView S_PUB32 / S_GPROC32 / S_LPROC32)
// ---------------------------------------------------------------------------

constexpr char kMsf7Magic[] = "Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\0\0";

bool is_msf7_pdb(std::span<const uint8_t> bytes) {
    return bytes.size() >= 56 &&
           std::memcmp(bytes.data(), kMsf7Magic, 32) == 0;
}

std::vector<binary::FunctionSymbol> parse_pdb_symbols(
    std::span<const uint8_t> bytes, const binary::BinaryInfo& target_info) {
    if (!is_msf7_pdb(bytes)) {
        throw Error("invalid MSF 7.0 PDB header");
    }
    const uint32_t block_size = read_u32(bytes, 32, "PDB block size");
    const uint32_t num_blocks = read_u32(bytes, 40, "PDB num blocks");
    const uint32_t dir_bytes = read_u32(bytes, 44, "PDB dir bytes");
    const uint32_t block_map_addr = read_u32(bytes, 52, "PDB block map");
    if (block_size < 512 || (block_size & (block_size - 1U)) != 0 ||
        num_blocks == 0 || dir_bytes == 0 || dir_bytes > 64U * 1024U * 1024U) {
        throw Error("PDB superblock parameters out of bounds");
    }

    auto read_blocks = [&](const std::vector<uint32_t>& blocks,
                           uint32_t total_size) -> std::vector<uint8_t> {
        std::vector<uint8_t> out;
        out.reserve(total_size);
        for (uint32_t blk : blocks) {
            if (out.size() >= total_size) break;
            const uint64_t off = static_cast<uint64_t>(blk) * block_size;
            if (off >= bytes.size()) {
                throw Error("PDB block index out of file bounds");
            }
            const size_t avail =
                static_cast<size_t>(std::min<uint64_t>(block_size, bytes.size() - off));
            const size_t take = std::min(avail, total_size - out.size());
            out.insert(out.end(), bytes.data() + off, bytes.data() + off + take);
        }
        return out;
    };

    const uint32_t dir_block_count = (dir_bytes + block_size - 1U) / block_size;
    const uint64_t block_map_off = static_cast<uint64_t>(block_map_addr) * block_size;
    require_range(bytes, static_cast<size_t>(block_map_off),
                  static_cast<size_t>(dir_block_count) * 4, "PDB directory map");
    std::vector<uint32_t> dir_blocks;
    dir_blocks.reserve(dir_block_count);
    for (uint32_t i = 0; i < dir_block_count; ++i) {
        dir_blocks.push_back(read_u32(
            bytes, static_cast<size_t>(block_map_off + i * 4U), "PDB dir block"));
    }
    const std::vector<uint8_t> dir = read_blocks(dir_blocks, dir_bytes);
    if (dir.size() < 4) {
        throw Error("PDB stream directory truncated");
    }

    const uint32_t num_streams = read_u32(dir, 0, "PDB num streams");
    if (num_streams > 65536 || 4U + static_cast<uint64_t>(num_streams) * 4U > dir.size()) {
        throw Error("PDB stream directory header invalid");
    }
    std::vector<uint32_t> stream_sizes(num_streams);
    size_t cursor = 4;
    for (uint32_t s = 0; s < num_streams; ++s) {
        stream_sizes[s] = read_u32(dir, cursor, "PDB stream size");
        cursor += 4;
    }
    std::vector<std::vector<uint32_t>> stream_blocks(num_streams);
    for (uint32_t s = 0; s < num_streams; ++s) {
        if (stream_sizes[s] == 0xFFFFFFFFU || stream_sizes[s] == 0) continue;
        const uint32_t bcnt = (stream_sizes[s] + block_size - 1U) / block_size;
        require_range(dir, cursor, static_cast<size_t>(bcnt) * 4, "PDB stream blocks");
        stream_blocks[s].reserve(bcnt);
        for (uint32_t b = 0; b < bcnt; ++b) {
            stream_blocks[s].push_back(read_u32(dir, cursor, "PDB stream blk"));
            cursor += 4;
        }
    }

    auto load_stream = [&](uint32_t idx) -> std::vector<uint8_t> {
        if (idx >= num_streams || stream_sizes[idx] == 0xFFFFFFFFU ||
            stream_sizes[idx] == 0) {
            return {};
        }
        return read_blocks(stream_blocks[idx], stream_sizes[idx]);
    };

    // DBI stream is always stream 3.
    const std::vector<uint8_t> dbi = load_stream(3);
    if (dbi.size() < 64) {
        throw Error("PDB missing DBI stream");
    }
    const uint16_t sym_record_stream = read_u16(dbi, 20, "DBI sym record stream");
    const uint32_t mod_info_sz = read_u32(dbi, 24, "DBI mod info");
    const uint32_t sec_contrib_sz = read_u32(dbi, 28, "DBI sec contrib");
    const uint32_t sec_map_sz = read_u32(dbi, 32, "DBI sec map");
    const uint32_t src_info_sz = read_u32(dbi, 36, "DBI src info");
    const uint32_t ts_map_sz = read_u32(dbi, 40, "DBI type server map");
    const uint32_t opt_dbg_sz = read_u32(dbi, 48, "DBI optional dbg header");
    const uint32_t ec_sz = read_u32(dbi, 52, "DBI ec substream");

    // Extract section RVAs from PDB Optional Dbg Header (index 6 = SectionHdr)
    // if available; otherwise fall back to target PE sections.
    std::vector<uint64_t> section_vas;
    const uint64_t opt_off = 64ULL + mod_info_sz + sec_contrib_sz + sec_map_sz +
                             src_info_sz + ts_map_sz + ec_sz;
    if (opt_dbg_sz >= 14 && opt_off + opt_dbg_sz <= dbi.size()) {
        const uint16_t sec_hdr_stream =
            read_u16(dbi, static_cast<size_t>(opt_off + 12), "PDB section hdr stream");
        if (sec_hdr_stream != 0xFFFFU) {
            const std::vector<uint8_t> sec_hdrs = load_stream(sec_hdr_stream);
            for (size_t off = 0; off + 40 <= sec_hdrs.size(); off += 40) {
                const uint32_t rva = read_u32(sec_hdrs, off + 12, "IMAGE_SECTION_HEADER RVA");
                section_vas.push_back(target_info.image_base + rva);
            }
        }
    }
    if (section_vas.empty()) {
        for (const binary::Section& sec : target_info.sections) {
            section_vas.push_back(sec.address);
        }
    }

    auto resolve_seg_off = [&](uint16_t segment, uint32_t offset) -> uint64_t {
        if (segment == 0 || segment > section_vas.size()) return 0;
        return section_vas[segment - 1] + offset;
    };

    struct PdbEntry {
        binary::FunctionSymbol sym;
        bool from_proc32 = false;
    };
    std::vector<PdbEntry> entries;
    std::unordered_map<uint64_t, size_t> index_by_va;

    auto is_main_name = [](std::string_view name) {
        return name == "main" || name == "_main" || name == "wmain" ||
               name == "WinMain" || name == "wWinMain";
    };
    auto is_decorated_name = [](std::string_view name) {
        return !name.empty() && (name[0] == '?' || name.rfind("_Z", 0) == 0);
    };

    auto record_symbol = [&](std::string name, uint64_t va, uint64_t size,
                             bool exported, bool from_proc32) {
        if (name.empty() || va == 0 || !is_in_executable_text(va, target_info)) {
            return;
        }
        auto it = index_by_va.find(va);
        if (it == index_by_va.end()) {
            index_by_va.emplace(va, entries.size());
            entries.push_back(PdbEntry{
                binary::FunctionSymbol{std::move(name), va, size, exported},
                from_proc32});
            return;
        }
        PdbEntry& dst = entries[it->second];
        if (from_proc32 && size > 0) {
            if (!dst.from_proc32 || dst.sym.size == 0) {
                dst.sym.size = size;
            }
        } else if (dst.sym.size == 0 && size > 0) {
            dst.sym.size = size;
        }
        dst.sym.is_exported = dst.sym.is_exported || exported;
        if (!is_main_name(dst.sym.name)) {
            if (is_main_name(name)) {
                dst.sym.name = std::move(name);
            } else if (from_proc32 && !dst.from_proc32) {
                if (!is_decorated_name(name) || is_decorated_name(dst.sym.name)) {
                    dst.sym.name = std::move(name);
                }
            } else if (is_decorated_name(dst.sym.name) && !is_decorated_name(name)) {
                dst.sym.name = std::move(name);
            }
        }
        dst.from_proc32 = dst.from_proc32 || from_proc32;
    };

    auto parse_cv_records = [&](std::span<const uint8_t> stream,
                                size_t start_offset, bool allow_pub32) {
        size_t pos = start_offset;
        while (pos + 4 <= stream.size()) {
            const uint16_t rec_len = read_u16(stream, pos, "CV record len");
            const uint16_t rec_kind = read_u16(stream, pos + 2, "CV record kind");
            if (rec_len < 2 || pos + 2 + rec_len > stream.size()) break;
            const size_t body = pos + 4;
            const size_t end = pos + 2 + rec_len;
            pos = end;

            auto read_cstr = [&](size_t at) -> std::string {
                if (at >= end) return {};
                size_t len = 0;
                while (at + len < end && stream[at + len] != 0) ++len;
                return std::string(
                    reinterpret_cast<const char*>(stream.data() + at), len);
            };

            if (allow_pub32 && rec_kind == 0x110EU && body + 10 < end) {  // S_PUB32
                const uint32_t offset = read_u32(stream, body + 4, "S_PUB32 offset");
                const uint16_t seg = read_u16(stream, body + 8, "S_PUB32 seg");
                const std::string name = read_cstr(body + 10);
                const uint64_t va = resolve_seg_off(seg, offset);
                record_symbol(name, va, 0, true, false);
            } else if ((rec_kind == 0x110FU || rec_kind == 0x1110U ||
                        rec_kind == 0x1146U || rec_kind == 0x1147U) &&
                       body + 35 < end) {
                // S_LPROC32 / S_GPROC32 / S_LPROC32_ID / S_GPROC32_ID
                const uint32_t code_len = read_u32(stream, body + 12, "PROC32 len");
                const uint32_t offset = read_u32(stream, body + 28, "PROC32 offset");
                const uint16_t seg = read_u16(stream, body + 32, "PROC32 seg");
                const std::string name = read_cstr(body + 35);
                const uint64_t va = resolve_seg_off(seg, offset);
                const bool exported = (rec_kind == 0x1110U || rec_kind == 0x1147U);
                record_symbol(name, va, code_len, exported, true);
            }
        }
    };

    // 1. Global symbol record stream (S_PUB32 and any top-level PROC32 records).
    const std::vector<uint8_t> sym_stream = load_stream(sym_record_stream);
    parse_cv_records(sym_stream, 0, true);

    // 2. Per-module DBI symbol streams (starts at offset 64 of DBI stream 3,
    //    length mod_info_sz): extracts exact code_len and internal/static/lambda
    //    PROC32 symbols missing from the global S_PUB32 stream.
    if (mod_info_sz > 0 && dbi.size() > 64) {
        const size_t mod_info_end = static_cast<size_t>(
            std::min<uint64_t>(64ULL + mod_info_sz, dbi.size()));
        size_t mod_pos = 64;
        std::unordered_set<uint16_t> visited_mod_streams;
        while (mod_pos + 64 <= mod_info_end) {
            const uint16_t mod_sym_stream =
                read_u16(dbi, mod_pos + 34, "DBI module sym stream");
            const uint32_t sym_byte_size =
                read_u32(dbi, mod_pos + 36, "DBI module sym byte size");

            size_t p = mod_pos + 64;
            while (p < mod_info_end && dbi[p] != 0) ++p;
            if (p >= mod_info_end) break;
            ++p;  // NUL after module_name
            while (p < mod_info_end && dbi[p] != 0) ++p;
            if (p >= mod_info_end) break;
            ++p;  // NUL after obj_file_name
            const size_t next_pos = (p + 3U) & ~size_t{3};
            if (next_pos <= mod_pos) break;
            mod_pos = next_pos;

            if (mod_sym_stream == 0xFFFFU || sym_byte_size <= 4U) {
                continue;
            }
            if (!visited_mod_streams.insert(mod_sym_stream).second) {
                continue;
            }
            const std::vector<uint8_t> mod_stream = load_stream(mod_sym_stream);
            if (mod_stream.size() <= 4U) {
                continue;
            }
            const uint32_t sig = read_u32(mod_stream, 0, "CV module signature");
            if (sig != 4U && sig != 2U && sig != 1U) {
                continue;
            }
            const size_t sym_limit = std::min<size_t>(mod_stream.size(), sym_byte_size);
            parse_cv_records(
                std::span<const uint8_t>(mod_stream.data(), sym_limit), 4, false);
        }
    }

    std::vector<binary::FunctionSymbol> out;
    out.reserve(entries.size());
    for (PdbEntry& entry : entries) {
        out.push_back(std::move(entry.sym));
    }
    return out;
}

}  // namespace

std::string auto_discover_symbols(const std::string& binary_path) {
    if (binary_path.empty()) return {};
    std::error_code ec;
    const std::filesystem::path p = utf8_path(binary_path);
    const std::filesystem::path dir = p.parent_path();
    const std::string stem = path_to_utf8(p.stem());

    // 1. macOS <binary>.dSYM bundle
    const std::filesystem::path dsym = utf8_path(binary_path + ".dSYM");
    if (std::filesystem::is_directory(dsym, ec) && !ec) {
        return path_to_utf8(dsym);
    }
    // 2. Windows <stem>.pdb
    const std::filesystem::path pdb =
        dir.empty() ? utf8_path(stem + ".pdb") : (dir / utf8_path(stem + ".pdb"));
    ec.clear();
    if (std::filesystem::is_regular_file(pdb, ec) && !ec) {
        return path_to_utf8(pdb);
    }
    // 3. Linker <binary>.map or <stem>.map
    const std::filesystem::path map1 = utf8_path(binary_path + ".map");
    ec.clear();
    if (std::filesystem::is_regular_file(map1, ec) && !ec) {
        return path_to_utf8(map1);
    }
    const std::filesystem::path map2 =
        dir.empty() ? utf8_path(stem + ".map") : (dir / utf8_path(stem + ".map"));
    ec.clear();
    if (std::filesystem::is_regular_file(map2, ec) && !ec) {
        return path_to_utf8(map2);
    }
    return {};
}

std::vector<binary::FunctionSymbol> load_external_symbols(
    const std::string& symbol_path, const binary::BinaryInfo& info) {
    if (symbol_path.empty()) return {};

    std::string resolved = resolve_dsym_dwarf_file(symbol_path);
    if (resolved.empty()) {
        throw Error("could not locate DWARF binary inside dSYM bundle: " + symbol_path);
    }
    const std::vector<uint8_t> bytes = platform::read_file(resolved);
    if (bytes.empty()) {
        return {};
    }

    // 1. Windows MSF 7.0 PDB
    if (is_msf7_pdb(bytes)) {
        return parse_pdb_symbols(bytes, info);
    }
    // 2. Mach-O / ELF debug binary (.dSYM DWARF or unstripped debug ELF)
    if (bytes.size() >= 4) {
        const uint32_t m = read_u32(bytes, 0, "symbol file magic");
        const bool is_macho = m == 0xFEEDFACFU || m == 0xFEEDFACEU ||
                              m == 0xBEBAFECAU || m == 0xCAFEBABEU;
        const bool is_elf = bytes[0] == 0x7F && bytes[1] == 'E' &&
                            bytes[2] == 'L' && bytes[3] == 'F';
        if (is_macho || is_elf) {
            return parse_dsym_symbols(bytes, info);
        }
    }
    // 3. Text linker .map file
    return parse_map_symbols(bytes, info);
}

size_t merge_external_symbols(
    binary::BinaryInfo& info,
    const std::vector<binary::FunctionSymbol>& external_symbols) {
    std::unordered_map<uint64_t, size_t> existing_idx;
    existing_idx.reserve(info.functions.size());
    for (size_t i = 0; i < info.functions.size(); ++i) {
        existing_idx.emplace(info.functions[i].address, i);
    }
    std::unordered_set<uint64_t> known_addrs(info.function_addresses.begin(),
                                             info.function_addresses.end());

    const bool is_pe = info.format == binary::Format::PE;
    auto is_main = [is_pe](std::string_view name) {
        if (name == "main" || name == "_main") return true;
        return is_pe && (name == "wmain" || name == "WinMain" ||
                         name == "wWinMain");
    };

    size_t merged = 0;
    for (const binary::FunctionSymbol& sym : external_symbols) {
        if (sym.name.empty() || sym.address == 0) continue;
        if (auto it = existing_idx.find(sym.address); it != existing_idx.end()) {
            const size_t idx = it->second;
            if (info.functions[idx].size == 0 && sym.size > 0) {
                info.functions[idx].size = sym.size;
            }
            if (info.functions[idx].name.empty() ||
                info.functions[idx].name.rfind("sub_", 0) == 0) {
                info.functions[idx].name = sym.name;
                info.functions[idx].is_exported =
                    info.functions[idx].is_exported || sym.is_exported;
                if (sym.size > 0) {
                    info.functions[idx].size = sym.size;
                }
                ++merged;
            } else if (info.functions[idx].name != sym.name) {
                // Keep external symbol as an alias so explicit --symbols names
                // remain selectable even on unstripped debug binaries.
                binary::FunctionSymbol alias = sym;
                if (alias.size == 0 && info.functions[idx].size > 0) {
                    alias.size = info.functions[idx].size;
                }
                info.functions.push_back(std::move(alias));
                ++merged;
            } else {
                info.functions[idx].is_exported =
                    info.functions[idx].is_exported || sym.is_exported;
                if (sym.size > 0) {
                    info.functions[idx].size = sym.size;
                }
            }
        } else {
            existing_idx.emplace(sym.address, info.functions.size());
            info.functions.push_back(sym);
            ++merged;
        }
        if (known_addrs.insert(sym.address).second) {
            info.function_addresses.push_back(sym.address);
        }
        if (info.main_entry_point == 0 && is_main(sym.name)) {
            info.main_entry_point = sym.address;
        }
    }
    return merged;
}

}  // namespace tajimari::symbols
