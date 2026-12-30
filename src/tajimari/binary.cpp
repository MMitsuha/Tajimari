#include "tajimari/binary.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <optional>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "tajimari/base.hpp"

namespace tajimari::binary {

namespace {

constexpr uint32_t kMaxTableEntries = 200000;

size_t require_range_u64(std::span<const uint8_t> data, uint64_t offset,
                         uint64_t length, const char* context) {
    if (offset > data.size() || length > data.size() - offset) {
        (void)context;
        throw Error(TAJIMARI_MSG(std::string("truncated data while reading ") + context));
    }
    return static_cast<size_t>(offset);
}

size_t require_table(std::span<const uint8_t> data, uint64_t offset,
                     uint64_t count, size_t entry_size, const char* context) {
    if (offset > data.size() ||
        (entry_size != 0 && count > (data.size() - offset) / entry_size)) {
        (void)context;
        throw Error(TAJIMARI_MSG(std::string("truncated data while reading ") + context));
    }
    return static_cast<size_t>(offset);
}

uint64_t read_word(std::span<const uint8_t> data, size_t offset, bool is64,
                   const char* context) {
    return is64 ? read_u64(data, offset, context)
                : read_u32(data, offset, context);
}

std::string read_cstring(std::span<const uint8_t> data, size_t offset,
                         const char* context, size_t max_length = 1024) {
    if (offset >= data.size()) {
        (void)context;
        throw Error(TAJIMARI_MSG(std::string("string offset out of bounds while reading ") + context));
    }
    const size_t limit = std::min(max_length, data.size() - offset);
    const uint8_t* begin = data.data() + offset;
    const auto* nul = static_cast<const uint8_t*>(std::memchr(begin, 0, limit));
    if (nul == nullptr) {
        (void)context;
        throw Error(TAJIMARI_MSG(std::string("unterminated string while reading ") + context));
    }
    return std::string(reinterpret_cast<const char*>(begin),
                       static_cast<size_t>(nul - begin));
}

std::string read_cstring_in_window(std::span<const uint8_t> data,
                                   uint64_t window_offset, size_t index,
                                   uint64_t window_size, const char* context) {
    const size_t base = require_range_u64(data, window_offset, window_size, context);
    if (index >= window_size) {
        (void)context;
        throw Error(TAJIMARI_MSG(std::string("string index out of bounds while reading ") + context));
    }
    return read_cstring(
        data.subspan(base, static_cast<size_t>(window_size)), index, context);
}

std::string read_fixed_name(std::span<const uint8_t> data, size_t offset,
                            size_t length, const char* context) {
    require_range(data, offset, length, context);
    const uint8_t* begin = data.data() + offset;
    const auto* nul = static_cast<const uint8_t*>(std::memchr(begin, 0, length));
    const size_t count = nul != nullptr ? static_cast<size_t>(nul - begin) : length;
    return std::string(reinterpret_cast<const char*>(begin), count);
}

Architecture architecture_from_machine(uint32_t machine) {
    switch (machine) {
        case 0x014c: case 3: case 7:                 return Architecture::X86_32;
        case 0x8664: case 62: case 7 | 0x01000000:   return Architecture::X86_64;
        case 0x01c0: case 40: case 12:               return Architecture::ARM_32;
        case 0xaa64: case 183: case 12 | 0x01000000: return Architecture::ARM_64;
        default:                                     return Architecture::Unknown;
    }
}

bool is_main_symbol(std::string_view name, bool windows) {
    if (name == "main" || name == "_main") {
        return true;
    }
    return windows && (name == "wmain" || name == "WinMain" || name == "wWinMain");
}

void record_import_range(BinaryInfo& info, uint64_t table_vaddr,
                         uint64_t index, size_t name_length) {
    if (table_vaddr >= info.image_base) {
        info.import_name_ranges.push_back(
            AddressRange{(table_vaddr - info.image_base) + index, name_length + 1});
    }
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

class PEImage {
public:
    PEImage(std::span<const uint8_t> data, BinaryInfo& info)
        : data_(data), info_(info) {}

    std::optional<size_t> try_rva_to_offset(uint32_t rva) const {
        for (const Section& section : info_.sections) {
            const uint64_t section_rva = section.address - info_.image_base;
            const uint64_t section_limit = std::max(section.size, section.file_size);
            if (rva < section_rva || rva >= section_rva + section_limit) {
                continue;
            }
            const uint64_t delta = rva - section_rva;
            if (delta >= section.file_size) {
                return std::nullopt;
            }
            const uint64_t offset = section.file_offset + delta;
            if (offset >= data_.size()) {
                return std::nullopt;
            }
            return static_cast<size_t>(offset);
        }
        return std::nullopt;
    }

    size_t rva_to_offset(uint32_t rva, const char* context) const {
        for (const Section& section : info_.sections) {
            const uint64_t section_rva = section.address - info_.image_base;
            const uint64_t section_limit = std::max(section.size, section.file_size);
            if (rva < section_rva || rva >= section_rva + section_limit) {
                continue;
            }
            const uint64_t delta = rva - section_rva;
            if (delta >= section.file_size) {
                (void)context;
                throw Error(TAJIMARI_MSG(std::string("RVA outside raw section data while reading ") + context));
            }
            const uint64_t offset = section.file_offset + delta;
            if (offset >= data_.size()) {
                (void)context;
                throw Error(TAJIMARI_MSG(std::string("RVA file offset out of bounds while reading ") + context));
            }
            return static_cast<size_t>(offset);
        }
        (void)context;
        throw Error(TAJIMARI_MSG("RVA " + hex_u64(rva) + " not found in any section while reading " + context));
    }

    void record_import_name(size_t file_offset, size_t length) {
        for (const Section& section : info_.sections) {
            if (section.file_size == 0 || file_offset < section.file_offset ||
                file_offset >= section.file_offset + section.file_size) {
                continue;
            }
            const uint64_t delta = (section.address - info_.image_base) +
                                   (file_offset - section.file_offset);
            if (delta <= 0xFFFFFFFFULL) {
                info_.import_name_ranges.push_back(AddressRange{delta, length + 1});
            }
            return;
        }
    }

    std::span<const uint8_t> data() const { return data_; }
    BinaryInfo& info() { return info_; }

private:
    std::span<const uint8_t> data_;
    BinaryInfo& info_;
};

void parse_pe_imports(PEImage& image, bool pe64,
                      uint32_t import_rva, uint32_t import_size) {
    if (import_rva == 0 || import_size < 20) {
        return;
    }
    const auto data = image.data();
    const size_t descriptor_offset = image.rva_to_offset(import_rva, "PE import descriptor");
    const size_t descriptor_limit = static_cast<size_t>(
        std::min<uint64_t>(static_cast<uint64_t>(descriptor_offset) + import_size, data.size()));
    const size_t thunk_size = pe64 ? 8U : 4U;
    const uint64_t ordinal_flag = pe64 ? (1ULL << 63) : 0x80000000ULL;

    for (size_t offset = descriptor_offset; offset + 20 <= descriptor_limit; offset += 20) {
        const uint32_t original_thunk = read_u32(data, offset, "PE import thunk RVA");
        const uint32_t name_rva = read_u32(data, offset + 12, "PE import library RVA");
        const uint32_t first_thunk = read_u32(data, offset + 16, "PE import IAT RVA");
        if (original_thunk == 0 && first_thunk == 0 && name_rva == 0) {
            break;
        }

        std::string library;
        if (name_rva != 0) {
            const size_t name_offset = image.rva_to_offset(name_rva, "PE import library name");
            library = read_cstring(data, name_offset, "PE import library name", 512);
            if (!library.empty()) {
                image.record_import_name(name_offset, library.size());
            }
        }

        const uint32_t thunk_rva = original_thunk != 0 ? original_thunk : first_thunk;
        if (thunk_rva == 0) {
            continue;
        }
        const size_t thunk_offset = image.rva_to_offset(thunk_rva, "PE import thunk table");
        for (size_t entry = 0; entry < 100000; ++entry) {
            const size_t entry_offset = thunk_offset + entry * thunk_size;
            if (entry_offset + thunk_size > data.size()) {
                throw Error("PE import thunk table out of bounds");
            }
            const uint64_t thunk = read_word(data, entry_offset, pe64, "PE import thunk");
            if (thunk == 0) {
                break;
            }

            Import imported;
            imported.library = library;
            if ((thunk & ordinal_flag) != 0) {
                imported.by_ordinal = true;
                imported.ordinal = static_cast<uint32_t>(thunk & 0xFFFFU);
            } else {
                if (thunk > 0xFFFFFFFFULL) {
                    throw Error("PE imported name RVA is out of range");
                }
                const size_t name_offset = image.rva_to_offset(
                    static_cast<uint32_t>(thunk), "PE imported name RVA");
                if (name_offset + 2 > data.size()) {
                    throw Error("PE imported name structure out of bounds");
                }
                imported.name = read_cstring(data, name_offset + 2,
                                             "PE imported function name", 512);
                image.record_import_name(name_offset + 2, imported.name.size());
            }
            image.info().imports.push_back(std::move(imported));
        }
    }
}

void parse_pe_exports(PEImage& image, uint32_t export_rva, uint32_t export_size) {
    if (export_rva == 0 || export_size < 40) {
        return;
    }
    const auto data = image.data();
    const size_t export_offset = image.rva_to_offset(export_rva, "PE export directory");
    require_range(data, export_offset, 40, "PE export directory");

    const uint32_t number_of_functions = read_u32(data, export_offset + 20, "PE export function count");
    const uint32_t number_of_names = read_u32(data, export_offset + 24, "PE export name count");
    const uint32_t functions_rva = read_u32(data, export_offset + 28, "PE export addresses table RVA");
    const uint32_t names_rva = read_u32(data, export_offset + 32, "PE export names table RVA");
    const uint32_t ordinals_rva = read_u32(data, export_offset + 36, "PE export ordinal table RVA");
    if (number_of_names > 100000 || number_of_functions > 100000) {
        throw Error("PE export directory contains an unreasonable number of entries");
    }
    if (number_of_names == 0 || names_rva == 0 || ordinals_rva == 0) {
        return;
    }

    const size_t names_offset = image.rva_to_offset(names_rva, "PE export names table");
    const size_t ordinals_offset = image.rva_to_offset(ordinals_rva, "PE export ordinals table");
    std::optional<size_t> functions_offset;

    for (uint32_t i = 0; i < number_of_names; ++i) {
        const uint32_t name_rva = read_u32(data, names_offset + i * 4, "PE export name RVA");
        const uint16_t ordinal_index = read_u16(data, ordinals_offset + i * 2, "PE export ordinal index");
        if (ordinal_index >= number_of_functions) {
            continue;
        }
        const size_t name_offset = image.rva_to_offset(name_rva, "PE export name");
        Export exported;
        exported.name = read_cstring(data, name_offset, "PE export name", 512);
        if (functions_rva != 0) {
            if (!functions_offset.has_value()) {
                functions_offset = image.rva_to_offset(functions_rva, "PE export address table");
            }
            const uint32_t function_rva = read_u32(
                data, *functions_offset + static_cast<size_t>(ordinal_index) * 4,
                "PE export function RVA");
            // Validate forwarded export strings embedded in the export directory.
            if (function_rva >= export_rva && function_rva < export_rva + export_size) {
                const size_t forwarder_offset = image.rva_to_offset(function_rva, "PE forwarded export");
                (void)read_cstring(data, forwarder_offset, "PE forwarded export", 512);
            }
            exported.address = image.info().image_base + function_rva;
        }
        image.info().exports.push_back(std::move(exported));
    }
}

void parse_pe_coff_symbols(std::span<const uint8_t> data, BinaryInfo& info,
                           uint32_t symbol_table_offset, uint32_t symbol_count) {
    if (symbol_table_offset == 0 || symbol_count == 0 || symbol_count > kMaxTableEntries) {
        return;
    }
    const uint64_t table_size = static_cast<uint64_t>(symbol_count) * 18ULL;
    if (symbol_table_offset > data.size() || table_size > data.size() - symbol_table_offset) {
        return;
    }

    const uint64_t string_table_offset = static_cast<uint64_t>(symbol_table_offset) + table_size;
    uint32_t string_table_size = 0;
    bool has_string_table = false;
    if (data.size() - string_table_offset >= 4) {
        string_table_size = read_u32(
            data, static_cast<size_t>(string_table_offset), "PE symbol string table size");
        has_string_table = string_table_size >= 4 &&
                           string_table_size <= data.size() - string_table_offset;
    }

    for (uint32_t i = 0; i < symbol_count; ++i) {
        const size_t offset = static_cast<size_t>(symbol_table_offset) +
                              static_cast<size_t>(i) * 18U;
        std::string name;
        if (read_u32(data, offset, "PE symbol name offset") == 0) {
            const uint32_t name_offset = read_u32(data, offset + 4, "PE symbol long name");
            if (has_string_table && name_offset < string_table_size) {
                name = read_cstring_in_window(data, string_table_offset, name_offset,
                                              string_table_size, "PE symbol name");
            }
        } else {
            name = read_fixed_name(data, offset, 8, "PE symbol short name");
        }

        const uint32_t value = read_u32(data, offset + 8, "PE symbol value");
        const auto section_number = static_cast<int16_t>(read_u16(data, offset + 12, "PE symbol section"));
        const uint16_t type = read_u16(data, offset + 14, "PE symbol type");
        const uint8_t storage_class = data[offset + 16];
        const uint8_t aux_count = data[offset + 17];
        if (section_number > 0 &&
            static_cast<size_t>(section_number) <= info.sections.size() &&
            storage_class != 0) {
            const uint64_t address = info.sections[static_cast<size_t>(section_number - 1)].address + value;
            const bool is_main = is_main_symbol(name, true);
            if ((type & 0x20U) != 0 || is_main) {
                info.function_addresses.push_back(address);
                if (!name.empty()) {
                    info.functions.push_back(
                        FunctionSymbol{name, address, 0, storage_class == 2});
                }
            }
            if (info.main_entry_point == 0 && is_main) {
                info.main_entry_point = address;
            }
        }
        i += aux_count;
    }
}

void parse_pe64_exceptions(PEImage& image, uint32_t exception_rva,
                           uint32_t exception_size) {
    if (exception_rva == 0 || exception_size < 12) {
        return;
    }
    const auto data = image.data();
    auto& info = image.info();
    const auto table_offset_opt = image.try_rva_to_offset(exception_rva);
    if (!table_offset_opt.has_value()) {
        return;
    }
    const size_t table_offset = *table_offset_opt;
    uint64_t avail = data.size() - table_offset;
    for (const Section& sec : info.sections) {
        const uint64_t sec_rva = sec.address - info.image_base;
        const uint64_t sec_span = std::max(sec.size, sec.file_size);
        if (exception_rva >= sec_rva && exception_rva < sec_rva + sec_span) {
            const uint64_t delta = exception_rva - sec_rva;
            if (delta < sec.file_size) {
                avail = std::min<uint64_t>(avail, sec.file_size - delta);
            }
            break;
        }
    }
    const size_t table_bytes =
        static_cast<size_t>(std::min<uint64_t>(exception_size, avail));
    const size_t entry_count = std::min<size_t>(table_bytes / 12U, kMaxTableEntries);

    auto in_exec_section = [&](uint64_t begin_va, uint64_t end_va) -> bool {
        if (begin_va >= end_va) {
            return false;
        }
        for (const Section& sec : info.sections) {
            if (!sec.executable) {
                continue;
            }
            const uint64_t sec_len = std::max(sec.size, sec.file_size);
            if (sec_len == 0 || begin_va < sec.address) {
                continue;
            }
            if ((end_va - sec.address) <= sec_len) {
                return true;
            }
        }
        return false;
    };

    struct RawRuntimeFn {
        uint32_t begin_rva = 0;
        uint32_t end_rva = 0;
        bool is_chained = false;
    };
    std::vector<RawRuntimeFn> raw_entries;
    raw_entries.reserve(entry_count);
    std::unordered_map<uint32_t, uint32_t> chain_parent;

    for (size_t i = 0; i < entry_count; ++i) {
        const size_t entry_off = table_offset + i * 12U;
        const uint32_t begin_rva =
            read_u32(data, entry_off, "PE runtime function begin");
        const uint32_t end_rva =
            read_u32(data, entry_off + 4, "PE runtime function end");
        const uint32_t unwind_rva =
            read_u32(data, entry_off + 8, "PE runtime function unwind");
        if (begin_rva >= end_rva ||
            end_rva > std::numeric_limits<uint64_t>::max() - info.image_base) {
            continue;
        }
        const uint64_t begin_va = info.image_base + begin_rva;
        const uint64_t end_va = info.image_base + end_rva;
        if (!in_exec_section(begin_va, end_va)) {
            continue;
        }

        bool is_chained = false;
        if (unwind_rva != 0) {
            if (const auto uoff = image.try_rva_to_offset(unwind_rva);
                uoff.has_value() && *uoff + 4 <= data.size()) {
                const uint8_t flags = static_cast<uint8_t>((data[*uoff] >> 3) & 0x1FU);
                if ((flags & 0x04U) != 0) {  // UNW_FLAG_CHAININFO
                    const uint8_t code_count = data[*uoff + 2];
                    const size_t codes_bytes =
                        ((static_cast<size_t>(code_count) + 1U) & ~size_t{1}) * 2U;
                    if (*uoff + 4U + codes_bytes + 12U <= data.size()) {
                        const uint32_t parent_begin = read_u32(
                            data, *uoff + 4U + codes_bytes, "PE chained unwind parent");
                        is_chained = true;
                        chain_parent[begin_rva] = parent_begin;
                    }
                }
            }
        }
        raw_entries.push_back(RawRuntimeFn{begin_rva, end_rva, is_chained});
    }

    if (raw_entries.empty()) {
        return;
    }

    std::sort(raw_entries.begin(), raw_entries.end(),
              [](const RawRuntimeFn& a, const RawRuntimeFn& b) {
                  return a.begin_rva < b.begin_rva ||
                         (a.begin_rva == b.begin_rva && a.end_rva < b.end_rva);
              });

    std::vector<uint32_t> primary_order;
    std::unordered_map<uint32_t, uint32_t> primary_end;
    primary_order.reserve(raw_entries.size());
    primary_end.reserve(raw_entries.size());
    for (const RawRuntimeFn& e : raw_entries) {
        if (e.is_chained) {
            continue;
        }
        auto [it, inserted] = primary_end.emplace(e.begin_rva, e.end_rva);
        if (inserted) {
            primary_order.push_back(e.begin_rva);
        } else if (e.end_rva > it->second) {
            it->second = e.end_rva;
        }
    }

    // Merge contiguous UNW_FLAG_CHAININFO shrink-wrapped chunks into their
    // root primary function so function boundaries are not split mid-body.
    for (const RawRuntimeFn& e : raw_entries) {
        if (!e.is_chained) {
            continue;
        }
        uint32_t root = e.begin_rva;
        for (int hops = 0; hops < 16; ++hops) {
            auto pit = chain_parent.find(root);
            if (pit == chain_parent.end() || pit->second == root) {
                break;
            }
            root = pit->second;
        }
        auto it = primary_end.find(root);
        if (it != primary_end.end() && e.begin_rva >= root &&
            e.begin_rva <= it->second && e.end_rva > it->second &&
            in_exec_section(info.image_base + root, info.image_base + e.end_rva)) {
            it->second = e.end_rva;
        }
    }

    // Follow 5-byte MSVC Incremental Link Table (ILT) `E9 rel32` jump stubs.
    auto follow_ilt_thunk = [&](uint64_t va) -> std::optional<uint32_t> {
        if (va < info.image_base || (va - info.image_base) > 0xFFFFFFFFULL) {
            return std::nullopt;
        }
        const uint32_t rva = static_cast<uint32_t>(va - info.image_base);
        const auto off = image.try_rva_to_offset(rva);
        if (!off.has_value() || *off + 5U > data.size() || data[*off] != 0xE9U) {
            return std::nullopt;
        }
        const int32_t rel = read_i32(data, *off + 1U, "PE ILT rel32");
        const int64_t target_signed = static_cast<int64_t>(rva) + 5LL + rel;
        if (target_signed <= 0 || target_signed > 0xFFFFFFFFLL) {
            return std::nullopt;
        }
        return static_cast<uint32_t>(target_signed);
    };

    std::unordered_map<uint64_t, size_t> fn_by_addr;
    fn_by_addr.reserve(info.functions.size() + primary_order.size());
    for (size_t i = 0; i < info.functions.size(); ++i) {
        fn_by_addr.emplace(info.functions[i].address, i);
    }
    std::unordered_set<uint64_t> known_addrs(info.function_addresses.begin(),
                                             info.function_addresses.end());

    struct IltThunk {
        uint64_t address = 0;
        std::string name;
        bool is_exported = false;
    };
    std::unordered_map<uint64_t, std::string> export_by_addr;
    export_by_addr.reserve(info.exports.size());
    std::vector<IltThunk> ilt_thunks;
    for (const Export& exported : info.exports) {
        if (exported.name.empty() || exported.address == 0) {
            continue;
        }
        export_by_addr.emplace(exported.address, exported.name);
        if (exported.address >= info.image_base &&
            (exported.address - info.image_base) <= 0xFFFFFFFFULL) {
            const uint32_t exp_rva =
                static_cast<uint32_t>(exported.address - info.image_base);
            if (primary_end.find(exp_rva) == primary_end.end()) {
                if (const auto target_rva = follow_ilt_thunk(exported.address);
                    target_rva.has_value() && *target_rva != exp_rva) {
                    const uint64_t target_va = info.image_base + *target_rva;
                    if (in_exec_section(target_va, target_va + 1)) {
                        export_by_addr.emplace(target_va, exported.name);
                        ilt_thunks.push_back(IltThunk{exported.address, exported.name, true});
                        if (is_main_symbol(exported.name, true) &&
                            info.main_entry_point == exported.address) {
                            info.main_entry_point = target_va;
                        }
                    }
                }
            }
        }
    }

    if (info.entry_point >= info.image_base &&
        (info.entry_point - info.image_base) <= 0xFFFFFFFFULL) {
        const uint32_t entry_rva =
            static_cast<uint32_t>(info.entry_point - info.image_base);
        if (primary_end.find(entry_rva) == primary_end.end()) {
            if (const auto target_rva = follow_ilt_thunk(info.entry_point);
                target_rva.has_value() && *target_rva != entry_rva) {
                const uint64_t target_va = info.image_base + *target_rva;
                if (in_exec_section(target_va, target_va + 1)) {
                    ilt_thunks.push_back(IltThunk{info.entry_point, {}, false});
                }
            }
        }
    }

    for (uint32_t begin_rva : primary_order) {
        const uint32_t end_rva = primary_end[begin_rva];
        if (begin_rva >= end_rva ||
            end_rva > std::numeric_limits<uint64_t>::max() - info.image_base) {
            continue;
        }
        const uint64_t begin_va = info.image_base + begin_rva;
        const uint64_t fn_size = static_cast<uint64_t>(end_rva - begin_rva);
        if (known_addrs.insert(begin_va).second) {
            info.function_addresses.push_back(begin_va);
        }
        if (auto it = fn_by_addr.find(begin_va); it != fn_by_addr.end()) {
            FunctionSymbol& dst = info.functions[it->second];
            if (dst.size == 0) {
                dst.size = fn_size;
            }
        } else {
            std::string name;
            bool is_exported = false;
            if (auto eit = export_by_addr.find(begin_va); eit != export_by_addr.end()) {
                name = eit->second;
                is_exported = true;
            }
            fn_by_addr.emplace(begin_va, info.functions.size());
            info.functions.push_back(
                FunctionSymbol{std::move(name), begin_va, fn_size, is_exported});
        }
    }

    // Record exact 5-byte sizes for MSVC Debug ILT jump thunks so downstream
    // function discovery never overshoots across adjacent ILT entries.
    for (const IltThunk& thunk : ilt_thunks) {
        if (known_addrs.insert(thunk.address).second) {
            info.function_addresses.push_back(thunk.address);
        }
        if (auto it = fn_by_addr.find(thunk.address); it != fn_by_addr.end()) {
            if (info.functions[it->second].size == 0) {
                info.functions[it->second].size = 5;
            }
        } else {
            fn_by_addr.emplace(thunk.address, info.functions.size());
            info.functions.push_back(
                FunctionSymbol{thunk.name, thunk.address, 5, thunk.is_exported});
        }
    }
}

void parse_pe(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 64, "PE DOS header");
    if (read_u16(data, 0, "PE DOS magic") != 0x5A4D) {
        throw Error("missing PE DOS signature");
    }

    const uint32_t nt_offset = read_u32(data, 0x3C, "PE e_lfanew");
    require_range(data, nt_offset, 24, "PE NT header");
    if (read_u32(data, nt_offset, "PE signature") != 0x00004550U) {
        throw Error("missing PE NT signature");
    }

    const uint16_t machine = read_u16(data, nt_offset + 4, "PE COFF machine");
    const uint16_t section_count = read_u16(data, nt_offset + 6, "PE section count");
    const uint32_t symbol_table_offset = read_u32(data, nt_offset + 12, "PE symbol table offset");
    const uint32_t symbol_count = read_u32(data, nt_offset + 16, "PE symbol count");
    const uint16_t optional_size = read_u16(data, nt_offset + 20, "PE optional header size");
    const uint16_t characteristics = read_u16(data, nt_offset + 22, "PE COFF characteristics");
    if (optional_size == 0) {
        throw Error("PE has no optional header");
    }

    const size_t optional_offset = static_cast<size_t>(nt_offset) + 24;
    require_range(data, optional_offset, optional_size, "PE optional header");
    const uint16_t magic = read_u16(data, optional_offset, "PE optional magic");
    const bool pe64 = magic == 0x20B;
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

    const uint64_t entry_rva = read_u32(data, optional_offset + 16, "PE entry RVA");
    info.image_base = read_word(data, optional_offset + (pe64 ? 24 : 28), pe64, "PE image base");
    info.entry_point = entry_rva != 0 ? (info.image_base + entry_rva) : 0;

    const uint32_t dir_count_offset = pe64 ? 108 : 92;
    if (optional_size < dir_count_offset + 4) {
        throw Error("PE optional header too small for data directories");
    }
    const uint32_t directory_count = std::min<uint32_t>(
        read_u32(data, optional_offset + dir_count_offset, "PE directory count"), 16U);
    if (optional_size < dir_count_offset + 4U + directory_count * 8U) {
        throw Error("PE optional header is too small for data directories");
    }

    const size_t dirs_offset = optional_offset + dir_count_offset + 4;
    uint32_t export_rva = 0, export_size = 0;
    uint32_t import_rva = 0, import_size = 0;
    uint32_t exception_rva = 0, exception_size = 0;
    if (directory_count > 0) {
        export_rva = read_u32(data, dirs_offset, "PE export directory RVA");
        export_size = read_u32(data, dirs_offset + 4, "PE export directory size");
    }
    if (directory_count > 1) {
        import_rva = read_u32(data, dirs_offset + 8, "PE import directory RVA");
        import_size = read_u32(data, dirs_offset + 12, "PE import directory size");
    }
    if (directory_count > 3) {
        exception_rva = read_u32(data, dirs_offset + 24, "PE exception directory RVA");
        exception_size = read_u32(data, dirs_offset + 28, "PE exception directory size");
    }

    const size_t section_table_offset = require_table(
        data, optional_offset + optional_size, section_count, 40, "PE section table");
    info.sections.reserve(section_count);
    for (uint16_t i = 0; i < section_count; ++i) {
        const size_t base = section_table_offset + static_cast<size_t>(i) * 40;
        const uint32_t virtual_size = read_u32(data, base + 8, "PE section virtual size");
        const uint32_t virtual_address = read_u32(data, base + 12, "PE section virtual address");
        const uint32_t raw_size = read_u32(data, base + 16, "PE section raw size");
        const uint32_t raw_offset = read_u32(data, base + 20, "PE section raw offset");
        const uint32_t flags = read_u32(data, base + 36, "PE section characteristics");
        if (raw_size > 0 && (raw_offset > data.size() || raw_size > data.size() - raw_offset)) {
            throw Error("PE section raw data extends past end of file");
        }

        Section section;
        section.name = read_fixed_name(data, base, 8, "PE section name");
        section.address = info.image_base + virtual_address;
        section.size = virtual_size;
        section.file_offset = raw_offset;
        section.file_size = raw_size;
        section.flags = flags;
        section.executable = (flags & 0x20000000U) != 0;  // IMAGE_SCN_MEM_EXECUTE
        section.readable = (flags & 0x40000000U) != 0;    // IMAGE_SCN_MEM_READ
        section.writable = (flags & 0x80000000U) != 0;    // IMAGE_SCN_MEM_WRITE
        info.sections.push_back(std::move(section));
    }

    PEImage image(data, info);
    parse_pe_imports(image, pe64, import_rva, import_size);
    parse_pe_exports(image, export_rva, export_size);
    for (const Export& exported : info.exports) {
        if (is_main_symbol(exported.name, true)) {
            info.main_entry_point = exported.address;
            break;
        }
    }
    parse_pe_coff_symbols(data, info, symbol_table_offset, symbol_count);
    if (pe64 && info.architecture == Architecture::X86_64) {
        parse_pe64_exceptions(image, exception_rva, exception_size);
    }
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

struct ElfLayout {
    size_t ehdr_size;
    size_t phoff_off;
    size_t shoff_off;
    size_t phentsize_off;
    size_t phdr_size;
    size_t p_flags_off;
    size_t p_offset_off;
    size_t p_vaddr_off;
    size_t p_filesz_off;
    size_t shdr_size;
    size_t sh_addr_off;
    size_t sh_offset_off;
    size_t sh_size_off;
    size_t sh_link_off;
    size_t sh_entsize_off;
    size_t sym_size;
    size_t sym_info_off;
    size_t sym_shndx_off;
    size_t sym_value_off;
    size_t sym_size_off;
};

constexpr ElfLayout kElf32Layout{
    52, 28, 32, 42,
    32, 24, 4, 8, 16,
    40, 12, 16, 20, 24, 36,
    16, 12, 14, 4, 8,
};

constexpr ElfLayout kElf64Layout{
    64, 32, 40, 54,
    56, 4, 8, 16, 32,
    64, 16, 24, 32, 40, 56,
    24, 4, 6, 8, 16,
};

struct ElfLoadSegment {
    uint64_t vaddr = 0;
    uint64_t offset = 0;
    uint64_t filesz = 0;
    uint32_t flags = 0;
};

struct ElfSectionMeta {
    uint32_t type = 0;
    uint32_t link = 0;
    uint64_t entsize = 0;
};

bool elf_exec_window(std::span<const uint8_t> data,
                     const BinaryInfo& info,
                     const std::vector<ElfSectionMeta>& section_meta,
                     const std::vector<ElfLoadSegment>& load_segments,
                     uint64_t vaddr,
                     size_t& file_offset_out,
                     size_t& file_end_out) {
    auto match_window = [&](uint64_t base_addr, uint64_t file_off, uint64_t file_sz) -> bool {
        if (file_sz == 0 || vaddr < base_addr) {
            return false;
        }
        const uint64_t delta = vaddr - base_addr;
        if (delta >= file_sz || file_off > data.size() || file_sz > data.size() - file_off) {
            return false;
        }
        file_offset_out = static_cast<size_t>(file_off + delta);
        file_end_out = static_cast<size_t>(file_off + file_sz);
        return true;
    };

    for (size_t i = 0; i < info.sections.size(); ++i) {
        const Section& section = info.sections[i];
        if (!section.executable ||
            (i < section_meta.size() && section_meta[i].type == 8)) {  // SHT_NOBITS
            continue;
        }
        if (match_window(section.address, section.file_offset, section.file_size)) {
            return true;
        }
    }
    for (const ElfLoadSegment& seg : load_segments) {
        if ((seg.flags & 1U) != 0 &&  // PF_X
            match_window(seg.vaddr, seg.offset, seg.filesz)) {
            return true;
        }
    }
    return false;
}

uint64_t recover_elf_x86_64_main(
    std::span<const uint8_t> data,
    const BinaryInfo& info,
    const std::vector<ElfSectionMeta>& section_meta,
    const std::vector<ElfLoadSegment>& load_segments) {
    size_t start_offset = 0, end_offset = 0;
    if (!elf_exec_window(data, info, section_meta, load_segments,
                         info.entry_point, start_offset, end_offset)) {
        return 0;
    }

    const size_t limit = std::min<size_t>(end_offset - start_offset, 128);
    size_t cursor = 0;
    uint64_t rdi = 0;
    bool has_rdi = false;

    auto clears_rdi_rm = [](uint8_t rex, uint8_t modrm, bool rm_is_dest) {
        return rm_is_dest ? ((rex & 0x01U) == 0 && (modrm & 0x07U) == 7U)
                          : ((rex & 0x04U) == 0 && ((modrm >> 3) & 0x07U) == 7U);
    };

    auto finish = [&]() -> uint64_t {
        size_t target_offset = 0, target_end = 0;
        return (has_rdi && elf_exec_window(data, info, section_meta, load_segments,
                                           rdi, target_offset, target_end))
                   ? rdi
                   : 0;
    };

    for (size_t step = 0; step < 32 && cursor < limit; ++step) {
        const size_t rem = limit - cursor;
        const size_t pos = start_offset + cursor;
        const uint8_t b0 = data[pos];

        // endbr64
        if (b0 == 0xF3 && rem >= 4 && data[pos + 1] == 0x0F &&
            data[pos + 2] == 0x1E && data[pos + 3] == 0xFA) {
            cursor += 4;
            continue;
        }
        // nop / push / pop r64
        if (b0 == 0x90 || (b0 >= 0x50 && b0 <= 0x5F)) {
            if (b0 == 0x5F) {  // pop rdi
                has_rdi = false;
            }
            cursor += 1;
            continue;
        }
        // push imm8
        if (b0 == 0x6A && rem >= 2) {
            cursor += 2;
            continue;
        }
        // call/jmp rel32 or qword ptr [rip + disp32]
        if (((b0 == 0xE8 || b0 == 0xE9) && rem >= 5) ||
            (b0 == 0xFF && rem >= 6 && (data[pos + 1] == 0x15 || data[pos + 1] == 0x25))) {
            return finish();
        }
        // mov r32, imm32 (b8..bf)
        if (b0 >= 0xB8 && b0 <= 0xBF && rem >= 5) {
            if (b0 == 0xBF) {  // mov edi, imm32
                rdi = read_u32(data, pos + 1, "ELF x86-64 _start mov edi");
                has_rdi = true;
            }
            cursor += 5;
            continue;
        }
        // xor/mov r32, r32 (mod=11)
        if ((b0 == 0x31 || b0 == 0x33 || b0 == 0x89 || b0 == 0x8B) &&
            rem >= 2 && (data[pos + 1] & 0xC0U) == 0xC0U) {
            if (clears_rdi_rm(0, data[pos + 1], b0 == 0x31 || b0 == 0x89)) {
                has_rdi = false;
            }
            cursor += 2;
            continue;
        }
        // REX-prefixed instructions common in _start
        if (b0 >= 0x40 && b0 <= 0x4F && rem >= 2) {
            const uint8_t rex = b0;
            const uint8_t op = data[pos + 1];
            // movabs r64, imm64
            if (op >= 0xB8 && op <= 0xBF && rem >= 10) {
                if ((rex & 0x08U) != 0 && (rex & 0x01U) == 0 && op == 0xBF) {
                    rdi = read_u64(data, pos + 2, "ELF x86-64 _start movabs rdi");
                    has_rdi = true;
                }
                cursor += 10;
                continue;
            }
            // xor/mov r, r (mod=11)
            if ((op == 0x31 || op == 0x33 || op == 0x89 || op == 0x8B) &&
                rem >= 3 && (data[pos + 2] & 0xC0U) == 0xC0U) {
                if (clears_rdi_rm(rex, data[pos + 2], op == 0x31 || op == 0x89)) {
                    has_rdi = false;
                }
                cursor += 3;
                continue;
            }
            // alu r64, imm8 (e.g. and rsp, -16)
            if (op == 0x83 && rem >= 4 && (data[pos + 2] & 0xC0U) == 0xC0U) {
                if (clears_rdi_rm(rex, data[pos + 2], true)) {
                    has_rdi = false;
                }
                cursor += 4;
                continue;
            }
            // mov r64, signext(imm32)
            if (op == 0xC7 && rem >= 7 && (data[pos + 2] & 0xF8U) == 0xC0U) {
                if (rex == 0x48 && data[pos + 2] == 0xC7) {
                    const int32_t imm = read_i32(data, pos + 3, "ELF x86-64 _start mov rdi");
                    rdi = static_cast<uint64_t>(static_cast<int64_t>(imm));
                    has_rdi = true;
                } else if (clears_rdi_rm(rex, data[pos + 2], true)) {
                    has_rdi = false;
                }
                cursor += 7;
                continue;
            }
            // lea r64, [rip + disp32]
            if (op == 0x8D && rem >= 7 && (data[pos + 2] & 0xC7U) == 0x05U) {
                if (rex == 0x48 && data[pos + 2] == 0x3D) {
                    const int32_t disp = read_i32(data, pos + 3, "ELF x86-64 _start lea rdi");
                    rdi = (info.entry_point + cursor + 7) +
                          static_cast<uint64_t>(static_cast<int64_t>(disp));
                    has_rdi = true;
                } else if (clears_rdi_rm(rex, data[pos + 2], false)) {
                    has_rdi = false;
                }
                cursor += 7;
                continue;
            }
            // mov r64, [rip + disp32] (e.g. GOTPCREL): clear rdi rather than
            // returning a GOT slot address.
            if (op == 0x8B && rem >= 7 && (data[pos + 2] & 0xC7U) == 0x05U) {
                if (clears_rdi_rm(rex, data[pos + 2], false)) {
                    has_rdi = false;
                }
                cursor += 7;
                continue;
            }
        }
        break;
    }
    return 0;
}

uint64_t recover_elf_arm64_main(
    std::span<const uint8_t> data,
    const BinaryInfo& info,
    const std::vector<ElfSectionMeta>& section_meta,
    const std::vector<ElfLoadSegment>& load_segments) {
    if ((info.entry_point & 3U) != 0) {
        return 0;
    }
    size_t start_offset = 0, end_offset = 0;
    if (!elf_exec_window(data, info, section_meta, load_segments,
                         info.entry_point, start_offset, end_offset)) {
        return 0;
    }

    const size_t limit = std::min<size_t>(end_offset - start_offset, 128);
    uint64_t x0 = 0, x0_page = 0;
    bool has_x0 = false, has_x0_page = false;

    for (size_t offset = 0; offset + 4 <= limit; offset += 4) {
        const uint64_t pc = info.entry_point + offset;
        const uint32_t insn = read_u32(data, start_offset + offset, "ELF ARM64 _start instruction");
        // HINT (nop, bti, etc.)
        if ((insn & 0xFFFFF01FU) == 0xD503201FU) {
            continue;
        }
        // BL rel26 / B rel26
        if ((insn & 0xFC000000U) == 0x94000000U || (insn & 0xFC000000U) == 0x14000000U) {
            size_t target_offset = 0, target_end = 0;
            return (has_x0 && elf_exec_window(data, info, section_meta, load_segments,
                                              x0, target_offset, target_end))
                       ? x0
                       : 0;
        }
        // RET / BRK / HLT
        if (insn == 0xD65F03C0U || (insn & 0xFFE0001FU) == 0xD4200000U ||
            (insn & 0xFFE0001FU) == 0xD4400000U) {
            return 0;
        }
        // ADR x0 / ADRP x0
        if ((insn & 0x1F00001FU) == 0x10000000U) {
            const uint32_t raw21 = (((insn >> 5) & 0x7FFFFU) << 2) | ((insn >> 29) & 0x3U);
            const int64_t imm21 = (raw21 & 0x100000U) != 0
                                      ? static_cast<int64_t>(raw21) - (1LL << 21)
                                      : static_cast<int64_t>(raw21);
            if ((insn & 0x80000000U) != 0) {  // ADRP
                x0_page = (pc & ~uint64_t{0xFFF}) + (static_cast<uint64_t>(imm21) << 12);
                has_x0 = false;
                has_x0_page = true;
            } else {  // ADR
                x0 = pc + static_cast<uint64_t>(imm21);
                has_x0 = true;
                has_x0_page = false;
            }
            continue;
        }
        // ADD x0, x0, #imm12[, lsl #12]
        if ((insn & 0xFF8003FFU) == 0x91000000U) {
            uint64_t imm12 = (insn >> 10) & 0xFFFU;
            if ((insn & (1U << 22)) != 0) {
                imm12 <<= 12;
            }
            if (has_x0_page) {
                x0 = x0_page + imm12;
                has_x0 = true;
                has_x0_page = false;
            } else if (has_x0) {
                x0 += imm12;
            }
            continue;
        }
        // MOVZ x0 / MOVK x0
        if ((insn & 0xDF80001FU) == 0xD2800000U) {
            const uint64_t shift = ((insn >> 21) & 0x3U) * 16U;
            const uint64_t imm16 = (insn >> 5) & 0xFFFFU;
            if ((insn & 0x20000000U) == 0) {  // MOVZ
                x0 = imm16 << shift;
                has_x0 = true;
                has_x0_page = false;
            } else if (has_x0) {  // MOVK
                x0 = (x0 & ~(uint64_t{0xFFFF} << shift)) | (imm16 << shift);
            }
            continue;
        }
        // Any other instruction targeting Rd=0 (including LDR x0, [x0, #got_lo12])
        // invalidates the tracked x0 address.
        if ((insn & 0x1FU) == 0U) {
            has_x0 = false;
            has_x0_page = false;
        }
    }
    return 0;
}

void parse_elf_symbols(std::span<const uint8_t> data, BinaryInfo& info,
                       const ElfLayout& layout, bool elf64,
                       const std::vector<ElfSectionMeta>& section_meta) {
    // Dynamic and regular symbol tables: undefined dynamic symbols become
    // imports, global/weak defined functions become exports.
    for (size_t s = 0; s < section_meta.size(); ++s) {
        const uint32_t sh_type = section_meta[s].type;
        if (sh_type != 11 && sh_type != 2) {  // SHT_DYNSYM / SHT_SYMTAB
            continue;
        }
        const bool is_dynsym = sh_type == 11;
        const size_t stride = static_cast<size_t>(
            std::max<uint64_t>(section_meta[s].entsize, layout.sym_size));
        const Section& table_section = info.sections[s];
        if (stride == 0 || table_section.file_size < layout.sym_size) {
            continue;
        }

        const uint64_t count64 = table_section.file_size / stride;
        if (count64 > kMaxTableEntries) {
            throw Error("ELF dynamic symbol table is unreasonably large");
        }
        const size_t count = static_cast<size_t>(count64);
        const size_t table_offset = require_table(
            data, table_section.file_offset, count, stride, "ELF dynamic symbol table");

        const uint32_t link = section_meta[s].link;
        uint64_t str_offset = 0, str_size = 0, str_address = 0;
        const bool has_strings = link < info.sections.size();
        if (has_strings) {
            str_offset = info.sections[link].file_offset;
            str_size = info.sections[link].file_size;
            str_address = info.sections[link].address;
            require_range_u64(data, str_offset, str_size, "ELF linked string table");
        }

        for (size_t i = 0; i < count; ++i) {
            const size_t offset = table_offset + i * stride;
            const uint32_t name_index = read_u32(data, offset, "ELF symbol name index");
            const uint8_t info_byte = read_u8(data, offset + layout.sym_info_off, "ELF symbol info");
            const uint16_t section_index = read_u16(data, offset + layout.sym_shndx_off, "ELF symbol section index");
            const uint64_t value = read_word(data, offset + layout.sym_value_off, elf64, "ELF symbol value");
            if (!has_strings || name_index == 0) {
                continue;
            }
            std::string name = read_cstring_in_window(data, str_offset, name_index,
                                                      str_size, "ELF symbol name");
            if (name.empty()) {
                continue;
            }

            const uint8_t bind = static_cast<uint8_t>(info_byte >> 4);
            const uint8_t type = static_cast<uint8_t>(info_byte & 0xF);
            const uint64_t sym_size = read_word(data, offset + layout.sym_size_off,
                                                elf64, "ELF symbol size");
            if (section_index != 0 && value != 0 && type == 2) {  // STT_FUNC
                info.function_addresses.push_back(value);
                info.functions.push_back(
                    FunctionSymbol{name, value, sym_size, bind == 1 || bind == 2});
            }
            if (section_index == 0 && is_dynsym) {
                record_import_range(info, str_address, name_index, name.size());
                info.imports.push_back(Import{"ELF", std::move(name), 0, false});
            } else if (section_index != 0 && (bind == 1 || bind == 2) &&
                       (type == 2 || type == 0)) {
                info.exports.push_back(Export{std::move(name), value});
            }
        }
    }
}

bool read_eh_uleb128(std::span<const uint8_t> data, size_t& pos, size_t end,
                     uint64_t& out) {
    out = 0;
    unsigned shift = 0;
    while (pos < end) {
        const uint8_t b = data[pos++];
        if (shift < 64) {
            out |= static_cast<uint64_t>(b & 0x7FU) << shift;
        }
        if ((b & 0x80U) == 0) {
            return true;
        }
        shift += 7;
        if (shift >= 70) {
            return false;
        }
    }
    return false;
}

bool read_eh_sleb128(std::span<const uint8_t> data, size_t& pos, size_t end,
                     int64_t& out) {
    uint64_t acc = 0;
    unsigned shift = 0;
    while (pos < end) {
        const uint8_t b = data[pos++];
        if (shift < 64) {
            acc |= static_cast<uint64_t>(b & 0x7FU) << shift;
        }
        shift += 7;
        if ((b & 0x80U) == 0) {
            if (shift < 64 && (b & 0x40U) != 0) {
                acc |= (~uint64_t{0}) << shift;
            }
            out = static_cast<int64_t>(acc);
            return true;
        }
        if (shift >= 70) {
            return false;
        }
    }
    return false;
}

bool decode_eh_pe_raw(std::span<const uint8_t> data, size_t& pos, size_t end,
                      uint8_t fmt, uint8_t addr_size, uint64_t& raw_out,
                      bool& is_signed_out) {
    is_signed_out = false;
    switch (fmt) {
        case 0x00:  // DW_EH_PE_absptr
            if ((addr_size != 4 && addr_size != 8) || pos + addr_size > end) {
                return false;
            }
            raw_out = addr_size == 8
                          ? read_u64(data, pos, "ELF eh_frame ptr")
                          : static_cast<uint64_t>(read_u32(data, pos, "ELF eh_frame ptr"));
            pos += addr_size;
            return true;
        case 0x01:  // DW_EH_PE_uleb128
            return read_eh_uleb128(data, pos, end, raw_out);
        case 0x02:  // DW_EH_PE_udata2
            if (pos + 2 > end) return false;
            raw_out = read_u16(data, pos, "ELF eh_frame u16");
            pos += 2;
            return true;
        case 0x03:  // DW_EH_PE_udata4
            if (pos + 4 > end) return false;
            raw_out = read_u32(data, pos, "ELF eh_frame u32");
            pos += 4;
            return true;
        case 0x04:  // DW_EH_PE_udata8
            if (pos + 8 > end) return false;
            raw_out = read_u64(data, pos, "ELF eh_frame u64");
            pos += 8;
            return true;
        case 0x09: {  // DW_EH_PE_sleb128
            int64_t sv = 0;
            if (!read_eh_sleb128(data, pos, end, sv)) return false;
            raw_out = static_cast<uint64_t>(sv);
            is_signed_out = true;
            return true;
        }
        case 0x0A: {  // DW_EH_PE_sdata2
            if (pos + 2 > end) return false;
            const int16_t sv =
                static_cast<int16_t>(read_u16(data, pos, "ELF eh_frame s16"));
            pos += 2;
            raw_out = static_cast<uint64_t>(static_cast<int64_t>(sv));
            is_signed_out = true;
            return true;
        }
        case 0x0B: {  // DW_EH_PE_sdata4
            if (pos + 4 > end) return false;
            const int32_t sv = read_i32(data, pos, "ELF eh_frame s32");
            pos += 4;
            raw_out = static_cast<uint64_t>(static_cast<int64_t>(sv));
            is_signed_out = true;
            return true;
        }
        case 0x0C: {  // DW_EH_PE_sdata8
            if (pos + 8 > end) return false;
            raw_out = read_u64(data, pos, "ELF eh_frame s64");
            pos += 8;
            is_signed_out = true;
            return true;
        }
        default:
            return false;
    }
}

bool decode_eh_pe_pointer(std::span<const uint8_t> data, size_t& pos, size_t end,
                          uint8_t enc, uint8_t addr_size, size_t sec_file_off,
                          uint64_t sec_va, uint64_t text_base, uint64_t data_base,
                          uint64_t* resolved_out) {
    if (enc == 0xFFU) {  // DW_EH_PE_omit
        return resolved_out == nullptr;
    }
    const size_t field_off = pos;
    uint64_t raw = 0;
    bool is_signed = false;
    if (!decode_eh_pe_raw(data, pos, end, static_cast<uint8_t>(enc & 0x0FU),
                          addr_size, raw, is_signed)) {
        return false;
    }
    if (resolved_out == nullptr) {
        return true;
    }
    if ((enc & 0x80U) != 0U) {  // DW_EH_PE_indirect
        return false;
    }
    switch (enc & 0x70U) {
        case 0x00:  // DW_EH_PE_absptr
            *resolved_out = raw;
            return true;
        case 0x10:  // DW_EH_PE_pcrel
            *resolved_out = (sec_va + static_cast<uint64_t>(field_off - sec_file_off)) + raw;
            return true;
        case 0x20:  // DW_EH_PE_textrel
            if (text_base == 0) return false;
            *resolved_out = text_base + raw;
            return true;
        case 0x30:  // DW_EH_PE_datarel
            if (data_base == 0) return false;
            *resolved_out = data_base + raw;
            return true;
        default:
            return false;
    }
}

// Parses DWARF/LSB .eh_frame FDE records so stripped ELF binaries retain exact
// function start addresses and byte sizes (including vtable methods, callbacks,
// and split cold chunks that lack direct CALL sites).
void parse_elf_eh_frame(std::span<const uint8_t> data, BinaryInfo& info,
                        bool elf64, const std::vector<ElfSectionMeta>& section_meta) {
    size_t eh_idx = SIZE_MAX;
    uint64_t text_base = 0;
    uint64_t data_base = 0;
    for (size_t s = 0; s < info.sections.size() && s < section_meta.size(); ++s) {
        const Section& sec = info.sections[s];
        if (section_meta[s].type == 8U) continue;  // SHT_NOBITS
        if (sec.name == ".eh_frame" && eh_idx == SIZE_MAX) {
            eh_idx = s;
        } else if (sec.name == ".text" && text_base == 0) {
            text_base = sec.address;
        } else if ((sec.name == ".got.plt" || sec.name == ".got") && data_base == 0) {
            data_base = sec.address;
        }
    }
    if (eh_idx == SIZE_MAX) {
        return;
    }
    const Section& eh_sec = info.sections[eh_idx];
    if (eh_sec.file_size < 8 || eh_sec.file_offset > data.size() ||
        eh_sec.file_size > data.size() - eh_sec.file_offset) {
        return;
    }
    const size_t sec_off = static_cast<size_t>(eh_sec.file_offset);
    const size_t sec_end = sec_off + static_cast<size_t>(eh_sec.file_size);

    auto in_user_exec_section = [&](uint64_t begin_va, uint64_t end_va) -> bool {
        if (begin_va >= end_va) return false;
        for (const Section& sec : info.sections) {
            if (!sec.executable || sec.file_size == 0) continue;
            if (sec.name == ".plt" || sec.name.rfind(".plt.", 0) == 0 ||
                sec.name == ".init" || sec.name == ".fini") {
                continue;
            }
            if (begin_va >= sec.address &&
                end_va - sec.address <= sec.file_size) {
                return true;
            }
        }
        return false;
    };

    struct CieInfo {
        uint8_t fde_enc = 0x00;
        uint8_t addr_size = 8;
        bool valid = false;
    };
    std::unordered_map<size_t, CieInfo> cies;

    std::unordered_map<uint64_t, size_t> fn_by_addr;
    fn_by_addr.reserve(info.functions.size() + 64);
    for (size_t i = 0; i < info.functions.size(); ++i) {
        fn_by_addr.emplace(info.functions[i].address, i);
    }
    std::unordered_set<uint64_t> known_addrs(info.function_addresses.begin(),
                                             info.function_addresses.end());
    std::unordered_map<uint64_t, std::string> export_by_addr;
    export_by_addr.reserve(info.exports.size());
    for (const Export& exp : info.exports) {
        if (!exp.name.empty() && exp.address != 0) {
            export_by_addr.emplace(exp.address, exp.name);
        }
    }

    size_t pos = sec_off;
    size_t records = 0;
    while (pos + 4 <= sec_end && records < kMaxTableEntries) {
        ++records;
        const uint32_t len32 = read_u32(data, pos, "ELF eh_frame length");
        if (len32 == 0) {
            break;
        }
        uint64_t record_len = len32;
        size_t body_off = pos + 4;
        if (len32 == 0xFFFFFFFFU) {
            if (pos + 12 > sec_end) break;
            record_len = read_u64(data, pos + 4, "ELF eh_frame ext length");
            body_off = pos + 12;
        }
        if (record_len < 4 || record_len > static_cast<uint64_t>(sec_end - body_off)) {
            break;
        }
        const size_t next_pos = body_off + static_cast<size_t>(record_len);
        const uint32_t cie_id = read_u32(data, body_off, "ELF eh_frame cie_id");

        if (cie_id == 0) {
            CieInfo cie;
            cie.addr_size = elf64 ? 8U : 4U;
            size_t p = body_off + 4;
            if (p < next_pos) {
                const uint8_t version = data[p++];
                const size_t aug_start = p;
                while (p < next_pos && data[p] != 0) {
                    ++p;
                }
                if (p < next_pos && (version == 1 || version == 3 || version == 4)) {
                    const std::string_view aug(
                        reinterpret_cast<const char*>(data.data() + aug_start),
                        p - aug_start);
                    ++p;  // skip NUL terminator
                    bool ok = true;
                    if (version == 4) {
                        if (p + 2 <= next_pos) {
                            cie.addr_size = data[p++];
                            ++p;  // segment_selector_size
                        } else {
                            ok = false;
                        }
                    }
                    uint64_t tmp_u = 0;
                    int64_t tmp_s = 0;
                    if (ok && !read_eh_uleb128(data, p, next_pos, tmp_u)) ok = false;  // code align
                    if (ok && !read_eh_sleb128(data, p, next_pos, tmp_s)) ok = false;  // data align
                    if (ok) {
                        if (version == 1) {
                            if (p < next_pos) ++p;
                            else ok = false;
                        } else if (!read_eh_uleb128(data, p, next_pos, tmp_u)) {
                            ok = false;
                        }
                    }
                    if (ok && !aug.empty()) {
                        if (aug[0] == 'z') {
                            uint64_t aug_len = 0;
                            if (!read_eh_uleb128(data, p, next_pos, aug_len) ||
                                aug_len > static_cast<uint64_t>(next_pos - p)) {
                                ok = false;
                            } else {
                                const size_t aug_end = p + static_cast<size_t>(aug_len);
                                for (size_t ai = 1; ai < aug.size() && ok; ++ai) {
                                    const char ch = aug[ai];
                                    if (ch == 'R') {
                                        if (p < aug_end) cie.fde_enc = data[p++];
                                        else ok = false;
                                    } else if (ch == 'L') {
                                        if (p < aug_end) ++p;
                                        else ok = false;
                                    } else if (ch == 'P') {
                                        if (p < aug_end) {
                                            const uint8_t p_enc = data[p++];
                                            if (!decode_eh_pe_pointer(
                                                    data, p, aug_end, p_enc,
                                                    cie.addr_size, sec_off,
                                                    eh_sec.address, text_base,
                                                    data_base, nullptr)) {
                                                ok = false;
                                            }
                                        } else {
                                            ok = false;
                                        }
                                    } else if (ch == 'S' || ch == 'B' || ch == 'G') {
                                        // Flag-only augmentation characters consume 0 bytes.
                                    } else {
                                        ok = false;
                                    }
                                }
                            }
                        } else {
                            ok = false;
                        }
                    }
                    cie.valid = ok;
                }
            }
            cies.emplace(pos - sec_off, cie);
        } else {
            const size_t id_rel = body_off - sec_off;
            if (cie_id <= id_rel) {
                auto cit = cies.find(id_rel - cie_id);
                if (cit != cies.end() && cit->second.valid) {
                    const CieInfo& cie = cit->second;
                    size_t p = body_off + 4;
                    uint64_t pc_begin = 0;
                    uint64_t pc_range = 0;
                    bool range_signed = false;
                    if (decode_eh_pe_pointer(data, p, next_pos, cie.fde_enc,
                                             cie.addr_size, sec_off,
                                             eh_sec.address, text_base,
                                             data_base, &pc_begin) &&
                        decode_eh_pe_raw(data, p, next_pos,
                                         static_cast<uint8_t>(cie.fde_enc & 0x0FU),
                                         cie.addr_size, pc_range, range_signed) &&
                        !(range_signed && static_cast<int64_t>(pc_range) <= 0) &&
                        pc_range > 0 &&
                        pc_range <= std::numeric_limits<uint64_t>::max() - pc_begin &&
                        in_user_exec_section(pc_begin, pc_begin + pc_range)) {
                        if (known_addrs.insert(pc_begin).second) {
                            info.function_addresses.push_back(pc_begin);
                        }
                        if (auto fit = fn_by_addr.find(pc_begin); fit != fn_by_addr.end()) {
                            FunctionSymbol& dst = info.functions[fit->second];
                            if (dst.size == 0 || (dst.name.empty() && pc_range > dst.size)) {
                                dst.size = pc_range;
                            }
                        } else {
                            std::string name;
                            bool is_exported = false;
                            if (auto eit = export_by_addr.find(pc_begin);
                                eit != export_by_addr.end()) {
                                name = eit->second;
                                is_exported = true;
                            }
                            fn_by_addr.emplace(pc_begin, info.functions.size());
                            info.functions.push_back(
                                FunctionSymbol{std::move(name), pc_begin, pc_range, is_exported});
                        }
                    }
                }
            }
        }
        pos = next_pos;
    }
}

void parse_elf(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 52, "ELF header");
    if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
        throw Error("missing ELF signature");
    }

    const uint8_t elf_class = data[4];
    if (elf_class != 1 && elf_class != 2) {
        throw Error("unsupported ELF class");
    }
    if (data[5] != 1) {
        throw Error("only little-endian ELF images are supported");
    }

    const bool elf64 = elf_class == 2;
    const ElfLayout& layout = elf64 ? kElf64Layout : kElf32Layout;
    require_range(data, 0, layout.ehdr_size, "ELF header");

    const uint16_t e_type = read_u16(data, 16, "ELF file type");
    const uint16_t e_machine = read_u16(data, 18, "ELF machine");
    const uint64_t entry = read_word(data, 24, elf64, "ELF entry");
    const uint64_t phoff = read_word(data, layout.phoff_off, elf64, "ELF program header offset");
    const uint64_t shoff = read_word(data, layout.shoff_off, elf64, "ELF section header offset");
    const uint16_t phentsize = read_u16(data, layout.phentsize_off, "ELF program header entry size");
    const uint16_t phnum = read_u16(data, layout.phentsize_off + 2, "ELF program header count");
    const uint16_t shentsize = read_u16(data, layout.phentsize_off + 4, "ELF section header entry size");
    const uint16_t shnum = read_u16(data, layout.phentsize_off + 6, "ELF section header count");
    const uint16_t shstrndx = read_u16(data, layout.phentsize_off + 8, "ELF section name table index");

    info.format = Format::ELF;
    info.is_64 = elf64;
    info.architecture = architecture_from_machine(e_machine);
    info.is_executable = e_type == 2 || e_type == 3;  // ET_EXEC / ET_DYN
    info.entry_point = entry;
    info.file_size = data.size();

    uint64_t base = std::numeric_limits<uint64_t>::max();
    std::vector<ElfLoadSegment> load_segments;
    if (phoff != 0 && phnum > 0) {
        if (phentsize < layout.phdr_size) {
            throw Error("ELF program header entry size is too small");
        }
        const size_t ph_table = require_table(data, phoff, phnum, phentsize, "ELF program headers");
        for (uint16_t i = 0; i < phnum; ++i) {
            const size_t off = ph_table + static_cast<size_t>(i) * phentsize;
            if (read_u32(data, off, "ELF segment type") != 1) {  // PT_LOAD
                continue;
            }
            ElfLoadSegment segment;
            segment.flags = read_u32(data, off + layout.p_flags_off, "ELF segment flags");
            segment.offset = read_word(data, off + layout.p_offset_off, elf64, "ELF segment offset");
            segment.vaddr = read_word(data, off + layout.p_vaddr_off, elf64, "ELF segment address");
            segment.filesz = read_word(data, off + layout.p_filesz_off, elf64, "ELF segment file size");
            base = std::min(base, segment.vaddr);
            load_segments.push_back(segment);
        }
    }
    info.image_base = base == std::numeric_limits<uint64_t>::max() ? 0 : base;

    std::vector<ElfSectionMeta> section_meta;
    if (shoff != 0 && shnum > 0) {
        if (shentsize < layout.shdr_size) {
            throw Error("ELF section header entry size is too small");
        }
        const size_t sh_table = require_table(data, shoff, shnum, shentsize, "ELF section headers");
        auto sh_at = [&](uint16_t index) {
            return sh_table + static_cast<size_t>(index) * shentsize;
        };

        uint64_t shstr_offset = 0, shstr_size = 0;
        bool has_section_names = false;
        if (shstrndx != 0 && shstrndx < shnum) {
            const size_t hdr = sh_at(shstrndx);
            shstr_offset = read_word(data, hdr + layout.sh_offset_off, elf64, "ELF string table offset");
            shstr_size = read_word(data, hdr + layout.sh_size_off, elf64, "ELF string table size");
            require_range_u64(data, shstr_offset, shstr_size, "ELF section name table");
            has_section_names = shstr_size > 0;
        }

        info.sections.reserve(shnum);
        section_meta.reserve(shnum);
        for (uint16_t i = 0; i < shnum; ++i) {
            const size_t hdr = sh_at(i);
            const uint32_t name_index = read_u32(data, hdr, "ELF section name index");
            const uint32_t type = read_u32(data, hdr + 4, "ELF section type");
            const uint32_t flags = static_cast<uint32_t>(
                read_word(data, hdr + 8, elf64, "ELF section flags"));
            const uint64_t address = read_word(data, hdr + layout.sh_addr_off, elf64, "ELF section address");
            const uint64_t file_offset = read_word(data, hdr + layout.sh_offset_off, elf64, "ELF section offset");
            const uint64_t size = read_word(data, hdr + layout.sh_size_off, elf64, "ELF section size");
            const uint32_t link = read_u32(data, hdr + layout.sh_link_off, "ELF section link");
            const uint64_t entsize = read_word(data, hdr + layout.sh_entsize_off, elf64, "ELF section entry size");

            Section section;
            if (has_section_names) {
                section.name = read_cstring_in_window(
                    data, shstr_offset, name_index, shstr_size, "ELF section name");
            }
            section.address = address;
            section.size = size;
            section.file_offset = file_offset;
            section.file_size = size;
            section.flags = flags;
            section.executable = (flags & 4U) != 0;  // SHF_EXECINSTR
            section.readable = (flags & 2U) != 0;    // SHF_ALLOC
            section.writable = (flags & 1U) != 0;    // SHF_WRITE
            info.sections.push_back(std::move(section));
            section_meta.push_back(ElfSectionMeta{type, link, entsize});
        }
    }

    parse_elf_symbols(data, info, layout, elf64, section_meta);
    parse_elf_eh_frame(data, info, elf64, section_meta);
    for (const Export& exported : info.exports) {
        if (is_main_symbol(exported.name, false)) {
            info.main_entry_point = exported.address;
            break;
        }
    }

    // Stripped ELFs omit .symtab, so recover main() from the CRT _start stub
    // when it passes main as the first argument to __libc_start_main.
    if (info.main_entry_point == 0 && info.is_executable && info.is_64 &&
        info.entry_point != 0) {
        if (info.architecture == Architecture::X86_64) {
            info.main_entry_point = recover_elf_x86_64_main(
                data, info, section_meta, load_segments);
        } else if (info.architecture == Architecture::ARM_64) {
            info.main_entry_point = recover_elf_arm64_main(
                data, info, section_meta, load_segments);
        }
    }
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

struct MachOSegmentLayout {
    size_t header_size;
    size_t fileoff_off;
    size_t filesize_off;
    size_t initprot_off;
    size_t nsects_off;
    size_t section_size;
    size_t sect_size_off;
    size_t sect_offset_off;
    size_t sect_flags_off;
};

constexpr MachOSegmentLayout kMachO32Segment{56, 32, 36, 44, 48, 68, 36, 40, 56};
constexpr MachOSegmentLayout kMachO64Segment{72, 40, 48, 60, 64, 80, 40, 48, 64};

struct MachOState {
    uint64_t base = 0;
    bool base_found = false;
    uint64_t linkedit_vmaddr = 0;
    uint64_t linkedit_fileoff = 0;
    bool has_linkedit = false;
};

void parse_macho_segment(std::span<const uint8_t> data, BinaryInfo& info,
                         size_t command_offset, uint32_t cmdsize, bool seg64,
                         MachOState& state) {
    const MachOSegmentLayout& layout = seg64 ? kMachO64Segment : kMachO32Segment;
    if (cmdsize < layout.header_size) {
        throw Error(seg64 ? "Mach-O LC_SEGMENT_64 command is too small"
                          : "Mach-O LC_SEGMENT command is too small");
    }

    const uint64_t vmaddr = read_word(data, command_offset + 24, seg64, "Mach-O segment address");
    const uint64_t fileoff = read_word(data, command_offset + layout.fileoff_off, seg64, "Mach-O segment file offset");
    const uint64_t filesize = read_word(data, command_offset + layout.filesize_off, seg64, "Mach-O segment file size");
    const uint32_t initprot = read_u32(data, command_offset + layout.initprot_off, "Mach-O segment protection");
    const uint32_t nsects = read_u32(data, command_offset + layout.nsects_off, "Mach-O segment section count");
    if (static_cast<uint64_t>(nsects) * layout.section_size > cmdsize - layout.header_size) {
        throw Error("Mach-O segment section list exceeds load command size");
    }

    if (read_fixed_name(data, command_offset + 8, 16, "Mach-O segment name") == "__LINKEDIT") {
        state.linkedit_vmaddr = vmaddr;
        state.linkedit_fileoff = fileoff;
        state.has_linkedit = true;
    }
    // __PAGEZERO has fileoff 0 and filesize 0; the executable image base is
    // the first segment that actually carries file-backed content.
    if (!state.base_found && fileoff == 0 && filesize > 0) {
        state.base = vmaddr;
        state.base_found = true;
    }

    const size_t sections_offset = command_offset + layout.header_size;
    for (uint32_t s = 0; s < nsects; ++s) {
        const size_t sec = sections_offset + static_cast<size_t>(s) * layout.section_size;
        const uint64_t addr = read_word(data, sec + 32, seg64, "Mach-O section address");
        const uint64_t size = read_word(data, sec + layout.sect_size_off, seg64, "Mach-O section size");
        const uint32_t offset = read_u32(data, sec + layout.sect_offset_off, "Mach-O section offset");
        const uint32_t flags = read_u32(data, sec + layout.sect_flags_off, "Mach-O section flags");
        const uint32_t section_type = flags & 0xFFU;
        const bool zerofill = section_type == 0x1U ||   // S_ZEROFILL
                              section_type == 0xCU ||   // S_GB_ZEROFILL
                              section_type == 0x12U;    // S_THREAD_LOCAL_ZEROFILL
        const uint64_t file_size = zerofill ? 0 : size;
        if (!zerofill && (offset > data.size() || file_size > data.size() - offset)) {
            throw Error("Mach-O section data extends past end of file");
        }

        Section section;
        section.header_offset = sec;
        section.name = read_fixed_name(data, sec, 16, "Mach-O section name");
        section.address = addr;
        section.size = size;
        section.file_offset = offset;
        section.file_size = file_size;
        section.flags = flags;
        section.executable = (initprot & 4U) != 0 ||
                             (flags & 0x80000000U) != 0 ||
                             (flags & 0x00000400U) != 0;
        section.readable = (initprot & 1U) != 0;
        section.writable = (initprot & 2U) != 0;
        info.sections.push_back(std::move(section));
    }
}

void parse_macho_symtab(std::span<const uint8_t> data, BinaryInfo& info,
                        bool is64, uint32_t symoff, uint32_t nsyms,
                        uint32_t stroff, uint32_t strsize,
                        uint64_t string_table_address) {
    if (nsyms == 0 || stroff == 0) {
        return;
    }
    require_range(data, stroff, strsize, "Mach-O symbol strings");
    if (nsyms > kMaxTableEntries) {
        throw Error("Mach-O symbol table is unreasonably large");
    }
    const size_t entry_size = is64 ? 16 : 12;
    const size_t table_offset = require_table(
        data, symoff, nsyms, entry_size, "Mach-O symbol table");

    for (uint32_t i = 0; i < nsyms; ++i) {
        const size_t offset = table_offset + static_cast<size_t>(i) * entry_size;
        const uint32_t str_index = read_u32(data, offset, "Mach-O symbol string index");
        const uint8_t n_type = read_u8(data, offset + 4, "Mach-O symbol type");
        const uint64_t value = read_word(data, offset + 8, is64, "Mach-O symbol value");
        if (str_index >= strsize) {
            continue;
        }
        std::string name = read_cstring_in_window(data, stroff, str_index, strsize,
                                                  "Mach-O symbol name");
        if (name.empty()) {
            continue;
        }

        const uint8_t type_section = static_cast<uint8_t>(n_type & 0x0E);
        const bool external = (n_type & 0x01) != 0;  // N_EXT
        const bool stab_debug = (n_type & 0xE0) != 0;  // N_STAB
        if (!stab_debug && type_section == 0x0E && value != 0) {  // N_SECT
            info.function_addresses.push_back(value);
            info.functions.push_back(FunctionSymbol{name, value, 0, external});
        }
        if (type_section == 0 && value == 0) {  // N_UNDF
            if (string_table_address != 0) {
                record_import_range(info, string_table_address, str_index, name.size());
            }
            info.imports.push_back(Import{"Mach-O", std::move(name), 0, false});
        } else if (external && type_section == 0x0E) {  // N_SECT
            info.exports.push_back(Export{std::move(name), value});
        }
    }
}

void parse_macho_function_starts(std::span<const uint8_t> data, BinaryInfo& info,
                                 uint32_t offset, uint32_t size) {
    if (size == 0) {
        return;
    }
    require_range(data, offset, size, "Mach-O function starts table");
    size_t cursor = offset;
    const size_t limit = static_cast<size_t>(offset) + size;
    uint64_t address = 0;
    while (cursor < limit) {
        uint64_t delta = 0;
        unsigned shift = 0;
        bool terminated = false;
        for (int i = 0; i < 10 && cursor < limit; ++i) {
            const uint8_t byte = data[cursor++];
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

void parse_macho_thin(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 4, "Mach-O header");
    const uint32_t magic = read_u32(data, 0, "Mach-O magic");
    const bool is64 = magic == 0xFEEDFACF;
    if (!is64 && magic != 0xFEEDFACE) {
        throw Error("unsupported Mach-O magic");
    }

    const size_t header_size = is64 ? 32 : 28;
    require_range(data, 0, header_size, "Mach-O header");

    const uint32_t cputype = read_u32(data, 4, "Mach-O CPU type");
    const uint32_t file_type = read_u32(data, 12, "Mach-O file type");
    const uint32_t ncmds = read_u32(data, 16, "Mach-O load command count");
    const uint32_t sizeofcmds = read_u32(data, 20, "Mach-O load command byte count");
    require_range(data, header_size, sizeofcmds, "Mach-O load commands");
    if (ncmds > kMaxTableEntries) {
        throw Error("Mach-O contains an unreasonable number of load commands");
    }

    info.format = Format::MachO;
    info.is_64 = is64;
    info.architecture = architecture_from_machine(cputype);
    info.is_executable = file_type == 2;  // MH_EXECUTE
    info.file_size = data.size();

    MachOState state;
    uint64_t entry_offset = 0;
    bool has_main_entry = false;
    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    bool has_symtab = false;
    uint32_t function_starts_offset = 0, function_starts_size = 0;
    bool has_function_starts = false;

    const uint64_t commands_end = static_cast<uint64_t>(header_size) + sizeofcmds;
    size_t command_offset = header_size;
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (static_cast<uint64_t>(command_offset) + 8 > commands_end) {
            throw Error("Mach-O load command exceeds sizeofcmds");
        }
        const uint32_t cmd = read_u32(data, command_offset, "Mach-O load command id");
        const uint32_t cmdsize = read_u32(data, command_offset + 4, "Mach-O load command size");
        if (cmdsize < 8) {
            throw Error("Mach-O load command has invalid size");
        }
        if (static_cast<uint64_t>(command_offset) + cmdsize > commands_end) {
            throw Error("Mach-O load command exceeds sizeofcmds");
        }
        require_range(data, command_offset, cmdsize, "Mach-O load command body");

        if (cmd == 0x19U || cmd == 0x1U) {  // LC_SEGMENT_64 / LC_SEGMENT
            parse_macho_segment(data, info, command_offset, cmdsize, cmd == 0x19U, state);
        } else if (cmd == 0x80000028U) {  // LC_MAIN
            if (cmdsize < 24) {
                throw Error("Mach-O LC_MAIN command is too small");
            }
            entry_offset = read_u64(data, command_offset + 8, "Mach-O entry offset");
            has_main_entry = true;
        } else if (cmd == 0x2U) {  // LC_SYMTAB
            if (cmdsize < 24) {
                throw Error("Mach-O LC_SYMTAB command is too small");
            }
            symoff = read_u32(data, command_offset + 8, "Mach-O symbol table offset");
            nsyms = read_u32(data, command_offset + 12, "Mach-O symbol count");
            stroff = read_u32(data, command_offset + 16, "Mach-O string table offset");
            strsize = read_u32(data, command_offset + 20, "Mach-O string table size");
            has_symtab = true;
        } else if (cmd == 0x26U) {  // LC_FUNCTION_STARTS (ULEB128 deltas)
            if (cmdsize < 16) {
                throw Error("Mach-O LC_FUNCTION_STARTS command is too small");
            }
            function_starts_offset = read_u32(data, command_offset + 8, "Mach-O function starts offset");
            function_starts_size = read_u32(data, command_offset + 12, "Mach-O function starts size");
            has_function_starts = true;
        }
        command_offset += cmdsize;
    }

    info.image_base = state.base_found ? state.base : 0;
    info.entry_point = has_main_entry ? info.image_base + entry_offset : info.image_base;
    if (has_main_entry) {
        info.main_entry_point = info.entry_point;
    }

    if (has_symtab) {
        uint64_t string_table_address = 0;
        if (state.has_linkedit && stroff >= state.linkedit_fileoff) {
            string_table_address = state.linkedit_vmaddr + (stroff - state.linkedit_fileoff);
        }
        parse_macho_symtab(data, info, is64, symoff, nsyms, stroff, strsize, string_table_address);
    }
    if (has_function_starts) {
        parse_macho_function_starts(data, info, function_starts_offset, function_starts_size);
    }
}

void parse_macho(std::span<const uint8_t> data, BinaryInfo& info) {
    require_range(data, 0, 4, "Mach-O header");
    // Universal (fat) Mach-O header is stored in big-endian byte order.
    if (data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE) {
        const uint32_t fat_count = read_be32(data, 4, "Mach-O fat architecture count");
        if (fat_count == 0) {
            throw Error("universal Mach-O contains no architectures");
        }
        require_table(data, 8, fat_count, 20, "Mach-O fat architectures");
        // fat_arch: cputype(0), cpusubtype(4), offset(8), size(12), align(16).
        const uint64_t offset = read_be32(data, 16, "Mach-O fat slice offset");
        const uint64_t size = read_be32(data, 20, "Mach-O fat slice size");
        if (offset > data.size() || size > data.size() - offset) {
            throw Error("Mach-O fat slice extends past end of file");
        }
        parse_macho_thin(
            data.subspan(static_cast<size_t>(offset), static_cast<size_t>(size)), info);
        info.file_size = data.size();
        return;
    }
    parse_macho_thin(data, info);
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
    BinaryInfo info;
    if (data.size() >= 2 && read_u16(data, 0, "DOS magic") == 0x5A4D) {
        parse_pe(data, info);
        return info;
    }
    if (data.size() >= 4 && data[0] == 0x7F && data[1] == 'E' &&
        data[2] == 'L' && data[3] == 'F') {
        parse_elf(data, info);
        return info;
    }
    if (data.size() >= 4) {
        const uint32_t magic = read_u32(data, 0, "Mach-O magic");
        if (magic == 0xFEEDFACF || magic == 0xFEEDFACE ||
            (data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE)) {
            parse_macho(data, info);
            return info;
        }
    }
    throw Error("unsupported executable format (expected PE, ELF, or Mach-O)");
}

}  // namespace tajimari::binary
