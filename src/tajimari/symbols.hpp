#pragma once

#include <string>
#include <vector>

#include "tajimari/binary.hpp"

namespace tajimari::symbols {

// Auto-discovers sibling external debug symbol files for `binary_path`:
//   - macOS `<binary>.dSYM` bundle
//   - Windows `<stem>.pdb`
//   - Linker `<binary>.map` or `<stem>.map`
// Returns empty string when none exists.
std::string auto_discover_symbols(const std::string& binary_path);

// Loads external function symbols from a macOS `.dSYM` bundle (or raw DWARF
// Mach-O), linker `.map` file (Apple ld64 / GNU ld / MSVC), or Windows `.pdb`
// (MSF 7.0 + DBI + CodeView S_PUB32 / S_GPROC32 / S_LPROC32).
std::vector<binary::FunctionSymbol> load_external_symbols(
    const std::string& symbol_path, const binary::BinaryInfo& info);

// Merges external function symbols into `info.functions`,
// `info.function_addresses`, and (if missing) `info.main_entry_point`.
size_t merge_external_symbols(
    binary::BinaryInfo& info,
    const std::vector<binary::FunctionSymbol>& external_symbols);

}  // namespace tajimari::symbols
