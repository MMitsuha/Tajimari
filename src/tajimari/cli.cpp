#include "tajimari/cli.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/license.hpp"
#include "tajimari/packager.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/project.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::cli {

namespace {

std::filesystem::path utf8_to_path(std::string_view utf8) {
    return std::filesystem::path(std::u8string_view(
        reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
}

std::string path_to_utf8(const std::filesystem::path& path) {
    const std::u8string u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

void print_usage() {
    std::cout <<
        "Tajimari - cross-platform executable packer with Tajimari Stack VM (TJVM)\n"
        "\n"
        "Usage:\n"
        "  tajimari pack <executable> [-o <output>] [--anti-debug]\n"
        "                          [--anti-vm] [--memory-protection]\n"
        "                          [--import-protection]\n"
        "                          [--license-secret <64-hex>]\n"
        "                          [--license-public-key <64-hex>]\n"
        "                          [--revoke-serial <serial|64-hex-sha256>]\n"
        "                          [--virtual-file <name>=<path>]\n"
        "                          [--virtualize-function <name|0xaddr>]\n"
        "                          [--mutate-function <name|0xaddr>]\n"
        "                          [--ultra-function <name|0xaddr>]\n"
        "                          [--lock-function <name|0xaddr>]\n"
        "                          [--lock-key <64-hex>]\n"
        "                          [--ultra] [--vm-count <1..8>]\n"
        "                          [--in-place]\n"
        "                          [--symbols <path.dSYM|.pdb|.map>]\n"
        "                          [--project <file.tjproj>]\n"
        "                          [--watermark <text|hex:...>]\n"
        "                          [--string-protection]\n"
        "                          [--resource-protection]\n"
        "                          [--no-vm] [--no-target-vm] [--no-compress]\n"
        "                          [--shell <image>]\n"
        "                          [--seed <number>]\n"
        "  tajimari inspect <executable-or-protected-file> [--symbols <path>]\n"
        "  tajimari watermark scan <protected-file> [--watermark <text|hex:...>]\n"
        "  tajimari license generate (--secret <64-hex> | --private-key <64-hex>)\n"
        "                           [--user <name>] [--email <email>]\n"
        "                           [--expire YYYYMMDD] [--max-build YYYYMMDD]\n"
        "                           [--hwid <id>] [--running-time <minutes>]\n"
        "                           [--data <hex>]\n"
        "  tajimari license keygen [--seed <64-hex>]\n"
        "  tajimari license hwid\n"
        "  tajimari vm assemble <script.vmasm> [-o <blob>] [--seed <number>]\n"
        "  tajimari vm disassemble <blob>\n"
        "  tajimari vm run <blob> [--data <file>] [--reg rN=<value>]\n"
        "                        [--limit <steps>]\n"
        "\n"
        "The protected file is a native executable shell with an encrypted,\n"
        "optionally compressed payload and a virtualized integrity guard.\n"
        "When it is launched, its footer is detected and the payload is executed.\n";
}

const std::string& require_value(const std::vector<std::string>& args,
                                 size_t& index) {
    if (index + 1 >= args.size()) {
        throw Error("missing value after " + args[index]);
    }
    return args[++index];
}

uint64_t parse_number(const std::string& token, const std::string& context) {
    if (token.empty()) {
        throw Error("empty number for " + context);
    }
    try {
        size_t consumed = 0;
        const uint64_t value = std::stoull(token, &consumed, 0);
        if (consumed != token.size()) {
            throw Error("invalid number '" + token + "' for " + context);
        }
        return value;
    } catch (const std::exception&) {
        throw Error("invalid number '" + token + "' for " + context);
    }
}

std::array<uint8_t, 32> parse_hex32(const std::string& hex,
                                    const std::string& option_name) {
    std::vector<uint8_t> bytes;
    if (!license::hex_decode(hex, bytes) || bytes.size() != 32) {
        throw Error(option_name + " expects 64 hex characters");
    }
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), bytes.data(), out.size());
    return out;
}

bool parse_license_date(const std::string& token, license::Date& date) {
    if (token.size() != 8) {
        return false;
    }
    for (char c : token) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    date.year = static_cast<uint16_t>(std::stoi(token.substr(0, 4)));
    date.month = static_cast<uint8_t>(std::stoi(token.substr(4, 2)));
    date.day = static_cast<uint8_t>(std::stoi(token.substr(6, 2)));
    return date.month >= 1 && date.month <= 12 && date.day >= 1 && date.day <= 31;
}

std::pair<uint8_t, uint64_t> parse_register_override(const std::string& spec) {
    const size_t equals = spec.find('=');
    if (equals == std::string::npos || equals < 2 || spec[0] != 'r') {
        throw Error("register assignment must look like rN=<value>");
    }
    uint64_t reg = 0;
    for (size_t j = 1; j < equals; ++j) {
        const char ch = spec[j];
        if (ch < '0' || ch > '9') {
            throw Error("register assignment must look like rN=<value>");
        }
        reg = reg * 10 + static_cast<uint64_t>(ch - '0');
        if (reg > 255) {
            throw Error("register index must be 0..255");
        }
    }
    return {static_cast<uint8_t>(reg),
            parse_number(spec.substr(equals + 1), "register value")};
}

std::string flags_text(uint16_t flags) {
    return packager::flags_text(flags);
}

template <typename Range, typename Printer>
void print_capped(const Range& items, size_t limit, const char* plural,
                  Printer&& print_item) {
    const size_t shown = std::min(items.size(), limit);
    for (size_t i = 0; i < shown; ++i) {
        print_item(i, items[i]);
    }
    if (items.size() > limit) {
        std::cout << "    ... " << (items.size() - limit) << " more " << plural << "\n";
    }
}

void print_binary(const binary::BinaryInfo& info, const std::string& label) {
    std::cout << label << "\n"
              << "  format       : " << binary::format_name(info.format) << "\n"
              << "  architecture : " << binary::architecture_name(info.architecture)
              << (info.is_64 ? " (64-bit)" : " (32-bit)") << "\n"
              << "  executable   : " << (info.is_executable ? "yes" : "no") << "\n"
              << "  entry point  : 0x" << hex_u64(info.entry_point) << "\n"
              << "  image base   : 0x" << hex_u64(info.image_base) << "\n"
              << "  file size    : " << info.file_size << " bytes\n"
              << "  sections     : " << info.sections.size() << "\n"
              << "  imports      : " << info.imports.size() << "\n"
              << "  exports      : " << info.exports.size() << "\n";

    print_capped(info.sections, 32, "sections", [](size_t i, const auto& section) {
        std::cout << "    [" << i << "] " << section.name
                  << " addr=0x" << hex_u64(section.address)
                  << " size=" << section.size
                  << " file@" << section.file_offset
                  << (section.executable ? " X" : "")
                  << (section.readable ? " R" : "")
                  << (section.writable ? " W" : "") << "\n";
    });
    print_capped(info.imports, 16, "imports", [](size_t, const auto& imported) {
        std::cout << "    import " << imported.library << " : ";
        if (imported.by_ordinal) {
            std::cout << "#" << imported.ordinal;
        } else {
            std::cout << imported.name;
        }
        std::cout << "\n";
    });
    print_capped(info.exports, 16, "exports", [](size_t, const auto& exported) {
        std::cout << "    export " << exported.name << " @ 0x"
                  << hex_u64(exported.address) << "\n";
    });
}

void print_footer(const pack::Footer& footer) {
    std::cout << "Tajimari archive footer\n"
              << "  version      : " << footer.version << "\n"
              << "  flags        : " << flags_text(footer.flags) << "\n"
              << "  payload      : offset=" << footer.payload_offset
              << " encrypted-size=" << footer.payload_size
              << " original-size=" << footer.original_size << "\n"
              << "  VM guard     : offset=" << footer.vm_offset
              << " encrypted-size=" << footer.vm_size << "\n"
              << "  target VM    : offset=" << footer.target_vm_offset
              << " encrypted-size=" << footer.target_vm_size << "\n"
              << "  FNV-1a hash  : 0x" << hex_u64(footer.fnv_hash) << "\n";
}

bool is_branch_or_call(vm::Kind kind) {
    switch (kind) {
        case vm::Kind::Jmp:
        case vm::Kind::Je:
        case vm::Kind::Jne:
        case vm::Kind::Jlt:
        case vm::Kind::Jgt:
        case vm::Kind::Jle:
        case vm::Kind::Jge:
        case vm::Kind::JSlt:
        case vm::Kind::JSle:
        case vm::Kind::JSgt:
        case vm::Kind::JSge:
        case vm::Kind::Call:
            return true;
        default:
            return false;
    }
}

int command_pack(const std::vector<std::string>& args,
                 std::span<const uint8_t> self_image,
                 const std::string& self_path) {
    packager::PackRequest request;
    // Pre-scan for --project so subsequent CLI flags override project fields.
    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--project") {
            request = project::load_project(require_value(args, i));
        }
    }
    bool no_vm = !request.virtualize_guard;
    bool no_target_vm = !request.target_vm;
    bool no_compress = !request.compress;

    const std::pair<const char*, bool*> bool_flags[] = {
        {"--anti-debug", &request.anti_debug},
        {"--anti-vm", &request.anti_vm},
        {"--memory-protection", &request.memory_protection},
        {"--import-protection", &request.import_protection},
        {"--string-protection", &request.string_protection},
        {"--resource-protection", &request.resource_protection},
        {"--in-place", &request.in_place},
        {"--no-vm", &no_vm},
        {"--no-target-vm", &no_target_vm},
        {"--no-compress", &no_compress},
    };

    for (size_t i = 2; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        }
        bool matched_flag = false;
        for (const auto& [flag, target] : bool_flags) {
            if (arg == flag) {
                *target = true;
                matched_flag = true;
                break;
            }
        }
        if (matched_flag) {
            continue;
        }
        if (arg == "-o" || arg == "--output") {
            request.output_path = require_value(args, i);
        } else if (arg == "--shell") {
            request.shell_path = require_value(args, i);
        } else if (arg == "--license-secret") {
            request.license_secret =
                parse_hex32(require_value(args, i), "--license-secret");
        } else if (arg == "--license-public-key") {
            request.license_public_key =
                parse_hex32(require_value(args, i), "--license-public-key");
        } else if (arg == "--revoke-serial") {
            const std::string& val = require_value(args, i);
            std::vector<uint8_t> raw;
            if (val.size() == 64 && license::hex_decode(val, raw) && raw.size() == 32) {
                std::array<uint8_t, 32> hash{};
                std::memcpy(hash.data(), raw.data(), 32);
                request.revoked_serial_hashes.push_back(hash);
            } else {
                request.revoked_serial_hashes.push_back(license::serial_hash(val));
            }
        } else if (arg == "--virtual-file") {
            const std::string& spec = require_value(args, i);
            const size_t sep = spec.find('=');
            if (sep == std::string::npos || sep == 0 || sep + 1 >= spec.size()) {
                throw Error("--virtual-file expects <name>=<path>");
            }
            request.virtual_files.emplace_back(spec.substr(0, sep), spec.substr(sep + 1));
        } else if (arg == "--virtualize-function") {
            request.selected_function_names.push_back(require_value(args, i));
        } else if (arg == "--mutate-function") {
            request.mutate_function_names.push_back(require_value(args, i));
        } else if (arg == "--ultra-function") {
            request.ultra_function_names.push_back(require_value(args, i));
        } else if (arg == "--lock-function") {
            request.lock_function_names.push_back(require_value(args, i));
        } else if (arg == "--lock-key") {
            request.lock_key = parse_hex32(require_value(args, i), "--lock-key");
        } else if (arg == "--ultra") {
            request.default_vm_mode = targetvm::ProtectionMode::Ultra;
        } else if (arg == "--vm-count") {
            const uint64_t n = parse_number(require_value(args, i), "--vm-count");
            if (n < 1 || n > 8) {
                throw Error("--vm-count must be in 1..8");
            }
            request.vm_count = static_cast<uint32_t>(n);
        } else if (arg == "--project") {
            (void)require_value(args, i);  // already loaded in pre-scan
        } else if (arg == "--symbols") {
            request.symbols_path = require_value(args, i);
        } else if (arg == "--watermark") {
            request.watermark = project::parse_watermark_spec(require_value(args, i));
        } else if (arg == "--seed") {
            request.seed = parse_number(require_value(args, i), "seed");
        } else if (!arg.empty() && arg[0] == '-') {
            throw Error("unknown pack option: " + arg);
        } else {
            if (!request.input_path.empty()) {
                throw Error("pack expects exactly one input executable");
            }
            request.input_path = arg;
        }
    }

    request.compress = !no_compress;
    request.virtualize_guard = !no_vm;
    request.target_vm = !no_target_vm;
    if (request.shell_path.empty()) {
        request.shell_path = packager::find_default_stub(self_path);
    }

    const packager::PackResult result =
        packager::pack_executable(request, self_image);

    for (const std::string& warning : result.warnings) {
        std::cerr << warning << "\n";
    }

    const binary::BinaryInfo& info = result.target_info;
    if (result.in_place) {
        std::cout << "In-place protected: " << result.input_path << " -> "
                  << result.output_path << "\n"
                  << "  target        : " << binary::format_name(info.format) << " "
                  << binary::architecture_name(info.architecture)
                  << (info.is_executable ? " (executable)" : " (shared library)") << "\n"
                  << "  size          : " << result.original_size << " bytes -> "
                  << result.output_file_size << " bytes\n"
                  << "  injected      : " << result.mutated_functions
                  << " mutated functions (" << result.injected_code_bytes
                  << " B) @ 0x" << hex_u64(result.injected_section_va) << "\n"
                  << "  mode          : in-place section injection (zero runtime shell)\n";
        return 0;
    }

    const pack::Footer& footer = result.footer;

    std::cout << "Packed: " << result.input_path << " -> " << result.output_path << "\n"
              << "  target        : " << binary::format_name(info.format) << " "
              << binary::architecture_name(info.architecture)
              << ", entry 0x" << hex_u64(info.entry_point) << "\n"
              << "  payload       : " << result.original_size << " bytes -> "
              << footer.payload_size << " encrypted bytes\n"
              << "  VM guard      : " << footer.vm_size << " encrypted bytes\n";
    if (footer.target_vm_size != 0) {
        std::cout << "  target VM     : " << footer.target_vm_size
                  << " encrypted bytes (" << result.target_vm_instructions
                  << " VM instructions, ";
        if (result.vm_instances <= 1 && result.mutated_functions == 0 &&
            result.locked_functions == 0) {
            std::cout << result.target_vm_functions
                      << (result.selective_vm ? " selected virtualized functions)\n"
                                              : " virtualized user functions)\n");
        } else {
            std::cout << result.vm_instances << " VM"
                      << (result.vm_instances == 1 ? "" : "s") << ", "
                      << result.target_vm_functions << " virtualized";
            if (result.mutated_functions > 0) {
                std::cout << ", " << result.mutated_functions << " mutated";
            }
            if (result.locked_functions > 0) {
                std::cout << ", " << result.locked_functions << " locked";
            }
            std::cout << (result.selective_vm ? ", selective)\n" : ")\n");
        }
    }
    std::cout << "  mode          : " << flags_text(footer.flags) << "\n"
              << "  integrity     : FNV-1a 0x" << hex_u64(footer.fnv_hash) << "\n";
    return 0;
}

int command_inspect(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        throw Error("inspect expects one file");
    }
    std::string target_path;
    std::string symbols_path;
    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--symbols") {
            symbols_path = require_value(args, i);
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw Error("unknown inspect option: " + args[i]);
        } else {
            if (!target_path.empty()) {
                throw Error("inspect expects one file");
            }
            target_path = args[i];
        }
    }
    if (target_path.empty()) {
        throw Error("inspect expects one file");
    }
    const packager::InspectResult inspected =
        packager::inspect_file(target_path, symbols_path);
    if (inspected.is_protected && inspected.footer.has_value()) {
        print_footer(*inspected.footer);
        if (!inspected.runtime_config.watermark.empty()) {
            std::cout << "  watermark    : "
                      << inspected.runtime_config.watermark.size()
                      << " bytes (hex:"
                      << license::hex_encode(inspected.runtime_config.watermark)
                      << ")\n";
        }
        if (!inspected.runtime_config.revoked_serial_hashes.empty()) {
            std::cout << "  revoked keys : "
                      << inspected.runtime_config.revoked_serial_hashes.size()
                      << "\n";
        }
        print_binary(inspected.binary_info, "Protected payload");
    } else {
        print_binary(inspected.binary_info, "Executable");
    }

    if (!inspected.functions.empty()) {
        std::unordered_map<uint64_t, targetvm::BundleEntry> vm_entries;
        std::unordered_map<uint64_t, size_t> mutated_sizes;
        std::unordered_set<uint64_t> locked_offsets;
        if (inspected.target_vm_bundle.has_value()) {
            const auto& b = *inspected.target_vm_bundle;
            for (const auto& entry : b.entries) {
                vm_entries.emplace(entry.image_offset, entry);
            }
            for (const auto& entry : b.instruction_map) {
                vm_entries.emplace(entry.image_offset, entry);
            }
            for (const auto& mf : b.mutated_functions) {
                mutated_sizes.emplace(mf.image_offset, mf.code.size());
            }
            for (const auto& lf : b.locked_functions) {
                locked_offsets.insert(lf.image_offset);
            }
        }
        std::cout << "  functions    : " << inspected.functions.size();
        if (inspected.target_vm_bundle.has_value()) {
            const auto& b = *inspected.target_vm_bundle;
            const bool is_v4 = b.vm_count() > 1 || !b.mutated_functions.empty() ||
                               !b.locked_functions.empty();
            if (!is_v4) {
                std::cout << " ("
                          << (b.selective ? "selective v3, " : "full v2, ")
                          << b.entries.size() << " virtualized)";
            } else {
                std::cout << " (v4, " << b.vm_count() << " VM"
                          << (b.vm_count() == 1 ? "" : "s")
                          << ", " << b.entries.size() << " virtualized";
                if (!b.mutated_functions.empty()) {
                    std::cout << ", " << b.mutated_functions.size() << " mutated";
                }
                if (!b.locked_functions.empty()) {
                    std::cout << ", " << b.locked_functions.size() << " locked";
                }
                std::cout << ")";
            }
        }
        std::cout << "\n";
        print_capped(inspected.functions, 24, "functions",
                     [&](size_t, const targetvm::FunctionInfo& fn) {
                         std::cout << "    func 0x" << hex_u64(fn.address)
                                   << " (" << fn.size << " B) "
                                   << targetvm::demangle_symbol(fn.name);
                         if (fn.is_entry) std::cout << " [entry]";
                         if (fn.is_exported) std::cout << " [export]";
                         if (locked_offsets.count(fn.image_offset) != 0) {
                             std::cout << " -> LOCKED";
                         } else if (auto mit = mutated_sizes.find(fn.image_offset);
                                    mit != mutated_sizes.end()) {
                             std::cout << " -> MUTATED(" << mit->second << " B)";
                         } else if (auto it = vm_entries.find(fn.image_offset);
                                    it != vm_entries.end()) {
                             const bool is_ultra =
                                 (it->second.flags & targetvm::ENTRY_FLAG_ULTRA) != 0;
                             std::cout << (is_ultra ? " -> ULTRA#" : " -> VM#")
                                       << it->second.vm_index << "@"
                                       << it->second.vm_entry;
                         }
                         std::cout << "\n";
                     });
    }
    return 0;
}

int command_vm_assemble(const std::vector<std::string>& args) {
    if (args.size() < 4) {
        throw Error("vm assemble expects a script file");
    }
    const std::string& script_path = args[3];
    std::string output;
    std::optional<uint64_t> seed;

    for (size_t i = 4; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "-o" || arg == "--output") {
            output = require_value(args, i);
        } else if (arg == "--seed") {
            seed = parse_number(require_value(args, i), "seed");
        } else {
            throw Error("unknown vm assemble option: " + arg);
        }
    }

    if (output.empty()) {
        const std::filesystem::path path = utf8_to_path(script_path);
        std::filesystem::path target = path;
        target.replace_extension(".tvm");
        if (target.filename() == path.filename()) {
            target = utf8_to_path(script_path + ".tvm");
        }
        output = path_to_utf8(target);
    }

    const std::vector<uint8_t> script_bytes = platform::read_file(script_path);
    const std::string script(script_bytes.begin(), script_bytes.end());
    const std::vector<uint8_t> blob = vm::assemble_script(script, seed.value_or(0));
    const vm::Program program = vm::parse_blob(blob);
    platform::write_file(output, blob);

    std::cout << "VM blob written to " << output << "\n"
              << "  registers   : " << program.register_count << "\n"
              << "  handlers    : " << program.handlers.size() << "\n"
              << "  instructions: " << program.instructions.size() << "\n"
              << "  blob size   : " << blob.size() << " bytes\n";
    return 0;
}

int command_vm_disassemble(const std::vector<std::string>& args) {
    if (args.size() != 4) {
        throw Error("vm disassemble expects one blob");
    }
    const vm::Program program = vm::parse_blob(platform::read_file(args[3]));

    std::cout << "VM program: registers=" << program.register_count
              << " handlers=" << program.handlers.size()
              << " instructions=" << program.instructions.size()
              << " entry=" << program.entry << "\n";

    for (size_t i = 0; i < program.instructions.size(); ++i) {
        const vm::Instruction& instruction = program.instructions[i];
        std::cout << "  [" << i << "] " << vm::kind_name(instruction.kind);
        if (instruction.kind == vm::Kind::PushImm ||
            instruction.kind == vm::Kind::CallNative) {
            std::cout << " imm=0x" << hex_u64(instruction.immediate);
        } else if (instruction.kind == vm::Kind::PushReg ||
                   instruction.kind == vm::Kind::PopReg ||
                   instruction.kind == vm::Kind::CallNativeReg) {
            std::cout << " r" << static_cast<unsigned>(instruction.registers[0]);
        } else if (instruction.kind >= vm::Kind::Load8 &&
                   instruction.kind <= vm::Kind::Store64) {
            std::cout << " dst/base=" << static_cast<unsigned>(instruction.registers[0])
                      << " r" << static_cast<unsigned>(instruction.registers[1])
                      << "/r" << static_cast<unsigned>(instruction.registers[2]);
        } else if (is_branch_or_call(instruction.kind)) {
            std::cout << " -> " << instruction.target;
        }
        std::cout << "\n";
    }
    return 0;
}

int command_vm_run(const std::vector<std::string>& args) {
    if (args.size() < 4) {
        throw Error("vm run expects a blob");
    }
    const std::string& blob_path = args[3];
    std::string data_path;
    uint64_t limit = 50'000'000;
    std::vector<std::pair<uint8_t, uint64_t>> register_overrides;

    for (size_t i = 4; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--data") {
            data_path = require_value(args, i);
        } else if (arg == "--limit") {
            limit = parse_number(require_value(args, i), "step limit");
            if (limit == 0) {
                throw Error("step limit must be positive");
            }
        } else if (arg == "--reg") {
            register_overrides.push_back(
                parse_register_override(require_value(args, i)));
        } else {
            throw Error("unknown vm run option: " + arg);
        }
    }

    const vm::Program program = vm::parse_blob(platform::read_file(blob_path));
    std::vector<uint64_t> registers(program.register_count, 0);

    std::vector<uint8_t> data;
    vm::MemoryWindow window;
    const bool has_data = !data_path.empty();
    if (has_data) {
        data = platform::read_file(data_path);
        const uint64_t base_address = reinterpret_cast<uint64_t>(data.data());
        window = vm::MemoryWindow{data.data(), data.size(), base_address};
        if (program.register_count > 0) registers[0] = base_address;
        if (program.register_count > 1) registers[1] = data.size();
    }

    for (const auto& [reg, value] : register_overrides) {
        if (reg >= program.register_count) {
            throw Error("register override is outside the program's register set");
        }
        registers[reg] = value;
    }

    const uint64_t result =
        vm::execute(program, registers, has_data ? &window : nullptr, limit);
    std::cout << "VM result: " << result << " (0x" << hex_u64(result) << ")\n";
    return 0;
}

int command_license_keygen(const std::vector<std::string>& args) {
    std::optional<ed25519::Seed> seed;
    for (size_t i = 3; i < args.size(); ++i) {
        if (args[i] == "--seed") {
            seed = parse_hex32(require_value(args, i), "--seed");
        } else {
            throw Error("unknown license keygen option: " + args[i]);
        }
    }
    const ed25519::Seed key_seed = seed.has_value() ? *seed : random_bytes<32>();
    const ed25519::PublicKey public_key = ed25519::public_key_from_seed(key_seed);
    const std::array<uint8_t, 32> code_key = license::derive_code_key(key_seed);
    std::cout << "private " << license::hex_encode(key_seed) << "\n"
              << "public " << license::hex_encode(public_key) << "\n"
              << "lock-key " << license::hex_encode(code_key) << "\n";
    return 0;
}

int command_license_generate(const std::vector<std::string>& args) {
    license::SerialSpec spec;
    std::optional<std::array<uint8_t, 32>> secret;
    std::optional<ed25519::Seed> private_key;

    for (size_t i = 3; i < args.size(); ++i) {
        const std::string& arg = args[i];
        if (arg == "--secret") {
            secret = parse_hex32(require_value(args, i), "--secret");
        } else if (arg == "--private-key") {
            private_key = parse_hex32(require_value(args, i), "--private-key");
        } else if (arg == "--user") {
            spec.user_name = require_value(args, i);
        } else if (arg == "--email") {
            spec.email = require_value(args, i);
        } else if (arg == "--expire") {
            if (!parse_license_date(require_value(args, i), spec.expire)) {
                throw Error("invalid --expire date (expected YYYYMMDD)");
            }
        } else if (arg == "--max-build") {
            if (!parse_license_date(require_value(args, i), spec.max_build)) {
                throw Error("invalid --max-build date (expected YYYYMMDD)");
            }
        } else if (arg == "--hwid") {
            spec.required_hwid = require_value(args, i);
        } else if (arg == "--running-time") {
            spec.running_time =
                static_cast<int>(parse_number(require_value(args, i), "running-time"));
        } else if (arg == "--data") {
            if (!license::hex_decode(require_value(args, i), spec.user_data)) {
                throw Error("invalid --data hex string");
            }
        } else {
            throw Error("unknown license generate option: " + arg);
        }
    }

    if (secret.has_value() == private_key.has_value()) {
        throw Error("license generate requires exactly one of --secret or --private-key");
    }
    if (private_key.has_value()) {
        std::cout << license::create_serial_ed25519(spec, *private_key) << "\n";
    } else {
        std::cout << license::create_serial(spec, *secret) << "\n";
    }
    return 0;
}

int command_license(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        throw Error("license expects generate, keygen, or hwid");
    }
    const std::string& subcommand = args[2];
    if (subcommand == "hwid") {
        if (args.size() != 3) {
            throw Error("license hwid takes no arguments");
        }
        std::cout << license::current_hwid() << "\n";
        return 0;
    }
    if (subcommand == "keygen") {
        return command_license_keygen(args);
    }
    if (subcommand == "generate") {
        return command_license_generate(args);
    }
    throw Error("unknown license subcommand: " + subcommand);
}

int command_watermark(const std::vector<std::string>& args) {
    if (args.size() < 4 || args[2] != "scan") {
        throw Error("watermark expects: scan <file> [--watermark <text|hex:...>]");
    }
    std::string target_path;
    std::vector<uint8_t> expected;
    for (size_t i = 3; i < args.size(); ++i) {
        if (args[i] == "--watermark" || args[i] == "--expect") {
            expected = project::parse_watermark_spec(require_value(args, i));
        } else if (!args[i].empty() && args[i][0] == '-') {
            throw Error("unknown watermark option: " + args[i]);
        } else {
            if (!target_path.empty()) {
                throw Error("watermark scan expects one file");
            }
            target_path = args[i];
        }
    }
    if (target_path.empty()) {
        throw Error("watermark scan expects one file");
    }
    const std::vector<uint8_t> bytes = platform::read_file(target_path);
    const project::WatermarkScanResult found =
        project::scan_watermark(bytes, expected);
    if (!found.found) {
        std::cout << "No watermark found in " << target_path << "\n";
        return 1;
    }
    std::cout << "Watermark found (" << found.location << ", "
              << found.watermark.size() << " bytes)\n"
              << "  hex  : " << license::hex_encode(found.watermark) << "\n";
    bool all_printable = true;
    for (uint8_t b : found.watermark) {
        if (b < 0x20 || b > 0x7E) {
            all_printable = false;
            break;
        }
    }
    if (all_printable) {
        std::cout << "  text : "
                  << std::string(found.watermark.begin(), found.watermark.end())
                  << "\n";
    }
    if (!expected.empty()) {
        std::cout << "  match: " << (found.matched_expected ? "YES" : "NO") << "\n";
        return found.matched_expected ? 0 : 1;
    }
    return 0;
}

int command_vm(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        throw Error("vm requires a subcommand: assemble, disassemble, or run");
    }
    const std::string& subcommand = args[2];
    if (subcommand == "assemble") return command_vm_assemble(args);
    if (subcommand == "disassemble") return command_vm_disassemble(args);
    if (subcommand == "run") return command_vm_run(args);
    throw Error("unknown vm subcommand: " + subcommand);
}

}  // namespace

int run(const std::vector<std::string>& arguments,
        std::span<const uint8_t> self_image,
        const std::string& self_path) {
    if (arguments.size() < 2) {
        print_usage();
        return 0;
    }

    const std::string& command = arguments[1];
    if (command == "-h" || command == "--help") {
        print_usage();
        return 0;
    }
    if (command == "pack") return command_pack(arguments, self_image, self_path);
    if (command == "inspect") return command_inspect(arguments);
    if (command == "vm") return command_vm(arguments);
    if (command == "license") return command_license(arguments);
    if (command == "watermark") return command_watermark(arguments);
    throw Error("unknown command: " + command);
}

}  // namespace tajimari::cli
