#include "tajimari/cli.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::cli {

namespace {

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
        "                          [--virtual-file <name>=<path>]\n"
        "                          [--string-protection]\n"
        "                          [--resource-protection]\n"
        "                          [--no-vm] [--no-target-vm] [--no-compress]\n"
        "                          [--shell <image>]\n"
        "                          [--seed <number>]\n"
        "  tajimari inspect <executable-or-protected-file>\n"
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
    static constexpr std::pair<uint16_t, const char*> kFlagNames[] = {
        {pack::FLAG_COMPRESSED, "compressed"},
        {pack::FLAG_ANTI_DEBUG, "anti-debug"},
        {pack::FLAG_ANTI_VM, "anti-vm"},
        {pack::FLAG_MEMORY_PROTECTED, "memory-protected"},
        {pack::FLAG_IMPORT_PROTECTED, "import-protected"},
        {pack::FLAG_LICENSING, "licensing"},
        {pack::FLAG_VIRTUAL_FILES, "virtual-files"},
        {pack::FLAG_STRING_PROTECTED, "string-protected"},
        {pack::FLAG_RESOURCE_PROTECTED, "resource-protected"},
        {pack::FLAG_VM, "virtualized-guard"},
        {pack::FLAG_TARGET_VM, "target-virtualization"},
        {pack::FLAG_SCRUBBED, "code-scrubbed"},
    };
    std::string result;
    for (const auto& [bit, name] : kFlagNames) {
        if ((flags & bit) != 0) {
            if (!result.empty()) result += ", ";
            result += name;
        }
    }
    return result.empty() ? "none" : result;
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

std::string default_pack_output(const std::string& input) {
    const std::filesystem::path input_path(input);
    const std::string filename =
        input_path.stem().string() + "_protected" + input_path.extension().string();
    return input_path.parent_path().empty()
        ? filename
        : (input_path.parent_path() / filename).string();
}

int command_pack(const std::vector<std::string>& args,
                 std::span<const uint8_t> self_image) {
    std::string input;
    std::string output;
    std::string shell_path;
    pack::PackOptions options;
    bool string_protection = false;
    bool resource_protection = false;
    bool no_vm = false;
    bool no_target_vm = false;
    bool no_compress = false;
    runtime::Config runtime_config;
    runtime_config.build_date = license::current_date();
    std::vector<std::pair<std::string, std::string>> virtual_file_specs;

    const std::pair<const char*, bool*> bool_flags[] = {
        {"--anti-debug", &options.anti_debug},
        {"--anti-vm", &options.anti_vm},
        {"--memory-protection", &options.memory_protection},
        {"--import-protection", &options.import_protection},
        {"--string-protection", &string_protection},
        {"--resource-protection", &resource_protection},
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
            output = require_value(args, i);
        } else if (arg == "--shell") {
            shell_path = require_value(args, i);
        } else if (arg == "--license-secret") {
            runtime_config.license_secret =
                parse_hex32(require_value(args, i), "--license-secret");
            runtime_config.has_license_secret = true;
        } else if (arg == "--license-public-key") {
            runtime_config.license_public_key =
                parse_hex32(require_value(args, i), "--license-public-key");
            runtime_config.has_license_public_key = true;
        } else if (arg == "--virtual-file") {
            const std::string& spec = require_value(args, i);
            const size_t sep = spec.find('=');
            if (sep == std::string::npos || sep == 0 || sep + 1 >= spec.size()) {
                throw Error("--virtual-file expects <name>=<path>");
            }
            virtual_file_specs.emplace_back(spec.substr(0, sep), spec.substr(sep + 1));
        } else if (arg == "--seed") {
            options.seed = parse_number(require_value(args, i), "seed");
        } else if (!arg.empty() && arg[0] == '-') {
            throw Error("unknown pack option: " + arg);
        } else {
            if (!input.empty()) {
                throw Error("pack expects exactly one input executable");
            }
            input = arg;
        }
    }

    if (input.empty()) {
        throw Error("pack requires an input executable");
    }
    if (output.empty()) {
        output = default_pack_output(input);
    }

    const std::vector<uint8_t> target = platform::read_file(input);
    const binary::BinaryInfo info = binary::parse_binary(target);
    if (!info.is_executable) {
        throw Error("input image is not an executable: " + input);
    }

    const std::vector<uint8_t> shell_bytes =
        shell_path.empty()
            ? std::vector<uint8_t>(self_image.begin(), self_image.end())
            : platform::read_file(shell_path);

    for (const auto& [name, path] : virtual_file_specs) {
        for (const runtime::VirtualFile& existing : runtime_config.virtual_files) {
            if (existing.name == name) {
                throw Error("duplicate virtual file name: " + name);
            }
        }
        runtime_config.virtual_files.push_back(
            runtime::VirtualFile{name, platform::read_file(path)});
    }

    options.compress = !no_compress;
    options.virtualize = !no_vm;
    options.licensing =
        runtime_config.has_license_secret || runtime_config.has_license_public_key;
    options.virtual_files = !runtime_config.virtual_files.empty();

    std::vector<uint8_t> payload_target = target;
    size_t target_vm_instructions = 0;
    size_t target_vm_functions = 0;
    // Target VM startup models a user-level main(argc, argv). Mach-O LC_MAIN
    // provides it directly; ELF/PE use a discovered main symbol or _start recovery.
    if (!no_target_vm &&
        (info.format == binary::Format::MachO || info.main_entry_point != 0)) {
        try {
            const uint64_t target_seed =
                options.seed.has_value() ? (*options.seed == 0 ? 1ULL : *options.seed) : 0;
            binary::BinaryInfo translation_info = info;
            if (info.main_entry_point != 0) {
                translation_info.entry_point = info.main_entry_point;
            }
            targetvm::Translation translation =
                targetvm::translate_entry(target, translation_info, target_seed);
            target_vm_instructions = translation.program.instructions.size();
            target_vm_functions = translation.functions.size();
            options.target_vm_blob = std::move(translation.blob);

            // Once every user instruction lives in TJVM bytecode, destroy the
            // original machine code in the stored payload so a decrypted
            // payload cannot be disassembled back to the source.
            const uint64_t scrub_seed = target_seed != 0 ? target_seed : random_u64();
            try {
                targetvm::scrub_user_code(payload_target, info, scrub_seed,
                                          translation.preserved_ranges);
                // The original initializer code has been erased; prevent the
                // OS loader from calling it and let the VM run initializers.
                targetvm::neutralize_init_arrays(payload_target, info);
                options.code_scrubbed = true;
            } catch (const Error& error) {
                std::cerr << "Payload code scrubbing unavailable: "
                          << error.what() << "\n";
                payload_target = target;
                options.code_scrubbed = false;
            }
        } catch (const Error& error) {
            std::cerr << "Target user-function VM translation unavailable: "
                      << error.what() << "\n";
        }
    } else if (!no_target_vm && info.format == binary::Format::ELF) {
        std::cerr << "Target user-function VM translation unavailable: "
                     "could not locate main entry point\n";
    }

    auto collect_ranges = [&](bool enabled, auto finder,
                              std::vector<runtime::ByteRange>& out, bool& flag) {
        if (!enabled) return;
        out = finder(payload_target, info);
        if (!out.empty()) {
            runtime::ensure_payload_key(runtime_config);
            flag = true;
        }
    };
    collect_ranges(string_protection, runtime::find_string_ranges,
                   runtime_config.string_ranges, options.string_protection);
    collect_ranges(resource_protection, runtime::find_resource_ranges,
                   runtime_config.resource_ranges, options.resource_protection);
    if (options.string_protection || options.resource_protection) {
        runtime::apply_payload_protection(payload_target, runtime_config);
    }
    if (!runtime_config.empty()) {
        payload_target = runtime::append_config(std::move(payload_target), runtime_config);
    }

    const std::vector<uint8_t> packed =
        pack::create_pack(shell_bytes, payload_target, options);
    platform::write_file(output, packed);
    platform::make_executable(output);

    const auto footer_opt = pack::parse_footer(packed);
    if (!footer_opt.has_value()) {
        throw Error("internal error: produced archive has no footer");
    }
    const pack::Footer& footer = *footer_opt;

    std::cout << "Packed: " << input << " -> " << output << "\n"
              << "  target        : " << binary::format_name(info.format) << " "
              << binary::architecture_name(info.architecture)
              << ", entry 0x" << hex_u64(info.entry_point) << "\n"
              << "  payload       : " << target.size() << " bytes -> "
              << footer.payload_size << " encrypted bytes\n"
              << "  VM guard      : " << footer.vm_size << " encrypted bytes\n";
    if (footer.target_vm_size != 0) {
        std::cout << "  target VM     : " << footer.target_vm_size
                  << " encrypted bytes (" << target_vm_instructions
                  << " VM instructions, " << target_vm_functions
                  << " virtualized user functions)\n";
    }
    std::cout << "  mode          : " << flags_text(footer.flags) << "\n"
              << "  integrity     : FNV-1a 0x" << hex_u64(footer.fnv_hash) << "\n";
    return 0;
}

int command_inspect(const std::vector<std::string>& args) {
    if (args.size() != 3) {
        throw Error("inspect expects one file");
    }
    const std::vector<uint8_t> bytes = platform::read_file(args[2]);
    if (const auto footer_opt = pack::parse_footer(bytes); footer_opt.has_value()) {
        print_footer(*footer_opt);
        const pack::Unpacked unpacked = pack::unpack(bytes);
        runtime::Extracted extracted = runtime::extract_config(unpacked.payload);
        runtime::apply_payload_protection(extracted.payload, extracted.config);
        print_binary(binary::parse_binary(extracted.payload), "Protected payload");
        return 0;
    }

    print_binary(binary::parse_binary(bytes), "Executable");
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
        const std::filesystem::path path(script_path);
        std::filesystem::path target = path;
        target.replace_extension(".tvm");
        if (target.filename() == path.filename()) {
            target = std::filesystem::path(script_path + ".tvm");
        }
        output = target.string();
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
    std::cout << "private " << license::hex_encode(key_seed) << "\n"
              << "public " << license::hex_encode(public_key) << "\n";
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
    (void)self_path;
    if (arguments.size() < 2) {
        print_usage();
        return 0;
    }

    const std::string& command = arguments[1];
    if (command == "-h" || command == "--help") {
        print_usage();
        return 0;
    }
    if (command == "pack") return command_pack(arguments, self_image);
    if (command == "inspect") return command_inspect(arguments);
    if (command == "vm") return command_vm(arguments);
    if (command == "license") return command_license(arguments);
    throw Error("unknown command: " + command);
}

}  // namespace tajimari::cli
