#include "tajimari/cli.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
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
        "Tajimari - cross-platform executable packer with a VMProtect-style VM\n"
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

uint64_t parse_number(const std::string& token, const std::string& context) {
    if (token.empty()) {
        throw Error("empty number for " + context);
    }
    try {
        size_t consumed = 0;
        uint64_t value = std::stoull(token, &consumed, 0);
        if (consumed != token.size()) {
            throw Error("invalid number '" + token + "' for " + context);
        }
        return value;
    } catch (const std::exception&) {
        throw Error("invalid number '" + token + "' for " + context);
    }
}

std::string flags_text(uint16_t flags) {
    std::vector<std::string> parts;
    if (flags & pack::FLAG_COMPRESSED) parts.push_back("compressed");
    if (flags & pack::FLAG_ANTI_DEBUG) parts.push_back("anti-debug");
    if (flags & pack::FLAG_ANTI_VM) parts.push_back("anti-vm");
    if (flags & pack::FLAG_MEMORY_PROTECTED) parts.push_back("memory-protected");
    if (flags & pack::FLAG_IMPORT_PROTECTED) parts.push_back("import-protected");
    if (flags & pack::FLAG_LICENSING) parts.push_back("licensing");
    if (flags & pack::FLAG_VIRTUAL_FILES) parts.push_back("virtual-files");
    if (flags & pack::FLAG_STRING_PROTECTED) parts.push_back("string-protected");
    if (flags & pack::FLAG_RESOURCE_PROTECTED) parts.push_back("resource-protected");
    if (flags & pack::FLAG_VM) parts.push_back("virtualized-guard");
    if (flags & pack::FLAG_TARGET_VM) parts.push_back("target-virtualization");
    if (flags & pack::FLAG_SCRUBBED) parts.push_back("code-scrubbed");
    if (parts.empty()) parts.push_back("none");
    std::string result;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) result += ", ";
        result += parts[i];
    }
    return result;
}

void print_binary(const binary::BinaryInfo& info, const std::string& label) {
    std::cout << label << "\n";
    std::cout << "  format       : " << binary::format_name(info.format) << "\n";
    std::cout << "  architecture : " << binary::architecture_name(info.architecture)
              << (info.is_64 ? " (64-bit)" : " (32-bit)") << "\n";
    std::cout << "  executable   : " << (info.is_executable ? "yes" : "no") << "\n";
    std::cout << "  entry point  : 0x" << hex_u64(info.entry_point) << "\n";
    std::cout << "  image base   : 0x" << hex_u64(info.image_base) << "\n";
    std::cout << "  file size    : " << info.file_size << " bytes\n";
    std::cout << "  sections     : " << info.sections.size() << "\n";
    std::cout << "  imports      : " << info.imports.size() << "\n";
    std::cout << "  exports      : " << info.exports.size() << "\n";

    const size_t section_limit = 32;
    for (size_t i = 0; i < info.sections.size() && i < section_limit; ++i) {
        const auto& section = info.sections[i];
        std::cout << "    [" << i << "] " << section.name
                  << " addr=0x" << hex_u64(section.address)
                  << " size=" << section.size
                  << " file@" << section.file_offset
                  << (section.executable ? " X" : "")
                  << (section.readable ? " R" : "")
                  << (section.writable ? " W" : "") << "\n";
    }
    if (info.sections.size() > section_limit) {
        std::cout << "    ... " << (info.sections.size() - section_limit)
                  << " more sections\n";
    }

    const size_t import_limit = 16;
    for (size_t i = 0; i < info.imports.size() && i < import_limit; ++i) {
        const auto& imported = info.imports[i];
        std::cout << "    import " << imported.library << " : ";
        if (imported.by_ordinal) {
            std::cout << "#" << imported.ordinal;
        } else {
            std::cout << imported.name;
        }
        std::cout << "\n";
    }
    if (info.imports.size() > import_limit) {
        std::cout << "    ... " << (info.imports.size() - import_limit)
                  << " more imports\n";
    }

    const size_t export_limit = 16;
    for (size_t i = 0; i < info.exports.size() && i < export_limit; ++i) {
        const auto& exported = info.exports[i];
        std::cout << "    export " << exported.name << " @ 0x"
                  << hex_u64(exported.address) << "\n";
    }
    if (info.exports.size() > export_limit) {
        std::cout << "    ... " << (info.exports.size() - export_limit)
                  << " more exports\n";
    }
}

void print_footer(const pack::Footer& footer) {
    std::cout << "Tajimari archive footer\n";
    std::cout << "  version      : " << footer.version << "\n";
    std::cout << "  flags        : " << flags_text(footer.flags) << "\n";
    std::cout << "  payload      : offset=" << footer.payload_offset
              << " encrypted-size=" << footer.payload_size
              << " original-size=" << footer.original_size << "\n";
    std::cout << "  VM guard     : offset=" << footer.vm_offset
              << " encrypted-size=" << footer.vm_size << "\n";
    std::cout << "  target VM    : offset=" << footer.target_vm_offset
              << " encrypted-size=" << footer.target_vm_size << "\n";
    std::cout << "  FNV-1a hash  : 0x" << hex_u64(footer.fnv_hash) << "\n";
}

int command_pack(const std::vector<std::string>& args,
                 std::span<const uint8_t> self_image,
                 const std::string& self_path) {
    std::string input;
    std::string output;
    std::string shell_path;
    bool anti_debug = false;
    bool anti_vm = false;
    bool memory_protection = false;
    bool import_protection = false;
    bool string_protection = false;
    bool resource_protection = false;
    runtime::Config runtime_config;
    runtime_config.build_date = license::current_date();
    std::vector<std::pair<std::string, std::string>> virtual_file_specs;
    bool no_vm = false;
    bool no_target_vm = false;
    bool no_compress = false;
    std::optional<uint64_t> seed;

    size_t i = 2;
    while (i < args.size()) {
        const std::string& arg = args[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        }
        if (arg == "-o" || arg == "--output") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after " + arg);
            }
            output = args[i + 1];
            i += 2;
        } else if (arg == "--shell") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --shell");
            }
            shell_path = args[i + 1];
            i += 2;
        } else if (arg == "--anti-debug") {
            anti_debug = true;
            ++i;
        } else if (arg == "--anti-vm") {
            anti_vm = true;
            ++i;
        } else if (arg == "--memory-protection") {
            memory_protection = true;
            ++i;
        } else if (arg == "--import-protection") {
            import_protection = true;
            ++i;
        } else if (arg == "--string-protection") {
            string_protection = true;
            ++i;
        } else if (arg == "--resource-protection") {
            resource_protection = true;
            ++i;
        } else if (arg == "--license-secret") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --license-secret");
            }
            std::vector<uint8_t> secret;
            if (!license::hex_decode(args[i + 1], secret) ||
                secret.size() != runtime_config.license_secret.size()) {
                throw Error("--license-secret expects 64 hex characters");
            }
            std::memcpy(runtime_config.license_secret.data(), secret.data(),
                        secret.size());
            runtime_config.has_license_secret = true;
            i += 2;
        } else if (arg == "--license-public-key") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --license-public-key");
            }
            std::vector<uint8_t> public_key;
            if (!license::hex_decode(args[i + 1], public_key) ||
                public_key.size() != runtime_config.license_public_key.size()) {
                throw Error("--license-public-key expects 64 hex characters");
            }
            std::memcpy(runtime_config.license_public_key.data(),
                        public_key.data(), public_key.size());
            runtime_config.has_license_public_key = true;
            i += 2;
        } else if (arg == "--virtual-file") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --virtual-file");
            }
            const std::string& spec = args[i + 1];
            size_t separator = spec.find('=');
            if (separator == std::string::npos || separator == 0 ||
                separator + 1 >= spec.size()) {
                throw Error("--virtual-file expects <name>=<path>");
            }
            virtual_file_specs.emplace_back(spec.substr(0, separator),
                                            spec.substr(separator + 1));
            i += 2;
        } else if (arg == "--no-vm") {
            no_vm = true;
            ++i;
        } else if (arg == "--no-target-vm") {
            no_target_vm = true;
            ++i;
        } else if (arg == "--no-compress") {
            no_compress = true;
            ++i;
        } else if (arg == "--seed") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --seed");
            }
            seed = parse_number(args[i + 1], "seed");
            i += 2;
        } else if (arg.size() > 0 && arg[0] == '-') {
            throw Error("unknown pack option: " + arg);
        } else {
            if (!input.empty()) {
                throw Error("pack expects exactly one input executable");
            }
            input = arg;
            ++i;
        }
    }

    if (input.empty()) {
        throw Error("pack requires an input executable");
    }

    if (output.empty()) {
        std::filesystem::path input_path(input);
        std::string filename = input_path.stem().string() + "_protected" +
                               input_path.extension().string();
        std::filesystem::path output_path = input_path.parent_path().empty()
            ? std::filesystem::path(filename)
            : input_path.parent_path() / filename;
        output = output_path.string();
    }

    std::vector<uint8_t> target = platform::read_file(input);
    binary::BinaryInfo info = binary::parse_binary(target);
    if (!info.is_executable) {
        throw Error("input image is not an executable: " + input);
    }

    std::vector<uint8_t> shell_bytes;
    if (shell_path.empty()) {
        shell_bytes.assign(self_image.begin(), self_image.end());
    } else {
        shell_bytes = platform::read_file(shell_path);
    }

    for (const auto& spec : virtual_file_specs) {
        for (const runtime::VirtualFile& existing : runtime_config.virtual_files) {
            if (existing.name == spec.first) {
                throw Error("duplicate virtual file name: " + spec.first);
            }
        }
        runtime::VirtualFile file;
        file.name = spec.first;
        file.data = platform::read_file(spec.second);
        runtime_config.virtual_files.push_back(std::move(file));
    }

    pack::PackOptions options;
    options.compress = !no_compress;
    options.anti_debug = anti_debug;
    options.anti_vm = anti_vm;
    options.memory_protection = memory_protection;
    options.import_protection = import_protection;
    options.licensing = runtime_config.has_license_secret ||
                        runtime_config.has_license_public_key;
    options.virtual_files = !runtime_config.virtual_files.empty();
    options.virtualize = !no_vm;
    options.seed = seed;

    std::vector<uint8_t> payload_target = target;
    size_t target_vm_instructions = 0;
    size_t target_vm_functions = 0;
    // Target VM startup models a user-level main(argc, argv). Mach-O LC_MAIN
    // provides it directly; ELF/PE use a discovered main symbol or _start recovery.
    if (!no_target_vm &&
        (info.format == binary::Format::MachO || info.main_entry_point != 0)) {
        try {
            uint64_t target_seed = seed.has_value() ? (seed.value() == 0 ? 1ULL : seed.value()) : 0;
            binary::BinaryInfo translation_info = info;
            if (info.main_entry_point != 0) {
                translation_info.entry_point = info.main_entry_point;
            }
            targetvm::Translation translation =
                targetvm::translate_entry(target, translation_info, target_seed);
            target_vm_instructions = translation.program.instructions.size();
            target_vm_functions = translation.functions.size();
            options.target_vm_blob = std::move(translation.blob);

            // VMP-style: once every user instruction lives in VM bytecode,
            // destroy the original machine code in the stored payload so a
            // decrypted payload cannot be disassembled back to the source.
            uint64_t scrub_seed = target_seed != 0 ? target_seed : random_u64();
            try {
                targetvm::scrub_user_code(payload_target, info, scrub_seed,
                                          translation.preserved_ranges);
                // The original initializer code has just been erased; stop the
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

    if (string_protection) {
        runtime_config.string_ranges =
            runtime::find_string_ranges(payload_target, info);
        if (!runtime_config.string_ranges.empty()) {
            runtime::ensure_payload_key(runtime_config);
            options.string_protection = true;
        }
    }
    if (resource_protection) {
        runtime_config.resource_ranges =
            runtime::find_resource_ranges(payload_target, info);
        if (!runtime_config.resource_ranges.empty()) {
            runtime::ensure_payload_key(runtime_config);
            options.resource_protection = true;
        }
    }
    if (options.string_protection || options.resource_protection) {
        runtime::apply_payload_protection(payload_target, runtime_config);
    }
    if (!runtime_config.empty()) {
        payload_target = runtime::append_config(std::move(payload_target),
                                                runtime_config);
    }

    std::vector<uint8_t> packed =
        pack::create_pack(shell_bytes, payload_target, options);
    platform::write_file(output, packed);
    platform::make_executable(output);

    auto footer_opt = pack::parse_footer(packed);
    if (!footer_opt.has_value()) {
        throw Error("internal error: produced archive has no footer");
    }
    const pack::Footer& footer = footer_opt.value();

    std::cout << "Packed: " << input << " -> " << output << "\n";
    std::cout << "  target        : " << binary::format_name(info.format) << " "
              << binary::architecture_name(info.architecture)
              << ", entry 0x" << hex_u64(info.entry_point) << "\n";
    std::cout << "  payload       : " << target.size() << " bytes -> "
              << footer.payload_size << " encrypted bytes\n";
    std::cout << "  VM guard      : " << footer.vm_size << " encrypted bytes\n";
    if (footer.target_vm_size != 0) {
        std::cout << "  target VM     : " << footer.target_vm_size
                  << " encrypted bytes (" << target_vm_instructions
                  << " VM instructions, " << target_vm_functions
                  << " virtualized user functions)\n";
    }
    std::cout << "  mode          : " << flags_text(footer.flags) << "\n";
    std::cout << "  integrity     : FNV-1a 0x" << hex_u64(footer.fnv_hash) << "\n";
    return 0;
}

int command_inspect(const std::vector<std::string>& args) {
    if (args.size() != 3) {
        throw Error("inspect expects one file");
    }
    std::string path = args[2];
    std::vector<uint8_t> bytes = platform::read_file(path);

    auto footer_opt = pack::parse_footer(bytes);
    if (footer_opt.has_value()) {
        print_footer(footer_opt.value());
        pack::Unpacked unpacked = pack::unpack(bytes);
        runtime::Extracted extracted = runtime::extract_config(unpacked.payload);
        runtime::apply_payload_protection(extracted.payload, extracted.config);
        binary::BinaryInfo payload_info = binary::parse_binary(extracted.payload);
        print_binary(payload_info, "Protected payload");
        return 0;
    }

    binary::BinaryInfo info = binary::parse_binary(bytes);
    print_binary(info, "Executable");
    return 0;
}

int command_vm_assemble(const std::vector<std::string>& args) {
    if (args.size() < 4) {
        throw Error("vm assemble expects a script file");
    }
    std::string script_path = args[3];
    std::string output;
    std::optional<uint64_t> seed;

    size_t i = 4;
    while (i < args.size()) {
        const std::string& arg = args[i];
        if (arg == "-o" || arg == "--output") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after " + arg);
            }
            output = args[i + 1];
            i += 2;
        } else if (arg == "--seed") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --seed");
            }
            seed = parse_number(args[i + 1], "seed");
            i += 2;
        } else {
            throw Error("unknown vm assemble option: " + arg);
        }
    }

    if (output.empty()) {
        std::filesystem::path path(script_path);
        std::filesystem::path target = path;
        target.replace_extension(".tvm");
        if (target.filename().string() == path.filename().string()) {
            target = std::filesystem::path(script_path + ".tvm");
        }
        output = target.string();
    }

    std::vector<uint8_t> script_bytes = platform::read_file(script_path);
    std::string script(script_bytes.begin(), script_bytes.end());
    std::vector<uint8_t> blob = vm::assemble_script(script, seed.value_or(0));
    vm::Program program = vm::parse_blob(blob);
    platform::write_file(output, blob);

    std::cout << "VM blob written to " << output << "\n";
    std::cout << "  registers   : " << program.register_count << "\n";
    std::cout << "  handlers    : " << program.handlers.size() << "\n";
    std::cout << "  instructions: " << program.instructions.size() << "\n";
    std::cout << "  blob size   : " << blob.size() << " bytes\n";
    return 0;
}

int command_vm_disassemble(const std::vector<std::string>& args) {
    if (args.size() != 4) {
        throw Error("vm disassemble expects one blob");
    }
    std::vector<uint8_t> blob_bytes = platform::read_file(args[3]);
    vm::Program program = vm::parse_blob(blob_bytes);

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
        } else if (instruction.kind == vm::Kind::Jmp ||
                   instruction.kind == vm::Kind::Je ||
                   instruction.kind == vm::Kind::Jne ||
                   instruction.kind == vm::Kind::Jlt ||
                   instruction.kind == vm::Kind::Jgt ||
                   instruction.kind == vm::Kind::Jle ||
                   instruction.kind == vm::Kind::Jge ||
                   instruction.kind == vm::Kind::JSlt ||
                   instruction.kind == vm::Kind::JSle ||
                   instruction.kind == vm::Kind::JSgt ||
                   instruction.kind == vm::Kind::JSge ||
                   instruction.kind == vm::Kind::Call) {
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
    std::string blob_path = args[3];
    std::string data_path;
    uint64_t limit = 50'000'000;
    std::vector<std::pair<uint8_t, uint64_t>> register_overrides;

    size_t i = 4;
    while (i < args.size()) {
        const std::string& arg = args[i];
        if (arg == "--data") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --data");
            }
            data_path = args[i + 1];
            i += 2;
        } else if (arg == "--limit") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --limit");
            }
            limit = parse_number(args[i + 1], "step limit");
            if (limit == 0) {
                throw Error("step limit must be positive");
            }
            i += 2;
        } else if (arg == "--reg") {
            if (i + 1 >= args.size()) {
                throw Error("missing value after --reg");
            }
            std::string assignment = args[i + 1];
            size_t equals = assignment.find('=');
            if (equals == std::string::npos) {
                throw Error("register assignment must look like rN=<value>");
            }
            std::string register_text = assignment.substr(0, equals);
            if (register_text.size() < 2 || register_text[0] != 'r') {
                throw Error("register assignment must look like rN=<value>");
            }
            uint64_t register_index = 0;
            for (size_t j = 1; j < register_text.size(); ++j) {
                char ch = register_text[j];
                if (ch < '0' || ch > '9') {
                    throw Error("register assignment must look like rN=<value>");
                }
                register_index = register_index * 10 + static_cast<uint64_t>(ch - '0');
                if (register_index > 255) {
                    throw Error("register index must be 0..255");
                }
            }
            uint64_t value = parse_number(assignment.substr(equals + 1), "register value");
            register_overrides.emplace_back(static_cast<uint8_t>(register_index), value);
            i += 2;
        } else {
            throw Error("unknown vm run option: " + arg);
        }
    }

    std::vector<uint8_t> blob_bytes = platform::read_file(blob_path);
    vm::Program program = vm::parse_blob(blob_bytes);

    std::vector<uint8_t> data;
    bool has_data = false;
    if (!data_path.empty()) {
        data = platform::read_file(data_path);
        has_data = true;
    }

    std::vector<uint64_t> registers(program.register_count, 0);
    vm::MemoryWindow window;
    if (has_data) {
        uint64_t base_address = reinterpret_cast<uint64_t>(data.data());
        window.data = data.data();
        window.size = data.size();
        window.base_address = base_address;
        if (program.register_count > 0) {
            registers[0] = base_address;
        }
        if (program.register_count > 1) {
            registers[1] = data.size();
        }
    }

    for (const auto& override : register_overrides) {
        if (override.first >= program.register_count) {
            throw Error("register override is outside the program's register set");
        }
        registers[override.first] = override.second;
    }

    uint64_t result = vm::execute(program, registers, has_data ? &window : nullptr, limit);
    std::cout << "VM result: " << result << " (0x" << hex_u64(result) << ")\n";
    return 0;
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
    return date.month >= 1 && date.month <= 12 && date.day >= 1 &&
           date.day <= 31;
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
        std::array<uint8_t, 32> seed{};
        bool have_seed = false;
        size_t i = 3;
        while (i < args.size()) {
            const std::string& arg = args[i];
            if (arg == "--seed") {
                if (i + 1 >= args.size()) {
                    throw Error("missing value after --seed");
                }
                std::vector<uint8_t> bytes;
                if (!license::hex_decode(args[i + 1], bytes) ||
                    bytes.size() != seed.size()) {
                    throw Error("--seed expects 64 hex characters");
                }
                std::memcpy(seed.data(), bytes.data(), seed.size());
                have_seed = true;
                i += 2;
            } else {
                throw Error("unknown license keygen option: " + arg);
            }
        }
        if (!have_seed) {
            seed = random_bytes<32>();
        }
        ed25519::PublicKey public_key = ed25519::public_key_from_seed(seed);
        std::cout << "private "
                  << license::hex_encode(
                         std::span<const uint8_t>(seed.data(), seed.size()))
                  << "\n";
        std::cout << "public "
                  << license::hex_encode(std::span<const uint8_t>(
                         public_key.data(), public_key.size()))
                  << "\n";
        return 0;
    }
    if (subcommand != "generate") {
        throw Error("unknown license subcommand: " + subcommand);
    }
    license::SerialSpec spec;
    std::vector<uint8_t> secret;
    std::vector<uint8_t> private_key;
    bool have_secret = false;
    bool have_private_key = false;
    size_t i = 3;
    while (i < args.size()) {
        const std::string& arg = args[i];
        if (i + 1 >= args.size()) {
            throw Error("missing value after " + arg);
        }
        const std::string& value = args[i + 1];
        if (arg == "--secret") {
            if (!license::hex_decode(value, secret) || secret.size() != 32) {
                throw Error("--secret expects 64 hex characters");
            }
            have_secret = true;
        } else if (arg == "--private-key") {
            if (!license::hex_decode(value, private_key) ||
                private_key.size() != 32) {
                throw Error("--private-key expects 64 hex characters");
            }
            have_private_key = true;
        } else if (arg == "--user") {
            spec.user_name = value;
        } else if (arg == "--email") {
            spec.email = value;
        } else if (arg == "--expire") {
            if (!parse_license_date(value, spec.expire)) {
                throw Error("invalid --expire date (expected YYYYMMDD)");
            }
        } else if (arg == "--max-build") {
            if (!parse_license_date(value, spec.max_build)) {
                throw Error("invalid --max-build date (expected YYYYMMDD)");
            }
        } else if (arg == "--hwid") {
            spec.required_hwid = value;
        } else if (arg == "--running-time") {
            spec.running_time =
                static_cast<int>(parse_number(value, "running-time"));
        } else if (arg == "--data") {
            if (!license::hex_decode(value, spec.user_data)) {
                throw Error("invalid --data hex string");
            }
        } else {
            throw Error("unknown license generate option: " + arg);
        }
        i += 2;
    }
    if (have_secret == have_private_key) {
        throw Error("license generate requires exactly one of --secret or --private-key");
    }
    if (have_private_key) {
        ed25519::Seed seed{};
        std::memcpy(seed.data(), private_key.data(), seed.size());
        std::cout << license::create_serial_ed25519(spec, seed) << "\n";
    } else {
        std::cout << license::create_serial(spec, secret) << "\n";
    }
    return 0;
}

int command_vm(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        throw Error("vm requires a subcommand: assemble, disassemble, or run");
    }
    const std::string& subcommand = args[2];
    if (subcommand == "assemble") {
        return command_vm_assemble(args);
    }
    if (subcommand == "disassemble") {
        return command_vm_disassemble(args);
    }
    if (subcommand == "run") {
        return command_vm_run(args);
    }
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
    if (command == "pack") {
        return command_pack(arguments, self_image, self_path);
    }
    if (command == "inspect") {
        return command_inspect(arguments);
    }
    if (command == "vm") {
        return command_vm(arguments);
    }
    if (command == "license") {
        return command_license(arguments);
    }
    throw Error("unknown command: " + command);
}

}  // namespace tajimari::cli
