#include "tajimari/shell.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <unordered_map>
#include <iostream>
#include <string>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

namespace tajimari::shell {

namespace {

// ARM64 native call trampoline: loads target VM registers x0..x8 into actual
// CPU registers (x8 is the AAPCS64 indirect result pointer for large returned
// structs), branches to the host address, and returns x0/x1.
#if defined(__aarch64__) && !defined(_WIN32)
std::array<uint64_t, 2> invoke_arm64_native(uint64_t host_address,
                                          const uint64_t* vm_registers) {
    uint64_t result0 = 0;
    uint64_t result1 = 0;
    __asm__ __volatile__(
        "str x30, [sp, #-16]!\n"
        "ldp x0, x1, [%[regs]]\n"
        "ldp x2, x3, [%[regs], #16]\n"
        "ldp x4, x5, [%[regs], #32]\n"
        "ldp x6, x7, [%[regs], #48]\n"
        "ldr x8, [%[regs], #64]\n"
        "mov x12, %[addr]\n"
        "blr x12\n"
        "ldr x30, [sp], #16\n"
        "mov %[res0], x0\n"
        "mov %[res1], x1\n"
        : [res0] "=r" (result0), [res1] "=r" (result1)
        : [regs] "r" (vm_registers), [addr] "r" (host_address)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "cc", "memory");
    return {result0, result1};
}
#endif

// Calls a native target-image function through the host ABI. VM registers are
// laid out as target machine registers, so native calls preserve the integer
// argument registers used by ordinary compiled functions.
class HostNativeBridge final : public vm::NativeBridge {
public:
    HostNativeBridge(binary::Architecture architecture, uint64_t host_base,
                     const vm::Program* program,
                     const std::unordered_map<uint64_t, uint32_t>* function_entries)
        : architecture_(architecture), program_(program),
          function_entries_(function_entries) {
        image_base = host_base;
    }

    void invoke(uint64_t host_address, std::vector<uint64_t>& registers) const override {
        // If the call target is a virtualized user function, execute its VM
        // program entry instead of invoking native target machine code.
        if (program_ != nullptr && function_entries_ != nullptr) {
            uint64_t offset = host_address - image_base;
            auto it = function_entries_->find(offset);
            if (it != function_entries_->end()) {
                if (recursion_depth_ >= 512) {
                    throw Error("VM native bridge recursion depth exceeded");
                }
                if (remaining_steps_ == 0) {
                    throw Error("VM execution exceeded its step budget");
                }
                std::vector<uint64_t> callee_registers;
                uint64_t used_steps = 0;
                ++recursion_depth_;
                uint64_t result = 0;
                try {
                    result = vm::execute_from(
                        *program_, it->second, registers, nullptr,
                        remaining_steps_, this, &callee_registers, &used_steps);
                } catch (...) {
                    --recursion_depth_;
                    throw;
                }
                --recursion_depth_;
                remaining_steps_ = used_steps >= remaining_steps_
                    ? 0 : remaining_steps_ - used_steps;
                // Propagate guest-visible registers (including x1/RDX
                // secondary return values and caller-saved registers).
                size_t register_limit =
                    architecture_ == binary::Architecture::ARM_64 ? 32U : 16U;
                size_t copy_count = std::min(
                    std::min(register_limit, registers.size()),
                    callee_registers.size());
                for (size_t i = 0; i < copy_count; ++i) {
                    registers[i] = callee_registers[i];
                }
                registers[0] = result;
                return;
            }
        }

        if (architecture_ == binary::Architecture::ARM_64) {
            if (registers.size() < 9) {
                throw Error("ARM64 native call needs at least 9 VM registers");
            }
#if defined(__aarch64__) && !defined(_WIN32)
            std::array<uint64_t, 2> result =
                invoke_arm64_native(host_address, registers.data());
            registers[0] = result[0];
            registers[1] = result[1];
#else
            using Function = uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t,
                                          uint64_t, uint64_t, uint64_t, uint64_t);
            auto function = reinterpret_cast<Function>(host_address);
            uint64_t result = function(
                registers[0], registers[1], registers[2], registers[3],
                registers[4], registers[5], registers[6], registers[7]);
            registers[0] = result;
#endif
            return;
        }

        if (architecture_ == binary::Architecture::X86_64) {
#ifdef _WIN32
            if (registers.size() < 10) {
                throw Error("x86-64 native call needs at least 10 VM registers");
            }
            using Function = uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t);
            auto function = reinterpret_cast<Function>(host_address);
            // Windows x64: RCX, RDX, R8, R9; return RAX.
            uint64_t result = function(registers[1], registers[2],
                                       registers[8], registers[9]);
            registers[0] = result;
#else
            struct NativePair {
                uint64_t first = 0;
                uint64_t second = 0;
            };
            using Function = NativePair (*)(uint64_t, uint64_t, uint64_t,
                                            uint64_t, uint64_t, uint64_t);
            auto function = reinterpret_cast<Function>(host_address);
            // SysV x86-64: RDI, RSI, RDX, RCX, R8, R9; return RAX:RDX.
            if (registers.size() < 10) {
                throw Error("x86-64 native call needs at least 10 VM registers");
            }
            NativePair result = function(registers[7], registers[6], registers[2],
                                         registers[1], registers[8], registers[9]);
            registers[0] = result.first;
            registers[1] = result.second;
#endif
            return;
        }

        throw Error("native calls are supported only on ARM64 and x86-64 hosts");
    }

private:
    binary::Architecture architecture_;
    const vm::Program* program_;
    const std::unordered_map<uint64_t, uint32_t>* function_entries_;
    mutable uint64_t remaining_steps_ = 50'000'000;
    mutable size_t recursion_depth_ = 0;
};

int run_virtualized_target(const binary::BinaryInfo& info,
                           const std::vector<std::string>& arguments,
                           const targetvm::ParsedBundle& bundle,
                           const std::string& payload_path) {
    platform::LoadedImage image =
        platform::load_image(payload_path, info.image_base);

    try {
        const vm::Program& program = bundle.program;

        // Function entry map: image-relative offset -> VM instruction index.
        std::unordered_map<uint64_t, uint32_t> function_entries;
        function_entries.reserve(bundle.entries.size());
        for (const targetvm::BundleEntry& entry : bundle.entries) {
            function_entries[entry.image_offset] = entry.vm_entry;
        }

        uint64_t target_entry = info.main_entry_point != 0
            ? info.main_entry_point : info.entry_point;
        uint64_t entry_offset = target_entry - info.image_base;
        auto entry_it = function_entries.find(entry_offset);
        if (entry_it == function_entries.end()) {
            throw Error("target VM bundle has no entry for the target entry point");
        }
        uint32_t entry_instruction = entry_it->second;

        // Prepare argv as an array of host pointers. The argument strings stay
        // alive for the duration of VM execution.
        std::vector<const char*> argument_pointers;
        argument_pointers.reserve(arguments.size());
        for (const std::string& argument : arguments) {
            argument_pointers.push_back(argument.c_str());
        }

        // Virtualized target stack memory. ARM64 SP is initialized to the top
        // of this buffer and decreases as the function creates frames.
        std::vector<uint8_t> stack(1U << 20, 0);
        uint64_t stack_pointer =
            reinterpret_cast<uint64_t>(stack.data() + stack.size());

        std::vector<uint64_t> registers(program.register_count, 0);

        if (info.architecture == binary::Architecture::ARM_64) {
#if !defined(__aarch64__)
            throw Error("ARM64 target VM cannot run on this host architecture");
#else
            if (program.register_count < 37) {
                throw Error("ARM64 target VM program does not declare scratch registers");
            }
            registers[0] = arguments.size();  // x0 = argc (Mach-O LC_MAIN main)
            registers[1] = reinterpret_cast<uint64_t>(argument_pointers.data());
            registers[31] = stack_pointer;     // SP
            registers[32] = image.host_base;   // host image base / ADRP base
            // Translator scratch registers. execute_from starts at a function
            // label, so the setup instructions at VM index 0 are skipped.
            registers[33] = 0;                 // XZR scratch
            registers[35] = 0;                 // discard scratch
            registers[36] = 8;                 // LDP/STP second element offset
#endif
        } else if (info.architecture == binary::Architecture::X86_64) {
#if !defined(__x86_64__) && !defined(_M_X64)
            throw Error("x86-64 target VM cannot run on this host architecture");
#else
            if (program.register_count < 20) {
                throw Error("x86-64 target VM program does not declare scratch registers");
            }
            // Mapping follows x86 register encoding: 0=RAX,1=RCX,2=RDX,3=RBX,
            // 4=RSP,5=RBP,6=RSI,7=RDI,8..15=R8..R15,16=host base scratch.
#ifdef _WIN32
            registers[1] = arguments.size();  // RCX = argc (Windows x64)
            registers[2] = reinterpret_cast<uint64_t>(argument_pointers.data());
#else
            registers[7] = arguments.size();  // RDI = argc (SysV)
            registers[6] = reinterpret_cast<uint64_t>(argument_pointers.data());
#endif
            registers[4] = stack_pointer;     // RSP
            registers[16] = image.host_base;  // host base scratch
            registers[19] = 0;                // zero-offset scratch
#endif
        } else {
            throw Error("target VM execution supports ARM64 and x86-64 only");
        }

        HostNativeBridge bridge(info.architecture, image.host_base,
                                &program, &function_entries);
        uint64_t result = vm::execute_from(
            program, entry_instruction, registers, nullptr,
            50'000'000, &bridge);

        platform::unload_image(image);
        // ARM64 main returns in w0 / x0; the value is an integer exit status.
        uint32_t exit_word = static_cast<uint32_t>(result);
        return static_cast<int>(static_cast<int32_t>(exit_word));
    } catch (...) {
        platform::unload_image(image);
        throw;
    }
}

}  // namespace

int execute_packed(std::span<const uint8_t> self_image,
                   const std::vector<std::string>& argv) {
    auto footer_opt = pack::parse_footer(self_image);
    if (!footer_opt.has_value()) {
        throw Error("executable does not contain a Tajimari archive footer");
    }
    if ((footer_opt->flags & pack::FLAG_ANTI_DEBUG) != 0 &&
        platform::debugger_present()) {
        std::cerr << "Tajimari: debugger detected\n";
        return 1;
    }

    pack::Unpacked unpacked = pack::unpack(self_image);
    binary::BinaryInfo info = binary::parse_binary(unpacked.payload);

    std::string extension = ".bin";
    if (info.format == binary::Format::PE) {
        extension = ".exe";
    } else if (info.format == binary::Format::ELF) {
        extension = ".elf";
    } else if (info.format == binary::Format::MachO) {
        extension = ".macho";
    }

    std::string temp_directory = platform::make_temp_directory();
    std::string payload_path = temp_directory + "/payload" + extension;

    try {
        platform::write_file(payload_path, unpacked.payload);
        platform::make_executable(payload_path);

        std::vector<std::string> child_arguments;
        child_arguments.reserve(argv.size());
        if (argv.empty()) {
            child_arguments.push_back(payload_path);
        } else {
            child_arguments.push_back(argv.front());  // preserve protected argv[0]
            for (size_t i = 1; i < argv.size(); ++i) {
                child_arguments.push_back(argv[i]);
            }
        }

        int exit_code = 0;
        if (!unpacked.target_vm_blob.empty() &&
            (info.format == binary::Format::MachO ||
             info.main_entry_point != 0)) {
            targetvm::ParsedBundle bundle =
                targetvm::parse_bundle(unpacked.target_vm_blob);
            exit_code = run_virtualized_target(info, child_arguments,
                                               bundle, payload_path);
        } else {
            exit_code = platform::spawn_process(payload_path, child_arguments);
        }

        std::error_code error;
        std::filesystem::remove_all(temp_directory, error);
        return exit_code;
    } catch (...) {
        std::error_code error;
        std::filesystem::remove_all(temp_directory, error);
        throw;
    }
}

}  // namespace tajimari::shell
