#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <unordered_map>
#include <string>
#include <vector>

namespace tajimari::vm {

// The VM is a stack machine modelled on VMProtect's VM command set.
// Every semantic operation is realised by one of several randomly-keyed
// handlers. The bytecode stream contains a randomized handler id followed by
// handler-specific encrypted operands.
enum class Kind : uint8_t {
    PushImm = 0,
    PushReg,
    PopReg,
    Load8,
    Load16,
    Load32,
    Load64,
    Store8,
    Store16,
    Store32,
    Store64,
    Add,
    Sub,
    Xor,
    And,
    Or,
    Nor,
    Nand,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Mul,
    Div,
    Cmp,
    Cmp32,
    Jmp,
    Je,
    Jne,
    Jlt,
    Jgt,
    Jle,
    Jge,
    JSlt,
    JSle,
    JSgt,
    JSge,
    Call,
    CallNative,
    CallNativeReg,
    Ret,
    Nop,
    Count,
};

struct HandlerDescriptor {
    uint8_t encoded_id = 0;
    Kind kind = Kind::Nop;
    uint8_t rotation = 0;
    uint64_t xor_key = 0;
    uint64_t add_key = 0;
};

struct Instruction {
    Kind kind = Kind::Nop;
    uint16_t handler_index = 0;
    uint64_t immediate = 0;
    std::array<uint8_t, 3> registers{};
    uint32_t target = 0;
};

struct Program {
    uint16_t register_count = 0;
    uint32_t entry = 0;
    std::vector<HandlerDescriptor> handlers;
    std::vector<Instruction> instructions;
};

struct MemoryWindow {
    uint8_t* data = nullptr;
    uint64_t size = 0;
    uint64_t base_address = 0;
};

// Bridges VM native calls to host ABI calls. CallNative operands are offsets
// relative to image_base (host address corresponding to the target image's
// virtual base); CallNativeReg operands are absolute host addresses.
class NativeBridge {
public:
    uint64_t image_base = 0;

    virtual void invoke(uint64_t host_address, std::vector<uint64_t>& registers) const = 0;
    virtual ~NativeBridge() = default;
};

std::string kind_name(Kind kind);

struct AssembledVm {
    Program program;
    std::vector<uint8_t> blob;
    // Label name -> zero-based VM instruction index after convenience
    // expansion. Useful for mapping native function entry addresses to VM
    // instruction indices.
    std::unordered_map<std::string, uint32_t> labels;
};

// Parses a small VM assembly language, randomizes handlers/cryptors, and
// returns the program plus label indices and serialized VM blob. seed==0
// selects fresh entropy.
AssembledVm assemble_script_labeled(const std::string& script, uint64_t seed = 0);

// Serialized VM blob only (compatible with the existing tooling).
std::vector<uint8_t> assemble_script(const std::string& script, uint64_t seed = 0);

// Parses and validates a serialized VM blob, decoding all instructions.
Program parse_blob(std::span<const uint8_t> blob);

// Serializes a Program back into the wire format. Useful for round-trip tooling.
std::vector<uint8_t> serialize_program(const Program& program);

// Executes the VM. Input registers initialize r0..rN; memory loads/stores use
// virtual register addresses. When a MemoryWindow is supplied, accesses are
// checked against that window so corrupted bytecode cannot touch arbitrary
// host memory. When native is supplied, CallNative/CallNativeReg invoke the
// host target image through the bridge.
// Execute beginning at a specific VM instruction index (used when one VM
// program contains several virtualized target functions).
uint64_t execute_from(const Program& program,
                      uint32_t entry_instruction,
                      std::span<const uint64_t> input_registers,
                      const MemoryWindow* memory = nullptr,
                      uint64_t max_steps = 50'000'000,
                      const NativeBridge* native = nullptr);

uint64_t execute(const Program& program,
                 std::span<const uint64_t> input_registers,
                 const MemoryWindow* memory = nullptr,
                 uint64_t max_steps = 50'000'000,
                 const NativeBridge* native = nullptr);

}  // namespace tajimari::vm
