#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <unordered_map>
#include <string>
#include <vector>

namespace tajimari::vm {

// Generic extended-operation selectors used with Kind::ExtOp. Operands and
// results are passed through the VM stack as raw IEEE-754 bit patterns.
namespace ext {
constexpr uint64_t AddSS = 0;
constexpr uint64_t AddSD = 1;
constexpr uint64_t SubSS = 2;
constexpr uint64_t SubSD = 3;
constexpr uint64_t MulSS = 4;
constexpr uint64_t MulSD = 5;
constexpr uint64_t DivSS = 6;
constexpr uint64_t DivSD = 7;
constexpr uint64_t SqrtSS = 8;
constexpr uint64_t SqrtSD = 9;
constexpr uint64_t MinSS = 10;
constexpr uint64_t MinSD = 11;
constexpr uint64_t MaxSS = 12;
constexpr uint64_t MaxSD = 13;
constexpr uint64_t CmpSS = 14;
constexpr uint64_t CmpSD = 15;
constexpr uint64_t CvtSS2SD = 16;
constexpr uint64_t CvtSD2SS = 17;
constexpr uint64_t Cvtsi2SS32 = 18;
constexpr uint64_t Cvtsi2SS64 = 19;
constexpr uint64_t Cvtsi2SD32 = 20;
constexpr uint64_t Cvtsi2SD64 = 21;
constexpr uint64_t CvttSS2SI32 = 22;
constexpr uint64_t CvttSS2SI64 = 23;
constexpr uint64_t CvttSD2SI32 = 24;
constexpr uint64_t CvttSD2SI64 = 25;
constexpr uint64_t CvtSS2SI32 = 26;
constexpr uint64_t CvtSS2SI64 = 27;
constexpr uint64_t CvtSD2SI32 = 28;
constexpr uint64_t CvtSD2SI64 = 29;
constexpr uint64_t Add2F = 30;
constexpr uint64_t Sub2F = 31;
constexpr uint64_t Mul2F = 32;
constexpr uint64_t Div2F = 33;
constexpr uint64_t Sqrt2F = 34;
constexpr uint64_t Min2F = 35;
constexpr uint64_t Max2F = 36;
constexpr uint64_t Cvtsi2SS32U = 37;
constexpr uint64_t Cvtsi2SS64U = 38;
constexpr uint64_t Cvtsi2SD32U = 39;
constexpr uint64_t Cvtsi2SD64U = 40;
constexpr uint64_t CvttSS2UI32 = 41;
constexpr uint64_t CvttSS2UI64 = 42;
constexpr uint64_t CvttSD2UI32 = 43;
constexpr uint64_t CvttSD2UI64 = 44;
constexpr uint64_t ArmCmpSS = 45;
constexpr uint64_t ArmCmpSD = 46;
constexpr uint64_t CvtPlusSS2UI64 = 47;
constexpr uint64_t CvtMinusSS2UI64 = 48;
constexpr uint64_t CvtPlusSD2UI64 = 49;
constexpr uint64_t CvtMinusSD2UI64 = 50;
constexpr uint64_t CvtPlusSS2SI64 = 51;
constexpr uint64_t CvtMinusSS2SI64 = 52;
constexpr uint64_t CvtPlusSD2SI64 = 53;
constexpr uint64_t CvtMinusSD2SI64 = 54;
constexpr uint64_t CvtPlusSS2UI32 = 55;
constexpr uint64_t CvtMinusSS2UI32 = 56;
constexpr uint64_t CvtPlusSD2UI32 = 57;
constexpr uint64_t CvtMinusSD2UI32 = 58;
constexpr uint64_t CvtPlusSS2SI32 = 59;
constexpr uint64_t CvtMinusSS2SI32 = 60;
constexpr uint64_t CvtPlusSD2SI32 = 61;
constexpr uint64_t CvtMinusSD2SI32 = 62;
constexpr uint64_t RoundSSNearest = 63;
constexpr uint64_t RoundSSFloor = 64;
constexpr uint64_t RoundSSCeil = 65;
constexpr uint64_t RoundSSTrunc = 66;
constexpr uint64_t RoundSDNearest = 67;
constexpr uint64_t RoundSDFloor = 68;
constexpr uint64_t RoundSDCeil = 69;
constexpr uint64_t RoundSDTrunc = 70;
constexpr uint64_t FmaSS = 71;
constexpr uint64_t FmaSD = 72;
constexpr uint64_t FmsSS = 73;
constexpr uint64_t FmsSD = 74;
constexpr uint64_t FnmaddSS = 75;
constexpr uint64_t FnmaddSD = 76;
constexpr uint64_t FnmsubSS = 77;
constexpr uint64_t FnmsubSD = 78;
constexpr uint64_t RoundSSAway = 79;
constexpr uint64_t RoundSDAway = 80;

// Atomic memory-operation selectors. Each selector encodes an operation and
// a width index (0=8-bit, 1=16-bit, 2=32-bit, 3=64-bit). The VM performs the
// memory update with host atomic_ref operations so concurrent guest threads
// observe real atomicity rather than lowered load/store sequences.
constexpr uint64_t AtomicLoad = 0;
constexpr uint64_t AtomicStore = 1;
constexpr uint64_t AtomicAdd = 2;
constexpr uint64_t AtomicSub = 3;
constexpr uint64_t AtomicAnd = 4;
constexpr uint64_t AtomicOr = 5;
constexpr uint64_t AtomicXor = 6;
constexpr uint64_t AtomicClr = 7;
constexpr uint64_t AtomicMaxS = 8;
constexpr uint64_t AtomicMinS = 9;
constexpr uint64_t AtomicMinU = 10;
constexpr uint64_t AtomicMaxU = 11;
constexpr uint64_t AtomicSwap = 12;
constexpr uint64_t AtomicCas = 13;
constexpr uint64_t AtomicReserveLoad = 14;
constexpr uint64_t AtomicExclusiveStore = 15;
constexpr uint64_t AtomicReserveLoadPair = 16;
constexpr uint64_t AtomicExclusiveStorePair = 17;
constexpr uint64_t AtomicCasPair = 18;
constexpr uint64_t AtomicFence = 19;
constexpr uint64_t AtomicBase = 96;
constexpr uint64_t AtomicWidthCount = 4;
constexpr uint64_t AtomicOpCount = 20;

inline constexpr uint64_t atomic_selector(uint64_t operation,
                                          unsigned width_bits) {
    unsigned index = width_bits == 8 ? 0U
        : (width_bits == 16 ? 1U
        : (width_bits == 32 ? 2U : 3U));
    return AtomicBase + operation * AtomicWidthCount + index;
}

// Host CPU feature / counter query selectors (used by x86-64 CPUID, XGETBV,
// and RDTSC translations; safe zero fallback on non-x86 hosts).
constexpr uint64_t CpuId = 192;
constexpr uint64_t XGetBv = 193;
constexpr uint64_t RdTsc = 194;
}  // namespace ext

// Auxiliary VM registers shared by translated target code (ARM64 and x86-64
// VM layouts both leave indices >=104 free). Translators emit a reference to
// AUX_REF_REG so every translated program declares enough registers for this
// internal state. None of these registers are guest-visible ABI registers.
namespace aux {
constexpr uint8_t AUX_REF_REG = 127;
constexpr uint8_t AUX_REGISTER_COUNT = 128;
constexpr uint8_t ATOMIC_RESERVE_ADDR = 123;
constexpr uint8_t ATOMIC_RESERVE_LOW = 124;
constexpr uint8_t ATOMIC_RESERVE_HIGH = 125;
constexpr uint8_t ATOMIC_RESERVE_VALID = 126;
// x87 FPU stack model reserved for x86-64 target translation.
constexpr uint8_t X87_TOP_REG = 104;
constexpr uint8_t X87_SLOT_BASE = 105;  // 8 slots * 2 registers = 105..120
constexpr uint8_t X87_STATUS_REG = 121;
constexpr uint8_t X87_ROUNDING_REG = 122;
}  // namespace aux

// Tajimari Stack VM (TJVM v2) instruction set.
// Every semantic operation is realized by one of several randomly-keyed
// handlers. The bytecode stream contains a randomized handler slot followed by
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
    AddF8,
    AddF16,
    AddF32,
    AddF64,
    SubF8,
    SubF16,
    SubF32,
    SubF64,
    AdcF8,
    AdcF16,
    AdcF32,
    AdcF64,
    SbbF8,
    SbbF16,
    SbbF32,
    SbbF64,
    Udiv32,
    Udiv64,
    PushFlags,
    PopFlags,
    Trap,
    AndF8,
    AndF16,
    AndF32,
    AndF64,
    Jcs,
    Jcc,
    Jhi,
    Jls,
    Jmi,
    Jpl,
    Jvs,
    Jvc,
    Cmp8,
    Cmp16,
    IncF8,
    IncF16,
    IncF32,
    IncF64,
    DecF8,
    DecF16,
    DecF32,
    DecF64,
    ShlF8,
    ShlF16,
    ShlF32,
    ShlF64,
    ShrF8,
    ShrF16,
    ShrF32,
    ShrF64,
    SarF8,
    SarF16,
    SarF32,
    SarF64,
    RolF8,
    RolF16,
    RolF32,
    RolF64,
    RorF8,
    RorF16,
    RorF32,
    RorF64,
    MulExtU8,
    MulExtU16,
    MulExtU32,
    MulExtU64,
    MulExtS8,
    MulExtS16,
    MulExtS32,
    MulExtS64,
    DivExtU8,
    DivExtU16,
    DivExtU32,
    DivExtU64,
    DivExtS8,
    DivExtS16,
    DivExtS32,
    DivExtS64,
    Sdiv32,
    Sdiv64,
    ExtOp,
    Count,
};

// Tracks the handler view of a program. Serialized TJVM v2 blobs do not
// carry a handler table: handler semantics live in the runtime's opaque
// slot registry and are reached through an encrypted relative dispatch chain
// backed by Tajimari JIT handler stubs. For programs produced by
// assemble_script()/parse_blob(), Program::handlers is the opaque slot view
// and Instruction::handler_index is the slot id. The rotation/xor_key/add_key
// fields are retained only for source compatibility and are unused on the
// wire.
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
    // Per-program bytecode encoding metadata. parse_blob() preserves these so
    // serialize_program(parse_blob(blob)) reproduces the original bytes. When
    // encoding_salt is 0 (hand-built programs), serialize_program derives a
    // deterministic non-zero salt from the program contents.
    uint64_t encoding_salt = 0;
    bool backward_direction = false;
    // Non-zero after seal_program(): decoded instruction fields and handler
    // descriptors are obfuscated in memory and decoded per-step by execute().
    uint64_t instruction_key = 0;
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

// Obfuscates the decoded instruction array and handler descriptor table in
// memory ("memory protection"). execute_from() transparently decodes each
// instruction; a sealed program cannot be serialized again.
void seal_program(Program& program, uint64_t key);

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
                      const NativeBridge* native = nullptr,
                      std::vector<uint64_t>* final_registers = nullptr,
                      uint64_t* steps_used = nullptr);

uint64_t execute(const Program& program,
                 std::span<const uint64_t> input_registers,
                 const MemoryWindow* memory = nullptr,
                 uint64_t max_steps = 50'000'000,
                 const NativeBridge* native = nullptr);

}  // namespace tajimari::vm
