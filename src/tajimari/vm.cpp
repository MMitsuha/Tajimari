#include "tajimari/vm.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/platform.hpp"

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#endif

namespace tajimari::vm {

namespace {

constexpr uint32_t VM_MAGIC = 0x4D564A54U;  // little-endian bytes "TJVM"
constexpr uint16_t VM_VERSION = 2;
constexpr uint8_t VARIANT_COUNT = 2;
constexpr size_t SLOT_COUNT = static_cast<size_t>(Kind::Count) * VARIANT_COUNT;
constexpr uint32_t ENTRY_SLOT = static_cast<uint32_t>(SLOT_COUNT);
constexpr uint32_t SLOT_MODULUS = ENTRY_SLOT + 1U;
static_assert(SLOT_COUNT <= 255, "handler slots must fit in a byte");
// magic(4) + version(2) + masked salt(8) + masked regs(2) + masked
// instruction count(4) + masked entry(4) + masked flags(1).
constexpr size_t HEADER_WIRE_SIZE = 25;
constexpr size_t TAG_WIRE_SIZE = 8;
constexpr uint32_t DISPATCH_FIELD = 0xFFU;
constexpr uint8_t FLAG_BACKWARD = 0x01U;

// Build-time secrets folded into Tajimari's handler registry, operand cryptor
// chains, and rolling bytecode codec. None of them are stored in a blob.
constexpr uint64_t kSaltMask = 0x7E5A1C9D3B2F4E61ULL;
constexpr uint64_t kHeaderSecret = 0xA4C2E18B76D3F509ULL;
constexpr uint64_t kStreamSecret = 0x3F79B2D4C8A16E57ULL;
constexpr uint64_t kChainSecret = 0xD1B54A32D192ED03ULL;
constexpr uint64_t kTagSecret = 0x94D049BB133111EBULL;
constexpr uint64_t kShareSecret = 0xBF58476D1CE4E5B9ULL;
constexpr uint64_t kSlotSecret = 0x51A7C3E9D2B46F81ULL;

// ---------------------------------------------------------------------------
// Instruction metadata table
// ---------------------------------------------------------------------------

enum class ParseForm : uint8_t {
    None,
    Load,
    Store,
    NoOperand,
    Binary,
    Compare,
    Branch,
    Imm,
    Reg,
    Ret,
};

enum class WireForm : uint8_t {
    None,
    Imm64,
    Reg1,
    Reg3,
    Target,
};

struct KindInfo {
    Kind kind;
    const char* name;
    const char* mnemonic;
    ParseForm parse_form;
    WireForm wire_form;
};

#ifndef TAJIMARI_STUB_BUILD
constexpr std::array<KindInfo, static_cast<size_t>(Kind::Count)> kKindTable = {{
    {Kind::PushImm,       "PushImm",       nullptr,         ParseForm::None,      WireForm::Imm64},
    {Kind::PushReg,       "PushReg",       nullptr,         ParseForm::None,      WireForm::Reg1},
    {Kind::PopReg,        "PopReg",        nullptr,         ParseForm::None,      WireForm::Reg1},
    {Kind::Load8,         "Load8",         "load8",         ParseForm::Load,      WireForm::Reg3},
    {Kind::Load16,        "Load16",        "load16",        ParseForm::Load,      WireForm::Reg3},
    {Kind::Load32,        "Load32",        "load32",        ParseForm::Load,      WireForm::Reg3},
    {Kind::Load64,        "Load64",        "load64",        ParseForm::Load,      WireForm::Reg3},
    {Kind::Store8,        "Store8",        "store8",        ParseForm::Store,     WireForm::Reg3},
    {Kind::Store16,       "Store16",       "store16",       ParseForm::Store,     WireForm::Reg3},
    {Kind::Store32,       "Store32",       "store32",       ParseForm::Store,     WireForm::Reg3},
    {Kind::Store64,       "Store64",       "store64",       ParseForm::Store,     WireForm::Reg3},
    {Kind::Add,           "Add",           "add",           ParseForm::Binary,    WireForm::None},
    {Kind::Sub,           "Sub",           "sub",           ParseForm::Binary,    WireForm::None},
    {Kind::Xor,           "Xor",           "xor",           ParseForm::Binary,    WireForm::None},
    {Kind::And,           "And",           "and",           ParseForm::Binary,    WireForm::None},
    {Kind::Or,            "Or",            "or",            ParseForm::Binary,    WireForm::None},
    {Kind::Nor,           "Nor",           "nor",           ParseForm::Binary,    WireForm::None},
    {Kind::Nand,          "Nand",          "nand",          ParseForm::Binary,    WireForm::None},
    {Kind::Shl,           "Shl",           "shl",           ParseForm::Binary,    WireForm::None},
    {Kind::Shr,           "Shr",           "shr",           ParseForm::Binary,    WireForm::None},
    {Kind::Sar,           "Sar",           "sar",           ParseForm::Binary,    WireForm::None},
    {Kind::Rol,           "Rol",           "rol",           ParseForm::Binary,    WireForm::None},
    {Kind::Ror,           "Ror",           "ror",           ParseForm::Binary,    WireForm::None},
    {Kind::Mul,           "Mul",           "mul",           ParseForm::Binary,    WireForm::None},
    {Kind::Div,           "Div",           "div",           ParseForm::Binary,    WireForm::None},
    {Kind::Cmp,           "Cmp",           "cmp",           ParseForm::Compare,   WireForm::None},
    {Kind::Cmp32,         "Cmp32",         "cmp32",         ParseForm::Compare,   WireForm::None},
    {Kind::Jmp,           "Jmp",           "jmp",           ParseForm::Branch,    WireForm::Target},
    {Kind::Je,            "Je",            "je",            ParseForm::Branch,    WireForm::Target},
    {Kind::Jne,           "Jne",           "jne",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jlt,           "Jlt",           "jlt",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jgt,           "Jgt",           "jgt",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jle,           "Jle",           "jle",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jge,           "Jge",           "jge",           ParseForm::Branch,    WireForm::Target},
    {Kind::JSlt,          "JSlt",          "jslt",          ParseForm::Branch,    WireForm::Target},
    {Kind::JSle,          "JSle",          "jsle",          ParseForm::Branch,    WireForm::Target},
    {Kind::JSgt,          "JSgt",          "jsgt",          ParseForm::Branch,    WireForm::Target},
    {Kind::JSge,          "JSge",          "jsge",          ParseForm::Branch,    WireForm::Target},
    {Kind::Call,          "Call",          "call",          ParseForm::Branch,    WireForm::Target},
    {Kind::CallNative,    "CallNative",    "callnative",    ParseForm::Imm,       WireForm::Imm64},
    {Kind::CallNativeReg, "CallNativeReg", "callnativereg", ParseForm::Reg,       WireForm::Reg1},
    {Kind::Ret,           "Ret",           "ret",           ParseForm::Ret,       WireForm::None},
    {Kind::Nop,           "Nop",           "nop",           ParseForm::NoOperand, WireForm::None},
    {Kind::AddF8,         "AddF8",         "addf8",         ParseForm::Binary,    WireForm::None},
    {Kind::AddF16,        "AddF16",        "addf16",        ParseForm::Binary,    WireForm::None},
    {Kind::AddF32,        "AddF32",        "addf32",        ParseForm::Binary,    WireForm::None},
    {Kind::AddF64,        "AddF64",        "addf64",        ParseForm::Binary,    WireForm::None},
    {Kind::SubF8,         "SubF8",         "subf8",         ParseForm::Binary,    WireForm::None},
    {Kind::SubF16,        "SubF16",        "subf16",        ParseForm::Binary,    WireForm::None},
    {Kind::SubF32,        "SubF32",        "subf32",        ParseForm::Binary,    WireForm::None},
    {Kind::SubF64,        "SubF64",        "subf64",        ParseForm::Binary,    WireForm::None},
    {Kind::AdcF8,         "AdcF8",         "adcf8",         ParseForm::Binary,    WireForm::None},
    {Kind::AdcF16,        "AdcF16",        "adcf16",        ParseForm::Binary,    WireForm::None},
    {Kind::AdcF32,        "AdcF32",        "adcf32",        ParseForm::Binary,    WireForm::None},
    {Kind::AdcF64,        "AdcF64",        "adcf64",        ParseForm::Binary,    WireForm::None},
    {Kind::SbbF8,         "SbbF8",         "sbbf8",         ParseForm::Binary,    WireForm::None},
    {Kind::SbbF16,        "SbbF16",        "sbbf16",        ParseForm::Binary,    WireForm::None},
    {Kind::SbbF32,        "SbbF32",        "sbbf32",        ParseForm::Binary,    WireForm::None},
    {Kind::SbbF64,        "SbbF64",        "sbbf64",        ParseForm::Binary,    WireForm::None},
    {Kind::Udiv32,        "Udiv32",        "udiv32",        ParseForm::Binary,    WireForm::None},
    {Kind::Udiv64,        "Udiv64",        "udiv64",        ParseForm::Binary,    WireForm::None},
    {Kind::PushFlags,     "PushFlags",     "pushflags",     ParseForm::NoOperand, WireForm::None},
    {Kind::PopFlags,      "PopFlags",      "popflags",      ParseForm::NoOperand, WireForm::None},
    {Kind::Trap,          "Trap",          "trap",          ParseForm::NoOperand, WireForm::None},
    {Kind::AndF8,         "AndF8",         "andf8",         ParseForm::Binary,    WireForm::None},
    {Kind::AndF16,        "AndF16",        "andf16",        ParseForm::Binary,    WireForm::None},
    {Kind::AndF32,        "AndF32",        "andf32",        ParseForm::Binary,    WireForm::None},
    {Kind::AndF64,        "AndF64",        "andf64",        ParseForm::Binary,    WireForm::None},
    {Kind::Jcs,           "Jcs",           "jcs",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jcc,           "Jcc",           "jcc",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jhi,           "Jhi",           "jhi",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jls,           "Jls",           "jls",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jmi,           "Jmi",           "jmi",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jpl,           "Jpl",           "jpl",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jvs,           "Jvs",           "jvs",           ParseForm::Branch,    WireForm::Target},
    {Kind::Jvc,           "Jvc",           "jvc",           ParseForm::Branch,    WireForm::Target},
    {Kind::Cmp8,          "Cmp8",          "cmp8",          ParseForm::Compare,   WireForm::None},
    {Kind::Cmp16,         "Cmp16",         "cmp16",         ParseForm::Compare,   WireForm::None},
    {Kind::IncF8,         "IncF8",         "incf8",         ParseForm::NoOperand, WireForm::None},
    {Kind::IncF16,        "IncF16",        "incf16",        ParseForm::NoOperand, WireForm::None},
    {Kind::IncF32,        "IncF32",        "incf32",        ParseForm::NoOperand, WireForm::None},
    {Kind::IncF64,        "IncF64",        "incf64",        ParseForm::NoOperand, WireForm::None},
    {Kind::DecF8,         "DecF8",         "decf8",         ParseForm::NoOperand, WireForm::None},
    {Kind::DecF16,        "DecF16",        "decf16",        ParseForm::NoOperand, WireForm::None},
    {Kind::DecF32,        "DecF32",        "decf32",        ParseForm::NoOperand, WireForm::None},
    {Kind::DecF64,        "DecF64",        "decf64",        ParseForm::NoOperand, WireForm::None},
    {Kind::ShlF8,         "ShlF8",         "shlf8",         ParseForm::Binary,    WireForm::None},
    {Kind::ShlF16,        "ShlF16",        "shlf16",        ParseForm::Binary,    WireForm::None},
    {Kind::ShlF32,        "ShlF32",        "shlf32",        ParseForm::Binary,    WireForm::None},
    {Kind::ShlF64,        "ShlF64",        "shlf64",        ParseForm::Binary,    WireForm::None},
    {Kind::ShrF8,         "ShrF8",         "shrf8",         ParseForm::Binary,    WireForm::None},
    {Kind::ShrF16,        "ShrF16",        "shrf16",        ParseForm::Binary,    WireForm::None},
    {Kind::ShrF32,        "ShrF32",        "shrf32",        ParseForm::Binary,    WireForm::None},
    {Kind::ShrF64,        "ShrF64",        "shrf64",        ParseForm::Binary,    WireForm::None},
    {Kind::SarF8,         "SarF8",         "sarf8",         ParseForm::Binary,    WireForm::None},
    {Kind::SarF16,        "SarF16",        "sarf16",        ParseForm::Binary,    WireForm::None},
    {Kind::SarF32,        "SarF32",        "sarf32",        ParseForm::Binary,    WireForm::None},
    {Kind::SarF64,        "SarF64",        "sarf64",        ParseForm::Binary,    WireForm::None},
    {Kind::RolF8,         "RolF8",         "rolf8",         ParseForm::Binary,    WireForm::None},
    {Kind::RolF16,        "RolF16",        "rolf16",        ParseForm::Binary,    WireForm::None},
    {Kind::RolF32,        "RolF32",        "rolf32",        ParseForm::Binary,    WireForm::None},
    {Kind::RolF64,        "RolF64",        "rolf64",        ParseForm::Binary,    WireForm::None},
    {Kind::RorF8,         "RorF8",         "rorf8",         ParseForm::Binary,    WireForm::None},
    {Kind::RorF16,        "RorF16",        "rorf16",        ParseForm::Binary,    WireForm::None},
    {Kind::RorF32,        "RorF32",        "rorf32",        ParseForm::Binary,    WireForm::None},
    {Kind::RorF64,        "RorF64",        "rorf64",        ParseForm::Binary,    WireForm::None},
    {Kind::MulExtU8,      "MulExtU8",      "mulextu8",      ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtU16,     "MulExtU16",     "mulextu16",     ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtU32,     "MulExtU32",     "mulextu32",     ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtU64,     "MulExtU64",     "mulextu64",     ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtS8,      "MulExtS8",      "mulexts8",      ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtS16,     "MulExtS16",     "mulexts16",     ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtS32,     "MulExtS32",     "mulexts32",     ParseForm::NoOperand, WireForm::None},
    {Kind::MulExtS64,     "MulExtS64",     "mulexts64",     ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtU8,      "DivExtU8",      "divextu8",      ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtU16,     "DivExtU16",     "divextu16",     ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtU32,     "DivExtU32",     "divextu32",     ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtU64,     "DivExtU64",     "divextu64",     ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtS8,      "DivExtS8",      "divexts8",      ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtS16,     "DivExtS16",     "divexts16",     ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtS32,     "DivExtS32",     "divexts32",     ParseForm::NoOperand, WireForm::None},
    {Kind::DivExtS64,     "DivExtS64",     "divexts64",     ParseForm::NoOperand, WireForm::None},
    {Kind::Sdiv32,        "Sdiv32",        "sdiv32",        ParseForm::Binary,    WireForm::None},
    {Kind::Sdiv64,        "Sdiv64",        "sdiv64",        ParseForm::Binary,    WireForm::None},
    {Kind::ExtOp,         "ExtOp",         "extop",         ParseForm::Imm,       WireForm::Imm64},
}};
#endif

constexpr WireForm wire_form_of(Kind kind) {
    switch (kind) {
        case Kind::PushImm:
        case Kind::CallNative:
        case Kind::ExtOp:
            return WireForm::Imm64;
        case Kind::PushReg:
        case Kind::PopReg:
        case Kind::CallNativeReg:
            return WireForm::Reg1;
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64:
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64:
            return WireForm::Reg3;
        case Kind::Jmp:
        case Kind::Je:
        case Kind::Jne:
        case Kind::Jlt:
        case Kind::Jgt:
        case Kind::Jle:
        case Kind::Jge:
        case Kind::JSlt:
        case Kind::JSle:
        case Kind::JSgt:
        case Kind::JSge:
        case Kind::Call:
        case Kind::Jcs:
        case Kind::Jcc:
        case Kind::Jhi:
        case Kind::Jls:
        case Kind::Jmi:
        case Kind::Jpl:
        case Kind::Jvs:
        case Kind::Jvc:
            return WireForm::Target;
        default:
            return WireForm::None;
    }
}

#ifndef TAJIMARI_STUB_BUILD
constexpr bool verify_kind_table() {
    for (size_t i = 0; i < kKindTable.size(); ++i) {
        if (static_cast<size_t>(kKindTable[i].kind) != i) {
            return false;
        }
        if (wire_form_of(kKindTable[i].kind) != kKindTable[i].wire_form) {
            return false;
        }
    }
    return true;
}
static_assert(verify_kind_table(), "kKindTable must match Kind enum order");

const KindInfo* kind_info(Kind kind) {
    size_t idx = static_cast<size_t>(kind);
    return idx < kKindTable.size() ? &kKindTable[idx] : nullptr;
}

const KindInfo* lookup_mnemonic(std::string_view name) {
    static const std::unordered_map<std::string_view, const KindInfo*> map = [] {
        std::unordered_map<std::string_view, const KindInfo*> table;
        table.reserve(kKindTable.size());
        for (const KindInfo& info : kKindTable) {
            if (info.mnemonic != nullptr) {
                table.emplace(info.mnemonic, &info);
            }
        }
        return table;
    }();
    auto it = map.find(name);
    return it != map.end() ? it->second : nullptr;
}
#endif

// ---------------------------------------------------------------------------
// Bit-width, multi-precision, and mixing primitives
// ---------------------------------------------------------------------------

uint64_t mask_bits(unsigned bits) {
    return bits >= 64 ? std::numeric_limits<uint64_t>::max()
                      : (uint64_t{1} << bits) - 1ULL;
}

int64_t sign_extend(uint64_t value, unsigned width) {
    if (width >= 64) {
        return static_cast<int64_t>(value);
    }
    uint64_t mask = mask_bits(width);
    uint64_t masked = value & mask;
    uint64_t sign_bit = uint64_t{1} << (width - 1U);
    return (masked & sign_bit) != 0 ? static_cast<int64_t>(masked | ~mask)
                                    : static_cast<int64_t>(masked);
}

uint64_t mix64(uint64_t value) {
    return splitmix64(value);
}

struct WideU128 {
    uint64_t lo = 0;
    uint64_t hi = 0;
};

WideU128 multiply_wide(uint64_t a, uint64_t b) {
    uint64_t a0 = a & 0xFFFFFFFFULL;
    uint64_t a1 = a >> 32;
    uint64_t b0 = b & 0xFFFFFFFFULL;
    uint64_t b1 = b >> 32;
    uint64_t p00 = a0 * b0;
    uint64_t p01 = a0 * b1;
    uint64_t p10 = a1 * b0;
    uint64_t p11 = a1 * b1;
    uint64_t middle = (p00 >> 32) + (p01 & 0xFFFFFFFFULL) +
                      (p10 & 0xFFFFFFFFULL);
    return {
        (p00 & 0xFFFFFFFFULL) | (middle << 32),
        p11 + (p01 >> 32) + (p10 >> 32) + (middle >> 32),
    };
}

void negate_wide(WideU128& value) {
    uint64_t new_lo = ~value.lo + 1ULL;
    uint64_t carry = new_lo == 0 ? 1ULL : 0ULL;
    value.hi = ~value.hi + carry;
    value.lo = new_lo;
}

bool divide_wide(uint64_t high, uint64_t low, uint64_t divisor,
                 uint64_t& quotient, uint64_t& remainder) {
    if (divisor == 0) {
        throw Error("VM division by zero");
    }
    if (high >= divisor) {
        return false;
    }
    uint64_t q = 0;
    uint64_t r = high;
    for (int bit = 63; bit >= 0; --bit) {
        bool carry = (r >> 63) != 0;
        r = (r << 1) | ((low >> bit) & 1ULL);
        if (carry || r >= divisor) {
            r -= divisor;
            q |= uint64_t{1} << bit;
        }
    }
    quotient = q;
    remainder = r;
    return true;
}

uint64_t rotate_masked(uint64_t value, unsigned bits, unsigned rotation,
                       bool left) {
    uint64_t mask = mask_bits(bits);
    value &= mask;
    rotation %= bits;
    if (rotation == 0) {
        return value;
    }
    if (bits == 64) {
        return left ? std::rotl(value, static_cast<int>(rotation))
                    : std::rotr(value, static_cast<int>(rotation));
    }
    return left ? (((value << rotation) | (value >> (bits - rotation))) & mask)
                : (((value >> rotation) | (value << (bits - rotation))) & mask);
}

// ---------------------------------------------------------------------------
// Tajimari handler slots, operand cryptor chains, and rolling bytecode codec
// ---------------------------------------------------------------------------

struct SlotInfo {
    Kind kind = Kind::Nop;
    uint8_t variant = 0;
};

using SlotRegistry = std::array<SlotInfo, SLOT_COUNT>;

// Per-program opaque handler registry: permutes and clones handler slots per
// TJVM v2 program from the program salt and build-time secret, so every blob
// has a unique handler numbering that is never stored on the wire.
SlotRegistry build_slot_registry(uint64_t salt) {
    std::array<uint16_t, SLOT_COUNT> order{};
    for (size_t i = 0; i < SLOT_COUNT; ++i) {
        order[i] = static_cast<uint16_t>(i);
    }
    uint64_t state = mix64(kSlotSecret ^ salt ^ 0x51A7C3E9D2B46F81ULL);
    for (size_t i = SLOT_COUNT; i > 1; --i) {
        size_t j = static_cast<size_t>(splitmix64(state) % i);
        std::swap(order[i - 1], order[j]);
    }
    SlotRegistry result{};
    for (size_t slot = 0; slot < SLOT_COUNT; ++slot) {
        uint16_t packed = order[slot];
        result[slot].kind = static_cast<Kind>(packed / VARIANT_COUNT);
        result[slot].variant = static_cast<uint8_t>(packed % VARIANT_COUNT);
    }
    return result;
}

const SlotInfo& slot_info(const SlotRegistry& registry, uint8_t slot) {
    if (static_cast<size_t>(slot) >= SLOT_COUNT) {
        throw Error("VM bytecode references an invalid handler slot");
    }
    return registry[slot];
}

uint8_t slot_for(const SlotRegistry& registry, Kind kind, uint8_t variant) {
    size_t kind_index = static_cast<size_t>(kind);
    if (kind_index >= static_cast<size_t>(Kind::Count)) {
        throw Error("invalid VM handler kind");
    }
    size_t packed = kind_index * VARIANT_COUNT + (variant % VARIANT_COUNT);
    for (size_t slot = 0; slot < SLOT_COUNT; ++slot) {
        size_t candidate =
            static_cast<size_t>(registry[slot].kind) * VARIANT_COUNT +
            registry[slot].variant;
        if (candidate == packed) {
            return static_cast<uint8_t>(slot);
        }
    }
    throw Error("invalid VM handler kind");
}

std::vector<HandlerDescriptor> slot_handlers(const SlotRegistry& registry) {
    std::vector<HandlerDescriptor> result(SLOT_COUNT);
    for (size_t slot = 0; slot < SLOT_COUNT; ++slot) {
        result[slot].encoded_id = static_cast<uint8_t>(slot);
        result[slot].kind = registry[slot].kind;
    }
    return result;
}

// Tajimari operand cryptor: per-field reversible operation chains derived from
// the program salt, handler slot, and field index; chains are never serialized.
enum class CryptOpType : uint8_t {
    Add,
    Sub,
    Xor,
    Inc,
    Dec,
    Bswap,
    Rol,
    Ror,
    Not,
    Neg,
    Count,
};

struct CryptOp {
    CryptOpType type = CryptOpType::Xor;
    uint64_t value = 0;
};

constexpr size_t MAX_CHAIN_OPS = 12;

struct CryptChain {
    unsigned width = 8;
    uint8_t count = 0;
    std::array<CryptOp, MAX_CHAIN_OPS> ops{};
};

uint64_t byte_swap_width(uint64_t value, unsigned width) {
    unsigned bytes = width / 8;
    uint64_t result = 0;
    for (unsigned i = 0; i < bytes; ++i) {
        result = (result << 8) | ((value >> (i * 8)) & 0xFFULL);
    }
    return result;
}

CryptChain make_chain(uint64_t salt, unsigned width, uint8_t slot,
                      uint32_t field_index) {
    CryptChain chain;
    chain.width = width;
    uint64_t state = mix64(
        kChainSecret ^ salt ^
        (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL ^
        (static_cast<uint64_t>(field_index) + 1) * 0xC2B2AE3D27D4EB4FULL ^
        static_cast<uint64_t>(width) * 0x165667B19E3779F9ULL);
    auto next = [&]() -> uint64_t { return splitmix64(state); };

    unsigned length = std::min<unsigned>(
        3U + static_cast<unsigned>(next() % 6U), MAX_CHAIN_OPS);
    uint64_t mask = mask_bits(width);
    bool have_last = false;
    CryptOpType last = CryptOpType::Xor;
    auto is_arithmetic = [](CryptOpType op) {
        return op == CryptOpType::Add || op == CryptOpType::Sub ||
               op == CryptOpType::Inc || op == CryptOpType::Dec;
    };
    auto is_rotation = [](CryptOpType op) {
        return op == CryptOpType::Rol || op == CryptOpType::Ror;
    };

    for (size_t guard = 0; chain.count < length && guard < 256; ++guard) {
        CryptOpType type = static_cast<CryptOpType>(
            next() % static_cast<uint64_t>(CryptOpType::Count));
        if (type == CryptOpType::Bswap && width < 32) {
            continue;
        }
        if (have_last &&
            (type == last || (is_arithmetic(type) && is_arithmetic(last)) ||
             (is_rotation(type) && is_rotation(last)))) {
            continue;
        }
        uint64_t operand = 0;
        switch (type) {
            case CryptOpType::Add:
            case CryptOpType::Sub:
            case CryptOpType::Xor:
                operand = static_cast<uint32_t>(next()) & mask;
                break;
            case CryptOpType::Inc:
            case CryptOpType::Dec:
                operand = 1 & mask;
                break;
            case CryptOpType::Rol:
            case CryptOpType::Ror:
                operand = 1U + next() % (width - 1U);
                break;
            case CryptOpType::Bswap:
            case CryptOpType::Not:
            case CryptOpType::Neg:
            case CryptOpType::Count:
                break;
        }
        chain.ops[chain.count++] = {type, operand};
        last = type;
        have_last = true;
    }
    if (chain.count == 0) {
        chain.ops[0] = {CryptOpType::Xor, static_cast<uint32_t>(next()) & mask};
        chain.count = 1;
    }
    return chain;
}

uint64_t apply_crypt_op(uint64_t value, const CryptOp& op, unsigned width,
                        bool decrypt) {
    uint64_t mask = mask_bits(width);
    value &= mask;
    CryptOpType type = op.type;
    if (decrypt) {
        switch (type) {
            case CryptOpType::Add: type = CryptOpType::Sub; break;
            case CryptOpType::Sub: type = CryptOpType::Add; break;
            case CryptOpType::Inc: type = CryptOpType::Dec; break;
            case CryptOpType::Dec: type = CryptOpType::Inc; break;
            case CryptOpType::Rol: type = CryptOpType::Ror; break;
            case CryptOpType::Ror: type = CryptOpType::Rol; break;
            default: break;
        }
    }
    switch (type) {
        case CryptOpType::Add:   value = (value + op.value) & mask; break;
        case CryptOpType::Sub:   value = (value - op.value) & mask; break;
        case CryptOpType::Xor:   value = (value ^ op.value) & mask; break;
        case CryptOpType::Inc:   value = (value + 1) & mask; break;
        case CryptOpType::Dec:   value = (value - 1) & mask; break;
        case CryptOpType::Bswap: value = byte_swap_width(value, width); break;
        case CryptOpType::Rol:
            value = rotate_masked(value, width, static_cast<unsigned>(op.value), true);
            break;
        case CryptOpType::Ror:
            value = rotate_masked(value, width, static_cast<unsigned>(op.value), false);
            break;
        case CryptOpType::Not:   value = (~value) & mask; break;
        case CryptOpType::Neg:   value = (0ULL - value) & mask; break;
        case CryptOpType::Count: break;
    }
    return value & mask;
}

uint64_t apply_chain(const CryptChain& chain, uint64_t value, bool decrypt) {
    uint64_t result = value;
    if (decrypt) {
        for (uint8_t i = chain.count; i > 0; --i) {
            result = apply_crypt_op(result, chain.ops[i - 1], chain.width, true);
        }
    } else {
        for (uint8_t i = 0; i < chain.count; ++i) {
            result = apply_crypt_op(result, chain.ops[i], chain.width, false);
        }
    }
    return result;
}

uint64_t field_domain(uint8_t slot, uint32_t instruction, uint32_t field_index) {
    return (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL ^
           (static_cast<uint64_t>(instruction) + 1) * 0xC2B2AE3D27D4EB4FULL ^
           (static_cast<uint64_t>(field_index) + 1) * 0x165667B19E3779F9ULL;
}

// Shared rolling-key state for Tajimari's bidirectional bytecode codec.
struct RollingStreamState {
    uint64_t salt = 0;
    uint64_t state = 0;

    explicit RollingStreamState(uint64_t program_salt)
        : salt(program_salt), state(mix64(program_salt ^ kStreamSecret)) {}

    uint64_t encode_field(uint8_t slot, uint32_t instruction,
                          uint32_t field_index, unsigned width, uint64_t value) {
        uint64_t mask = mask_bits(width);
        uint64_t domain = field_domain(slot, instruction, field_index);
        CryptChain chain = make_chain(salt, width, slot, field_index);
        uint64_t scrambled = apply_chain(chain, value & mask, false);
        uint64_t key = mix64(state ^ domain ^ kStreamSecret) & mask;
        uint64_t cipher = (scrambled ^ key) & mask;
        advance(cipher, domain, width);
        return cipher;
    }

    uint64_t decode_field(uint8_t slot, uint32_t instruction,
                          uint32_t field_index, unsigned width, uint64_t cipher) {
        uint64_t mask = mask_bits(width);
        uint64_t domain = field_domain(slot, instruction, field_index);
        uint64_t key = mix64(state ^ domain ^ kStreamSecret) & mask;
        uint64_t scrambled = (cipher ^ key) & mask;
        CryptChain chain = make_chain(salt, width, slot, field_index);
        uint64_t value = apply_chain(chain, scrambled, true) & mask;
        advance(cipher, domain, width);
        return value;
    }

private:
    void advance(uint64_t cipher, uint64_t domain, unsigned width) {
        state = mix64(state ^ cipher ^ domain ^
                      (static_cast<uint64_t>(width) << 56));
    }
};

void require_field_width(unsigned width) {
    if (width != 8 && width != 32 && width != 64) {
        throw Error("invalid VM operand field width");
    }
}

// Writes encrypted fields in logical order. For backward streams every field
// is emitted big-endian and the complete buffer is reversed, supporting
// Tajimari's bidirectional rolling bytecode stream format.
class FieldEncoder {
public:
    FieldEncoder(uint64_t salt, bool backward)
        : codec_(salt), backward_(backward) {}

    void put(uint8_t slot, uint32_t instruction, uint32_t field_index,
             unsigned width, uint64_t value) {
        require_field_width(width);
        uint64_t cipher =
            codec_.encode_field(slot, instruction, field_index, width, value);
        append_field(cipher, width);
    }

    std::vector<uint8_t> finish() && {
        if (backward_) {
            std::reverse(bytes_.begin(), bytes_.end());
        }
        return std::move(bytes_);
    }

private:
    void append_field(uint64_t value, unsigned width) {
        unsigned bytes = width / 8;
        for (unsigned i = 0; i < bytes; ++i) {
            unsigned shift = backward_ ? (bytes - 1U - i) * 8U : i * 8U;
            bytes_.push_back(static_cast<uint8_t>((value >> shift) & 0xFFULL));
        }
    }

    RollingStreamState codec_;
    bool backward_;
    std::vector<uint8_t> bytes_;
};

class FieldDecoder {
public:
    FieldDecoder(uint64_t salt, bool backward, std::span<const uint8_t> stream)
        : codec_(salt),
          backward_(backward),
          stream_(stream),
          cursor_(backward ? stream.size() : 0) {}

    uint64_t get(uint8_t slot, uint32_t instruction, uint32_t field_index,
                 unsigned width) {
        require_field_width(width);
        uint64_t cipher = read_field(width);
        return codec_.decode_field(slot, instruction, field_index, width, cipher);
    }

    bool done() const {
        return backward_ ? cursor_ == 0 : cursor_ == stream_.size();
    }

private:
    uint64_t read_field(unsigned width) {
        size_t bytes = width / 8;
        if (backward_) {
            if (cursor_ < bytes) {
                throw Error("truncated VM bytecode stream");
            }
            cursor_ -= bytes;
        } else if (cursor_ + bytes > stream_.size()) {
            throw Error("truncated VM bytecode stream");
        }
        uint64_t value = 0;
        for (size_t i = 0; i < bytes; ++i) {
            value |= static_cast<uint64_t>(stream_[cursor_ + i]) << (i * 8U);
        }
        if (!backward_) {
            cursor_ += bytes;
        }
        return value;
    }

    RollingStreamState codec_;
    bool backward_;
    std::span<const uint8_t> stream_;
    size_t cursor_;
};

struct HeaderMask {
    uint16_t regs = 0;
    uint32_t instructions = 0;
    uint32_t entry = 0;
    uint8_t flags = 0;
};

HeaderMask header_masks(uint64_t salt) {
    return {
        static_cast<uint16_t>(mix64(kHeaderSecret ^ salt ^ 0x1111111111111111ULL)),
        static_cast<uint32_t>(mix64(kHeaderSecret ^ salt ^ 0x2222222222222222ULL)),
        static_cast<uint32_t>(mix64(kHeaderSecret ^ salt ^ 0x3333333333333333ULL)),
        static_cast<uint8_t>(mix64(kHeaderSecret ^ salt ^ 0x4444444444444444ULL)),
    };
}

uint64_t wire_tag(std::span<const uint8_t> prefix, uint64_t salt) {
    return mix64(fnv1a64(prefix) ^ salt ^ kTagSecret);
}

uint64_t derive_salt(const Program& program) {
    uint64_t state = 0x6A09E667F3BCC909ULL ^
                     static_cast<uint64_t>(program.register_count) ^
                     (static_cast<uint64_t>(program.entry) << 32) ^
                     (program.backward_direction ? 0x10000ULL : 0ULL);
    for (const Instruction& instruction : program.instructions) {
        state = mix64(state ^ static_cast<uint64_t>(instruction.kind) ^
                      instruction.immediate * 0x9E3779B97F4A7C15ULL ^
                      static_cast<uint64_t>(instruction.registers[0]) ^
                      (static_cast<uint64_t>(instruction.registers[1]) << 8) ^
                      (static_cast<uint64_t>(instruction.registers[2]) << 16) ^
                      (static_cast<uint64_t>(instruction.target) << 24) ^
                      (static_cast<uint64_t>(instruction.handler_index) << 48));
    }
    return state == 0 ? 0x123456789ABCDEF1ULL : state;
}

uint32_t encode_delta(uint64_t salt, uint32_t current_slot,
                      uint32_t target_slot, uint32_t instruction) {
    uint64_t current_mod = static_cast<uint64_t>(current_slot) % SLOT_MODULUS;
    uint64_t base = (static_cast<uint64_t>(target_slot) + SLOT_MODULUS -
                     current_mod) %
                    SLOT_MODULUS;
    uint64_t noise = mix64(
        kShareSecret ^ salt ^
        (static_cast<uint64_t>(instruction) + 1) * 0x9E3779B97F4A7C15ULL ^
        (static_cast<uint64_t>(current_slot) + 1) * 0xC2B2AE3D27D4EB4FULL ^
        (static_cast<uint64_t>(target_slot) + 1) * 0x165667B19E3779F9ULL);
    uint64_t multiple = noise % 10000000ULL;
    return static_cast<uint32_t>(base + multiple * SLOT_MODULUS);
}

uint32_t apply_delta(uint32_t current_slot, uint32_t delta) {
    return static_cast<uint32_t>(
        (static_cast<uint64_t>(current_slot) + delta) % SLOT_MODULUS);
}

uint32_t share_for_field(uint64_t salt, uint8_t slot, uint32_t instruction,
                         uint32_t field_index) {
    uint64_t r = mix64(
        kShareSecret ^ salt ^
        (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL ^
        (static_cast<uint64_t>(instruction) + 1) * 0xC2B2AE3D27D4EB4FULL ^
        (static_cast<uint64_t>(field_index) + 1) * 0x165667B19E3779F9ULL);
    return static_cast<uint32_t>(r ^ (r >> 32));
}

// ---------------------------------------------------------------------------
// VM assembly parser
// ---------------------------------------------------------------------------

struct Operand {
    bool is_register = false;
    uint8_t register_index = 0;
    uint64_t value = 0;
};

struct RawInstruction {
    Kind kind = Kind::Nop;
    uint64_t immediate = 0;
    std::array<uint8_t, 3> registers{};
    uint32_t target = 0;
    std::string target_label;
    bool needs_label = false;
};

struct ScriptParseResult {
    std::vector<RawInstruction> instructions;
    std::unordered_map<std::string, uint32_t> labels;
    unsigned max_register = 0;

    void record_register(uint8_t reg) {
        max_register = std::max<unsigned>(max_register, reg);
    }

    void emit(RawInstruction instruction) {
        instructions.push_back(std::move(instruction));
    }

    void emit_kind(Kind kind) {
        RawInstruction instruction;
        instruction.kind = kind;
        instructions.push_back(std::move(instruction));
    }

    void emit_reg(Kind kind, uint8_t reg) {
        record_register(reg);
        RawInstruction instruction;
        instruction.kind = kind;
        instruction.registers[0] = reg;
        instructions.push_back(std::move(instruction));
    }

    void emit_push(const Operand& operand) {
        if (operand.is_register) {
            emit_reg(Kind::PushReg, operand.register_index);
        } else {
            RawInstruction instruction;
            instruction.kind = Kind::PushImm;
            instruction.immediate = operand.value;
            instructions.push_back(std::move(instruction));
        }
    }
};

#ifndef TAJIMARI_STUB_BUILD
std::vector<std::string> split_tokens(const std::string& line) {
    std::vector<std::string> tokens;
    auto is_delim = [](char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == ',';
    };
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && is_delim(line[i])) {
            ++i;
        }
        if (i == line.size()) {
            break;
        }
        size_t start = i;
        while (i < line.size() && !is_delim(line[i])) {
            ++i;
        }
        tokens.emplace_back(line.substr(start, i - start));
    }
    return tokens;
}

uint64_t parse_immediate(const std::string& token, unsigned line_number) {
    if (token.empty()) {
        throw Error("empty immediate on line " + std::to_string(line_number));
    }
    bool negative = false;
    size_t start = 0;
    if (token[0] == '-') {
        negative = true;
        start = 1;
        if (start == token.size()) {
            throw Error("invalid immediate on line " + std::to_string(line_number));
        }
    }
    unsigned base = 10;
    if (token.size() >= start + 2 && token[start] == '0' &&
        (token[start + 1] == 'x' || token[start + 1] == 'X')) {
        base = 16;
        start += 2;
    }
    if (start == token.size()) {
        throw Error("invalid immediate on line " + std::to_string(line_number));
    }
    uint64_t value = 0;
    for (size_t i = start; i < token.size(); ++i) {
        char c = token[i];
        uint64_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint64_t>(c - '0');
        } else if (base == 16 && c >= 'a' && c <= 'f') {
            digit = static_cast<uint64_t>(c - 'a' + 10);
        } else if (base == 16 && c >= 'A' && c <= 'F') {
            digit = static_cast<uint64_t>(c - 'A' + 10);
        } else {
            throw Error("invalid immediate '" + token + "' on line " +
                        std::to_string(line_number));
        }
        if (digit >= base ||
            value > (std::numeric_limits<uint64_t>::max() - digit) / base) {
            throw Error("immediate overflow '" + token + "' on line " +
                        std::to_string(line_number));
        }
        value = value * base + digit;
    }
    return negative ? (uint64_t{0} - value) : value;
}

uint8_t parse_register(const std::string& token, unsigned line_number) {
    if (token.size() < 2 || token[0] != 'r') {
        throw Error("expected register rN on line " + std::to_string(line_number));
    }
    uint64_t value = 0;
    for (size_t i = 1; i < token.size(); ++i) {
        char c = token[i];
        if (c < '0' || c > '9') {
            throw Error("invalid register '" + token + "' on line " +
                        std::to_string(line_number));
        }
        value = value * 10 + static_cast<uint64_t>(c - '0');
        if (value > 255) {
            throw Error("register index must be 0..255 on line " +
                        std::to_string(line_number));
        }
    }
    return static_cast<uint8_t>(value);
}

Operand parse_operand(const std::string& token, unsigned line_number) {
    if (token.size() >= 2 && token[0] == 'r' &&
        token[1] >= '0' && token[1] <= '9') {
        return {true, parse_register(token, line_number), 0};
    }
    return {false, 0, parse_immediate(token, line_number)};
}

ScriptParseResult parse_script(const std::string& script) {
    ScriptParseResult result;
    unsigned line_number = 0;

    size_t start = 0;
    while (start <= script.size()) {
        size_t end = script.find('\n', start);
        bool at_end = (end == std::string::npos);
        if (at_end) {
            end = script.size();
        }
        std::string line = script.substr(start, end - start);
        ++line_number;
        start = at_end ? (script.size() + 1) : (end + 1);

        if (size_t comment = line.find('#'); comment != std::string::npos) {
            line.erase(comment);
        }
        std::vector<std::string> tokens = split_tokens(line);
        if (tokens.empty()) {
            if (end >= script.size()) {
                break;
            }
            continue;
        }

        // Labels may appear on their own line or before an instruction.
        while (!tokens.empty() && tokens.front().back() == ':') {
            std::string label = tokens.front().substr(0, tokens.front().size() - 1);
            if (label.empty()) {
                throw Error("empty label on line " + std::to_string(line_number));
            }
            if (result.labels.find(label) != result.labels.end()) {
                throw Error("duplicate label '" + label + "' on line " +
                            std::to_string(line_number));
            }
            result.labels[label] = static_cast<uint32_t>(result.instructions.size());
            tokens.erase(tokens.begin());
        }
        if (tokens.empty()) {
            if (end >= script.size()) {
                break;
            }
            continue;
        }

        const std::string& op = tokens[0];
        auto line_err = [&](const std::string& msg) {
            return Error(msg + " on line " + std::to_string(line_number));
        };

        if (op == "mov") {
            if (tokens.size() != 3) {
                throw line_err("mov expects dst, source");
            }
            uint8_t dst = parse_register(tokens[1], line_number);
            result.emit_push(parse_operand(tokens[2], line_number));
            result.emit_reg(Kind::PopReg, dst);
            continue;
        }
        if (op == "push") {
            if (tokens.size() != 2) {
                throw line_err("push expects one operand");
            }
            result.emit_push(parse_operand(tokens[1], line_number));
            continue;
        }
        if (op == "pop") {
            if (tokens.size() != 2) {
                throw line_err("pop expects a register");
            }
            result.emit_reg(Kind::PopReg, parse_register(tokens[1], line_number));
            continue;
        }

        const KindInfo* info = lookup_mnemonic(op);
        if (info == nullptr) {
            throw line_err("unknown VM instruction '" + op + "'");
        }

        switch (info->parse_form) {
            case ParseForm::Load:
            case ParseForm::Store: {
                if (tokens.size() != 4) {
                    throw line_err(
                        op + (info->parse_form == ParseForm::Load
                                  ? " expects dst, base, offset-register"
                                  : " expects base, value-register, offset-register"));
                }
                RawInstruction instruction;
                instruction.kind = info->kind;
                for (size_t r = 0; r < 3; ++r) {
                    instruction.registers[r] =
                        parse_register(tokens[r + 1], line_number);
                    result.record_register(instruction.registers[r]);
                }
                result.emit(std::move(instruction));
                break;
            }
            case ParseForm::Ret:
                if (tokens.size() == 2) {
                    result.emit_push(parse_operand(tokens[1], line_number));
                } else if (tokens.size() != 1) {
                    throw line_err("ret expects zero or one operand");
                }
                result.emit_kind(Kind::Ret);
                break;
            case ParseForm::Branch: {
                if (tokens.size() != 2) {
                    throw line_err(op + " expects a label");
                }
                RawInstruction instruction;
                instruction.kind = info->kind;
                instruction.target_label = tokens[1];
                instruction.needs_label = true;
                result.emit(std::move(instruction));
                break;
            }
            case ParseForm::Imm: {
                if (tokens.size() != 2) {
                    throw line_err(info->kind == Kind::CallNative
                                       ? "callnative expects an image-relative offset"
                                       : "extop expects a selector");
                }
                RawInstruction instruction;
                instruction.kind = info->kind;
                instruction.immediate = parse_immediate(tokens[1], line_number);
                result.emit(std::move(instruction));
                break;
            }
            case ParseForm::Reg:
                if (tokens.size() != 2) {
                    throw line_err(op + " expects a register");
                }
                result.emit_reg(info->kind, parse_register(tokens[1], line_number));
                break;
            case ParseForm::NoOperand:
                if (tokens.size() != 1) {
                    throw line_err(op + " takes no operands");
                }
                result.emit_kind(info->kind);
                break;
            case ParseForm::Compare:
            case ParseForm::Binary:
                if (tokens.size() == 1) {
                    result.emit_kind(info->kind);
                    break;
                }
                if (tokens.size() != 3) {
                    throw line_err(
                        op + (info->parse_form == ParseForm::Compare
                                  ? " expects either stack operands or dst, source"
                                  : " expects either no operands or dst, source"));
                }
                {
                    uint8_t dst = parse_register(tokens[1], line_number);
                    Operand src = parse_operand(tokens[2], line_number);
                    result.emit_reg(Kind::PushReg, dst);
                    result.emit_push(src);
                    result.emit_kind(info->kind);
                    if (info->parse_form == ParseForm::Binary) {
                        result.emit_reg(Kind::PopReg, dst);
                    }
                }
                break;
            case ParseForm::None:
                throw line_err("unknown VM instruction '" + op + "'");
        }
    }

    return result;
}
#endif

uint8_t resolve_slot(const Program& program, const Instruction& instruction,
                     const SlotRegistry& registry) {
    if (instruction.handler_index >= program.handlers.size()) {
        throw Error("VM instruction references an invalid handler");
    }
    const HandlerDescriptor& handler =
        program.handlers[instruction.handler_index];
    if (handler.kind != instruction.kind) {
        throw Error("VM instruction kind does not match its handler");
    }
    if (static_cast<size_t>(instruction.kind) >=
        static_cast<size_t>(Kind::Count)) {
        throw Error("invalid VM handler kind");
    }
    // Programs produced by assemble_script()/parse_blob() use the runtime
    // slot registry directly: handler_index is the opaque slot id.
    if (program.handlers.size() == SLOT_COUNT &&
        instruction.handler_index < SLOT_COUNT &&
        handler.encoded_id == static_cast<uint8_t>(instruction.handler_index) &&
        registry[instruction.handler_index].kind == instruction.kind) {
        return static_cast<uint8_t>(instruction.handler_index);
    }
    // Hand-built Program descriptors pick the variant from encoded_id.
    return slot_for(registry, instruction.kind,
                    static_cast<uint8_t>(handler.encoded_id % VARIANT_COUNT));
}

void encode_operands(FieldEncoder& encoder, uint64_t salt, uint32_t index,
                     uint8_t slot, const Program& program,
                     const Instruction& instruction) {
    uint32_t field = 0;
    auto put = [&](unsigned width, uint64_t value) {
        encoder.put(slot, index, field++, width, value);
    };
    if (static_cast<size_t>(instruction.kind) >= static_cast<size_t>(Kind::Count)) {
        throw Error("invalid VM handler kind");
    }
    switch (wire_form_of(instruction.kind)) {
        case WireForm::Imm64: {
            uint32_t lo = static_cast<uint32_t>(instruction.immediate & 0xFFFFFFFFULL);
            uint32_t hi = static_cast<uint32_t>(instruction.immediate >> 32);
            uint32_t r_lo = share_for_field(salt, slot, index, field);
            put(32, r_lo);
            put(32, static_cast<uint32_t>(lo - r_lo));
            uint32_t r_hi = share_for_field(salt, slot, index, field);
            put(32, r_hi);
            put(32, static_cast<uint32_t>(hi - r_hi));
            break;
        }
        case WireForm::Reg1:
            if (instruction.registers[0] >= program.register_count) {
                throw Error("VM register operand is out of range");
            }
            put(8, instruction.registers[0]);
            break;
        case WireForm::Reg3:
            for (uint8_t reg : instruction.registers) {
                if (reg >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
                put(8, reg);
            }
            break;
        case WireForm::Target:
            if (instruction.target >= program.instructions.size()) {
                throw Error("VM branch target is out of range");
            }
            put(32, instruction.target);
            break;
        case WireForm::None:
            break;
    }
}

void decode_operands(FieldDecoder& decoder, uint32_t index, uint8_t slot,
                     Program& program, Instruction& instruction,
                     uint32_t instruction_count) {
    uint32_t field = 0;
    auto get = [&](unsigned width) -> uint64_t {
        return decoder.get(slot, index, field++, width);
    };
    if (static_cast<size_t>(instruction.kind) >= static_cast<size_t>(Kind::Count)) {
        throw Error("invalid VM handler kind");
    }
    switch (wire_form_of(instruction.kind)) {
        case WireForm::Imm64: {
            uint32_t a = static_cast<uint32_t>(get(32));
            uint32_t b = static_cast<uint32_t>(get(32));
            uint32_t lo = static_cast<uint32_t>(a + b);
            uint32_t c = static_cast<uint32_t>(get(32));
            uint32_t d = static_cast<uint32_t>(get(32));
            uint32_t hi = static_cast<uint32_t>(c + d);
            instruction.immediate =
                static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
            break;
        }
        case WireForm::Reg1:
            instruction.registers[0] = static_cast<uint8_t>(get(8));
            if (instruction.registers[0] >= program.register_count) {
                throw Error("VM register operand is out of range");
            }
            break;
        case WireForm::Reg3:
            for (int r = 0; r < 3; ++r) {
                instruction.registers[r] = static_cast<uint8_t>(get(8));
                if (instruction.registers[r] >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
            }
            break;
        case WireForm::Target: {
            uint32_t target = static_cast<uint32_t>(get(32));
            if (target >= instruction_count) {
                throw Error("VM branch target is out of range");
            }
            instruction.target = target;
            break;
        }
        case WireForm::None:
            break;
    }
}

// ---------------------------------------------------------------------------
// Tajimari JIT handler stubs (per-program native handler generation)
// ---------------------------------------------------------------------------
//
// For each protected program, Tajimari emits a unique native handler stub per
// opaque handler slot seeded from the program's encoding salt. Core stack and
// ALU operations execute directly inside generated ARM64/x86-64 stubs; all
// stubs materialize an opaque per-slot verification token surrounded by
// randomized junk instructions and are consulted on every VM step.

// Operand/state view passed to generated Tajimari JIT handler stubs. The field
// offsets are read directly by emitted ARM64/x86-64 machine code.
struct NativeHandlerArgs {
    uint64_t* registers;   // offset 0
    uint64_t* stack_data;  // offset 8
    uint64_t* stack_size;  // offset 16
    uint64_t* flags;       // offset 24
    uint64_t immediate;    // offset 32
    uint64_t target;       // offset 40
    uint64_t r0;           // offset 48
    uint64_t r1;           // offset 56
    uint64_t r2;           // offset 64
};

using NativeHandlerFunction = uint64_t (*)(NativeHandlerArgs*);

struct ThreadedStep {
    NativeHandlerFunction fn;  // offset 0
    uint64_t expected_token;   // offset 8
    uint64_t immediate;        // offset 16
    uint64_t r0;               // offset 24
    uint64_t r1;               // offset 32
    uint64_t r2;               // offset 40
};
static_assert(sizeof(ThreadedStep) == 48, "ThreadedStep layout");

struct ThreadedRunState {
    NativeHandlerArgs* args;    // offset 0
    const ThreadedStep* steps;  // offset 8
    uint64_t count;             // offset 16
};
static_assert(sizeof(ThreadedRunState) == 24, "ThreadedRunState layout");

using ThreadedRunnerFunction = uint64_t (*)(ThreadedRunState*);

struct NativeHandlerTable {
    void* code = nullptr;
    size_t code_size = 0;
    std::array<NativeHandlerFunction, SLOT_COUNT> thunks{};
    std::array<NativeHandlerFunction, SLOT_COUNT> check_thunks{};
    ThreadedRunnerFunction threaded_runner = nullptr;
    std::array<uint64_t, SLOT_COUNT> tokens{};
    std::array<Kind, SLOT_COUNT> kinds{};
    std::array<bool, SLOT_COUNT> native_semantics{};

    ~NativeHandlerTable() {
        if (code != nullptr) {
            platform::free_executable_code(code, code_size);
        }
    }
};

#if defined(__aarch64__) || defined(_M_ARM64) || \
    defined(__x86_64__) || defined(_M_X64)

constexpr uint64_t kHandlerCodeSecret = 0xE7D4B9F21A6C5307ULL;
constexpr uint64_t kHandlerTokenSecret = 0x2C9F5B7E4A1D8033ULL;
constexpr size_t THUNK_STRIDE = 512;

bool is_direct_memory_kind(Kind kind) {
    return (kind >= Kind::Load8 && kind <= Kind::Load64) ||
           (kind >= Kind::Store8 && kind <= Kind::Store64);
}

bool is_native_semantic_kind(Kind kind) {
    switch (kind) {
        case Kind::PushImm:
        case Kind::PushReg:
        case Kind::PopReg:
        case Kind::Nop:
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64:
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64:
        case Kind::Add:
        case Kind::Sub:
        case Kind::Xor:
        case Kind::And:
        case Kind::Or:
        case Kind::Nor:
        case Kind::Nand:
        case Kind::Shl:
        case Kind::Shr:
        case Kind::Sar:
        case Kind::Rol:
        case Kind::Ror:
        case Kind::Mul:
            return true;
        default:
            return false;
    }
}

#if defined(__aarch64__) || defined(_M_ARM64)
struct Arm64Emitter {
    std::vector<uint8_t>& code;

    void word(uint32_t insn) { append_u32(code, insn); }

    void mov_imm(uint8_t rd, uint64_t value) {
        uint16_t chunk0 = static_cast<uint16_t>(value & 0xFFFFULL);
        word(0xD2800000U | (static_cast<uint32_t>(chunk0) << 5) | rd);
        for (uint32_t hw = 1; hw < 4; ++hw) {
            uint16_t chunk =
                static_cast<uint16_t>((value >> (hw * 16U)) & 0xFFFFULL);
            if (chunk != 0) {
                word(0xF2800000U | (hw << 21) |
                     (static_cast<uint32_t>(chunk) << 5) | rd);
            }
        }
    }

    void rrr(uint32_t base, uint8_t rd, uint8_t rn, uint8_t rm) {
        word(base | (static_cast<uint32_t>(rm) << 16) |
             (static_cast<uint32_t>(rn) << 5) | rd);
    }

    void ldr(uint8_t rt, uint8_t rn, uint32_t offset) {
        word(0xF9400000U | ((offset / 8U) << 10) |
             (static_cast<uint32_t>(rn) << 5) | rt);
    }

    void str(uint8_t rt, uint8_t rn, uint32_t offset) {
        word(0xF9000000U | ((offset / 8U) << 10) |
             (static_cast<uint32_t>(rn) << 5) | rt);
    }

    void ldr_index(uint8_t rt, uint8_t rn, uint8_t rm) {
        rrr(0xF8607800U, rt, rn, rm);
    }

    void str_index(uint8_t rt, uint8_t rn, uint8_t rm) {
        rrr(0xF8207800U, rt, rn, rm);
    }

    void add_shifted(uint8_t rd, uint8_t rn, uint8_t rm, uint32_t shift) {
        rrr(0x8B000000U | (shift << 10), rd, rn, rm);
    }

    void add_imm(uint8_t rd, uint8_t rn, uint32_t imm) {
        word(0x91000000U | (imm << 10) | (static_cast<uint32_t>(rn) << 5) | rd);
    }

    void sub_imm(uint8_t rd, uint8_t rn, uint32_t imm) {
        word(0xD1000000U | (imm << 10) | (static_cast<uint32_t>(rn) << 5) | rd);
    }

    void mvn(uint8_t rd, uint8_t rm) {
        word(0xAA2003E0U | (static_cast<uint32_t>(rm) << 16) | rd);
    }

    void ret() { word(0xD65F03C0U); }

    void junk(uint64_t& rng) {
        static constexpr uint32_t kJunkAlu[] = {
            0x8B000000U, 0xCB000000U, 0xCA000000U,
        };
        unsigned count = 2U + static_cast<unsigned>(splitmix64(rng) % 6U);
        for (unsigned i = 0; i < count; ++i) {
            uint64_t r = splitmix64(rng);
            unsigned kind = static_cast<unsigned>(r % 5U);
            uint8_t rd = static_cast<uint8_t>(1U + ((r >> 8) % 7U));
            uint8_t rn = static_cast<uint8_t>(1U + ((r >> 12) % 7U));
            uint8_t rm = static_cast<uint8_t>(1U + ((r >> 16) % 7U));
            if (kind == 0) {
                uint16_t imm = static_cast<uint16_t>(r >> 20);
                word(0xD2800000U | (static_cast<uint32_t>(imm) << 5) | rd);
            } else if (kind <= 3) {
                rrr(kJunkAlu[kind - 1], rd, rn, rm);
            } else {
                word(0xD503201FU);  // NOP
            }
        }
    }
};

void emit_native_handler_thunk(std::vector<uint8_t>& code, uint64_t value,
                               uint64_t& rng) {
    Arm64Emitter emit{code};
    emit.junk(rng);
    uint64_t r = splitmix64(rng);
    unsigned mode = static_cast<unsigned>(r % 4U);
    uint64_t operand_a = value;
    uint32_t op_base = 0;
    if (mode == 0) {
        operand_a = value ^ r;
        op_base = 0xCA000000U;  // EOR
    } else if (mode == 1) {
        operand_a = value - r;
        op_base = 0x8B000000U;  // ADD
    } else if (mode == 2) {
        operand_a = value + r;
        op_base = 0xCB000000U;  // SUB
    }
    emit.mov_imm(0, operand_a);
    if (mode != 3U) {
        emit.mov_imm(1, r);
        emit.rrr(op_base, 0, 0, 1);
    }
    emit.ret();
}

void emit_native_semantic_thunk(std::vector<uint8_t>& code, Kind kind,
                                uint64_t token, uint64_t& rng) {
    Arm64Emitter emit{code};
    emit.junk(rng);

    constexpr uint8_t args = 0;
    constexpr uint8_t regs = 1;
    constexpr uint8_t stack_data = 2;
    constexpr uint8_t stack_size_ptr = 3;
    constexpr uint8_t index = 4;
    constexpr uint8_t value = 5;
    constexpr uint8_t other = 6;
    constexpr uint8_t temp = 7;

    switch (kind) {
        case Kind::PushImm:
            emit.ldr(stack_data, args, 8);
            emit.ldr(stack_size_ptr, args, 16);
            emit.ldr(index, stack_size_ptr, 0);
            emit.ldr(value, args, 32);
            emit.add_shifted(temp, stack_data, index, 3);
            emit.str(value, temp, 0);
            emit.add_imm(index, index, 1);
            emit.str(index, stack_size_ptr, 0);
            break;
        case Kind::PushReg:
            emit.ldr(regs, args, 0);
            emit.ldr(stack_data, args, 8);
            emit.ldr(stack_size_ptr, args, 16);
            emit.ldr(index, stack_size_ptr, 0);
            emit.ldr(value, args, 48);
            emit.ldr_index(value, regs, value);
            emit.add_shifted(temp, stack_data, index, 3);
            emit.str(value, temp, 0);
            emit.add_imm(index, index, 1);
            emit.str(index, stack_size_ptr, 0);
            break;
        case Kind::PopReg:
            emit.ldr(regs, args, 0);
            emit.ldr(stack_data, args, 8);
            emit.ldr(stack_size_ptr, args, 16);
            emit.ldr(index, stack_size_ptr, 0);
            emit.sub_imm(index, index, 1);
            emit.str(index, stack_size_ptr, 0);
            emit.ldr_index(value, stack_data, index);
            emit.ldr(other, args, 48);
            emit.str_index(value, regs, other);
            break;
        case Kind::Nop:
            break;
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64: {
            // regs[r0] = *(uintN_t*)(regs[r1] + regs[r2])
            emit.ldr(regs, args, 0);
            emit.ldr(index, args, 56);          // r1
            emit.ldr_index(index, regs, index); // regs[r1]
            emit.ldr(value, args, 64);          // r2
            emit.ldr_index(value, regs, value); // regs[r2]
            emit.rrr(0x8B000000U, index, index, value);  // addr = x4
            if (kind == Kind::Load8) emit.word(0x39400086U);       // LDRB W6, [X4]
            else if (kind == Kind::Load16) emit.word(0x79400086U); // LDRH W6, [X4]
            else if (kind == Kind::Load32) emit.word(0xB9400086U); // LDR  W6, [X4]
            else emit.word(0xF9400086U);                           // LDR  X6, [X4]
            emit.ldr(temp, args, 48);           // r0
            emit.str_index(other, regs, temp);  // regs[r0] = x6
            break;
        }
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64: {
            // *(uintN_t*)(regs[r0] + regs[r2]) = regs[r1]
            emit.ldr(regs, args, 0);
            emit.ldr(index, args, 48);          // r0
            emit.ldr_index(index, regs, index); // regs[r0]
            emit.ldr(value, args, 64);          // r2
            emit.ldr_index(value, regs, value); // regs[r2]
            emit.rrr(0x8B000000U, index, index, value);  // addr = x4
            emit.ldr(other, args, 56);          // r1
            emit.ldr_index(other, regs, other); // x6 = regs[r1]
            if (kind == Kind::Store8) emit.word(0x39000086U);       // STRB W6, [X4]
            else if (kind == Kind::Store16) emit.word(0x79000086U); // STRH W6, [X4]
            else if (kind == Kind::Store32) emit.word(0xB9000086U); // STR  W6, [X4]
            else emit.word(0xF9000086U);                            // STR  X6, [X4]
            break;
        }
        default: {
            if (!is_native_semantic_kind(kind)) {
                break;
            }
            emit.ldr(stack_data, args, 8);
            emit.ldr(stack_size_ptr, args, 16);
            emit.ldr(index, stack_size_ptr, 0);
            emit.sub_imm(index, index, 2);
            emit.ldr_index(value, stack_data, index);
            emit.add_imm(temp, index, 1);
            emit.ldr_index(other, stack_data, temp);
            switch (kind) {
                case Kind::Add:  emit.rrr(0x8B000000U, value, value, other); break;
                case Kind::Sub:  emit.rrr(0xCB000000U, value, value, other); break;
                case Kind::Xor:  emit.rrr(0xCA000000U, value, value, other); break;
                case Kind::And:  emit.rrr(0x8A000000U, value, value, other); break;
                case Kind::Or:   emit.rrr(0xAA000000U, value, value, other); break;
                case Kind::Nor:
                    emit.rrr(0xAA000000U, value, value, other);
                    emit.mvn(value, value);
                    break;
                case Kind::Nand:
                    emit.rrr(0x8A000000U, value, value, other);
                    emit.mvn(value, value);
                    break;
                case Kind::Shl:  emit.rrr(0x9AC02000U, value, value, other); break;
                case Kind::Shr:  emit.rrr(0x9AC02400U, value, value, other); break;
                case Kind::Sar:  emit.rrr(0x9AC02800U, value, value, other); break;
                case Kind::Ror:  emit.rrr(0x9AC02C00U, value, value, other); break;
                case Kind::Rol:
                    emit.rrr(0xCB000000U, temp, 31, other);  // neg temp, other
                    emit.rrr(0x9AC02C00U, value, value, temp);
                    break;
                case Kind::Mul:  emit.rrr(0x9B007C00U, value, value, other); break;
                default:         break;
            }
            emit.str_index(value, stack_data, index);
            emit.add_imm(index, index, 1);
            emit.str(index, stack_size_ptr, 0);
            break;
        }
    }
    emit.mov_imm(0, token);
    emit.ret();
}

void emit_threaded_runner(std::vector<uint8_t>& code) {
    Arm64Emitter emit{code};
    // Prologue: save x29, x30, x19..x23 (64-byte frame, 16-byte aligned).
    emit.word(0xA9BC7BFDU);  // stp x29, x30, [sp, #-64]!
    emit.word(0xA90153F3U);  // stp x19, x20, [sp, #16]
    emit.word(0xA9025BF5U);  // stp x21, x22, [sp, #32]
    emit.word(0xF9001BF7U);  // str x23, [sp, #48]

    emit.ldr(19, 0, 0);      // x19 = state->args
    emit.ldr(20, 0, 8);      // x20 = state->steps
    emit.ldr(21, 0, 16);     // x21 = state->count

    // Loop (word 7):
    emit.word(0xB4000000U | (18U << 5) | 21U);  // cbz x21, done_ok (+18 words)
    emit.ldr(22, 20, 0);     // x22 = step->fn
    emit.ldr(23, 20, 8);     // x23 = step->expected_token
    emit.ldr(8, 20, 16);     // step->immediate
    emit.str(8, 19, 32);     // args->immediate
    emit.ldr(8, 20, 24);     // step->r0
    emit.str(8, 19, 48);     // args->r0
    emit.ldr(8, 20, 32);     // step->r1
    emit.str(8, 19, 56);     // args->r1
    emit.ldr(8, 20, 40);     // step->r2
    emit.str(8, 19, 64);     // args->r2
    emit.word(0xAA1303E0U);  // mov x0, x19
    emit.word(0xD63F02C0U);  // blr x22
    emit.word(0xEB17001FU);  // cmp x0, x23
    emit.word(0x54000001U | (6U << 5));  // b.ne fail (+6 words)
    emit.add_imm(20, 20, 48);
    emit.sub_imm(21, 21, 1);
    emit.word(0x14000000U | (static_cast<uint32_t>(-17) & 0x03FFFFFFU));  // b loop

    // done_ok (word 25):
    emit.word(0xD2800020U);  // mov x0, #1
    emit.word(0x14000002U);  // b epilogue (+2 words)
    // fail (word 27):
    emit.word(0xD2800000U);  // mov x0, #0
    // epilogue (word 28):
    emit.word(0xF9401BF7U);  // ldr x23, [sp, #48]
    emit.word(0xA9425BF5U);  // ldp x21, x22, [sp, #32]
    emit.word(0xA94153F3U);  // ldp x19, x20, [sp, #16]
    emit.word(0xA8C47BFDU);  // ldp x29, x30, [sp], #64
    emit.ret();
}
#else
struct X86Emitter {
    std::vector<uint8_t>& code;

    void byte(uint8_t value) { code.push_back(value); }

    void rex(uint8_t reg, uint8_t index, uint8_t base) {
        byte(static_cast<uint8_t>(0x48U | ((reg >= 8) ? 0x04U : 0U) |
                                  ((index >= 8) ? 0x02U : 0U) |
                                  ((base >= 8) ? 0x01U : 0U)));
    }

    void mov_imm64(uint8_t reg, uint64_t value) {
        rex(0, 0, reg);
        byte(static_cast<uint8_t>(0xB8U + (reg & 7U)));
        append_u64(code, value);
    }

    void rr(uint8_t opcode, uint8_t dst, uint8_t src) {
        rex(src, 0, dst);
        byte(opcode);
        byte(static_cast<uint8_t>(0xC0U | ((src & 7U) << 3) | (dst & 7U)));
    }

    void mov_rr(uint8_t dst, uint8_t src) { rr(0x89, dst, src); }

    void reg_ext(uint8_t opcode, uint8_t extension, uint8_t reg) {
        rex(0, 0, reg);
        byte(opcode);
        byte(static_cast<uint8_t>(0xC0U | ((extension & 7U) << 3) | (reg & 7U)));
    }

    void alu_imm8(uint8_t extension, uint8_t reg, uint8_t value) {
        reg_ext(0x83, extension, reg);
        byte(value);
    }

    void emit_disp(uint8_t mod, int32_t disp) {
        if (mod == 1) {
            byte(static_cast<uint8_t>(static_cast<int8_t>(disp)));
        } else if (mod == 2) {
            append_u32(code, static_cast<uint32_t>(disp));
        }
    }

    static uint8_t disp_mod(int32_t disp, bool allow_zero) {
        if (disp == 0 && allow_zero) return 0;
        if (disp >= -128 && disp <= 127) return 1;
        return 2;
    }

    void mov_disp(bool load, uint8_t reg, uint8_t base, int32_t disp) {
        rex(reg, 0, base);
        byte(load ? 0x8B : 0x89);
        uint8_t mod = disp_mod(disp, (base & 7U) != 5U);
        byte(static_cast<uint8_t>((mod << 6) | ((reg & 7U) << 3) | (base & 7U)));
        if ((base & 7U) == 4U) {
            // RSP (4) and R12 (12) require a SIB byte (scale=0, index=none, base=4).
            byte(0x24);
        }
        emit_disp(mod, disp);
    }

    void load_disp(uint8_t dst, uint8_t base, int32_t disp) {
        mov_disp(true, dst, base, disp);
    }

    void store_disp(uint8_t base, int32_t disp, uint8_t src) {
        mov_disp(false, src, base, disp);
    }

    void mov_sib(bool load, uint8_t reg, uint8_t base, uint8_t index,
                 int32_t disp) {
        rex(reg, index, base);
        byte(load ? 0x8B : 0x89);
        uint8_t mod = disp_mod(disp, (base & 7U) != 5U);
        byte(static_cast<uint8_t>((mod << 6) | ((reg & 7U) << 3) | 4U));
        byte(static_cast<uint8_t>((3U << 6) | ((index & 7U) << 3) | (base & 7U)));
        emit_disp(mod, disp);
    }

    void junk(uint64_t& rng) {
        static constexpr uint8_t kDeadRegs[] = {1, 2, 8, 9, 10, 11};
        static constexpr uint8_t kAluOps[] = {0x31, 0x01, 0x29, 0x21, 0x09};
        unsigned count = 2U + static_cast<unsigned>(splitmix64(rng) % 6U);
        for (unsigned i = 0; i < count; ++i) {
            uint64_t r = splitmix64(rng);
            unsigned kind = static_cast<unsigned>(r % 4U);
            uint8_t a = kDeadRegs[(r >> 8) % 6U];
            uint8_t b = kDeadRegs[(r >> 12) % 6U];
            if (kind == 0) {
                mov_imm64(a, r);
            } else if (kind == 1) {
                rr(kAluOps[(r >> 16) % 5U], a, b);
            } else if (kind == 2) {
                rr(0x31, a, a);
            } else {
                byte(0x90);  // NOP
            }
        }
    }
};

void emit_native_handler_thunk(std::vector<uint8_t>& code, uint64_t value,
                               uint64_t& rng) {
    X86Emitter emit{code};
    emit.junk(rng);
    uint64_t r = splitmix64(rng);
    unsigned mode = static_cast<unsigned>(r % 5U);
    if (mode == 0) {
        emit.mov_imm64(0, value);
    } else if (mode == 1) {
        emit.mov_imm64(0, value ^ r);
        emit.mov_imm64(1, r);
        emit.rr(0x31, 0, 1);  // XOR
    } else if (mode == 2) {
        emit.mov_imm64(0, value - r);
        emit.mov_imm64(1, r);
        emit.rr(0x01, 0, 1);  // ADD
    } else if (mode == 3) {
        emit.mov_imm64(0, value + r);
        emit.mov_imm64(1, r);
        emit.rr(0x29, 0, 1);  // SUB
    } else {
        emit.mov_imm64(0, ~value);
        emit.reg_ext(0xF7, 2, 0);  // NOT RAX
    }
    emit.byte(0xC3);  // RET
}

void emit_native_semantic_thunk(std::vector<uint8_t>& code, Kind kind,
                                uint64_t token, uint64_t& rng) {
    X86Emitter emit{code};
#ifdef _WIN32
    constexpr uint8_t args_register = 1;  // RCX
#else
    constexpr uint8_t args_register = 7;  // RDI
#endif
    constexpr uint8_t args = 11;
    emit.mov_rr(args, args_register);

    switch (kind) {
        case Kind::PushImm: {
            constexpr uint8_t stack_data = 8;
            constexpr uint8_t size_ptr = 9;
            emit.load_disp(stack_data, args, 8);
            emit.load_disp(size_ptr, args, 16);
            emit.load_disp(0, size_ptr, 0);       // RAX = count
            emit.load_disp(2, args, 32);          // RDX = immediate
            emit.mov_sib(false, 2, stack_data, 0, 0);
            emit.reg_ext(0xFF, 0, 0);             // inc RAX
            emit.store_disp(size_ptr, 0, 0);
            break;
        }
        case Kind::PushReg: {
            constexpr uint8_t regs = 8;
            constexpr uint8_t stack_data = 9;
            constexpr uint8_t size_ptr = 10;
            emit.load_disp(regs, args, 0);
            emit.load_disp(stack_data, args, 8);
            emit.load_disp(size_ptr, args, 16);
            emit.load_disp(0, size_ptr, 0);       // RAX = count
            emit.load_disp(1, args, 48);          // RCX = r0
            emit.mov_sib(true, 1, regs, 1, 0);    // RCX = regs[r0]
            emit.mov_sib(false, 1, stack_data, 0, 0);
            emit.reg_ext(0xFF, 0, 0);             // inc RAX
            emit.store_disp(size_ptr, 0, 0);
            break;
        }
        case Kind::PopReg: {
            constexpr uint8_t regs = 8;
            constexpr uint8_t stack_data = 9;
            constexpr uint8_t size_ptr = 10;
            emit.load_disp(regs, args, 0);
            emit.load_disp(stack_data, args, 8);
            emit.load_disp(size_ptr, args, 16);
            emit.load_disp(0, size_ptr, 0);       // RAX = count
            emit.reg_ext(0xFF, 1, 0);             // dec RAX
            emit.store_disp(size_ptr, 0, 0);
            emit.mov_sib(true, 1, stack_data, 0, 0);  // RCX = stack[count]
            emit.load_disp(2, args, 48);              // RDX = r0
            emit.mov_sib(false, 1, regs, 2, 0);       // regs[r0] = RCX
            break;
        }
        case Kind::Nop:
            break;
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64: {
            // regs[r0] = *(uintN_t*)(regs[r1] + regs[r2])
            emit.load_disp(9, args, 0);          // r9 = regs
            emit.load_disp(8, args, 56);         // r8 = r1
            emit.mov_sib(true, 8, 9, 8, 0);      // r8 = regs[r1]
            emit.load_disp(10, args, 64);        // r10 = r2
            emit.mov_sib(true, 10, 9, 10, 0);    // r10 = regs[r2]
            emit.rr(0x01, 8, 10);                // r8 += r10 (addr)
            if (kind == Kind::Load8) {
                emit.byte(0x41); emit.byte(0x0F); emit.byte(0xB6); emit.byte(0x00);
            } else if (kind == Kind::Load16) {
                emit.byte(0x41); emit.byte(0x0F); emit.byte(0xB7); emit.byte(0x00);
            } else if (kind == Kind::Load32) {
                emit.byte(0x41); emit.byte(0x8B); emit.byte(0x00);
            } else {
                emit.byte(0x49); emit.byte(0x8B); emit.byte(0x00);
            }
            emit.load_disp(10, args, 48);        // r10 = r0
            emit.mov_sib(false, 0, 9, 10, 0);    // regs[r0] = rax
            break;
        }
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64: {
            // *(uintN_t*)(regs[r0] + regs[r2]) = regs[r1]
            emit.load_disp(9, args, 0);          // r9 = regs
            emit.load_disp(8, args, 48);         // r8 = r0
            emit.mov_sib(true, 8, 9, 8, 0);      // r8 = regs[r0]
            emit.load_disp(10, args, 64);        // r10 = r2
            emit.mov_sib(true, 10, 9, 10, 0);    // r10 = regs[r2]
            emit.rr(0x01, 8, 10);                // r8 += r10 (addr)
            emit.load_disp(10, args, 56);        // r10 = r1
            emit.mov_sib(true, 0, 9, 10, 0);     // rax = regs[r1]
            if (kind == Kind::Store8) {
                emit.byte(0x41); emit.byte(0x88); emit.byte(0x00);
            } else if (kind == Kind::Store16) {
                emit.byte(0x66); emit.byte(0x41); emit.byte(0x89); emit.byte(0x00);
            } else if (kind == Kind::Store32) {
                emit.byte(0x41); emit.byte(0x89); emit.byte(0x00);
            } else {
                emit.byte(0x49); emit.byte(0x89); emit.byte(0x00);
            }
            break;
        }
        default: {
            if (!is_native_semantic_kind(kind)) {
                break;
            }
            constexpr uint8_t stack_data = 8;
            constexpr uint8_t size_ptr = 9;
            constexpr uint8_t index = 10;
            emit.load_disp(stack_data, args, 8);
            emit.load_disp(size_ptr, args, 16);
            emit.load_disp(0, size_ptr, 0);       // RAX = count
            emit.alu_imm8(5, 0, 2);               // sub RAX, 2
            emit.mov_rr(index, 0);                // R10 = index a
            emit.mov_sib(true, 0, stack_data, index, 0);
            emit.mov_sib(true, 1, stack_data, index, 8);
            switch (kind) {
                case Kind::Add:  emit.rr(0x01, 0, 1); break;
                case Kind::Sub:  emit.rr(0x29, 0, 1); break;
                case Kind::Xor:  emit.rr(0x31, 0, 1); break;
                case Kind::And:  emit.rr(0x21, 0, 1); break;
                case Kind::Or:   emit.rr(0x09, 0, 1); break;
                case Kind::Nor:
                    emit.rr(0x09, 0, 1);
                    emit.reg_ext(0xF7, 2, 0);
                    break;
                case Kind::Nand:
                    emit.rr(0x21, 0, 1);
                    emit.reg_ext(0xF7, 2, 0);
                    break;
                case Kind::Shl:  emit.reg_ext(0xD3, 4, 0); break;
                case Kind::Shr:  emit.reg_ext(0xD3, 5, 0); break;
                case Kind::Sar:  emit.reg_ext(0xD3, 7, 0); break;
                case Kind::Rol:  emit.reg_ext(0xD3, 0, 0); break;
                case Kind::Ror:  emit.reg_ext(0xD3, 1, 0); break;
                case Kind::Mul:  emit.reg_ext(0xF7, 4, 1); break;
                default:         break;
            }
            emit.mov_sib(false, 0, stack_data, index, 0);
            emit.reg_ext(0xFF, 0, index);  // inc R10
            emit.store_disp(size_ptr, 0, index);
            break;
        }
    }
    emit.mov_imm64(0, token);
    emit.junk(rng);
    emit.byte(0xC3);  // RET
}

void emit_threaded_runner(std::vector<uint8_t>& code) {
    X86Emitter emit{code};
    auto push_r = [&](uint8_t r) {
        if (r >= 8) emit.byte(0x41);
        emit.byte(static_cast<uint8_t>(0x50 + (r & 7U)));
    };
    auto pop_r = [&](uint8_t r) {
        if (r >= 8) emit.byte(0x41);
        emit.byte(static_cast<uint8_t>(0x58 + (r & 7U)));
    };
    // Save 5 callee-saved regs (40B + 8B ret = 48B, 16-byte aligned).
    for (uint8_t r : {uint8_t{3}, uint8_t{12}, uint8_t{13}, uint8_t{14}, uint8_t{15}}) {
        push_r(r);
    }
#ifdef _WIN32
    emit.alu_imm8(5, 4, 32);  // sub rsp, 32 (shadow space)
    constexpr uint8_t arg_reg = 1;  // RCX
#else
    constexpr uint8_t arg_reg = 7;  // RDI
#endif
    emit.load_disp(12, arg_reg, 0);   // r12 = state->args
    emit.load_disp(13, arg_reg, 8);   // r13 = state->steps
    emit.load_disp(14, arg_reg, 16);  // r14 = state->count

    const size_t loop_off = code.size();
    // test r14, r14; jz done_ok
    emit.byte(0x4D); emit.byte(0x85); emit.byte(0xF6);
    emit.byte(0x0F); emit.byte(0x84);
    const size_t jz_patch = code.size();
    append_u32(code, 0);

    emit.load_disp(3, 13, 0);         // rbx = step->fn
    emit.load_disp(15, 13, 8);        // r15 = step->expected_token
    emit.load_disp(0, 13, 16); emit.store_disp(12, 32, 0);  // immediate
    emit.load_disp(0, 13, 24); emit.store_disp(12, 48, 0);  // r0
    emit.load_disp(0, 13, 32); emit.store_disp(12, 56, 0);  // r1
    emit.load_disp(0, 13, 40); emit.store_disp(12, 64, 0);  // r2
    emit.mov_rr(arg_reg, 12);         // arg0 = args
    // call rbx
    emit.byte(0xFF); emit.byte(0xD3);
    // cmp rax, r15; jne fail
    emit.byte(0x4C); emit.byte(0x39); emit.byte(0xF8);
    emit.byte(0x0F); emit.byte(0x85);
    const size_t jne_patch = code.size();
    append_u32(code, 0);

    emit.alu_imm8(0, 13, 48);         // add r13, 48
    emit.reg_ext(0xFF, 1, 14);        // dec r14
    emit.byte(0xE9);                  // jmp loop_off
    const int32_t back_disp = static_cast<int32_t>(
        static_cast<int64_t>(loop_off) - static_cast<int64_t>(code.size() + 4));
    append_u32(code, static_cast<uint32_t>(back_disp));

    const size_t ok_off = code.size();
    const int32_t jz_disp = static_cast<int32_t>(
        static_cast<int64_t>(ok_off) - static_cast<int64_t>(jz_patch + 4));
    std::memcpy(code.data() + jz_patch, &jz_disp, 4);
    emit.mov_imm64(0, 1);
    emit.byte(0xEB); emit.byte(2);    // jmp +2 (skip xor eax, eax)

    const size_t fail_off = code.size();
    const int32_t jne_disp = static_cast<int32_t>(
        static_cast<int64_t>(fail_off) - static_cast<int64_t>(jne_patch + 4));
    std::memcpy(code.data() + jne_patch, &jne_disp, 4);
    emit.byte(0x31); emit.byte(0xC0); // xor eax, eax

#ifdef _WIN32
    emit.alu_imm8(0, 4, 32);  // add rsp, 32
#endif
    for (uint8_t r : {uint8_t{15}, uint8_t{14}, uint8_t{13}, uint8_t{12}, uint8_t{3}}) {
        pop_r(r);
    }
    emit.byte(0xC3);
}
#endif

std::shared_ptr<NativeHandlerTable> build_native_handler_table(uint64_t salt) {
    constexpr size_t total_size = (SLOT_COUNT * 2 + 1) * THUNK_STRIDE;
    void* memory = platform::allocate_executable_code(total_size);
    if (memory == nullptr) {
        return nullptr;
    }
    auto table = std::make_shared<NativeHandlerTable>();
    table->code = memory;
    table->code_size = total_size;

    auto install_thunk = [&](size_t region_index,
                             const std::vector<uint8_t>& bytes,
                             const char* overflow_error) -> NativeHandlerFunction {
        if (bytes.size() > THUNK_STRIDE) {
            throw Error(overflow_error);
        }
        uint8_t* destination =
            static_cast<uint8_t*>(memory) + region_index * THUNK_STRIDE;
        std::memcpy(destination, bytes.data(), bytes.size());
        return reinterpret_cast<NativeHandlerFunction>(destination);
    };

    SlotRegistry registry = build_slot_registry(salt);
    std::vector<uint8_t> scratch;
    scratch.reserve(THUNK_STRIDE);

    for (size_t slot = 0; slot < SLOT_COUNT; ++slot) {
        // Each native stub returns an opaque per-program token; the mapping
        // token -> semantic handler kind exists only in the runtime table,
        // never as a literal kind id inside the generated native code.
        uint64_t token = mix64(
            kHandlerTokenSecret ^ salt ^
            (static_cast<uint64_t>(slot) + 1) * 0xC2B2AE3D27D4EB4FULL);
        Kind kind = registry[slot].kind;
        bool semantic = is_native_semantic_kind(kind);
        table->tokens[slot] = token;
        table->kinds[slot] = kind;
        table->native_semantics[slot] = semantic;

        uint64_t check_rng = mix64(
            kHandlerCodeSecret ^ salt ^
            (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL);
        scratch.clear();
        emit_native_handler_thunk(scratch, token, check_rng);
        table->check_thunks[slot] = install_thunk(
            SLOT_COUNT + slot, scratch,
            "native VM handler stub exceeds slot stride");

        uint64_t semantic_rng = mix64(
            kHandlerCodeSecret ^ salt ^
            (static_cast<uint64_t>(slot) + 1) * 0xD6E8FEB86659FD93ULL);
        scratch.clear();
        if (semantic) {
            emit_native_semantic_thunk(scratch, kind, token, semantic_rng);
        } else {
            emit_native_handler_thunk(scratch, token, semantic_rng);
        }
        table->thunks[slot] = install_thunk(
            slot, scratch,
            "native VM semantic handler stub exceeds slot stride");
    }
    scratch.clear();
    emit_threaded_runner(scratch);
    if (scratch.size() > THUNK_STRIDE) {
        throw Error("native VM threaded runner exceeds slot stride");
    }
    uint8_t* runner_dst =
        static_cast<uint8_t*>(memory) + (SLOT_COUNT * 2) * THUNK_STRIDE;
    std::memcpy(runner_dst, scratch.data(), scratch.size());
    table->threaded_runner =
        reinterpret_cast<ThreadedRunnerFunction>(runner_dst);
    platform::seal_executable_code(memory, total_size);
    return table;
}

std::shared_ptr<NativeHandlerTable> native_handler_table_for(uint64_t salt) {
    // Fast thread-local cache avoids taking the global cache mutex on every
    // VM execution, which also keeps re-entrant signal-handler callbacks from
    // contending with a mutex held by the interrupted interpreter.
    static thread_local uint64_t last_salt = 0;
    static thread_local std::shared_ptr<NativeHandlerTable> last_table;
    if (salt == last_salt && last_table != nullptr) {
        return last_table;
    }
    static std::mutex mutex;
    static std::unordered_map<uint64_t, std::shared_ptr<NativeHandlerTable>>
        cache;
    std::lock_guard<std::mutex> lock(mutex);
    std::shared_ptr<NativeHandlerTable> table;
    if (auto it = cache.find(salt); it != cache.end()) {
        table = it->second;
    } else {
        if (cache.size() >= 64) {
            cache.clear();
        }
        table = build_native_handler_table(salt);
        cache.emplace(salt, table);
    }
    last_salt = salt;
    last_table = table;
    return table;
}

#else

inline std::shared_ptr<NativeHandlerTable> native_handler_table_for(uint64_t) {
    return nullptr;
}

#endif

// ---------------------------------------------------------------------------
// In-memory instruction sealing
// ---------------------------------------------------------------------------

uint64_t instruction_field_mask(uint64_t key, uint32_t index, uint32_t lane) {
    uint64_t value =
        key ^
        (static_cast<uint64_t>(index) + 1U) * 0x9E3779B97F4A7C15ULL ^
        (static_cast<uint64_t>(lane) + 1U) * 0xD1B54A32D192ED03ULL;
    return splitmix64(value);
}

void transform_instruction_fields(uint64_t key, uint32_t index,
                                  Instruction& instruction) {
    uint64_t first = instruction_field_mask(key, index, 0);
    instruction.immediate ^= first;
    uint64_t second = instruction_field_mask(key, index, 1);
    instruction.target ^= static_cast<uint32_t>(second);
    instruction.handler_index ^= static_cast<uint16_t>(second >> 32);
    instruction.registers[0] ^= static_cast<uint8_t>(second >> 48);
    instruction.registers[1] ^= static_cast<uint8_t>(second >> 56);
    uint64_t third = instruction_field_mask(key, index, 2);
    instruction.registers[2] ^= static_cast<uint8_t>(third);
    instruction.kind = static_cast<Kind>(
        static_cast<uint8_t>(instruction.kind) ^
        static_cast<uint8_t>(third >> 8));
}

// ---------------------------------------------------------------------------
// Execution helpers: memory access, flags, atomics, integer & FP ops
// ---------------------------------------------------------------------------

struct MemoryAccessor {
    const MemoryWindow* window = nullptr;

    uint8_t* ptr(uint64_t address, uint64_t width) const {
        if (address + width < address) {
            throw Error("VM memory address overflow");
        }
        if (window != nullptr) {
            if (window->data == nullptr || window->size < width) {
                throw Error("VM memory window is too small");
            }
            if (address < window->base_address ||
                address - window->base_address > window->size - width) {
                throw Error("VM memory access out of window bounds");
            }
            return window->data + (address - window->base_address);
        }
        return reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(address));
    }

    uint64_t load(uint64_t address, uint64_t width) const {
        const uint8_t* pointer = ptr(address, width);
        uint64_t value = 0;
        for (uint64_t i = 0; i < width; ++i) {
            value |= static_cast<uint64_t>(pointer[i]) << (i * 8);
        }
        return value;
    }

    void store(uint64_t address, uint64_t width, uint64_t value) const {
        uint8_t* pointer = ptr(address, width);
        for (uint64_t i = 0; i < width; ++i) {
            pointer[i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
        }
    }
};

struct VmFlags {
    bool carry = false;
    bool overflow = false;
    bool zero = false;
    bool sign = false;
    bool arm_carry = false;

    uint64_t pack() const {
        return (carry ? 1ULL : 0ULL) | (overflow ? 2ULL : 0ULL) |
               (zero ? 4ULL : 0ULL) | (sign ? 8ULL : 0ULL) |
               (arm_carry ? 16ULL : 0ULL);
    }

    void unpack(uint64_t packed) {
        carry = (packed & 1ULL) != 0;
        overflow = (packed & 2ULL) != 0;
        zero = (packed & 4ULL) != 0;
        sign = (packed & 8ULL) != 0;
        arm_carry = (packed & 16ULL) != 0;
    }

    uint64_t add(uint64_t a, uint64_t b, bool carry_in, unsigned width) {
        uint64_t mask = mask_bits(width);
        uint64_t x = a & mask;
        uint64_t y = b & mask;
        uint64_t result = 0;
        bool out_carry = false;
        if (width == 64) {
            uint64_t first = x + y;
            bool carry1 = first < x;
            uint64_t second = first + (carry_in ? 1ULL : 0ULL);
            bool carry2 = second < first;
            result = second;
            out_carry = carry1 || carry2;
        } else {
            uint64_t full = x + y + (carry_in ? 1ULL : 0ULL);
            out_carry = full > mask;
            result = full & mask;
        }
        uint64_t sign_bit = uint64_t{1} << (width - 1U);
        carry = out_carry;
        arm_carry = out_carry;
        zero = result == 0;
        sign = (result & sign_bit) != 0;
        overflow = (((~(x ^ y)) & (x ^ result)) & sign_bit) != 0;
        return result & mask;
    }

    uint64_t sub(uint64_t a, uint64_t b, bool borrow_in, unsigned width) {
        uint64_t mask = mask_bits(width);
        uint64_t x = a & mask;
        uint64_t y = b & mask;
        uint64_t result = 0;
        bool borrow = false;
        if (width == 64) {
            uint64_t first = x - y;
            bool borrow1 = x < y;
            uint64_t second = first - (borrow_in ? 1ULL : 0ULL);
            bool borrow2 = first < (borrow_in ? 1ULL : 0ULL);
            result = second;
            borrow = borrow1 || borrow2;
        } else {
            uint64_t subtrahend = y + (borrow_in ? 1ULL : 0ULL);
            borrow = x < subtrahend;
            result = (x - subtrahend) & mask;
        }
        uint64_t sign_bit = uint64_t{1} << (width - 1U);
        carry = borrow;
        arm_carry = !borrow;
        zero = result == 0;
        sign = (result & sign_bit) != 0;
        overflow = (((x ^ y) & (x ^ result)) & sign_bit) != 0;
        return result & mask;
    }

    bool branch_taken(Kind kind) const {
        switch (kind) {
            case Kind::Je:   return zero;
            case Kind::Jne:  return !zero;
            case Kind::Jlt:  return carry;
            case Kind::Jgt:  return !carry && !zero;
            case Kind::Jle:  return carry || zero;
            case Kind::Jge:  return !carry;
            case Kind::JSlt: return sign != overflow;
            case Kind::JSle: return (sign != overflow) || zero;
            case Kind::JSgt: return (sign == overflow) && !zero;
            case Kind::JSge: return sign == overflow;
            case Kind::Jcs:  return arm_carry;
            case Kind::Jcc:  return !arm_carry;
            case Kind::Jhi:  return arm_carry && !zero;
            case Kind::Jls:  return !arm_carry || zero;
            case Kind::Jmi:  return sign;
            case Kind::Jpl:  return !sign;
            case Kind::Jvs:  return overflow;
            case Kind::Jvc:  return !overflow;
            default:         return false;
        }
    }
};

uint64_t pop_stack(std::vector<uint64_t>& stack) {
    if (stack.empty()) {
        throw Error("VM stack underflow");
    }
    uint64_t value = stack.back();
    stack.pop_back();
    return value;
}

std::mutex atomic_fallback_mutex;
std::mutex atomic_pair_mutex;

template <typename T>
bool atomic_is_aligned(const void* pointer) {
    return (reinterpret_cast<uintptr_t>(pointer) %
            std::atomic_ref<T>::required_alignment) == 0;
}

template <typename T>
T atomic_maxmin_step(T current, T operand, bool is_max, bool signed_compare) {
    using Signed = std::make_signed_t<T>;
    bool take = signed_compare
        ? (is_max ? static_cast<Signed>(operand) > static_cast<Signed>(current)
                  : static_cast<Signed>(operand) < static_cast<Signed>(current))
        : (is_max ? operand > current : operand < current);
    return take ? operand : current;
}

template <typename T, typename Fn>
uint64_t atomic_cas_loop(T* pointer, Fn&& compute_desired) {
    std::atomic_ref<T> ref(*pointer);
    while (true) {
        T current = ref.load(std::memory_order_seq_cst);
        T desired = compute_desired(current);
        if (desired == current) {
            return static_cast<uint64_t>(current);
        }
        if (ref.compare_exchange_weak(current, desired,
                                      std::memory_order_seq_cst)) {
            return static_cast<uint64_t>(current);
        }
    }
}

template <typename T>
uint64_t atomic_load_value(uint8_t* raw_pointer) {
    if (atomic_is_aligned<T>(raw_pointer)) {
        std::atomic_ref<T> ref(*reinterpret_cast<T*>(raw_pointer));
        return static_cast<uint64_t>(ref.load(std::memory_order_seq_cst));
    }
    std::lock_guard<std::mutex> lock(atomic_fallback_mutex);
    T value{};
    std::memcpy(&value, raw_pointer, sizeof(T));
    return static_cast<uint64_t>(value);
}

template <typename T>
void atomic_store_value(uint8_t* raw_pointer, uint64_t value) {
    T typed = static_cast<T>(value);
    if (atomic_is_aligned<T>(raw_pointer)) {
        std::atomic_ref<T> ref(*reinterpret_cast<T*>(raw_pointer));
        ref.store(typed, std::memory_order_seq_cst);
        return;
    }
    std::lock_guard<std::mutex> lock(atomic_fallback_mutex);
    std::memcpy(raw_pointer, &typed, sizeof(T));
}

template <typename T>
uint64_t atomic_rmw_value(uint8_t* raw_pointer, uint64_t argument,
                          uint64_t operation) {
    T operand = static_cast<T>(argument);
    if (!atomic_is_aligned<T>(raw_pointer)) {
        std::lock_guard<std::mutex> lock(atomic_fallback_mutex);
        T current{};
        std::memcpy(&current, raw_pointer, sizeof(T));
        T next = current;
        switch (operation) {
            case ext::AtomicLoad:  return static_cast<uint64_t>(current);
            case ext::AtomicStore:
                std::memcpy(raw_pointer, &operand, sizeof(T));
                return 0;
            case ext::AtomicAdd:  next = static_cast<T>(current + operand); break;
            case ext::AtomicSub:  next = static_cast<T>(current - operand); break;
            case ext::AtomicAnd:  next = static_cast<T>(current & operand); break;
            case ext::AtomicOr:   next = static_cast<T>(current | operand); break;
            case ext::AtomicXor:  next = static_cast<T>(current ^ operand); break;
            case ext::AtomicClr:  next = static_cast<T>(current & ~operand); break;
            case ext::AtomicMaxS: next = atomic_maxmin_step(current, operand, true, true); break;
            case ext::AtomicMinS: next = atomic_maxmin_step(current, operand, false, true); break;
            case ext::AtomicMinU: next = atomic_maxmin_step(current, operand, false, false); break;
            case ext::AtomicMaxU: next = atomic_maxmin_step(current, operand, true, false); break;
            case ext::AtomicSwap: next = operand; break;
            default:
                throw Error("invalid atomic read-modify-write operation");
        }
        std::memcpy(raw_pointer, &next, sizeof(T));
        return static_cast<uint64_t>(current);
    }
    T* pointer = reinterpret_cast<T*>(raw_pointer);
    std::atomic_ref<T> ref(*pointer);
    switch (operation) {
        case ext::AtomicLoad:
            return static_cast<uint64_t>(ref.load(std::memory_order_seq_cst));
        case ext::AtomicStore:
            ref.store(operand, std::memory_order_seq_cst);
            return 0;
        case ext::AtomicAdd:
            return static_cast<uint64_t>(ref.fetch_add(operand, std::memory_order_seq_cst));
        case ext::AtomicSub:
            return static_cast<uint64_t>(ref.fetch_sub(operand, std::memory_order_seq_cst));
        case ext::AtomicAnd:
            return static_cast<uint64_t>(ref.fetch_and(operand, std::memory_order_seq_cst));
        case ext::AtomicOr:
            return static_cast<uint64_t>(ref.fetch_or(operand, std::memory_order_seq_cst));
        case ext::AtomicXor:
            return static_cast<uint64_t>(ref.fetch_xor(operand, std::memory_order_seq_cst));
        case ext::AtomicClr:
            return atomic_cas_loop(pointer, [operand](T cur) {
                return static_cast<T>(cur & ~operand);
            });
        case ext::AtomicMaxS:
            return atomic_cas_loop(pointer, [operand](T cur) {
                return atomic_maxmin_step(cur, operand, true, true);
            });
        case ext::AtomicMinS:
            return atomic_cas_loop(pointer, [operand](T cur) {
                return atomic_maxmin_step(cur, operand, false, true);
            });
        case ext::AtomicMinU:
            return atomic_cas_loop(pointer, [operand](T cur) {
                return atomic_maxmin_step(cur, operand, false, false);
            });
        case ext::AtomicMaxU:
            return atomic_cas_loop(pointer, [operand](T cur) {
                return atomic_maxmin_step(cur, operand, true, false);
            });
        case ext::AtomicSwap:
            return static_cast<uint64_t>(ref.exchange(operand, std::memory_order_seq_cst));
        default:
            throw Error("invalid atomic read-modify-write operation");
    }
}

template <typename T>
uint64_t atomic_cas_value(uint8_t* raw_pointer, uint64_t expected,
                          uint64_t desired) {
    T expected_value = static_cast<T>(expected);
    T desired_value = static_cast<T>(desired);
    if (!atomic_is_aligned<T>(raw_pointer)) {
        std::lock_guard<std::mutex> lock(atomic_fallback_mutex);
        T current{};
        std::memcpy(&current, raw_pointer, sizeof(T));
        if (current == expected_value) {
            std::memcpy(raw_pointer, &desired_value, sizeof(T));
        }
        return static_cast<uint64_t>(current);
    }
    std::atomic_ref<T> ref(*reinterpret_cast<T*>(raw_pointer));
    ref.compare_exchange_strong(expected_value, desired_value,
                                std::memory_order_seq_cst);
    return static_cast<uint64_t>(expected_value);
}

template <typename T>
void pair_read_locked(uint8_t* raw_pointer, T& low, T& high) {
    if (atomic_is_aligned<T>(raw_pointer)) {
        T* typed = reinterpret_cast<T*>(raw_pointer);
        low = std::atomic_ref<T>(typed[0]).load(std::memory_order_seq_cst);
        high = std::atomic_ref<T>(typed[1]).load(std::memory_order_seq_cst);
    } else {
        std::memcpy(&low, raw_pointer, sizeof(T));
        std::memcpy(&high, raw_pointer + sizeof(T), sizeof(T));
    }
}

template <typename T>
void pair_write_locked(uint8_t* raw_pointer, T low, T high) {
    if (atomic_is_aligned<T>(raw_pointer)) {
        T* typed = reinterpret_cast<T*>(raw_pointer);
        std::atomic_ref<T>(typed[0]).store(low, std::memory_order_seq_cst);
        std::atomic_ref<T>(typed[1]).store(high, std::memory_order_seq_cst);
    } else {
        std::memcpy(raw_pointer, &low, sizeof(T));
        std::memcpy(raw_pointer + sizeof(T), &high, sizeof(T));
    }
}

template <typename T>
void atomic_pair_load(uint8_t* raw_pointer, uint64_t& low_value,
                      uint64_t& high_value) {
    std::lock_guard<std::mutex> lock(atomic_pair_mutex);
    T lo{}, hi{};
    pair_read_locked<T>(raw_pointer, lo, hi);
    low_value = static_cast<uint64_t>(lo);
    high_value = static_cast<uint64_t>(hi);
}

template <typename T>
bool atomic_pair_cas(uint8_t* raw_pointer,
                     uint64_t expected_low, uint64_t expected_high,
                     uint64_t desired_low, uint64_t desired_high,
                     uint64_t& actual_low, uint64_t& actual_high) {
    std::lock_guard<std::mutex> lock(atomic_pair_mutex);
    T current_low{}, current_high{};
    pair_read_locked<T>(raw_pointer, current_low, current_high);
    actual_low = static_cast<uint64_t>(current_low);
    actual_high = static_cast<uint64_t>(current_high);
    if (current_low != static_cast<T>(expected_low) ||
        current_high != static_cast<T>(expected_high)) {
        return false;
    }
    pair_write_locked<T>(raw_pointer, static_cast<T>(desired_low),
                         static_cast<T>(desired_high));
    return true;
}

template <typename T>
struct WidthTag {
    using type = T;
};

template <typename Fn>
decltype(auto) dispatch_atomic_width(uint64_t bytes, Fn&& fn) {
    switch (bytes) {
        case 1:  return fn(WidthTag<uint8_t>{});
        case 2:  return fn(WidthTag<uint16_t>{});
        case 4:  return fn(WidthTag<uint32_t>{});
        default: return fn(WidthTag<uint64_t>{});
    }
}

void execute_atomic_extop(uint64_t sel, std::vector<uint64_t>& stack,
                          std::vector<uint64_t>& registers,
                          const MemoryAccessor& mem) {
    uint64_t relative = sel - ext::AtomicBase;
    uint64_t operation = relative / ext::AtomicWidthCount;
    unsigned width_index =
        static_cast<unsigned>(relative % ext::AtomicWidthCount);
    uint64_t width_bytes = uint64_t{1} << width_index;
    uint64_t mask = mask_bits(static_cast<unsigned>(width_bytes * 8ULL));

    auto get_aux = [&](uint8_t index) -> uint64_t {
        return index < registers.size() ? registers[index] : 0ULL;
    };
    auto set_aux = [&](uint8_t index, uint64_t value) {
        if (index < registers.size()) {
            registers[index] = value;
        }
    };
    auto do_load = [&](uint64_t address) -> uint64_t {
        uint8_t* p = mem.ptr(address, width_bytes);
        return dispatch_atomic_width(width_bytes, [&](auto tag) {
            return atomic_load_value<typename decltype(tag)::type>(p);
        });
    };
    auto do_cas = [&](uint64_t address, uint64_t expected,
                      uint64_t desired) -> uint64_t {
        uint8_t* p = mem.ptr(address, width_bytes);
        return dispatch_atomic_width(width_bytes, [&](auto tag) {
            return atomic_cas_value<typename decltype(tag)::type>(
                p, expected, desired);
        });
    };
    auto do_pair_cas = [&](uint64_t address, uint64_t exp_lo, uint64_t exp_hi,
                           uint64_t des_lo, uint64_t des_hi, uint64_t& act_lo,
                           uint64_t& act_hi) -> bool {
        uint8_t* p = mem.ptr(address, width_bytes * 2ULL);
        return dispatch_atomic_width(width_bytes, [&](auto tag) {
            return atomic_pair_cas<typename decltype(tag)::type>(
                p, exp_lo, exp_hi, des_lo, des_hi, act_lo, act_hi);
        });
    };

    switch (operation) {
        case ext::AtomicFence:
            std::atomic_thread_fence(std::memory_order_seq_cst);
            break;
        case ext::AtomicLoad: {
            uint64_t address = pop_stack(stack);
            stack.push_back(do_load(address));
            break;
        }
        case ext::AtomicStore: {
            uint64_t value = pop_stack(stack);
            uint64_t address = pop_stack(stack);
            uint8_t* p = mem.ptr(address, width_bytes);
            dispatch_atomic_width(width_bytes, [&](auto tag) {
                atomic_store_value<typename decltype(tag)::type>(p, value);
            });
            break;
        }
        case ext::AtomicCas: {
            uint64_t desired = pop_stack(stack);
            uint64_t expected = pop_stack(stack);
            uint64_t address = pop_stack(stack);
            stack.push_back(do_cas(address, expected & mask, desired & mask));
            break;
        }
        case ext::AtomicCasPair: {
            uint64_t desired_high = pop_stack(stack);
            uint64_t desired_low = pop_stack(stack);
            uint64_t expected_high = pop_stack(stack);
            uint64_t expected_low = pop_stack(stack);
            uint64_t address = pop_stack(stack);
            uint64_t actual_low = 0;
            uint64_t actual_high = 0;
            bool success = do_pair_cas(address, expected_low & mask,
                                       expected_high & mask, desired_low & mask,
                                       desired_high & mask, actual_low,
                                       actual_high);
            stack.push_back(actual_low & mask);
            stack.push_back(actual_high & mask);
            stack.push_back(success ? 1ULL : 0ULL);
            break;
        }
        case ext::AtomicReserveLoad: {
            uint64_t address = pop_stack(stack);
            uint64_t value = do_load(address);
            set_aux(aux::ATOMIC_RESERVE_ADDR, address);
            set_aux(aux::ATOMIC_RESERVE_LOW, value & mask);
            set_aux(aux::ATOMIC_RESERVE_HIGH, 0);
            set_aux(aux::ATOMIC_RESERVE_VALID, 1);
            stack.push_back(value & mask);
            break;
        }
        case ext::AtomicExclusiveStore: {
            uint64_t desired = pop_stack(stack);
            uint64_t address = pop_stack(stack);
            uint64_t valid = get_aux(aux::ATOMIC_RESERVE_VALID);
            uint64_t reserved_address = get_aux(aux::ATOMIC_RESERVE_ADDR);
            uint64_t expected = get_aux(aux::ATOMIC_RESERVE_LOW) & mask;
            uint64_t status = 1;
            if (valid != 0 && reserved_address == address) {
                uint64_t old = do_cas(address, expected, desired & mask);
                status = (old & mask) == expected ? 0ULL : 1ULL;
            }
            set_aux(aux::ATOMIC_RESERVE_VALID, 0);
            stack.push_back(status);
            break;
        }
        case ext::AtomicReserveLoadPair: {
            uint64_t address = pop_stack(stack);
            uint64_t low_value = 0;
            uint64_t high_value = 0;
            uint8_t* p = mem.ptr(address, width_bytes * 2ULL);
            dispatch_atomic_width(width_bytes, [&](auto tag) {
                atomic_pair_load<typename decltype(tag)::type>(
                    p, low_value, high_value);
            });
            set_aux(aux::ATOMIC_RESERVE_ADDR, address);
            set_aux(aux::ATOMIC_RESERVE_LOW, low_value & mask);
            set_aux(aux::ATOMIC_RESERVE_HIGH, high_value & mask);
            set_aux(aux::ATOMIC_RESERVE_VALID, 1);
            stack.push_back(low_value & mask);
            stack.push_back(high_value & mask);
            break;
        }
        case ext::AtomicExclusiveStorePair: {
            uint64_t desired_high = pop_stack(stack);
            uint64_t desired_low = pop_stack(stack);
            uint64_t address = pop_stack(stack);
            uint64_t valid = get_aux(aux::ATOMIC_RESERVE_VALID);
            uint64_t reserved_address = get_aux(aux::ATOMIC_RESERVE_ADDR);
            uint64_t expected_low = get_aux(aux::ATOMIC_RESERVE_LOW) & mask;
            uint64_t expected_high = get_aux(aux::ATOMIC_RESERVE_HIGH) & mask;
            bool success = false;
            if (valid != 0 && reserved_address == address) {
                uint64_t actual_low = 0;
                uint64_t actual_high = 0;
                success = do_pair_cas(address, expected_low, expected_high,
                                      desired_low & mask, desired_high & mask,
                                      actual_low, actual_high);
            }
            set_aux(aux::ATOMIC_RESERVE_VALID, 0);
            stack.push_back(success ? 0ULL : 1ULL);
            break;
        }
        default: {
            uint64_t argument = pop_stack(stack);
            uint64_t address = pop_stack(stack);
            uint8_t* p = mem.ptr(address, width_bytes);
            uint64_t old = dispatch_atomic_width(width_bytes, [&](auto tag) {
                return atomic_rmw_value<typename decltype(tag)::type>(
                    p, argument & mask, operation);
            });
            stack.push_back(old);
            break;
        }
    }
}

uint64_t fp_to_unsigned(double value, bool wide) {
    if (std::isnan(value) || value < 0.0) {
        return 0;
    }
    if (!wide) {
        return value >= 4294967296.0 ? 0xffffffffULL
                                     : static_cast<uint32_t>(value);
    }
    return value >= 18446744073709551616.0 ? 0xffffffffffffffffULL
                                           : static_cast<uint64_t>(value);
}

uint64_t fp_to_signed(double value, bool wide) {
    if (!wide) {
        if (std::isnan(value) || value < -2147483648.0 ||
            value >= 2147483648.0) {
            return 0x80000000ULL;
        }
        return static_cast<uint32_t>(static_cast<int32_t>(value));
    }
    if (std::isnan(value) || value < -9223372036854775808.0 ||
        value >= 9223372036854775808.0) {
        return 0x8000000000000000ULL;
    }
    return static_cast<uint64_t>(static_cast<int64_t>(value));
}

template <typename T>
T apply_fp_arith(uint64_t op, T a, T b) {
    switch (op) {
        case 0: return a + b;
        case 1: return a - b;
        case 2: return a * b;
        case 3: return a / b;
        case 5: return (a < b) ? a : b;
        default: return (a > b) ? a : b;
    }
}

template <typename T>
T apply_fma(T rn, T rm, T ra, bool neg_addend, bool neg_result) {
    T result = std::fma(rn, rm, neg_addend ? -ra : ra);
    return neg_result ? -result : result;
}

void execute_fp_extop(uint64_t sel, std::vector<uint64_t>& stack,
                      VmFlags& flags) {
    auto to_float = [](uint64_t bits) -> float {
        return std::bit_cast<float>(static_cast<uint32_t>(bits));
    };
    auto to_double = [](uint64_t bits) -> double {
        return std::bit_cast<double>(bits);
    };
    auto float_bits = [](float value) -> uint64_t {
        return static_cast<uint64_t>(std::bit_cast<uint32_t>(value));
    };
    auto double_bits = [](double value) -> uint64_t {
        return std::bit_cast<uint64_t>(value);
    };

    if (sel <= ext::MaxSD) {
        static_assert(ext::AddSS == 0 && ext::SqrtSS == 8 && ext::MinSS == 10 &&
                      ext::MaxSD == 13);
        bool is_double = (sel & 1ULL) != 0;
        uint64_t op = sel / 2ULL;
        if (op == 4ULL) {  // SqrtSS / SqrtSD
            uint64_t a = pop_stack(stack);
            stack.push_back(is_double ? double_bits(std::sqrt(to_double(a)))
                                      : float_bits(std::sqrt(to_float(a))));
        } else {
            uint64_t b = pop_stack(stack);
            uint64_t a = pop_stack(stack);
            stack.push_back(
                is_double ? double_bits(apply_fp_arith(op, to_double(a), to_double(b)))
                          : float_bits(apply_fp_arith(op, to_float(a), to_float(b))));
        }
        return;
    }
    if (sel == ext::CmpSS || sel == ext::CmpSD) {
        uint64_t b = pop_stack(stack);
        uint64_t a = pop_stack(stack);
        double da = sel == ext::CmpSS ? static_cast<double>(to_float(a))
                                      : to_double(a);
        double db = sel == ext::CmpSS ? static_cast<double>(to_float(b))
                                      : to_double(b);
        bool unordered = std::isnan(da) || std::isnan(db);
        flags.zero = unordered || da == db;
        flags.carry = unordered || da < db;
        flags.sign = false;
        flags.overflow = false;
        flags.arm_carry = !flags.carry;
        return;
    }
    if (sel == ext::ArmCmpSS || sel == ext::ArmCmpSD) {
        uint64_t b = pop_stack(stack);
        uint64_t a = pop_stack(stack);
        double da = sel == ext::ArmCmpSS ? static_cast<double>(to_float(a))
                                         : to_double(a);
        double db = sel == ext::ArmCmpSS ? static_cast<double>(to_float(b))
                                         : to_double(b);
        bool unordered = std::isnan(da) || std::isnan(db);
        bool equal = !unordered && da == db;
        bool less = !unordered && da < db;
        bool greater = !unordered && da > db;
        flags.zero = equal;
        flags.arm_carry = greater || equal || unordered;
        flags.sign = less;
        flags.overflow = unordered;
        flags.carry = less;
        return;
    }
    switch (sel) {
        case ext::CvtSS2SD:
            stack.push_back(double_bits(static_cast<double>(to_float(pop_stack(stack)))));
            return;
        case ext::CvtSD2SS:
            stack.push_back(float_bits(static_cast<float>(to_double(pop_stack(stack)))));
            return;
        case ext::Cvtsi2SS32:
            stack.push_back(float_bits(static_cast<float>(
                static_cast<int32_t>(static_cast<uint32_t>(pop_stack(stack))))));
            return;
        case ext::Cvtsi2SS64:
            stack.push_back(float_bits(static_cast<float>(
                static_cast<int64_t>(pop_stack(stack)))));
            return;
        case ext::Cvtsi2SD32:
            stack.push_back(double_bits(static_cast<double>(
                static_cast<int32_t>(static_cast<uint32_t>(pop_stack(stack))))));
            return;
        case ext::Cvtsi2SD64:
            stack.push_back(double_bits(static_cast<double>(
                static_cast<int64_t>(pop_stack(stack)))));
            return;
        case ext::Cvtsi2SS32U:
            stack.push_back(float_bits(static_cast<float>(
                static_cast<uint32_t>(pop_stack(stack)))));
            return;
        case ext::Cvtsi2SS64U:
            stack.push_back(float_bits(static_cast<float>(pop_stack(stack))));
            return;
        case ext::Cvtsi2SD32U:
            stack.push_back(double_bits(static_cast<double>(
                static_cast<uint32_t>(pop_stack(stack)))));
            return;
        case ext::Cvtsi2SD64U:
            stack.push_back(double_bits(static_cast<double>(pop_stack(stack))));
            return;
        default:
            break;
    }
    if (sel >= ext::CvttSS2UI32 && sel <= ext::CvttSD2UI64) {
        uint64_t a = pop_stack(stack);
        bool single = sel == ext::CvttSS2UI32 || sel == ext::CvttSS2UI64;
        bool wide = sel == ext::CvttSS2UI64 || sel == ext::CvttSD2UI64;
        double value = single ? static_cast<double>(to_float(a)) : to_double(a);
        stack.push_back(fp_to_unsigned(value, wide));
        return;
    }
    if (sel >= ext::CvttSS2SI32 && sel <= ext::CvtSD2SI64) {
        static_assert(ext::CvtSD2SI64 - ext::CvttSS2SI32 == 7 &&
                      ext::CvttSD2SI64 - ext::CvttSS2SI32 == 3);
        uint64_t a = pop_stack(stack);
        uint64_t off = sel - ext::CvttSS2SI32;
        bool single = (off & 2ULL) == 0;
        bool wide = (off & 1ULL) != 0;
        bool truncating = sel <= ext::CvttSD2SI64;
        double value = single ? static_cast<double>(to_float(a)) : to_double(a);
        if (!truncating) {
            value = std::nearbyint(value);
        }
        stack.push_back(fp_to_signed(value, wide));
        return;
    }
    if (sel >= ext::CvtPlusSS2UI64 && sel <= ext::CvtMinusSD2SI32) {
        static_assert(ext::CvtMinusSD2SI32 - ext::CvtPlusSS2UI64 == 15);
        uint64_t a = pop_stack(stack);
        uint64_t off = sel - ext::CvtPlusSS2UI64;
        bool round_up = (off & 1ULL) == 0;
        bool single = (off & 2ULL) == 0;
        bool is_unsigned = (off & 4ULL) == 0;
        bool wide = (off & 8ULL) == 0;
        double value = single ? static_cast<double>(to_float(a)) : to_double(a);
        value = round_up ? std::ceil(value) : std::floor(value);
        stack.push_back(is_unsigned ? fp_to_unsigned(value, wide)
                                    : fp_to_signed(value, wide));
        return;
    }
    if ((sel >= ext::RoundSSNearest && sel <= ext::RoundSDTrunc) ||
        sel == ext::RoundSSAway || sel == ext::RoundSDAway) {
        uint64_t a = pop_stack(stack);
        bool single = sel == ext::RoundSSAway ||
                      (sel >= ext::RoundSSNearest && sel <= ext::RoundSSTrunc);
        double value = single ? static_cast<double>(to_float(a)) : to_double(a);
        if (sel == ext::RoundSSAway || sel == ext::RoundSDAway) {
            value = std::round(value);
        } else {
            int mode = single ? static_cast<int>(sel - ext::RoundSSNearest)
                              : static_cast<int>(sel - ext::RoundSDNearest);
            if (mode == 0) value = std::nearbyint(value);
            else if (mode == 1) value = std::floor(value);
            else if (mode == 2) value = std::ceil(value);
            else value = std::trunc(value);
        }
        stack.push_back(single ? float_bits(static_cast<float>(value))
                               : double_bits(value));
        return;
    }
    if (sel >= ext::FmaSS && sel <= ext::FnmsubSD) {
        static_assert(ext::FnmsubSD - ext::FmaSS == 7);
        uint64_t rm_bits = pop_stack(stack);
        uint64_t rn_bits = pop_stack(stack);
        uint64_t ra_bits = pop_stack(stack);
        uint64_t off = sel - ext::FmaSS;
        bool single = (off & 1ULL) == 0;
        bool neg_addend = (off & 2ULL) != 0;
        bool neg_result = off >= 2ULL && off <= 5ULL;
        if (single) {
            stack.push_back(float_bits(apply_fma(
                to_float(rn_bits), to_float(rm_bits), to_float(ra_bits),
                neg_addend, neg_result)));
        } else {
            stack.push_back(double_bits(apply_fma(
                to_double(rn_bits), to_double(rm_bits), to_double(ra_bits),
                neg_addend, neg_result)));
        }
        return;
    }
    if (sel >= ext::Add2F && sel <= ext::Max2F) {
        static_assert(ext::Sqrt2F - ext::Add2F == 4 &&
                      ext::Min2F - ext::Add2F == 5 &&
                      ext::Max2F - ext::Add2F == 6);
        uint64_t b = pop_stack(stack);
        uint64_t a = pop_stack(stack);
        auto operate_lane = [&](uint32_t x, uint32_t y) -> uint32_t {
            float fx = std::bit_cast<float>(x);
            float fy = std::bit_cast<float>(y);
            float out = sel == ext::Sqrt2F
                ? std::sqrt(fx)
                : apply_fp_arith(sel - ext::Add2F, fx, fy);
            return std::bit_cast<uint32_t>(out);
        };
        uint32_t a0 = static_cast<uint32_t>(a);
        uint32_t a1 = static_cast<uint32_t>(a >> 32);
        uint32_t b0 = static_cast<uint32_t>(b);
        uint32_t b1 = static_cast<uint32_t>(b >> 32);
        stack.push_back(static_cast<uint64_t>(operate_lane(a0, b0)) |
                        (static_cast<uint64_t>(operate_lane(a1, b1)) << 32));
        return;
    }
    throw Error("invalid VM extended operation selector");
}

void execute_cpu_extop(uint64_t sel, std::vector<uint64_t>& stack) {
    auto host_cpuid = [](uint32_t leaf, uint32_t subleaf,
                         uint32_t out[4]) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
        int regs[4] = {0, 0, 0, 0};
        __cpuidex(regs, static_cast<int>(leaf), static_cast<int>(subleaf));
        for (int i = 0; i < 4; ++i) {
            out[i] = static_cast<uint32_t>(regs[i]);
        }
#elif defined(__x86_64__)
        uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
        __asm__ volatile("cpuid"
                         : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         : "a"(leaf), "c"(subleaf));
        out[0] = eax;
        out[1] = ebx;
        out[2] = ecx;
        out[3] = edx;
#else
        (void)leaf;
        (void)subleaf;
        out[0] = out[1] = out[2] = out[3] = 0;
#endif
    };

    if (sel == ext::CpuId) {
        uint32_t subleaf = static_cast<uint32_t>(pop_stack(stack));
        uint32_t leaf = static_cast<uint32_t>(pop_stack(stack));
        uint32_t regs[4] = {0, 0, 0, 0};
        host_cpuid(leaf, subleaf, regs);
        stack.push_back(static_cast<uint64_t>(regs[0]));
        stack.push_back(static_cast<uint64_t>(regs[1]));
        stack.push_back(static_cast<uint64_t>(regs[2]));
        stack.push_back(static_cast<uint64_t>(regs[3]));
        return;
    }
    if (sel == ext::XGetBv) {
        uint32_t xcr = static_cast<uint32_t>(pop_stack(stack));
        uint32_t lo = 0;
        uint32_t hi = 0;
#if (defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))) || defined(__x86_64__)
        uint32_t feat[4] = {0, 0, 0, 0};
        host_cpuid(1U, 0U, feat);
        // Only execute XGETBV when OSXSAVE (leaf 1 ECX bit 27) is enabled.
        if ((feat[2] & (1U << 27)) != 0U) {
#if defined(_MSC_VER)
            uint64_t value = _xgetbv(xcr);
            lo = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
            hi = static_cast<uint32_t>(value >> 32);
#else
            __asm__ volatile(".byte 0x0f, 0x01, 0xd0"
                             : "=a"(lo), "=d"(hi)
                             : "c"(xcr));
#endif
        }
#else
        (void)xcr;
#endif
        stack.push_back(static_cast<uint64_t>(lo));
        stack.push_back(static_cast<uint64_t>(hi));
        return;
    }
    if (sel == ext::RdTsc) {
        uint32_t lo = 0;
        uint32_t hi = 0;
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
        uint64_t tsc = __rdtsc();
        lo = static_cast<uint32_t>(tsc & 0xFFFFFFFFULL);
        hi = static_cast<uint32_t>(tsc >> 32);
#elif defined(__x86_64__)
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
#endif
        stack.push_back(static_cast<uint64_t>(lo));
        stack.push_back(static_cast<uint64_t>(hi));
        return;
    }
    throw Error("invalid VM extended operation selector");
}

template <typename Signed, typename Unsigned>
uint64_t safe_signed_div(uint64_t a, uint64_t b) {
    Unsigned ub = static_cast<Unsigned>(b);
    if (ub == 0) {
        return 0;
    }
    Signed x = static_cast<Signed>(static_cast<Unsigned>(a));
    Signed y = static_cast<Signed>(ub);
    if (x == std::numeric_limits<Signed>::min() && y == -1) {
        return static_cast<Unsigned>(x);
    }
    return static_cast<Unsigned>(x / y);
}

uint64_t execute_shift_flags(unsigned shift_kind, unsigned width,
                             uint64_t value, uint64_t count_value,
                             VmFlags& flags) {
    uint64_t mask = mask_bits(width);
    uint64_t masked = value & mask;
    unsigned count =
        static_cast<unsigned>(count_value & static_cast<uint64_t>(width - 1U));
    if (count == 0) {
        return masked;
    }
    uint64_t result = 0;
    bool carry = false;
    bool overflow = false;
    if (shift_kind == 0) {  // SHL
        result = (masked << count) & mask;
        carry = ((masked >> (width - count)) & 1ULL) != 0;
        if (count == 1) {
            bool msb = ((result >> (width - 1U)) & 1ULL) != 0;
            overflow = msb != carry;
        }
    } else if (shift_kind == 1) {  // SHR
        result = masked >> count;
        carry = ((masked >> (count - 1U)) & 1ULL) != 0;
        if (count == 1) {
            overflow = ((masked >> (width - 1U)) & 1ULL) != 0;
        }
    } else if (shift_kind == 2) {  // SAR
        int64_t signed_value = sign_extend(masked, width);
        result = static_cast<uint64_t>(signed_value >> count) & mask;
        carry = ((static_cast<uint64_t>(signed_value) >> (count - 1U)) & 1ULL) != 0;
        overflow = false;
    } else if (shift_kind == 3) {  // ROL
        result = ((masked << count) | (masked >> (width - count))) & mask;
        carry = (result & 1ULL) != 0;
        if (count == 1) {
            bool msb = ((result >> (width - 1U)) & 1ULL) != 0;
            overflow = msb != carry;
        }
    } else {  // ROR
        result = ((masked >> count) | (masked << (width - count))) & mask;
        carry = ((result >> (width - 1U)) & 1ULL) != 0;
        if (count == 1) {
            bool msb = ((result >> (width - 1U)) & 1ULL) != 0;
            bool msb1 = ((result >> (width - 2U)) & 1ULL) != 0;
            overflow = msb != msb1;
        }
    }
    if (shift_kind <= 2) {
        flags.zero = result == 0;
        flags.sign = ((result >> (width - 1U)) & 1ULL) != 0;
    }
    flags.carry = carry;
    flags.overflow = overflow;
    flags.arm_carry = carry;
    return result & mask;
}

void execute_mul_ext(unsigned width, bool is_signed, uint64_t a, uint64_t b,
                     std::vector<uint64_t>& stack, VmFlags& flags) {
    uint64_t mask = mask_bits(width);
    uint64_t low = 0;
    uint64_t high = 0;
    if (width == 64) {
        WideU128 product;
        if (!is_signed) {
            product = multiply_wide(a, b);
        } else {
            bool neg_a = (a >> 63) != 0;
            bool neg_b = (b >> 63) != 0;
            product = multiply_wide(neg_a ? (0ULL - a) : a,
                                    neg_b ? (0ULL - b) : b);
            if (neg_a != neg_b) {
                negate_wide(product);
            }
        }
        low = product.lo;
        high = product.hi;
        flags.carry = !is_signed ? (high != 0)
                                 : (high != ((low >> 63) != 0 ? ~0ULL : 0ULL));
    } else if (!is_signed) {
        uint64_t product = (a & mask) * (b & mask);
        low = product & mask;
        high = (product >> width) & mask;
        flags.carry = high != 0;
    } else {
        uint64_t sign_bit = uint64_t{1} << (width - 1U);
        uint64_t raw = static_cast<uint64_t>(sign_extend(a, width) *
                                             sign_extend(b, width));
        low = raw & mask;
        high = (raw >> width) & mask;
        uint64_t expected_high = (low & sign_bit) != 0 ? mask : 0ULL;
        flags.carry = high != expected_high;
    }
    flags.overflow = flags.carry;
    stack.push_back(low);
    stack.push_back(high);
}

void execute_div_ext(unsigned width, bool is_signed, uint64_t high_raw,
                     uint64_t low_raw, uint64_t divisor_raw,
                     std::vector<uint64_t>& stack) {
    uint64_t mask = mask_bits(width);
    uint64_t divisor = divisor_raw & mask;
    uint64_t low = low_raw & mask;
    uint64_t high = high_raw & mask;
    if (divisor == 0) {
        throw Error("VM division by zero");
    }
    uint64_t quotient = 0;
    uint64_t remainder = 0;
    if (width == 64) {
        if (!is_signed) {
            if (!divide_wide(high, low, divisor, quotient, remainder)) {
                throw Error("VM division overflow");
            }
        } else {
            bool neg_dividend = (high >> 63) != 0;
            bool neg_divisor = (divisor >> 63) != 0;
            WideU128 dividend{low, high};
            if (neg_dividend) {
                negate_wide(dividend);
            }
            uint64_t divisor_mag = neg_divisor ? (0ULL - divisor) : divisor;
            uint64_t q_mag = 0;
            uint64_t r_mag = 0;
            if (!divide_wide(dividend.hi, dividend.lo, divisor_mag, q_mag,
                             r_mag)) {
                throw Error("VM division overflow");
            }
            bool neg_quotient = neg_dividend != neg_divisor;
            if (neg_quotient) {
                if (q_mag > (uint64_t{1} << 63)) {
                    throw Error("VM division overflow");
                }
                quotient = 0ULL - q_mag;
            } else {
                if (q_mag >= (uint64_t{1} << 63)) {
                    throw Error("VM division overflow");
                }
                quotient = q_mag;
            }
            remainder = neg_dividend ? (0ULL - r_mag) : r_mag;
        }
    } else if (!is_signed) {
        uint64_t dividend = (high << width) | low;
        quotient = dividend / divisor;
        remainder = dividend % divisor;
        if (quotient > mask) {
            throw Error("VM division overflow");
        }
    } else {
        int64_t dividend = sign_extend((high << width) | low, 2U * width);
        int64_t signed_divisor = sign_extend(divisor, width);
        if (dividend == std::numeric_limits<int64_t>::min() &&
            signed_divisor == -1) {
            throw Error("VM division overflow");
        }
        int64_t q = dividend / signed_divisor;
        int64_t r = dividend % signed_divisor;
        int64_t min_q = -(int64_t{1} << (width - 1U));
        int64_t max_q = (int64_t{1} << (width - 1U)) - 1;
        if (q < min_q || q > max_q) {
            throw Error("VM division overflow");
        }
        quotient = static_cast<uint64_t>(q) & mask;
        remainder = static_cast<uint64_t>(r) & mask;
    }
    stack.push_back(quotient & mask);
    stack.push_back(remainder & mask);
}

bool try_execute_native_handler(const NativeHandlerTable& table,
                                Instruction& instruction,
                                std::vector<uint64_t>& registers,
                                std::vector<uint64_t>& stack,
                                bool allow_direct_memory) {
    if (instruction.handler_index >= SLOT_COUNT) {
        throw Error("VM instruction references an invalid native handler slot");
    }
    uint16_t slot = instruction.handler_index;
    Kind slot_kind = table.kinds[slot];
    bool run_native = table.native_semantics[slot];
    if (run_native) {
        if (is_direct_memory_kind(slot_kind)) {
            run_native = allow_direct_memory;
        } else {
            switch (slot_kind) {
                case Kind::PushImm:
                case Kind::PushReg:
                    run_native = stack.size() < stack.capacity();
                    break;
                case Kind::PopReg:
                    run_native = !stack.empty();
                    break;
                case Kind::Nop:
                    break;
                default:
                    run_native = stack.size() >= 2;
                    break;
            }
        }
    }
    size_t original_stack_size = stack.size();
    if (run_native &&
        (slot_kind == Kind::PushImm || slot_kind == Kind::PushReg)) {
        // Pre-grow within reserved capacity so the stub can write the new slot
        // directly; resizing afterwards would overwrite it with zero.
        stack.resize(original_stack_size + 1);
    }
    uint64_t native_stack_size = original_stack_size;
    NativeHandlerArgs args{
        registers.data(),
        stack.data(),
        &native_stack_size,
        nullptr,
        instruction.immediate,
        instruction.target,
        instruction.registers[0],
        instruction.registers[1],
        instruction.registers[2],
    };
    uint64_t token =
        run_native ? table.thunks[slot](&args) : table.check_thunks[slot](&args);
    if (token != table.tokens[slot]) {
        throw Error("VM native handler token mismatch");
    }
    instruction.kind = slot_kind;
    if (run_native) {
        stack.resize(static_cast<size_t>(native_stack_size));
        return true;
    }
    return false;
}

// Compile-time checks for contiguous 4-width Kind families used in execute_from.
static_assert(static_cast<unsigned>(Kind::Load64) - static_cast<unsigned>(Kind::Load8) == 3);
static_assert(static_cast<unsigned>(Kind::Store64) - static_cast<unsigned>(Kind::Store8) == 3);
static_assert(static_cast<unsigned>(Kind::SbbF64) - static_cast<unsigned>(Kind::AddF8) == 15);
static_assert(static_cast<unsigned>(Kind::AndF64) - static_cast<unsigned>(Kind::AndF8) == 3);
static_assert(static_cast<unsigned>(Kind::DecF64) - static_cast<unsigned>(Kind::IncF8) == 7);
static_assert(static_cast<unsigned>(Kind::RorF64) - static_cast<unsigned>(Kind::ShlF8) == 19);
static_assert(static_cast<unsigned>(Kind::MulExtS64) - static_cast<unsigned>(Kind::MulExtU8) == 7);
static_assert(static_cast<unsigned>(Kind::DivExtS64) - static_cast<unsigned>(Kind::DivExtU8) == 7);

}  // namespace

std::string kind_name(Kind kind) {
#ifdef TAJIMARI_STUB_BUILD
    (void)kind;
    return {};
#else
    const KindInfo* info = kind_info(kind);
    return info != nullptr ? info->name : "Unknown";
#endif
}

std::vector<uint8_t> serialize_program(const Program& program) {
    if (program.instruction_key != 0) {
        throw Error("cannot serialize a memory-sealed VM program");
    }
    if (program.register_count == 0 || program.register_count > 256) {
        throw Error("VM program register count must be in 1..256");
    }
    if (program.instructions.size() > std::numeric_limits<uint32_t>::max()) {
        throw Error("VM program has too many instructions");
    }
    if (program.instructions.empty()) {
        if (program.entry != 0) {
            throw Error("empty VM program must have entry 0");
        }
    } else if (program.entry >= program.instructions.size()) {
        throw Error("VM program entry index is out of range");
    }
    for (const HandlerDescriptor& handler : program.handlers) {
        if (static_cast<size_t>(handler.kind) >= static_cast<size_t>(Kind::Count)) {
            throw Error("VM handler has an invalid kind");
        }
    }

    uint64_t salt = program.encoding_salt != 0 ? program.encoding_salt
                                               : derive_salt(program);
    if (salt == 0) {
        salt = 1;
    }
    uint8_t flags = program.backward_direction ? FLAG_BACKWARD : 0;
    HeaderMask mask = header_masks(salt);
    SlotRegistry registry = build_slot_registry(salt);

    std::vector<uint8_t> stream;
    if (!program.instructions.empty()) {
        std::vector<uint8_t> slots(program.instructions.size());
        for (size_t i = 0; i < program.instructions.size(); ++i) {
            slots[i] = resolve_slot(program, program.instructions[i], registry);
        }
        FieldEncoder encoder(salt, program.backward_direction);
        uint32_t current_slot = ENTRY_SLOT;
        for (size_t i = 0; i < program.instructions.size(); ++i) {
            uint32_t index = static_cast<uint32_t>(i);
            uint8_t slot = slots[i];
            uint32_t delta = encode_delta(salt, current_slot, slot, index);
            encoder.put(static_cast<uint8_t>(current_slot), index,
                        DISPATCH_FIELD, 32, delta);
            encode_operands(encoder, salt, index, slot, program,
                            program.instructions[i]);
            current_slot = slot;
        }
        uint32_t terminal_index =
            static_cast<uint32_t>(program.instructions.size());
        uint32_t terminal_delta =
            encode_delta(salt, current_slot, ENTRY_SLOT, terminal_index);
        encoder.put(static_cast<uint8_t>(current_slot), terminal_index,
                    DISPATCH_FIELD, 32, terminal_delta);
        stream = std::move(encoder).finish();
    }

    std::vector<uint8_t> blob;
    blob.reserve(HEADER_WIRE_SIZE + stream.size() + TAG_WIRE_SIZE);
    volatile uint32_t magic_mask = 0x6A5C4E3FU;
    append_u32(blob, (VM_MAGIC ^ 0x6A5C4E3FU) ^ magic_mask);
    append_u16(blob, VM_VERSION);
    append_u64(blob, salt ^ kSaltMask);
    append_u16(blob, static_cast<uint16_t>(program.register_count ^ mask.regs));
    append_u32(blob, static_cast<uint32_t>(program.instructions.size()) ^
                         mask.instructions);
    append_u32(blob, program.entry ^ mask.entry);
    append_u8(blob, static_cast<uint8_t>(flags ^ mask.flags));
    append_bytes(blob, stream);
    append_u64(blob, wire_tag(blob, salt));
    return blob;
}

#ifndef TAJIMARI_STUB_BUILD
AssembledVm assemble_script_labeled(const std::string& script, uint64_t seed) {
    ScriptParseResult parsed = parse_script(script);

    if (parsed.instructions.size() > std::numeric_limits<uint32_t>::max()) {
        throw Error("VM script produces too many instructions");
    }

    for (RawInstruction& instruction : parsed.instructions) {
        if (!instruction.needs_label) {
            continue;
        }
        auto it = parsed.labels.find(instruction.target_label);
        if (it == parsed.labels.end()) {
            throw Error("VM branch references unknown label '" +
                        instruction.target_label + "'");
        }
        if (it->second >= parsed.instructions.size()) {
            throw Error("VM branch target label '" + instruction.target_label +
                        "' points past the program end");
        }
        instruction.target = it->second;
    }

    Program program;
    program.register_count = static_cast<uint16_t>(parsed.max_register + 1);
    if (program.register_count == 0) {
        program.register_count = 1;
    }
    program.entry = 0;

    uint64_t entropy = seed != 0 ? seed : random_u64();
    std::mt19937_64 rng(entropy);

    // Per-program encoding material: random rolling-key salt and stream
    // direction for TJVM v2 rolling bytecode codec initialization.
    program.encoding_salt = rng() | 1ULL;
    program.backward_direction = (rng() & 1ULL) != 0;
    SlotRegistry registry = build_slot_registry(program.encoding_salt);
    program.handlers = slot_handlers(registry);

    program.instructions.reserve(parsed.instructions.size());
    for (const RawInstruction& raw : parsed.instructions) {
        Instruction instruction;
        instruction.kind = raw.kind;
        instruction.immediate = raw.immediate;
        instruction.registers = raw.registers;
        instruction.target = raw.target;
        uint8_t variant = static_cast<uint8_t>(rng() % VARIANT_COUNT);
        instruction.handler_index = slot_for(registry, raw.kind, variant);
        program.instructions.push_back(instruction);
    }

    AssembledVm assembled;
    assembled.program = std::move(program);
    assembled.labels = std::move(parsed.labels);
    assembled.blob = serialize_program(assembled.program);
    return assembled;
}

std::vector<uint8_t> assemble_script(const std::string& script, uint64_t seed) {
    return assemble_script_labeled(script, seed).blob;
}
#else
AssembledVm assemble_script_labeled(const std::string&, uint64_t) {
    throw Error("");
}
std::vector<uint8_t> assemble_script(const std::string&, uint64_t) {
    throw Error("");
}
#endif

Program parse_blob(std::span<const uint8_t> blob) {
    require_range(blob, 0, HEADER_WIRE_SIZE + TAG_WIRE_SIZE,
                  "VM program header");
    volatile uint32_t magic_mask = 0x6A5C4E3FU;
    const uint32_t expected_magic = (VM_MAGIC ^ 0x6A5C4E3FU) ^ magic_mask;
    if (read_u32(blob, 0, "VM magic") != expected_magic) {
        throw Error("invalid VM program magic");
    }
    if (read_u16(blob, 4, "VM version") != VM_VERSION) {
        throw Error("unsupported VM program version");
    }

    const size_t payload_size = blob.size() - TAG_WIRE_SIZE;
    uint64_t salt = read_u64(blob, 6, "VM program salt") ^ kSaltMask;
    if (salt == 0) {
        throw Error("VM program has an invalid salt");
    }
    if (wire_tag(blob.first(payload_size), salt) !=
        read_u64(blob, payload_size, "VM program tag")) {
        throw Error("VM bytecode integrity check failed");
    }

    HeaderMask mask = header_masks(salt);
    uint16_t register_count =
        static_cast<uint16_t>(read_u16(blob, 14, "VM register count") ^ mask.regs);
    uint32_t instruction_count =
        read_u32(blob, 16, "VM instruction count") ^ mask.instructions;
    uint32_t entry = read_u32(blob, 20, "VM entry") ^ mask.entry;
    uint8_t flags =
        static_cast<uint8_t>(read_u8(blob, 24, "VM flags") ^ mask.flags);

    if ((flags & ~FLAG_BACKWARD) != 0) {
        throw Error("VM program has unsupported flags");
    }
    bool backward = (flags & FLAG_BACKWARD) != 0;

    if (register_count == 0 || register_count > 256) {
        throw Error("VM program register count must be in 1..256");
    }
    if (instruction_count > 2'000'000) {
        throw Error("VM program has an unreasonable instruction count");
    }
    if (instruction_count == 0 && entry != 0) {
        throw Error("empty VM program must have entry 0");
    }
    if (instruction_count != 0 && entry >= instruction_count) {
        throw Error("VM entry index is out of range");
    }

    std::span<const uint8_t> stream =
        blob.subspan(HEADER_WIRE_SIZE, payload_size - HEADER_WIRE_SIZE);

    Program program;
    program.register_count = register_count;
    program.entry = entry;
    program.encoding_salt = salt;
    program.backward_direction = backward;
    SlotRegistry registry = build_slot_registry(salt);
    program.handlers = slot_handlers(registry);

    if (instruction_count == 0) {
        if (!stream.empty()) {
            throw Error("empty VM program has unexpected bytecode data");
        }
        return program;
    }

    FieldDecoder decoder(salt, backward, stream);
    program.instructions.reserve(instruction_count);
    uint32_t current_slot = ENTRY_SLOT;
    for (uint32_t i = 0; i < instruction_count; ++i) {
        uint32_t delta = static_cast<uint32_t>(
            decoder.get(static_cast<uint8_t>(current_slot), i,
                        DISPATCH_FIELD, 32));
        uint32_t slot = apply_delta(current_slot, delta);
        if (slot >= SLOT_COUNT) {
            throw Error("VM bytecode dispatch chain is invalid");
        }
        Instruction instruction;
        instruction.kind = slot_info(registry, static_cast<uint8_t>(slot)).kind;
        instruction.handler_index = static_cast<uint16_t>(slot);
        decode_operands(decoder, i, static_cast<uint8_t>(slot), program,
                        instruction, instruction_count);
        program.instructions.push_back(instruction);
        current_slot = slot;
    }

    uint32_t terminal_delta = static_cast<uint32_t>(
        decoder.get(static_cast<uint8_t>(current_slot), instruction_count,
                    DISPATCH_FIELD, 32));
    if (apply_delta(current_slot, terminal_delta) != ENTRY_SLOT) {
        throw Error("VM bytecode dispatch chain is invalid");
    }
    if (!decoder.done()) {
        throw Error("VM bytecode stream has unconsumed bytes");
    }
    return program;
}

void seal_program(Program& program, uint64_t key) {
    if (key == 0) {
        throw Error("VM memory sealing key must be non-zero");
    }
    if (program.instruction_key != 0) {
        throw Error("VM program is already memory-sealed");
    }
    for (size_t i = 0; i < program.instructions.size(); ++i) {
        transform_instruction_fields(key, static_cast<uint32_t>(i),
                                     program.instructions[i]);
    }
    for (size_t i = 0; i < program.handlers.size(); ++i) {
        HandlerDescriptor& handler = program.handlers[i];
        uint64_t mask = instruction_field_mask(
            key, static_cast<uint32_t>(i), 3);
        handler.encoded_id ^= static_cast<uint8_t>(mask);
        handler.kind = static_cast<Kind>(
            static_cast<uint8_t>(handler.kind) ^
            static_cast<uint8_t>(mask >> 8));
        handler.rotation ^= static_cast<uint8_t>(mask >> 16);
        uint64_t xor_state = mask ^ 0xA5A5A5A5A5A5A5A5ULL;
        handler.xor_key ^= splitmix64(xor_state);
        uint64_t add_state = mask ^ 0x5A5A5A5A5A5A5A5AULL;
        handler.add_key ^= splitmix64(add_state);
    }
    program.instruction_key = key;
}

uint64_t execute_from(const Program& program,
                      uint32_t entry_instruction,
                      std::span<const uint64_t> input_registers,
                      const MemoryWindow* memory,
                      uint64_t max_steps,
                      const NativeBridge* native,
                      std::vector<uint64_t>* final_registers,
                      uint64_t* steps_used) {
    if (input_registers.size() > program.register_count) {
        throw Error("VM input has more registers than the program declares");
    }
    if (program.instructions.empty()) {
        if (entry_instruction != 0) {
            throw Error("VM entry instruction is out of range");
        }
        if (final_registers != nullptr) {
            final_registers->assign(program.register_count, 0);
        }
        if (steps_used != nullptr) {
            *steps_used = 0;
        }
        return 0;
    }
    if (entry_instruction >= program.instructions.size()) {
        throw Error("VM entry instruction is out of range");
    }
    if (max_steps == 0) {
        throw Error("VM step budget must be positive");
    }

    std::vector<uint64_t> registers(program.register_count, 0);
    std::copy(input_registers.begin(), input_registers.end(), registers.begin());

    std::vector<uint64_t> stack;
    std::vector<uint64_t> call_stack;
    stack.reserve(512);
    call_stack.reserve(64);

    VmFlags flags;
    MemoryAccessor mem{memory};
    uint64_t ip = entry_instruction;

    // Tajimari JIT handler stubs: generated from the program's encoding salt,
    // cached per salt, and consulted on every VM instruction.
    std::shared_ptr<NativeHandlerTable> native_handlers;
    if (program.handlers.size() == SLOT_COUNT && program.encoding_salt != 0) {
        native_handlers = native_handler_table_for(program.encoding_salt);
    }

    const bool allow_direct_memory = (memory == nullptr);
    uint64_t steps = 0;
    while (true) {
        if (steps >= max_steps) {
            throw Error("VM execution exceeded its step budget");
        }
        if (stack.size() > 1048576) {
            throw Error("VM stack limit exceeded");
        }
        if (call_stack.size() > 100000) {
            throw Error("VM call stack limit exceeded");
        }
        if (ip >= program.instructions.size()) {
            throw Error("VM instruction pointer ran off the program");
        }

        // Pure JIT Threaded-Code basic-block execution: execute runs of
        // consecutive JIT-native ops (stack, ALU, direct loads/stores) inside
        // native executable code without returning to C++ switch dispatch.
        if (native_handlers != nullptr &&
            native_handlers->threaded_runner != nullptr &&
            ip + 1 < program.instructions.size()) {
            constexpr size_t kMaxBatch = 64;
            const size_t avail_insns = static_cast<size_t>(std::min<uint64_t>(
                kMaxBatch,
                std::min<uint64_t>(max_steps - steps,
                                   program.instructions.size() - ip)));
            ThreadedStep batch[kMaxBatch];
            size_t batch_len = 0;
            size_t sim_stack = stack.size();
            size_t max_sim_stack = sim_stack;
            for (; batch_len < avail_insns; ++batch_len) {
                Instruction ins =
                    program.instructions[static_cast<size_t>(ip + batch_len)];
                if (program.instruction_key != 0) {
                    transform_instruction_fields(
                        program.instruction_key,
                        static_cast<uint32_t>(ip + batch_len), ins);
                }
                if (ins.handler_index >= SLOT_COUNT) break;
                const uint16_t slot = ins.handler_index;
                if (!native_handlers->native_semantics[slot]) break;
                const Kind kind = native_handlers->kinds[slot];
                if (is_direct_memory_kind(kind)) {
                    if (!allow_direct_memory) break;
                } else if (kind == Kind::PushImm || kind == Kind::PushReg) {
                    if (sim_stack + 1 > 1048576) break;
                    ++sim_stack;
                    if (sim_stack > max_sim_stack) max_sim_stack = sim_stack;
                } else if (kind == Kind::PopReg) {
                    if (sim_stack == 0) break;
                    --sim_stack;
                } else if (kind != Kind::Nop) {
                    if (sim_stack < 2) break;
                    --sim_stack;
                }
                batch[batch_len] = ThreadedStep{
                    native_handlers->thunks[slot],
                    native_handlers->tokens[slot],
                    ins.immediate,
                    ins.registers[0],
                    ins.registers[1],
                    ins.registers[2],
                };
            }
            if (batch_len >= 2) {
                const size_t start_stack = stack.size();
                if (max_sim_stack > start_stack) {
                    stack.resize(max_sim_stack);
                }
                uint64_t native_stack_size = start_stack;
                NativeHandlerArgs args{
                    registers.data(),
                    stack.data(),
                    &native_stack_size,
                    nullptr,
                    0, 0, 0, 0, 0,
                };
                ThreadedRunState run_state{&args, batch, batch_len};
                const uint64_t ok =
                    native_handlers->threaded_runner(&run_state);
                if (program.instruction_key != 0) {
                    volatile uint8_t* p =
                        reinterpret_cast<volatile uint8_t*>(batch);
                    for (size_t z = 0; z < batch_len * sizeof(ThreadedStep); ++z) {
                        p[z] = 0;
                    }
                }
                if (ok == 0) {
                    throw Error("VM native handler token mismatch");
                }
                stack.resize(static_cast<size_t>(native_stack_size));
                ip += batch_len;
                steps += batch_len;
                continue;
            }
        }

        Instruction instruction = program.instructions[static_cast<size_t>(ip)];
        if (program.instruction_key != 0) {
            transform_instruction_fields(program.instruction_key,
                                         static_cast<uint32_t>(ip),
                                         instruction);
        }

        bool handled_native =
            native_handlers != nullptr &&
            try_execute_native_handler(*native_handlers, instruction,
                                       registers, stack, allow_direct_memory);
        ++steps;
        if (handled_native) {
            ++ip;
            continue;
        }

        switch (instruction.kind) {
            case Kind::PushImm:
                stack.push_back(instruction.immediate);
                ++ip;
                break;
            case Kind::PushReg:
                stack.push_back(registers[instruction.registers[0]]);
                ++ip;
                break;
            case Kind::PopReg:
                registers[instruction.registers[0]] = pop_stack(stack);
                ++ip;
                break;
            case Kind::Load8:
            case Kind::Load16:
            case Kind::Load32:
            case Kind::Load64: {
                uint64_t width = uint64_t{1} << (static_cast<unsigned>(instruction.kind) -
                                                 static_cast<unsigned>(Kind::Load8));
                uint64_t address = registers[instruction.registers[1]] +
                                   registers[instruction.registers[2]];
                registers[instruction.registers[0]] = mem.load(address, width);
                ++ip;
                break;
            }
            case Kind::Store8:
            case Kind::Store16:
            case Kind::Store32:
            case Kind::Store64: {
                uint64_t width = uint64_t{1} << (static_cast<unsigned>(instruction.kind) -
                                                 static_cast<unsigned>(Kind::Store8));
                uint64_t address = registers[instruction.registers[0]] +
                                   registers[instruction.registers[2]];
                mem.store(address, width, registers[instruction.registers[1]]);
                ++ip;
                break;
            }
            case Kind::Add:
            case Kind::Sub:
            case Kind::Xor:
            case Kind::And:
            case Kind::Or:
            case Kind::Nor:
            case Kind::Nand:
            case Kind::Shl:
            case Kind::Shr:
            case Kind::Sar:
            case Kind::Rol:
            case Kind::Ror:
            case Kind::Mul:
            case Kind::Div: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                uint64_t result = 0;
                switch (instruction.kind) {
                    case Kind::Add:  result = a + b; break;
                    case Kind::Sub:  result = a - b; break;
                    case Kind::Xor:  result = a ^ b; break;
                    case Kind::And:  result = a & b; break;
                    case Kind::Or:   result = a | b; break;
                    case Kind::Nor:  result = ~(a | b); break;
                    case Kind::Nand: result = ~(a & b); break;
                    case Kind::Shl:  result = a << (b & 63ULL); break;
                    case Kind::Shr:  result = a >> (b & 63ULL); break;
                    case Kind::Sar:
                        result = static_cast<uint64_t>(
                            static_cast<int64_t>(a) >> static_cast<unsigned>(b & 63ULL));
                        break;
                    case Kind::Rol:
                        result = std::rotl(a, static_cast<int>(b & 63ULL));
                        break;
                    case Kind::Ror:
                        result = std::rotr(a, static_cast<int>(b & 63ULL));
                        break;
                    case Kind::Mul:  result = a * b; break;
                    case Kind::Div:
                        if (b == 0) {
                            throw Error("VM division by zero");
                        }
                        result = a / b;
                        break;
                    default:
                        break;
                }
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::AddF8:  case Kind::AddF16: case Kind::AddF32: case Kind::AddF64:
            case Kind::SubF8:  case Kind::SubF16: case Kind::SubF32: case Kind::SubF64:
            case Kind::AdcF8:  case Kind::AdcF16: case Kind::AdcF32: case Kind::AdcF64:
            case Kind::SbbF8:  case Kind::SbbF16: case Kind::SbbF32: case Kind::SbbF64: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                unsigned idx = static_cast<unsigned>(instruction.kind) -
                               static_cast<unsigned>(Kind::AddF8);
                unsigned width = 8U << (idx & 3U);
                unsigned group = idx >> 2U;
                bool is_add = (group & 1U) == 0;
                bool carry_in = (group >= 2U) && flags.carry;
                stack.push_back(is_add ? flags.add(a, b, carry_in, width)
                                       : flags.sub(a, b, carry_in, width));
                ++ip;
                break;
            }
            case Kind::Udiv32:
            case Kind::Udiv64: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                uint64_t result = 0;
                if (instruction.kind == Kind::Udiv32) {
                    uint32_t db = static_cast<uint32_t>(b);
                    if (db != 0) {
                        result = static_cast<uint32_t>(a) / db;
                    }
                } else if (b != 0) {
                    result = a / b;
                }
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::Sdiv32:
            case Kind::Sdiv64: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                stack.push_back(instruction.kind == Kind::Sdiv32
                                    ? safe_signed_div<int32_t, uint32_t>(a, b)
                                    : safe_signed_div<int64_t, uint64_t>(a, b));
                ++ip;
                break;
            }
            case Kind::AndF8: case Kind::AndF16: case Kind::AndF32: case Kind::AndF64: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                unsigned width = 8U << (static_cast<unsigned>(instruction.kind) -
                                        static_cast<unsigned>(Kind::AndF8));
                uint64_t result = (a & b) & mask_bits(width);
                flags.carry = false;
                flags.arm_carry = false;
                flags.overflow = false;
                flags.zero = result == 0;
                flags.sign = (result & (uint64_t{1} << (width - 1U))) != 0;
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::IncF8: case Kind::IncF16: case Kind::IncF32: case Kind::IncF64:
            case Kind::DecF8: case Kind::DecF16: case Kind::DecF32: case Kind::DecF64: {
                uint64_t a = pop_stack(stack);
                unsigned idx = static_cast<unsigned>(instruction.kind) -
                               static_cast<unsigned>(Kind::IncF8);
                unsigned width = 8U << (idx & 3U);
                bool is_inc = idx < 4U;
                bool saved_carry = flags.carry;
                bool saved_arm_carry = flags.arm_carry;
                uint64_t result = is_inc ? flags.add(a, 1ULL, false, width)
                                         : flags.sub(a, 1ULL, false, width);
                flags.carry = saved_carry;
                flags.arm_carry = saved_arm_carry;
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::ShlF8: case Kind::ShlF16: case Kind::ShlF32: case Kind::ShlF64:
            case Kind::ShrF8: case Kind::ShrF16: case Kind::ShrF32: case Kind::ShrF64:
            case Kind::SarF8: case Kind::SarF16: case Kind::SarF32: case Kind::SarF64:
            case Kind::RolF8: case Kind::RolF16: case Kind::RolF32: case Kind::RolF64:
            case Kind::RorF8: case Kind::RorF16: case Kind::RorF32: case Kind::RorF64: {
                uint64_t count_value = pop_stack(stack);
                uint64_t value = pop_stack(stack);
                unsigned idx = static_cast<unsigned>(instruction.kind) -
                               static_cast<unsigned>(Kind::ShlF8);
                stack.push_back(execute_shift_flags(
                    idx >> 2U, 8U << (idx & 3U), value, count_value, flags));
                ++ip;
                break;
            }
            case Kind::MulExtU8: case Kind::MulExtU16: case Kind::MulExtU32: case Kind::MulExtU64:
            case Kind::MulExtS8: case Kind::MulExtS16: case Kind::MulExtS32: case Kind::MulExtS64: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                unsigned idx = static_cast<unsigned>(instruction.kind) -
                               static_cast<unsigned>(Kind::MulExtU8);
                execute_mul_ext(8U << (idx & 3U), idx >= 4U, a, b, stack, flags);
                ++ip;
                break;
            }
            case Kind::DivExtU8: case Kind::DivExtU16: case Kind::DivExtU32: case Kind::DivExtU64:
            case Kind::DivExtS8: case Kind::DivExtS16: case Kind::DivExtS32: case Kind::DivExtS64: {
                uint64_t divisor = pop_stack(stack);
                uint64_t low = pop_stack(stack);
                uint64_t high = pop_stack(stack);
                unsigned idx = static_cast<unsigned>(instruction.kind) -
                               static_cast<unsigned>(Kind::DivExtU8);
                execute_div_ext(8U << (idx & 3U), idx >= 4U, high, low, divisor,
                                stack);
                ++ip;
                break;
            }
            case Kind::PushFlags:
                stack.push_back(flags.pack());
                ++ip;
                break;
            case Kind::PopFlags:
                flags.unpack(pop_stack(stack));
                ++ip;
                break;
            case Kind::Cmp:
            case Kind::Cmp32:
            case Kind::Cmp8:
            case Kind::Cmp16: {
                uint64_t b = pop_stack(stack);
                uint64_t a = pop_stack(stack);
                unsigned width = instruction.kind == Kind::Cmp8 ? 8U
                    : (instruction.kind == Kind::Cmp16 ? 16U
                    : (instruction.kind == Kind::Cmp32 ? 32U : 64U));
                (void)flags.sub(a, b, false, width);
                ++ip;
                break;
            }
            case Kind::Jmp:
                ip = instruction.target;
                break;
            case Kind::Je:   case Kind::Jne:  case Kind::Jlt:  case Kind::Jgt:
            case Kind::Jle:  case Kind::Jge:  case Kind::JSlt: case Kind::JSle:
            case Kind::JSgt: case Kind::JSge: case Kind::Jcs:  case Kind::Jcc:
            case Kind::Jhi:  case Kind::Jls:  case Kind::Jmi:  case Kind::Jpl:
            case Kind::Jvs:  case Kind::Jvc:
                ip = flags.branch_taken(instruction.kind) ? instruction.target
                                                          : ip + 1;
                break;
            case Kind::Call:
                call_stack.push_back(ip + 1);
                ip = instruction.target;
                break;
            case Kind::CallNative:
            case Kind::CallNativeReg: {
                if (native == nullptr) {
                    throw Error("VM native call executed without a NativeBridge");
                }
                uint64_t address = instruction.kind == Kind::CallNative
                    ? native->image_base + instruction.immediate
                    : registers[instruction.registers[0]];
                native->invoke(address, registers);
                ++ip;
                break;
            }
            case Kind::Ret:
                if (!call_stack.empty()) {
                    ip = call_stack.back();
                    call_stack.pop_back();
                } else {
                    if (final_registers != nullptr) {
                        *final_registers = registers;
                    }
                    if (steps_used != nullptr) {
                        *steps_used = steps;
                    }
                    return stack.empty() ? 0 : stack.back();
                }
                break;
            case Kind::Nop:
                ++ip;
                break;
            case Kind::Trap:
                throw Error("VM executed a trap instruction");
            case Kind::ExtOp: {
                uint64_t sel = instruction.immediate;
                if (sel >= ext::AtomicBase &&
                    sel < ext::AtomicBase +
                          ext::AtomicOpCount * ext::AtomicWidthCount) {
                    execute_atomic_extop(sel, stack, registers, mem);
                } else if (sel >= ext::CpuId && sel <= ext::RdTsc) {
                    execute_cpu_extop(sel, stack);
                } else {
                    execute_fp_extop(sel, stack, flags);
                }
                ++ip;
                break;
            }
            default:
                throw Error("VM executed an invalid instruction kind");
        }
    }
}

uint64_t execute(const Program& program,
                 std::span<const uint64_t> input_registers,
                 const MemoryWindow* memory,
                 uint64_t max_steps,
                 const NativeBridge* native) {
    return execute_from(program, program.entry, input_registers,
                        memory, max_steps, native);
}

}  // namespace tajimari::vm
