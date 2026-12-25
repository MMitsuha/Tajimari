#include "tajimari/vm.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/platform.hpp"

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

// Build-time secrets standing in for the constants VMP folds into its native
// handler code and cryptors. None of them are stored in a serialized blob.
constexpr uint64_t kSaltMask = 0x7E5A1C9D3B2F4E61ULL;
constexpr uint64_t kHeaderSecret = 0xA4C2E18B76D3F509ULL;
constexpr uint64_t kStreamSecret = 0x3F79B2D4C8A16E57ULL;
constexpr uint64_t kChainSecret = 0xD1B54A32D192ED03ULL;
constexpr uint64_t kTagSecret = 0x94D049BB133111EBULL;
constexpr uint64_t kShareSecret = 0xBF58476D1CE4E5B9ULL;
constexpr uint64_t kSlotSecret = 0x51A7C3E9D2B46F81ULL;

uint64_t mask_bits(unsigned bits) {
    if (bits == 64) {
        return std::numeric_limits<uint64_t>::max();
    }
    return (uint64_t{1} << bits) - 1;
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
    WideU128 result;
    result.lo = (p00 & 0xFFFFFFFFULL) | (middle << 32);
    result.hi = p11 + (p01 >> 32) + (p10 >> 32) + (middle >> 32);
    return result;
}

void negate_wide(WideU128& value) {
    uint64_t new_lo = ~value.lo + 1ULL;
    uint64_t carry = new_lo == 0 ? 1ULL : 0ULL;
    value.hi = ~value.hi + carry;
    value.lo = new_lo;
}

bool divide_wide(uint64_t high, uint64_t low, uint64_t divisor,
                 uint64_t& quotient_fit, uint64_t& quotient,
                 uint64_t& remainder) {
    if (divisor == 0) {
        throw Error("VM division by zero");
    }
    if (high >= divisor) {
        quotient_fit = 0;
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
    quotient_fit = 1;
    quotient = q;
    remainder = r;
    return true;
}

uint64_t rotate_left_masked(uint64_t value, unsigned bits, unsigned rotation) {
    uint64_t mask = mask_bits(bits);
    value &= mask;
    rotation %= bits;
    if (rotation == 0) {
        return value;
    }
    if (bits == 64) {
        return (value << rotation) | (value >> (64 - rotation));
    }
    return ((value << rotation) | (value >> (bits - rotation))) & mask;
}

uint64_t rotate_right_masked(uint64_t value, unsigned bits, unsigned rotation) {
    uint64_t mask = mask_bits(bits);
    value &= mask;
    rotation %= bits;
    if (rotation == 0) {
        return value;
    }
    if (bits == 64) {
        return (value >> rotation) | (value << (64 - rotation));
    }
    return ((value >> rotation) | (value << (bits - rotation))) & mask;
}

// ---------------------------------------------------------------------------
// VMP-style handler slots, cryptor chains and rolling bytecode codec
// ---------------------------------------------------------------------------

uint64_t mix64(uint64_t value) {
    value += 0x9e3779b97f4a7c15ULL;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

struct SlotInfo {
    Kind kind = Kind::Nop;
    uint8_t variant = 0;
};

using SlotRegistry = std::array<SlotInfo, SLOT_COUNT>;

// Per-program opaque handler registry: the runtime's equivalent of VMP cloning
// and reordering its native handlers for every VM instance. The slot -> kind
// permutation is derived from the program salt and build-time secret, so every
// blob has a different handler numbering and the blob itself never stores it.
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

// Random reversible operation chains modelled on VMP's ValueCryptor. Each
// operand field gets its own chain derived from the program salt, handler slot
// and field position; the chain is never serialized.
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
    uint64_t state = mix64(kChainSecret ^ salt ^
        (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL ^
        (static_cast<uint64_t>(field_index) + 1) * 0xC2B2AE3D27D4EB4FULL ^
        static_cast<uint64_t>(width) * 0x165667B19E3779F9ULL);
    auto next = [&]() -> uint64_t { return splitmix64(state); };

    unsigned length = 3U + static_cast<unsigned>(next() % 6U);
    if (length > MAX_CHAIN_OPS) {
        length = MAX_CHAIN_OPS;
    }
    uint64_t mask = mask_bits(width);
    bool have_last = false;
    CryptOpType last = CryptOpType::Xor;
    for (size_t guard = 0; chain.count < length && guard < 256; ++guard) {
        CryptOpType type =
            static_cast<CryptOpType>(next() % static_cast<uint64_t>(CryptOpType::Count));
        if (type == CryptOpType::Bswap && width < 32) {
            continue;
        }
        if (have_last) {
            auto arithmetic = [](CryptOpType op) {
                return op == CryptOpType::Add || op == CryptOpType::Sub ||
                       op == CryptOpType::Inc || op == CryptOpType::Dec;
            };
            auto rotation = [](CryptOpType op) {
                return op == CryptOpType::Rol || op == CryptOpType::Ror;
            };
            if (type == last) {
                continue;
            }
            if (arithmetic(type) && arithmetic(last)) {
                continue;
            }
            if (rotation(type) && rotation(last)) {
                continue;
            }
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
        chain.ops[chain.count].type = type;
        chain.ops[chain.count].value = operand;
        ++chain.count;
        last = type;
        have_last = true;
    }
    if (chain.count == 0) {
        chain.ops[0].type = CryptOpType::Xor;
        chain.ops[0].value = static_cast<uint32_t>(next()) & mask;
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
        case CryptOpType::Add:
            value = (value + op.value) & mask;
            break;
        case CryptOpType::Sub:
            value = (value - op.value) & mask;
            break;
        case CryptOpType::Xor:
            value = (value ^ op.value) & mask;
            break;
        case CryptOpType::Inc:
            value = (value + 1) & mask;
            break;
        case CryptOpType::Dec:
            value = (value - 1) & mask;
            break;
        case CryptOpType::Bswap:
            value = byte_swap_width(value, width);
            break;
        case CryptOpType::Rol:
            value = rotate_left_masked(value, width, static_cast<unsigned>(op.value));
            break;
        case CryptOpType::Ror:
            value = rotate_right_masked(value, width, static_cast<unsigned>(op.value));
            break;
        case CryptOpType::Not:
            value = (~value) & mask;
            break;
        case CryptOpType::Neg:
            value = (0ULL - value) & mask;
            break;
        case CryptOpType::Count:
            break;
    }
    return value & mask;
}

uint64_t chain_encrypt(const CryptChain& chain, uint64_t value) {
    uint64_t result = value;
    for (uint8_t i = 0; i < chain.count; ++i) {
        result = apply_crypt_op(result, chain.ops[i], chain.width, false);
    }
    return result;
}

uint64_t chain_decrypt(const CryptChain& chain, uint64_t value) {
    uint64_t result = value;
    for (uint8_t i = chain.count; i > 0; --i) {
        result = apply_crypt_op(result, chain.ops[i - 1], chain.width, true);
    }
    return result;
}

uint64_t field_domain(uint8_t slot, uint32_t instruction, uint32_t field_index) {
    uint64_t domain =
        (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL;
    domain ^= (static_cast<uint64_t>(instruction) + 1) * 0xC2B2AE3D27D4EB4FULL;
    domain ^= (static_cast<uint64_t>(field_index) + 1) * 0x165667B19E3779F9ULL;
    return domain;
}

// Writes encrypted fields in logical order. For backward streams every field
// is emitted big-endian and the complete buffer is reversed, mirroring VMP's
// backward_direction_ + bswap dump encoding.
class FieldEncoder {
public:
    FieldEncoder(uint64_t salt, bool backward)
        : salt_(salt),
          backward_(backward),
          state_(mix64(salt ^ kStreamSecret)) {}

    void put(uint8_t slot, uint32_t instruction, uint32_t field_index,
             unsigned width, uint64_t value) {
        if (width != 8 && width != 32 && width != 64) {
            throw Error("invalid VM operand field width");
        }
        uint64_t mask = mask_bits(width);
        uint64_t domain = field_domain(slot, instruction, field_index);
        CryptChain chain = make_chain(salt_, width, slot, field_index);
        uint64_t scrambled = chain_encrypt(chain, value & mask);
        uint64_t key = mix64(state_ ^ domain ^ kStreamSecret) & mask;
        uint64_t cipher = (scrambled ^ key) & mask;
        state_ = mix64(state_ ^ cipher ^ domain ^
                       (static_cast<uint64_t>(width) << 56));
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
        if (backward_) {
            for (unsigned i = bytes; i > 0; --i) {
                bytes_.push_back(
                    static_cast<uint8_t>((value >> ((i - 1U) * 8U)) & 0xFFULL));
            }
        } else {
            for (unsigned i = 0; i < bytes; ++i) {
                bytes_.push_back(
                    static_cast<uint8_t>((value >> (i * 8U)) & 0xFFULL));
            }
        }
    }

    uint64_t salt_;
    bool backward_;
    uint64_t state_;
    std::vector<uint8_t> bytes_;
};

class FieldDecoder {
public:
    FieldDecoder(uint64_t salt, bool backward, std::span<const uint8_t> stream)
        : salt_(salt),
          backward_(backward),
          stream_(stream),
          cursor_(backward ? stream.size() : 0),
          state_(mix64(salt ^ kStreamSecret)) {}

    uint64_t get(uint8_t slot, uint32_t instruction, uint32_t field_index,
                 unsigned width) {
        if (width != 8 && width != 32 && width != 64) {
            throw Error("invalid VM operand field width");
        }
        uint64_t cipher = read_field(width);
        uint64_t mask = mask_bits(width);
        uint64_t domain = field_domain(slot, instruction, field_index);
        uint64_t key = mix64(state_ ^ domain ^ kStreamSecret) & mask;
        uint64_t scrambled = (cipher ^ key) & mask;
        CryptChain chain = make_chain(salt_, width, slot, field_index);
        uint64_t value = chain_decrypt(chain, scrambled) & mask;
        state_ = mix64(state_ ^ cipher ^ domain ^
                       (static_cast<uint64_t>(width) << 56));
        return value;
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

    uint64_t salt_;
    bool backward_;
    std::span<const uint8_t> stream_;
    size_t cursor_;
    uint64_t state_;
};

struct HeaderMask {
    uint16_t regs = 0;
    uint32_t instructions = 0;
    uint32_t entry = 0;
    uint8_t flags = 0;
};

HeaderMask header_masks(uint64_t salt) {
    HeaderMask mask;
    mask.regs = static_cast<uint16_t>(
        mix64(kHeaderSecret ^ salt ^ 0x1111111111111111ULL));
    mask.instructions = static_cast<uint32_t>(
        mix64(kHeaderSecret ^ salt ^ 0x2222222222222222ULL));
    mask.entry = static_cast<uint32_t>(
        mix64(kHeaderSecret ^ salt ^ 0x3333333333333333ULL));
    mask.flags = static_cast<uint8_t>(
        mix64(kHeaderSecret ^ salt ^ 0x4444444444444444ULL));
    return mask;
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
    uint64_t noise = mix64(kShareSecret ^ salt ^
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
    uint64_t r = mix64(kShareSecret ^ salt ^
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
    bool has_label = false;
    std::string label;
};

struct ScriptParseResult {
    std::vector<RawInstruction> instructions;
    std::unordered_map<std::string, uint32_t> labels;
    unsigned max_register = 0;
};

std::vector<std::string> split_tokens(const std::string& line) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() &&
               (line[i] == ' ' || line[i] == '\t' || line[i] == '\r' ||
                line[i] == ',')) {
            ++i;
        }
        if (i == line.size()) {
            break;
        }
        size_t start = i;
        while (i < line.size() &&
               line[i] != ' ' && line[i] != '\t' && line[i] != '\r' &&
               line[i] != ',') {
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
        Operand operand;
        operand.is_register = true;
        operand.register_index = parse_register(token, line_number);
        return operand;
    }
    Operand operand;
    operand.is_register = false;
    operand.value = parse_immediate(token, line_number);
    return operand;
}

Kind binary_op_kind(const std::string& name) {
    if (name == "add") return Kind::Add;
    if (name == "sub") return Kind::Sub;
    if (name == "xor") return Kind::Xor;
    if (name == "and") return Kind::And;
    if (name == "or") return Kind::Or;
    if (name == "nor") return Kind::Nor;
    if (name == "nand") return Kind::Nand;
    if (name == "shl") return Kind::Shl;
    if (name == "shr") return Kind::Shr;
    if (name == "sar") return Kind::Sar;
    if (name == "rol") return Kind::Rol;
    if (name == "ror") return Kind::Ror;
    if (name == "mul") return Kind::Mul;
    if (name == "div") return Kind::Div;
    if (name == "addf8") return Kind::AddF8;
    if (name == "addf16") return Kind::AddF16;
    if (name == "addf32") return Kind::AddF32;
    if (name == "addf64") return Kind::AddF64;
    if (name == "subf8") return Kind::SubF8;
    if (name == "subf16") return Kind::SubF16;
    if (name == "subf32") return Kind::SubF32;
    if (name == "subf64") return Kind::SubF64;
    if (name == "adcf8") return Kind::AdcF8;
    if (name == "adcf16") return Kind::AdcF16;
    if (name == "adcf32") return Kind::AdcF32;
    if (name == "adcf64") return Kind::AdcF64;
    if (name == "sbbf8") return Kind::SbbF8;
    if (name == "sbbf16") return Kind::SbbF16;
    if (name == "sbbf32") return Kind::SbbF32;
    if (name == "sbbf64") return Kind::SbbF64;
    if (name == "udiv32") return Kind::Udiv32;
    if (name == "udiv64") return Kind::Udiv64;
    if (name == "andf8") return Kind::AndF8;
    if (name == "andf16") return Kind::AndF16;
    if (name == "andf32") return Kind::AndF32;
    if (name == "andf64") return Kind::AndF64;
    if (name == "shlf8") return Kind::ShlF8;
    if (name == "shlf16") return Kind::ShlF16;
    if (name == "shlf32") return Kind::ShlF32;
    if (name == "shlf64") return Kind::ShlF64;
    if (name == "shrf8") return Kind::ShrF8;
    if (name == "shrf16") return Kind::ShrF16;
    if (name == "shrf32") return Kind::ShrF32;
    if (name == "shrf64") return Kind::ShrF64;
    if (name == "sarf8") return Kind::SarF8;
    if (name == "sarf16") return Kind::SarF16;
    if (name == "sarf32") return Kind::SarF32;
    if (name == "sarf64") return Kind::SarF64;
    if (name == "rolf8") return Kind::RolF8;
    if (name == "rolf16") return Kind::RolF16;
    if (name == "rolf32") return Kind::RolF32;
    if (name == "rolf64") return Kind::RolF64;
    if (name == "rorf8") return Kind::RorF8;
    if (name == "rorf16") return Kind::RorF16;
    if (name == "rorf32") return Kind::RorF32;
    if (name == "rorf64") return Kind::RorF64;
    if (name == "mulextu8") return Kind::MulExtU8;
    if (name == "mulextu16") return Kind::MulExtU16;
    if (name == "mulextu32") return Kind::MulExtU32;
    if (name == "mulextu64") return Kind::MulExtU64;
    if (name == "mulexts8") return Kind::MulExtS8;
    if (name == "mulexts16") return Kind::MulExtS16;
    if (name == "mulexts32") return Kind::MulExtS32;
    if (name == "mulexts64") return Kind::MulExtS64;
    if (name == "divextu8") return Kind::DivExtU8;
    if (name == "divextu16") return Kind::DivExtU16;
    if (name == "divextu32") return Kind::DivExtU32;
    if (name == "divextu64") return Kind::DivExtU64;
    if (name == "divexts8") return Kind::DivExtS8;
    if (name == "divexts16") return Kind::DivExtS16;
    if (name == "divexts32") return Kind::DivExtS32;
    if (name == "divexts64") return Kind::DivExtS64;
    if (name == "sdiv32") return Kind::Sdiv32;
    if (name == "sdiv64") return Kind::Sdiv64;
    throw Error("unknown VM operand");
}

struct OpName {
    bool valid = false;
    Kind kind = Kind::Nop;
};

OpName lookup_op(const std::string& name) {
    if (name == "add" || name == "sub" || name == "xor" || name == "and" ||
        name == "or" || name == "nor" || name == "nand" || name == "shl" ||
        name == "shr" || name == "sar" || name == "rol" || name == "ror" || name == "mul" ||
        name == "div" ||
        name == "addf8" || name == "addf16" || name == "addf32" || name == "addf64" ||
        name == "subf8" || name == "subf16" || name == "subf32" || name == "subf64" ||
        name == "adcf8" || name == "adcf16" || name == "adcf32" || name == "adcf64" ||
        name == "sbbf8" || name == "sbbf16" || name == "sbbf32" || name == "sbbf64" ||
        name == "andf8" || name == "andf16" || name == "andf32" || name == "andf64" ||
        name == "shlf8" || name == "shlf16" || name == "shlf32" || name == "shlf64" ||
        name == "shrf8" || name == "shrf16" || name == "shrf32" || name == "shrf64" ||
        name == "sarf8" || name == "sarf16" || name == "sarf32" || name == "sarf64" ||
        name == "rolf8" || name == "rolf16" || name == "rolf32" || name == "rolf64" ||
        name == "rorf8" || name == "rorf16" || name == "rorf32" || name == "rorf64" ||
        name == "udiv32" || name == "udiv64" ||
        name == "mulextu8" || name == "mulextu16" || name == "mulextu32" ||
        name == "mulextu64" || name == "mulexts8" || name == "mulexts16" ||
        name == "mulexts32" || name == "mulexts64" ||
        name == "divextu8" || name == "divextu16" || name == "divextu32" ||
        name == "divextu64" || name == "divexts8" || name == "divexts16" ||
        name == "divexts32" || name == "divexts64" ||
        name == "sdiv32" || name == "sdiv64") {
        return {true, binary_op_kind(name)};
    }
    if (name == "incf8") return {true, Kind::IncF8};
    if (name == "incf16") return {true, Kind::IncF16};
    if (name == "incf32") return {true, Kind::IncF32};
    if (name == "incf64") return {true, Kind::IncF64};
    if (name == "decf8") return {true, Kind::DecF8};
    if (name == "decf16") return {true, Kind::DecF16};
    if (name == "decf32") return {true, Kind::DecF32};
    if (name == "decf64") return {true, Kind::DecF64};
    if (name == "cmp") return {true, Kind::Cmp};
    if (name == "cmp32") return {true, Kind::Cmp32};
    if (name == "cmp8") return {true, Kind::Cmp8};
    if (name == "cmp16") return {true, Kind::Cmp16};
    if (name == "jmp") return {true, Kind::Jmp};
    if (name == "je") return {true, Kind::Je};
    if (name == "jne") return {true, Kind::Jne};
    if (name == "jlt") return {true, Kind::Jlt};
    if (name == "jgt") return {true, Kind::Jgt};
    if (name == "jle") return {true, Kind::Jle};
    if (name == "jge") return {true, Kind::Jge};
    if (name == "jslt") return {true, Kind::JSlt};
    if (name == "jsle") return {true, Kind::JSle};
    if (name == "jsgt") return {true, Kind::JSgt};
    if (name == "jsge") return {true, Kind::JSge};
    if (name == "jcs") return {true, Kind::Jcs};
    if (name == "jcc") return {true, Kind::Jcc};
    if (name == "jhi") return {true, Kind::Jhi};
    if (name == "jls") return {true, Kind::Jls};
    if (name == "jmi") return {true, Kind::Jmi};
    if (name == "jpl") return {true, Kind::Jpl};
    if (name == "jvs") return {true, Kind::Jvs};
    if (name == "jvc") return {true, Kind::Jvc};
    if (name == "call") return {true, Kind::Call};
    if (name == "callnative") return {true, Kind::CallNative};
    if (name == "callnativereg") return {true, Kind::CallNativeReg};
    if (name == "nop") return {true, Kind::Nop};
    if (name == "pushflags") return {true, Kind::PushFlags};
    if (name == "popflags") return {true, Kind::PopFlags};
    if (name == "trap") return {true, Kind::Trap};
    if (name == "extop") return {true, Kind::ExtOp};
    if (name == "ret") return {true, Kind::Ret};
    return {};
}

void record_register(ScriptParseResult& result, uint8_t register_index) {
    result.max_register = std::max<unsigned>(result.max_register, register_index);
}

RawInstruction make_push_operand(const Operand& operand, unsigned line_number) {
    RawInstruction instruction;
    if (operand.is_register) {
        instruction.kind = Kind::PushReg;
        instruction.registers[0] = operand.register_index;
    } else {
        instruction.kind = Kind::PushImm;
        instruction.immediate = operand.value;
    }
    (void)line_number;
    return instruction;
}

size_t next_line_position(size_t newline_position, size_t script_size) {
    if (newline_position >= script_size) {
        return script_size + 1;
    }
    return newline_position + 1;
}

ScriptParseResult parse_script(const std::string& script) {
    ScriptParseResult result;
    unsigned line_number = 0;

    size_t start = 0;
    while (start <= script.size()) {
        size_t end = script.find('\n', start);
        if (end == std::string::npos) {
            end = script.size();
        }
        std::string line = script.substr(start, end - start);
        ++line_number;
        start = next_line_position(end, script.size());

        // Strip comments.
        size_t comment = line.find('#');
        if (comment != std::string::npos) {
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

        if (op == "mov") {
            if (tokens.size() != 3) {
                throw Error("mov expects dst, source on line " +
                            std::to_string(line_number));
            }
            uint8_t destination = parse_register(tokens[1], line_number);
            Operand source = parse_operand(tokens[2], line_number);
            record_register(result, destination);
            if (source.is_register) record_register(result, source.register_index);
            result.instructions.push_back(make_push_operand(source, line_number));
            RawInstruction pop;
            pop.kind = Kind::PopReg;
            pop.registers[0] = destination;
            result.instructions.push_back(pop);
            continue;
        }

        if (op == "push") {
            if (tokens.size() != 2) {
                throw Error("push expects one operand on line " +
                            std::to_string(line_number));
            }
            Operand operand = parse_operand(tokens[1], line_number);
            if (operand.is_register) record_register(result, operand.register_index);
            result.instructions.push_back(make_push_operand(operand, line_number));
            continue;
        }

        if (op == "pop") {
            if (tokens.size() != 2) {
                throw Error("pop expects a register on line " +
                            std::to_string(line_number));
            }
            uint8_t destination = parse_register(tokens[1], line_number);
            record_register(result, destination);
            RawInstruction pop;
            pop.kind = Kind::PopReg;
            pop.registers[0] = destination;
            result.instructions.push_back(pop);
            continue;
        }

        if (op == "load8" || op == "load16" || op == "load32" || op == "load64") {
            if (tokens.size() != 4) {
                throw Error(op + " expects dst, base, offset-register on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            if (op == "load8") instruction.kind = Kind::Load8;
            else if (op == "load16") instruction.kind = Kind::Load16;
            else if (op == "load32") instruction.kind = Kind::Load32;
            else instruction.kind = Kind::Load64;
            instruction.registers[0] = parse_register(tokens[1], line_number);
            instruction.registers[1] = parse_register(tokens[2], line_number);
            instruction.registers[2] = parse_register(tokens[3], line_number);
            for (uint8_t reg : instruction.registers) record_register(result, reg);
            result.instructions.push_back(instruction);
            continue;
        }

        if (op == "store8" || op == "store16" || op == "store32" || op == "store64") {
            if (tokens.size() != 4) {
                throw Error(op + " expects base, value-register, offset-register on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            if (op == "store8") instruction.kind = Kind::Store8;
            else if (op == "store16") instruction.kind = Kind::Store16;
            else if (op == "store32") instruction.kind = Kind::Store32;
            else instruction.kind = Kind::Store64;
            instruction.registers[0] = parse_register(tokens[1], line_number);
            instruction.registers[1] = parse_register(tokens[2], line_number);
            instruction.registers[2] = parse_register(tokens[3], line_number);
            for (uint8_t reg : instruction.registers) record_register(result, reg);
            result.instructions.push_back(instruction);
            continue;
        }

        OpName named = lookup_op(op);
        if (!named.valid) {
            throw Error("unknown VM instruction '" + op + "' on line " +
                        std::to_string(line_number));
        }

        if (named.kind == Kind::Ret) {
            if (tokens.size() == 1) {
                RawInstruction ret;
                ret.kind = Kind::Ret;
                result.instructions.push_back(ret);
            } else if (tokens.size() == 2) {
                Operand operand = parse_operand(tokens[1], line_number);
                if (operand.is_register) record_register(result, operand.register_index);
                result.instructions.push_back(make_push_operand(operand, line_number));
                RawInstruction ret;
                ret.kind = Kind::Ret;
                result.instructions.push_back(ret);
            } else {
                throw Error("ret expects zero or one operand on line " +
                            std::to_string(line_number));
            }
            continue;
        }

        if (named.kind == Kind::Jmp || named.kind == Kind::Je ||
            named.kind == Kind::Jne || named.kind == Kind::Jlt ||
            named.kind == Kind::Jgt || named.kind == Kind::Jle ||
            named.kind == Kind::Jge || named.kind == Kind::JSlt ||
            named.kind == Kind::JSle || named.kind == Kind::JSgt ||
            named.kind == Kind::JSge || named.kind == Kind::Jcs ||
            named.kind == Kind::Jcc || named.kind == Kind::Jhi ||
            named.kind == Kind::Jls || named.kind == Kind::Jmi ||
            named.kind == Kind::Jpl || named.kind == Kind::Jvs ||
            named.kind == Kind::Jvc || named.kind == Kind::Call) {
            if (tokens.size() != 2) {
                throw Error(op + " expects a label on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            instruction.kind = named.kind;
            instruction.target_label = tokens[1];
            instruction.needs_label = true;
            result.instructions.push_back(instruction);
            continue;
        }

        if (named.kind == Kind::CallNative) {
            if (tokens.size() != 2) {
                throw Error("callnative expects an image-relative offset on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            instruction.kind = Kind::CallNative;
            instruction.immediate = parse_immediate(tokens[1], line_number);
            result.instructions.push_back(instruction);
            continue;
        }

        if (named.kind == Kind::CallNativeReg) {
            if (tokens.size() != 2) {
                throw Error("callnativereg expects a register on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            instruction.kind = Kind::CallNativeReg;
            instruction.registers[0] = parse_register(tokens[1], line_number);
            record_register(result, instruction.registers[0]);
            result.instructions.push_back(instruction);
            continue;
        }

        if (named.kind == Kind::ExtOp) {
            if (tokens.size() != 2) {
                throw Error("extop expects a selector on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            instruction.kind = Kind::ExtOp;
            instruction.immediate = parse_immediate(tokens[1], line_number);
            result.instructions.push_back(instruction);
            continue;
        }

        if (named.kind == Kind::Nop) {
            if (tokens.size() != 1) {
                throw Error("nop takes no operands on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            instruction.kind = Kind::Nop;
            result.instructions.push_back(instruction);
            continue;
        }

        if (named.kind == Kind::PushFlags || named.kind == Kind::PopFlags ||
            named.kind == Kind::Trap || named.kind == Kind::IncF8 ||
            named.kind == Kind::IncF16 || named.kind == Kind::IncF32 ||
            named.kind == Kind::IncF64 || named.kind == Kind::DecF8 ||
            named.kind == Kind::DecF16 || named.kind == Kind::DecF32 ||
            named.kind == Kind::DecF64 || named.kind == Kind::MulExtU8 ||
            named.kind == Kind::MulExtU16 || named.kind == Kind::MulExtU32 ||
            named.kind == Kind::MulExtU64 || named.kind == Kind::MulExtS8 ||
            named.kind == Kind::MulExtS16 || named.kind == Kind::MulExtS32 ||
            named.kind == Kind::MulExtS64 || named.kind == Kind::DivExtU8 ||
            named.kind == Kind::DivExtU16 || named.kind == Kind::DivExtU32 ||
            named.kind == Kind::DivExtU64 || named.kind == Kind::DivExtS8 ||
            named.kind == Kind::DivExtS16 || named.kind == Kind::DivExtS32 ||
            named.kind == Kind::DivExtS64) {
            if (tokens.size() != 1) {
                throw Error(op + " takes no operands on line " +
                            std::to_string(line_number));
            }
            RawInstruction instruction;
            instruction.kind = named.kind;
            result.instructions.push_back(instruction);
            continue;
        }

        if (named.kind == Kind::Cmp || named.kind == Kind::Cmp32 ||
            named.kind == Kind::Cmp8 || named.kind == Kind::Cmp16) {
            if (tokens.size() == 1) {
                RawInstruction instruction;
                instruction.kind = named.kind;
                result.instructions.push_back(instruction);
                continue;
            }
            if (tokens.size() != 3) {
                throw Error(op + " expects either stack operands or dst, source on line " +
                            std::to_string(line_number));
            }
            uint8_t destination = parse_register(tokens[1], line_number);
            Operand source = parse_operand(tokens[2], line_number);
            record_register(result, destination);
            if (source.is_register) record_register(result, source.register_index);
            RawInstruction push_dst;
            push_dst.kind = Kind::PushReg;
            push_dst.registers[0] = destination;
            result.instructions.push_back(push_dst);
            result.instructions.push_back(make_push_operand(source, line_number));
            RawInstruction cmp;
            cmp.kind = named.kind;
            result.instructions.push_back(cmp);
            continue;
        }

        // Binary stack operation or register convenience form.
        if (tokens.size() == 1) {
            RawInstruction instruction;
            instruction.kind = named.kind;
            result.instructions.push_back(instruction);
            continue;
        }
        if (tokens.size() != 3) {
            throw Error(op + " expects either no operands or dst, source on line " +
                        std::to_string(line_number));
        }

        uint8_t destination = parse_register(tokens[1], line_number);
        Operand source = parse_operand(tokens[2], line_number);
        record_register(result, destination);
        if (source.is_register) record_register(result, source.register_index);

        RawInstruction push_dst;
        push_dst.kind = Kind::PushReg;
        push_dst.registers[0] = destination;
        result.instructions.push_back(push_dst);
        result.instructions.push_back(make_push_operand(source, line_number));
        RawInstruction operation;
        operation.kind = named.kind;
        result.instructions.push_back(operation);
        RawInstruction pop;
        pop.kind = Kind::PopReg;
        pop.registers[0] = destination;
        result.instructions.push_back(pop);
    }

    return result;
}

}  // namespace

std::string kind_name(Kind kind) {
    switch (kind) {
        case Kind::PushImm: return "PushImm";
        case Kind::PushReg: return "PushReg";
        case Kind::PopReg: return "PopReg";
        case Kind::Load8: return "Load8";
        case Kind::Load16: return "Load16";
        case Kind::Load32: return "Load32";
        case Kind::Load64: return "Load64";
        case Kind::Store8: return "Store8";
        case Kind::Store16: return "Store16";
        case Kind::Store32: return "Store32";
        case Kind::Store64: return "Store64";
        case Kind::Add: return "Add";
        case Kind::Sub: return "Sub";
        case Kind::Xor: return "Xor";
        case Kind::And: return "And";
        case Kind::Or: return "Or";
        case Kind::Nor: return "Nor";
        case Kind::Nand: return "Nand";
        case Kind::Shl: return "Shl";
        case Kind::Shr: return "Shr";
        case Kind::Sar: return "Sar";
        case Kind::Rol: return "Rol";
        case Kind::Ror: return "Ror";
        case Kind::Mul: return "Mul";
        case Kind::Div: return "Div";
        case Kind::Cmp: return "Cmp";
        case Kind::Cmp32: return "Cmp32";
        case Kind::Jmp: return "Jmp";
        case Kind::Je: return "Je";
        case Kind::Jne: return "Jne";
        case Kind::Jlt: return "Jlt";
        case Kind::Jgt: return "Jgt";
        case Kind::Jle: return "Jle";
        case Kind::Jge: return "Jge";
        case Kind::JSlt: return "JSlt";
        case Kind::JSle: return "JSle";
        case Kind::JSgt: return "JSgt";
        case Kind::JSge: return "JSge";
        case Kind::Call: return "Call";
        case Kind::CallNative: return "CallNative";
        case Kind::CallNativeReg: return "CallNativeReg";
        case Kind::Ret: return "Ret";
        case Kind::Nop: return "Nop";
        case Kind::AddF8: return "AddF8";
        case Kind::AddF16: return "AddF16";
        case Kind::AddF32: return "AddF32";
        case Kind::AddF64: return "AddF64";
        case Kind::SubF8: return "SubF8";
        case Kind::SubF16: return "SubF16";
        case Kind::SubF32: return "SubF32";
        case Kind::SubF64: return "SubF64";
        case Kind::AdcF8: return "AdcF8";
        case Kind::AdcF16: return "AdcF16";
        case Kind::AdcF32: return "AdcF32";
        case Kind::AdcF64: return "AdcF64";
        case Kind::SbbF8: return "SbbF8";
        case Kind::SbbF16: return "SbbF16";
        case Kind::SbbF32: return "SbbF32";
        case Kind::SbbF64: return "SbbF64";
        case Kind::Udiv32: return "Udiv32";
        case Kind::Udiv64: return "Udiv64";
        case Kind::PushFlags: return "PushFlags";
        case Kind::PopFlags: return "PopFlags";
        case Kind::Trap: return "Trap";
        case Kind::AndF8: return "AndF8";
        case Kind::AndF16: return "AndF16";
        case Kind::AndF32: return "AndF32";
        case Kind::AndF64: return "AndF64";
        case Kind::Jcs: return "Jcs";
        case Kind::Jcc: return "Jcc";
        case Kind::Jhi: return "Jhi";
        case Kind::Jls: return "Jls";
        case Kind::Jmi: return "Jmi";
        case Kind::Jpl: return "Jpl";
        case Kind::Jvs: return "Jvs";
        case Kind::Jvc: return "Jvc";
        case Kind::Cmp8: return "Cmp8";
        case Kind::Cmp16: return "Cmp16";
        case Kind::IncF8: return "IncF8";
        case Kind::IncF16: return "IncF16";
        case Kind::IncF32: return "IncF32";
        case Kind::IncF64: return "IncF64";
        case Kind::DecF8: return "DecF8";
        case Kind::DecF16: return "DecF16";
        case Kind::DecF32: return "DecF32";
        case Kind::DecF64: return "DecF64";
        case Kind::ShlF8: return "ShlF8";
        case Kind::ShlF16: return "ShlF16";
        case Kind::ShlF32: return "ShlF32";
        case Kind::ShlF64: return "ShlF64";
        case Kind::ShrF8: return "ShrF8";
        case Kind::ShrF16: return "ShrF16";
        case Kind::ShrF32: return "ShrF32";
        case Kind::ShrF64: return "ShrF64";
        case Kind::SarF8: return "SarF8";
        case Kind::SarF16: return "SarF16";
        case Kind::SarF32: return "SarF32";
        case Kind::SarF64: return "SarF64";
        case Kind::RolF8: return "RolF8";
        case Kind::RolF16: return "RolF16";
        case Kind::RolF32: return "RolF32";
        case Kind::RolF64: return "RolF64";
        case Kind::RorF8: return "RorF8";
        case Kind::RorF16: return "RorF16";
        case Kind::RorF32: return "RorF32";
        case Kind::RorF64: return "RorF64";
        case Kind::MulExtU8: return "MulExtU8";
        case Kind::MulExtU16: return "MulExtU16";
        case Kind::MulExtU32: return "MulExtU32";
        case Kind::MulExtU64: return "MulExtU64";
        case Kind::MulExtS8: return "MulExtS8";
        case Kind::MulExtS16: return "MulExtS16";
        case Kind::MulExtS32: return "MulExtS32";
        case Kind::MulExtS64: return "MulExtS64";
        case Kind::DivExtU8: return "DivExtU8";
        case Kind::DivExtU16: return "DivExtU16";
        case Kind::DivExtU32: return "DivExtU32";
        case Kind::DivExtU64: return "DivExtU64";
        case Kind::DivExtS8: return "DivExtS8";
        case Kind::DivExtS16: return "DivExtS16";
        case Kind::DivExtS32: return "DivExtS32";
        case Kind::DivExtS64: return "DivExtS64";
        case Kind::Sdiv32: return "Sdiv32";
        case Kind::Sdiv64: return "Sdiv64";
        case Kind::ExtOp: return "ExtOp";
        default: return "Unknown";
    }
}

namespace {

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

bool is_branch_kind(Kind kind) {
    switch (kind) {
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
        case Kind::Jcs:
        case Kind::Jcc:
        case Kind::Jhi:
        case Kind::Jls:
        case Kind::Jmi:
        case Kind::Jpl:
        case Kind::Jvs:
        case Kind::Jvc:
        case Kind::Call:
            return true;
        default:
            return false;
    }
}

void encode_operands(FieldEncoder& encoder, uint64_t salt, uint32_t index,
                     uint8_t slot, const Program& program,
                     const Instruction& instruction) {
    uint32_t field = 0;
    auto put = [&](unsigned width, uint64_t value) {
        encoder.put(slot, index, field++, width, value);
    };
    auto put_imm64 = [&](uint64_t value) {
        uint32_t lo = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
        uint32_t hi = static_cast<uint32_t>(value >> 32);
        uint32_t r_lo = share_for_field(salt, slot, index, field);
        put(32, r_lo);
        put(32, static_cast<uint32_t>(lo - r_lo));
        uint32_t r_hi = share_for_field(salt, slot, index, field);
        put(32, r_hi);
        put(32, static_cast<uint32_t>(hi - r_hi));
    };
    switch (instruction.kind) {
        case Kind::PushImm:
        case Kind::CallNative:
        case Kind::ExtOp:
            put_imm64(instruction.immediate);
            break;
        case Kind::PushReg:
        case Kind::PopReg:
        case Kind::CallNativeReg:
            if (instruction.registers[0] >= program.register_count) {
                throw Error("VM register operand is out of range");
            }
            put(8, instruction.registers[0]);
            break;
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64:
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64:
            for (uint8_t reg : instruction.registers) {
                if (reg >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
                put(8, reg);
            }
            break;
        default:
            if (is_branch_kind(instruction.kind)) {
                if (instruction.target >= program.instructions.size()) {
                    throw Error("VM branch target is out of range");
                }
                put(32, instruction.target);
            }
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
    auto get_imm64 = [&]() -> uint64_t {
        uint32_t a = static_cast<uint32_t>(get(32));
        uint32_t b = static_cast<uint32_t>(get(32));
        uint32_t lo = static_cast<uint32_t>(a + b);
        uint32_t c = static_cast<uint32_t>(get(32));
        uint32_t d = static_cast<uint32_t>(get(32));
        uint32_t hi = static_cast<uint32_t>(c + d);
        return static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    };
    switch (instruction.kind) {
        case Kind::PushImm:
        case Kind::CallNative:
        case Kind::ExtOp:
            instruction.immediate = get_imm64();
            break;
        case Kind::PushReg:
        case Kind::PopReg:
        case Kind::CallNativeReg:
            instruction.registers[0] = static_cast<uint8_t>(get(8));
            if (instruction.registers[0] >= program.register_count) {
                throw Error("VM register operand is out of range");
            }
            break;
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64:
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64:
            for (int r = 0; r < 3; ++r) {
                instruction.registers[r] = static_cast<uint8_t>(get(8));
                if (instruction.registers[r] >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
            }
            break;
        default:
            if (is_branch_kind(instruction.kind)) {
                uint32_t target = static_cast<uint32_t>(get(32));
                if (target >= instruction_count) {
                    throw Error("VM branch target is out of range");
                }
                instruction.target = target;
            }
            break;
    }
}

}  // namespace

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

    uint64_t salt = program.encoding_salt != 0
                        ? program.encoding_salt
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
    append_u32(blob, VM_MAGIC);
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

AssembledVm assemble_script_labeled(const std::string& script, uint64_t seed) {
    ScriptParseResult parsed = parse_script(script);

    if (parsed.instructions.size() > std::numeric_limits<uint32_t>::max()) {
        throw Error("VM script produces too many instructions");
    }

    // Resolve branch labels.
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
    // direction, analogous to VMP's per-instance VM initialization.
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
        // Opaque runtime slot id: the blob never names the handler kind.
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

Program parse_blob(std::span<const uint8_t> blob) {
    require_range(blob, 0, HEADER_WIRE_SIZE + TAG_WIRE_SIZE,
                  "VM program header");
    if (read_u32(blob, 0, "VM magic") != VM_MAGIC) {
        throw Error("invalid VM program magic");
    }
    uint16_t version = read_u16(blob, 4, "VM version");
    if (version != VM_VERSION) {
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
        const SlotInfo& info = slot_info(registry, static_cast<uint8_t>(slot));
        instruction.kind = info.kind;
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

namespace {

// ---------------------------------------------------------------------------
// Per-protection native handler stubs (VMP-style handler code generation)
// ---------------------------------------------------------------------------
//
// VMProtect clones and mutates every handler as native machine code for each
// protected binary. Tajimari keeps the interpreter engine portable, but emits
// a unique native dispatch stub for every opaque handler slot from the
// program's encoding salt. Each stub materializes the slot's semantic handler
// id through a randomly chosen arithmetic decryption sequence surrounded by
// randomized junk instructions; the interpreter queries the stub on every VM
// instruction instead of reading a fixed kind table from the program.

#if defined(__aarch64__) || defined(_M_ARM64) || \
    defined(__x86_64__) || defined(_M_X64)

constexpr uint64_t kHandlerCodeSecret = 0xE7D4B9F21A6C5307ULL;
constexpr uint64_t kHandlerTokenSecret = 0x2C9F5B7E4A1D8033ULL;
constexpr size_t THUNK_STRIDE = 512;

// Operand/state view passed to generated native semantic handler stubs. The
// offsets are read directly by the JIT-emitted ARM64/x86-64 handler code.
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

bool is_native_semantic_kind(Kind kind) {
    switch (kind) {
        case Kind::PushImm:
        case Kind::PushReg:
        case Kind::PopReg:
        case Kind::Nop:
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
void arm64_append_word(std::vector<uint8_t>& code, uint32_t word) {
    for (int i = 0; i < 4; ++i) {
        code.push_back(static_cast<uint8_t>((word >> (i * 8)) & 0xFF));
    }
}

void arm64_emit_mov_imm(std::vector<uint8_t>& code, uint8_t rd, uint64_t value) {
    uint16_t chunk0 = static_cast<uint16_t>(value & 0xFFFFULL);
    arm64_append_word(code, 0xD2800000U |
                                (static_cast<uint32_t>(chunk0) << 5) | rd);
    for (uint32_t hw = 1; hw < 4; ++hw) {
        uint16_t chunk =
            static_cast<uint16_t>((value >> (hw * 16U)) & 0xFFFFULL);
        if (chunk == 0) {
            continue;
        }
        arm64_append_word(code, 0xF2800000U | (hw << 21) |
                                    (static_cast<uint32_t>(chunk) << 5) | rd);
    }
}

void arm64_emit_junk(std::vector<uint8_t>& code, uint64_t& rng) {
    unsigned count = 2U + static_cast<unsigned>(splitmix64(rng) % 6U);
    for (unsigned i = 0; i < count; ++i) {
        uint64_t r = splitmix64(rng);
        unsigned kind = static_cast<unsigned>(r % 5U);
        uint8_t rd = static_cast<uint8_t>(1U + ((r >> 8) % 7U));
        uint8_t rn = static_cast<uint8_t>(1U + ((r >> 12) % 7U));
        uint8_t rm = static_cast<uint8_t>(1U + ((r >> 16) % 7U));
        if (kind == 0) {
            uint16_t imm = static_cast<uint16_t>(r >> 20);
            arm64_append_word(code, 0xD2800000U |
                                        (static_cast<uint32_t>(imm) << 5) | rd);
        } else if (kind == 1) {
            arm64_append_word(code, 0x8B000000U |
                                        (static_cast<uint32_t>(rm) << 16) |
                                        (static_cast<uint32_t>(rn) << 5) | rd);
        } else if (kind == 2) {
            arm64_append_word(code, 0xCB000000U |
                                        (static_cast<uint32_t>(rm) << 16) |
                                        (static_cast<uint32_t>(rn) << 5) | rd);
        } else if (kind == 3) {
            arm64_append_word(code, 0xCA000000U |
                                        (static_cast<uint32_t>(rm) << 16) |
                                        (static_cast<uint32_t>(rn) << 5) | rd);
        } else {
            arm64_append_word(code, 0xD503201FU);
        }
    }
}

void emit_native_handler_thunk(std::vector<uint8_t>& code, uint64_t value,
                               uint64_t& rng) {
    arm64_emit_junk(code, rng);
    uint64_t r = splitmix64(rng);
    unsigned mode = static_cast<unsigned>(r % 4U);
    uint64_t operand_a = value;
    uint64_t operand_b = 0;
    uint32_t op_base = 0;
    if (mode == 0) {
        operand_a = value ^ r;
        operand_b = r;
        op_base = 0xCA000000U;  // EOR
    } else if (mode == 1) {
        operand_a = value - r;
        operand_b = r;
        op_base = 0x8B000000U;  // ADD
    } else if (mode == 2) {
        operand_a = value + r;
        operand_b = r;
        op_base = 0xCB000000U;  // SUB
    }
    arm64_emit_mov_imm(code, 0, operand_a);
    if (mode != 3U) {
        arm64_emit_mov_imm(code, 1, operand_b);
        arm64_append_word(code, op_base | (1U << 16));
    }
    arm64_append_word(code, 0xD65F03C0U);  // RET
}

void emit_native_semantic_thunk_arm64(std::vector<uint8_t>& code, Kind kind,
                                      uint64_t token, uint64_t& rng) {
    arm64_emit_junk(code, rng);
    auto ldr = [&](uint8_t rt, uint8_t rn, uint32_t offset) {
        arm64_append_word(code, 0xF9400000U |
                                    ((offset / 8U) << 10) |
                                    (static_cast<uint32_t>(rn) << 5) | rt);
    };
    auto str = [&](uint8_t rt, uint8_t rn, uint32_t offset) {
        arm64_append_word(code, 0xF9000000U |
                                    ((offset / 8U) << 10) |
                                    (static_cast<uint32_t>(rn) << 5) | rt);
    };
    auto ldr_index = [&](uint8_t rt, uint8_t rn, uint8_t rm) {
        arm64_append_word(code, 0xF8607800U |
                                    (static_cast<uint32_t>(rm) << 16) |
                                    (static_cast<uint32_t>(rn) << 5) | rt);
    };
    auto str_index = [&](uint8_t rt, uint8_t rn, uint8_t rm) {
        arm64_append_word(code, 0xF8207800U |
                                    (static_cast<uint32_t>(rm) << 16) |
                                    (static_cast<uint32_t>(rn) << 5) | rt);
    };
    auto add_shifted = [&](uint8_t rd, uint8_t rn, uint8_t rm,
                           uint32_t shift) {
        arm64_append_word(code, 0x8B000000U | (shift << 10) |
                                    (static_cast<uint32_t>(rm) << 16) |
                                    (static_cast<uint32_t>(rn) << 5) | rd);
    };
    auto add_imm = [&](uint8_t rd, uint8_t rn, uint32_t imm) {
        arm64_append_word(code, 0x91000000U | (imm << 10) |
                                    (static_cast<uint32_t>(rn) << 5) | rd);
    };
    auto sub_imm = [&](uint8_t rd, uint8_t rn, uint32_t imm) {
        arm64_append_word(code, 0xD1000000U | (imm << 10) |
                                    (static_cast<uint32_t>(rn) << 5) | rd);
    };
    auto alu = [&](uint32_t base, uint8_t rd, uint8_t rn, uint8_t rm) {
        arm64_append_word(code, base | (static_cast<uint32_t>(rm) << 16) |
                                    (static_cast<uint32_t>(rn) << 5) | rd);
    };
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
            ldr(stack_data, args, 8);
            ldr(stack_size_ptr, args, 16);
            ldr(index, stack_size_ptr, 0);
            ldr(value, args, 32);
            add_shifted(temp, stack_data, index, 3);
            str(value, temp, 0);
            add_imm(index, index, 1);
            str(index, stack_size_ptr, 0);
            break;
        case Kind::PushReg:
            ldr(regs, args, 0);
            ldr(stack_data, args, 8);
            ldr(stack_size_ptr, args, 16);
            ldr(index, stack_size_ptr, 0);
            ldr(value, args, 48);
            ldr_index(value, regs, value);
            add_shifted(temp, stack_data, index, 3);
            str(value, temp, 0);
            add_imm(index, index, 1);
            str(index, stack_size_ptr, 0);
            break;
        case Kind::PopReg:
            ldr(regs, args, 0);
            ldr(stack_data, args, 8);
            ldr(stack_size_ptr, args, 16);
            ldr(index, stack_size_ptr, 0);
            sub_imm(index, index, 1);
            str(index, stack_size_ptr, 0);
            ldr_index(value, stack_data, index);
            ldr(other, args, 48);
            str_index(value, regs, other);
            break;
        case Kind::Nop:
            break;
        default: {
            if (!is_native_semantic_kind(kind) ||
                kind == Kind::PushImm || kind == Kind::PushReg ||
                kind == Kind::PopReg) {
                break;
            }
            ldr(stack_data, args, 8);
            ldr(stack_size_ptr, args, 16);
            ldr(index, stack_size_ptr, 0);
            sub_imm(index, index, 2);
            ldr_index(value, stack_data, index);
            add_imm(temp, index, 1);
            ldr_index(other, stack_data, temp);
            switch (kind) {
                case Kind::Add:
                    alu(0x8B000000U, value, value, other);
                    break;
                case Kind::Sub:
                    alu(0xCB000000U, value, value, other);
                    break;
                case Kind::Xor:
                    alu(0xCA000000U, value, value, other);
                    break;
                case Kind::And:
                    alu(0x8A000000U, value, value, other);
                    break;
                case Kind::Or:
                    alu(0xAA000000U, value, value, other);
                    break;
                case Kind::Nor:
                    alu(0xAA000000U, value, value, other);
                    arm64_append_word(code, 0xAA2003E0U |
                                                (static_cast<uint32_t>(value) << 16) |
                                                value);
                    break;
                case Kind::Nand:
                    alu(0x8A000000U, value, value, other);
                    arm64_append_word(code, 0xAA2003E0U |
                                                (static_cast<uint32_t>(value) << 16) |
                                                value);
                    break;
                case Kind::Shl:
                    alu(0x9AC02000U, value, value, other);
                    break;
                case Kind::Shr:
                    alu(0x9AC02400U, value, value, other);
                    break;
                case Kind::Sar:
                    alu(0x9AC02800U, value, value, other);
                    break;
                case Kind::Ror:
                    alu(0x9AC02C00U, value, value, other);
                    break;
                case Kind::Rol:
                    alu(0xCB000000U, temp, 31, other);  // neg temp, other
                    alu(0x9AC02C00U, value, value, temp);
                    break;
                case Kind::Mul:
                    alu(0x9B007C00U, value, value, other);
                    break;
                default:
                    break;
            }
            str_index(value, stack_data, index);
            add_imm(index, index, 1);
            str(index, stack_size_ptr, 0);
            break;
        }
    }
    arm64_emit_mov_imm(code, 0, token);
    arm64_append_word(code, 0xD65F03C0U);  // RET
}
#else
void x86_emit_mov_imm64(std::vector<uint8_t>& code, uint8_t reg,
                        uint64_t value) {
    code.push_back(static_cast<uint8_t>(0x48U | ((reg >= 8) ? 0x01U : 0U)));
    code.push_back(static_cast<uint8_t>(0xB8U + (reg & 7U)));
    for (int i = 0; i < 8; ++i) {
        code.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFFULL));
    }
}

void x86_emit_rr_op(std::vector<uint8_t>& code, uint8_t opcode, uint8_t dst,
                    uint8_t src) {
    uint8_t rex = static_cast<uint8_t>(0x48U | ((src >= 8) ? 0x04U : 0U) |
                                       ((dst >= 8) ? 0x01U : 0U));
    code.push_back(rex);
    code.push_back(opcode);
    code.push_back(static_cast<uint8_t>(0xC0U | ((src & 7U) << 3) |
                                       (dst & 7U)));
}

void x86_emit_junk(std::vector<uint8_t>& code, uint64_t& rng) {
    static constexpr uint8_t dead_regs[] = {1, 2, 8, 9, 10, 11};
    unsigned count = 2U + static_cast<unsigned>(splitmix64(rng) % 6U);
    for (unsigned i = 0; i < count; ++i) {
        uint64_t r = splitmix64(rng);
        unsigned kind = static_cast<unsigned>(r % 4U);
        size_t a = static_cast<size_t>((r >> 8) % 6U);
        size_t b = static_cast<size_t>((r >> 12) % 6U);
        if (kind == 0) {
            x86_emit_mov_imm64(code, dead_regs[a], r);
        } else if (kind == 1) {
            static constexpr uint8_t ops[] = {0x31, 0x01, 0x29, 0x21, 0x09};
            x86_emit_rr_op(code, ops[(r >> 16) % 5U], dead_regs[a],
                           dead_regs[b]);
        } else if (kind == 2) {
            x86_emit_rr_op(code, 0x31, dead_regs[a], dead_regs[a]);
        } else {
            code.push_back(0x90);
        }
    }
}

void emit_native_handler_thunk(std::vector<uint8_t>& code, uint64_t value,
                               uint64_t& rng) {
    x86_emit_junk(code, rng);
    uint64_t r = splitmix64(rng);
    unsigned mode = static_cast<unsigned>(r % 5U);
    if (mode == 0) {
        x86_emit_mov_imm64(code, 0, value);
    } else if (mode == 1) {
        x86_emit_mov_imm64(code, 0, value ^ r);
        x86_emit_mov_imm64(code, 1, r);
        x86_emit_rr_op(code, 0x31, 0, 1);
    } else if (mode == 2) {
        x86_emit_mov_imm64(code, 0, value - r);
        x86_emit_mov_imm64(code, 1, r);
        x86_emit_rr_op(code, 0x01, 0, 1);
    } else if (mode == 3) {
        x86_emit_mov_imm64(code, 0, value + r);
        x86_emit_mov_imm64(code, 1, r);
        x86_emit_rr_op(code, 0x29, 0, 1);
    } else {
        x86_emit_mov_imm64(code, 0, ~value);
        code.push_back(0x48);
        code.push_back(0xF7);
        code.push_back(0xD0);  // NOT RAX
    }
    code.push_back(0xC3);  // RET
}

void x86_emit_rex(std::vector<uint8_t>& code, uint8_t reg, uint8_t index,
                  uint8_t base) {
    code.push_back(static_cast<uint8_t>(
        0x48U | ((reg >= 8) ? 0x04U : 0U) | ((index >= 8) ? 0x02U : 0U) |
        ((base >= 8) ? 0x01U : 0U)));
}

void x86_emit_disp32(std::vector<uint8_t>& code, int32_t value) {
    for (int i = 0; i < 4; ++i) {
        code.push_back(static_cast<uint8_t>((static_cast<uint32_t>(value) >>
                                             (i * 8)) & 0xFFU));
    }
}

void x86_emit_mov_load_disp(std::vector<uint8_t>& code, uint8_t dst,
                            uint8_t base, int32_t disp) {
    x86_emit_rex(code, dst, 0, base);
    code.push_back(0x8B);
    uint8_t mod = 0;
    if (disp == 0) mod = 0;
    else if (disp >= -128 && disp <= 127) mod = 1;
    else mod = 2;
    code.push_back(static_cast<uint8_t>((mod << 6) | ((dst & 7U) << 3) |
                                        (base & 7U)));
    if (mod == 1) code.push_back(static_cast<uint8_t>(static_cast<int8_t>(disp)));
    else if (mod == 2) x86_emit_disp32(code, disp);
}

void x86_emit_mov_store_disp(std::vector<uint8_t>& code, uint8_t base,
                             int32_t disp, uint8_t src) {
    x86_emit_rex(code, src, 0, base);
    code.push_back(0x89);
    uint8_t mod = 0;
    if (disp == 0) mod = 0;
    else if (disp >= -128 && disp <= 127) mod = 1;
    else mod = 2;
    code.push_back(static_cast<uint8_t>((mod << 6) | ((src & 7U) << 3) |
                                        (base & 7U)));
    if (mod == 1) code.push_back(static_cast<uint8_t>(static_cast<int8_t>(disp)));
    else if (mod == 2) x86_emit_disp32(code, disp);
}

void x86_emit_mov_sib(std::vector<uint8_t>& code, bool load, uint8_t reg,
                      uint8_t base, uint8_t index, int32_t disp) {
    x86_emit_rex(code, reg, index, base);
    code.push_back(load ? 0x8B : 0x89);
    bool base_no_disp = (base & 7U) != 5U;
    uint8_t mod = 0;
    if (disp == 0 && base_no_disp) mod = 0;
    else if (disp >= -128 && disp <= 127) mod = 1;
    else mod = 2;
    code.push_back(static_cast<uint8_t>((mod << 6) | ((reg & 7U) << 3) | 4U));
    code.push_back(static_cast<uint8_t>((3U << 6) | ((index & 7U) << 3) |
                                        (base & 7U)));
    if (mod == 1) code.push_back(static_cast<uint8_t>(static_cast<int8_t>(disp)));
    else if (mod == 2) x86_emit_disp32(code, disp);
}

void x86_emit_alu_imm8(std::vector<uint8_t>& code, uint8_t extension,
                       uint8_t reg, uint8_t value) {
    x86_emit_rex(code, 0, 0, reg);
    code.push_back(0x83);
    code.push_back(static_cast<uint8_t>(0xC0U | ((extension & 7U) << 3) |
                                        (reg & 7U)));
    code.push_back(value);
}

void x86_emit_incdec(std::vector<uint8_t>& code, uint8_t extension,
                     uint8_t reg) {
    x86_emit_rex(code, 0, 0, reg);
    code.push_back(0xFF);
    code.push_back(static_cast<uint8_t>(0xC0U | ((extension & 7U) << 3) |
                                        (reg & 7U)));
}

void x86_emit_shift_cl(std::vector<uint8_t>& code, uint8_t extension,
                       uint8_t reg) {
    x86_emit_rex(code, 0, 0, reg);
    code.push_back(0xD3);
    code.push_back(static_cast<uint8_t>(0xC0U | ((extension & 7U) << 3) |
                                        (reg & 7U)));
}

void x86_emit_unary_f7(std::vector<uint8_t>& code, uint8_t extension,
                       uint8_t reg) {
    x86_emit_rex(code, 0, 0, reg);
    code.push_back(0xF7);
    code.push_back(static_cast<uint8_t>(0xC0U | ((extension & 7U) << 3) |
                                        (reg & 7U)));
}

void x86_emit_mov_rr(std::vector<uint8_t>& code, uint8_t dst, uint8_t src) {
    x86_emit_rr_op(code, 0x89, dst, src);
}

void emit_native_semantic_thunk_x86(std::vector<uint8_t>& code, Kind kind,
                                    uint64_t token, uint64_t& rng) {
#ifdef _WIN32
    constexpr uint8_t args_register = 1;  // RCX
#else
    constexpr uint8_t args_register = 7;  // RDI
#endif
    constexpr uint8_t args = 11;
    x86_emit_mov_rr(code, args, args_register);

    switch (kind) {
        case Kind::PushImm: {
            constexpr uint8_t stack_data = 8;
            constexpr uint8_t size_ptr = 9;
            x86_emit_mov_load_disp(code, stack_data, args, 8);
            x86_emit_mov_load_disp(code, size_ptr, args, 16);
            x86_emit_mov_load_disp(code, 0, size_ptr, 0);       // RAX=count
            x86_emit_mov_load_disp(code, 2, args, 32);          // RDX=immediate
            x86_emit_mov_sib(code, false, 2, stack_data, 0, 0);
            x86_emit_incdec(code, 0, 0);                        // inc RAX
            x86_emit_mov_store_disp(code, size_ptr, 0, 0);
            break;
        }
        case Kind::PushReg: {
            constexpr uint8_t regs = 8;
            constexpr uint8_t stack_data = 9;
            constexpr uint8_t size_ptr = 10;
            x86_emit_mov_load_disp(code, regs, args, 0);
            x86_emit_mov_load_disp(code, stack_data, args, 8);
            x86_emit_mov_load_disp(code, size_ptr, args, 16);
            x86_emit_mov_load_disp(code, 0, size_ptr, 0);       // RAX=count
            x86_emit_mov_load_disp(code, 1, args, 48);          // RCX=r0
            x86_emit_mov_sib(code, true, 1, regs, 1, 0);        // RCX=regs[r0]
            x86_emit_mov_sib(code, false, 1, stack_data, 0, 0);
            x86_emit_incdec(code, 0, 0);
            x86_emit_mov_store_disp(code, size_ptr, 0, 0);
            break;
        }
        case Kind::PopReg: {
            constexpr uint8_t regs = 8;
            constexpr uint8_t stack_data = 9;
            constexpr uint8_t size_ptr = 10;
            x86_emit_mov_load_disp(code, regs, args, 0);
            x86_emit_mov_load_disp(code, stack_data, args, 8);
            x86_emit_mov_load_disp(code, size_ptr, args, 16);
            x86_emit_mov_load_disp(code, 0, size_ptr, 0);       // RAX=count
            x86_emit_incdec(code, 1, 0);                        // dec RAX
            x86_emit_mov_store_disp(code, size_ptr, 0, 0);
            x86_emit_mov_sib(code, true, 1, stack_data, 0, 0);  // RCX=stack[count]
            x86_emit_mov_load_disp(code, 2, args, 48);          // RDX=r0
            x86_emit_mov_sib(code, false, 1, regs, 2, 0);       // regs[r0]=RCX
            break;
        }
        case Kind::Nop:
            break;
        default: {
            if (!is_native_semantic_kind(kind) || kind == Kind::PushImm ||
                kind == Kind::PushReg || kind == Kind::PopReg) {
                break;
            }
            constexpr uint8_t stack_data = 8;
            constexpr uint8_t size_ptr = 9;
            constexpr uint8_t index = 10;
            x86_emit_mov_load_disp(code, stack_data, args, 8);
            x86_emit_mov_load_disp(code, size_ptr, args, 16);
            x86_emit_mov_load_disp(code, 0, size_ptr, 0);       // RAX=count
            x86_emit_alu_imm8(code, 5, 0, 2);                   // sub RAX,2
            x86_emit_mov_rr(code, index, 0);                    // R10=index a
            x86_emit_mov_sib(code, true, 0, stack_data, index, 0);
            x86_emit_mov_sib(code, true, 1, stack_data, index, 8);
            switch (kind) {
                case Kind::Add: x86_emit_rr_op(code, 0x01, 0, 1); break;
                case Kind::Sub: x86_emit_rr_op(code, 0x29, 0, 1); break;
                case Kind::Xor: x86_emit_rr_op(code, 0x31, 0, 1); break;
                case Kind::And: x86_emit_rr_op(code, 0x21, 0, 1); break;
                case Kind::Or: x86_emit_rr_op(code, 0x09, 0, 1); break;
                case Kind::Nor:
                    x86_emit_rr_op(code, 0x09, 0, 1);
                    x86_emit_unary_f7(code, 2, 0);
                    break;
                case Kind::Nand:
                    x86_emit_rr_op(code, 0x21, 0, 1);
                    x86_emit_unary_f7(code, 2, 0);
                    break;
                case Kind::Shl: x86_emit_shift_cl(code, 4, 0); break;
                case Kind::Shr: x86_emit_shift_cl(code, 5, 0); break;
                case Kind::Sar: x86_emit_shift_cl(code, 7, 0); break;
                case Kind::Rol: x86_emit_shift_cl(code, 0, 0); break;
                case Kind::Ror: x86_emit_shift_cl(code, 1, 0); break;
                case Kind::Mul: x86_emit_unary_f7(code, 4, 1); break;
                default: break;
            }
            x86_emit_mov_sib(code, false, 0, stack_data, index, 0);
            x86_emit_incdec(code, 0, index);  // inc R10
            x86_emit_mov_store_disp(code, size_ptr, 0, index);
            break;
        }
    }
    x86_emit_mov_imm64(code, 0, token);
    x86_emit_junk(code, rng);
    code.push_back(0xC3);  // RET
}
#endif

using NativeHandlerFunction = uint64_t (*)(NativeHandlerArgs*);

struct NativeHandlerTable {
    void* code = nullptr;
    size_t code_size = 0;
    std::array<NativeHandlerFunction, SLOT_COUNT> thunks{};
    std::array<NativeHandlerFunction, SLOT_COUNT> check_thunks{};
    std::array<uint64_t, SLOT_COUNT> tokens{};
    std::array<Kind, SLOT_COUNT> kinds{};
    std::array<bool, SLOT_COUNT> native_semantics{};

    ~NativeHandlerTable() {
        if (code != nullptr) {
            platform::free_executable_code(code, code_size);
        }
    }
};

std::shared_ptr<NativeHandlerTable> build_native_handler_table(uint64_t salt) {
    constexpr size_t total_size = SLOT_COUNT * 2 * THUNK_STRIDE;
    void* memory = platform::allocate_executable_code(total_size);
    if (memory == nullptr) {
        return nullptr;
    }
    std::shared_ptr<NativeHandlerTable> table =
        std::make_shared<NativeHandlerTable>();
    table->code = memory;
    table->code_size = total_size;

    SlotRegistry registry = build_slot_registry(salt);
    for (size_t slot = 0; slot < SLOT_COUNT; ++slot) {
        // Each native stub returns an opaque per-program token; the mapping
        // token -> semantic handler kind exists only in the runtime table,
        // never as a literal kind id inside the generated native code.
        uint64_t token = mix64(
            kHandlerTokenSecret ^ salt ^
            (static_cast<uint64_t>(slot) + 1) * 0xC2B2AE3D27D4EB4FULL);
        table->tokens[slot] = token;
        Kind kind = registry[slot].kind;
        table->kinds[slot] = kind;
        bool semantic = is_native_semantic_kind(kind);
        table->native_semantics[slot] = semantic;

        uint64_t check_rng = mix64(
            kHandlerCodeSecret ^ salt ^
            (static_cast<uint64_t>(slot) + 1) * 0x9E3779B97F4A7C15ULL);
        std::vector<uint8_t> check_code;
        check_code.reserve(THUNK_STRIDE);
        emit_native_handler_thunk(check_code, token, check_rng);
        if (check_code.size() > THUNK_STRIDE) {
            throw Error("native VM handler stub exceeds slot stride");
        }
        uint8_t* check_destination =
            static_cast<uint8_t*>(memory) +
            (SLOT_COUNT + slot) * THUNK_STRIDE;
        for (size_t i = 0; i < check_code.size(); ++i) {
            check_destination[i] = check_code[i];
        }
        table->check_thunks[slot] =
            reinterpret_cast<NativeHandlerFunction>(check_destination);

        uint64_t semantic_rng = mix64(
            kHandlerCodeSecret ^ salt ^
            (static_cast<uint64_t>(slot) + 1) * 0xD6E8FEB86659FD93ULL);
        std::vector<uint8_t> code;
        code.reserve(THUNK_STRIDE);
        if (semantic) {
#if defined(__aarch64__) || defined(_M_ARM64)
            emit_native_semantic_thunk_arm64(code, kind, token, semantic_rng);
#else
            emit_native_semantic_thunk_x86(code, kind, token, semantic_rng);
#endif
        } else {
            emit_native_handler_thunk(code, token, semantic_rng);
        }
        if (code.size() > THUNK_STRIDE) {
            throw Error("native VM semantic handler stub exceeds slot stride");
        }
        uint8_t* destination =
            static_cast<uint8_t*>(memory) + slot * THUNK_STRIDE;
        for (size_t i = 0; i < code.size(); ++i) {
            destination[i] = code[i];
        }
        table->thunks[slot] =
            reinterpret_cast<NativeHandlerFunction>(destination);
    }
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
    auto it = cache.find(salt);
    if (it != cache.end()) {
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

struct NativeHandlerTable {
    std::array<NativeHandlerFunction, SLOT_COUNT> thunks{};
    std::array<NativeHandlerFunction, SLOT_COUNT> check_thunks{};
    std::array<uint64_t, SLOT_COUNT> tokens{};
    std::array<Kind, SLOT_COUNT> kinds{};
    std::array<bool, SLOT_COUNT> native_semantics{};
};

inline std::shared_ptr<NativeHandlerTable> native_handler_table_for(uint64_t) {
    return nullptr;
}

#endif

uint64_t instruction_field_mask(uint64_t key, uint32_t index,
                                uint32_t lane) {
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

std::mutex atomic_fallback_mutex;

template <typename T>
bool atomic_is_aligned(const void* pointer) {
    return (reinterpret_cast<uintptr_t>(pointer) %
            std::atomic_ref<T>::required_alignment) == 0;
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
uint64_t atomic_clr_value(T* pointer, uint64_t argument) {
    std::atomic_ref<T> ref(*pointer);
    T operand = static_cast<T>(argument);
    while (true) {
        T current = ref.load(std::memory_order_seq_cst);
        T desired = static_cast<T>(current & ~operand);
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
uint64_t atomic_maxmin_value(T* pointer, uint64_t argument, bool is_max,
                             bool signed_compare) {
    using Signed = std::conditional_t<
        sizeof(T) == 1, int8_t,
        std::conditional_t<sizeof(T) == 2, int16_t,
            std::conditional_t<sizeof(T) == 4, int32_t, int64_t>>>;
    std::atomic_ref<T> ref(*pointer);
    T operand = static_cast<T>(argument);
    while (true) {
        T current = ref.load(std::memory_order_seq_cst);
        bool take = false;
        if (signed_compare) {
            Signed current_signed = static_cast<Signed>(current);
            Signed operand_signed = static_cast<Signed>(operand);
            take = is_max ? operand_signed > current_signed
                          : operand_signed < current_signed;
        } else {
            take = is_max ? operand > current : operand < current;
        }
        T desired = take ? operand : current;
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
uint64_t atomic_rmw_value(uint8_t* raw_pointer, uint64_t argument,
                          uint64_t operation) {
    T operand = static_cast<T>(argument);
    if (!atomic_is_aligned<T>(raw_pointer)) {
        using Signed = std::conditional_t<
            sizeof(T) == 1, int8_t,
            std::conditional_t<sizeof(T) == 2, int16_t,
                std::conditional_t<sizeof(T) == 4, int32_t, int64_t>>>;
        std::lock_guard<std::mutex> lock(atomic_fallback_mutex);
        T current{};
        std::memcpy(&current, raw_pointer, sizeof(T));
        T next = current;
        switch (operation) {
            case ext::AtomicLoad: return static_cast<uint64_t>(current);
            case ext::AtomicStore:
                std::memcpy(raw_pointer, &operand, sizeof(T));
                return 0;
            case ext::AtomicAdd: next = static_cast<T>(current + operand); break;
            case ext::AtomicSub: next = static_cast<T>(current - operand); break;
            case ext::AtomicAnd: next = static_cast<T>(current & operand); break;
            case ext::AtomicOr:  next = static_cast<T>(current | operand); break;
            case ext::AtomicXor: next = static_cast<T>(current ^ operand); break;
            case ext::AtomicClr: next = static_cast<T>(current & ~operand); break;
            case ext::AtomicMaxS:
                next = static_cast<Signed>(operand) > static_cast<Signed>(current)
                    ? operand : current;
                break;
            case ext::AtomicMinS:
                next = static_cast<Signed>(operand) < static_cast<Signed>(current)
                    ? operand : current;
                break;
            case ext::AtomicMinU: next = operand < current ? operand : current; break;
            case ext::AtomicMaxU: next = operand > current ? operand : current; break;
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
            return static_cast<uint64_t>(
                ref.fetch_add(operand, std::memory_order_seq_cst));
        case ext::AtomicSub:
            return static_cast<uint64_t>(
                ref.fetch_sub(operand, std::memory_order_seq_cst));
        case ext::AtomicAnd:
            return static_cast<uint64_t>(
                ref.fetch_and(operand, std::memory_order_seq_cst));
        case ext::AtomicOr:
            return static_cast<uint64_t>(
                ref.fetch_or(operand, std::memory_order_seq_cst));
        case ext::AtomicXor:
            return static_cast<uint64_t>(
                ref.fetch_xor(operand, std::memory_order_seq_cst));
        case ext::AtomicClr:
            return atomic_clr_value(pointer, argument);
        case ext::AtomicMaxS:
            return atomic_maxmin_value(pointer, argument, true, true);
        case ext::AtomicMinS:
            return atomic_maxmin_value(pointer, argument, false, true);
        case ext::AtomicMinU:
            return atomic_maxmin_value(pointer, argument, false, false);
        case ext::AtomicMaxU:
            return atomic_maxmin_value(pointer, argument, true, false);
        case ext::AtomicSwap:
            return static_cast<uint64_t>(
                ref.exchange(operand, std::memory_order_seq_cst));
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
    // On success expected_value retains the compared value (which equals the
    // old memory value); on failure compare_exchange updates it to the actual
    // old value. Either way it is the pre-operation memory value.
    return static_cast<uint64_t>(expected_value);
}

std::mutex atomic_pair_mutex;

template <typename T>
void atomic_pair_load(uint8_t* raw_pointer,
                      uint64_t& low_value, uint64_t& high_value) {
    std::lock_guard<std::mutex> lock(atomic_pair_mutex);
    if (atomic_is_aligned<T>(raw_pointer)) {
        T* typed = reinterpret_cast<T*>(raw_pointer);
        std::atomic_ref<T> low_ref(typed[0]);
        std::atomic_ref<T> high_ref(typed[1]);
        low_value = static_cast<uint64_t>(low_ref.load(std::memory_order_seq_cst));
        high_value = static_cast<uint64_t>(high_ref.load(std::memory_order_seq_cst));
    } else {
        T lo{}, hi{};
        std::memcpy(&lo, raw_pointer, sizeof(T));
        std::memcpy(&hi, raw_pointer + sizeof(T), sizeof(T));
        low_value = static_cast<uint64_t>(lo);
        high_value = static_cast<uint64_t>(hi);
    }
}

template <typename T>
bool atomic_pair_cas(uint8_t* raw_pointer,
                     uint64_t expected_low, uint64_t expected_high,
                     uint64_t desired_low, uint64_t desired_high,
                     uint64_t& actual_low, uint64_t& actual_high) {
    std::lock_guard<std::mutex> lock(atomic_pair_mutex);
    if (atomic_is_aligned<T>(raw_pointer)) {
        T* typed = reinterpret_cast<T*>(raw_pointer);
        std::atomic_ref<T> low_ref(typed[0]);
        std::atomic_ref<T> high_ref(typed[1]);
        T current_low = low_ref.load(std::memory_order_seq_cst);
        T current_high = high_ref.load(std::memory_order_seq_cst);
        actual_low = static_cast<uint64_t>(current_low);
        actual_high = static_cast<uint64_t>(current_high);
        if (current_low != static_cast<T>(expected_low) ||
            current_high != static_cast<T>(expected_high)) {
            return false;
        }
        low_ref.store(static_cast<T>(desired_low), std::memory_order_seq_cst);
        high_ref.store(static_cast<T>(desired_high), std::memory_order_seq_cst);
        return true;
    }
    T current_low{}, current_high{};
    std::memcpy(&current_low, raw_pointer, sizeof(T));
    std::memcpy(&current_high, raw_pointer + sizeof(T), sizeof(T));
    actual_low = static_cast<uint64_t>(current_low);
    actual_high = static_cast<uint64_t>(current_high);
    if (current_low != static_cast<T>(expected_low) ||
        current_high != static_cast<T>(expected_high)) {
        return false;
    }
    T new_low = static_cast<T>(desired_low);
    T new_high = static_cast<T>(desired_high);
    std::memcpy(raw_pointer, &new_low, sizeof(T));
    std::memcpy(raw_pointer + sizeof(T), &new_high, sizeof(T));
    return true;
}

}  // namespace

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
    for (size_t i = 0; i < input_registers.size(); ++i) {
        registers[i] = input_registers[i];
    }

    std::vector<uint64_t> stack;
    std::vector<uint64_t> call_stack;
    stack.reserve(512);
    call_stack.reserve(64);

    bool flag_carry = false;
    bool flag_overflow = false;
    bool flag_zero = false;
    bool flag_sign = false;
    bool flag_arm_carry = false;

    uint64_t ip = entry_instruction;

    // Per-protection native handler stubs: produced from the program's
    // encoding salt, cached per salt, and consulted on every VM instruction.
    std::shared_ptr<NativeHandlerTable> native_handlers;
    if (program.handlers.size() == SLOT_COUNT && program.encoding_salt != 0) {
        native_handlers = native_handler_table_for(program.encoding_salt);
    }

    auto pop_stack = [&]() -> uint64_t {
        if (stack.empty()) {
            throw Error("VM stack underflow");
        }
        uint64_t value = stack.back();
        stack.pop_back();
        return value;
    };

    auto width_mask = [](unsigned width) -> uint64_t {
        if (width >= 64) {
            return ~0ULL;
        }
        return (uint64_t{1} << width) - 1ULL;
    };

    auto add_flags = [&](uint64_t a, uint64_t b, bool carry_in,
                         unsigned width) -> uint64_t {
        uint64_t mask = width_mask(width);
        uint64_t x = a & mask;
        uint64_t y = b & mask;
        uint64_t result = 0;
        bool carry = false;
        if (width == 64) {
            uint64_t first = x + y;
            bool carry1 = first < x;
            uint64_t second = first + (carry_in ? 1ULL : 0ULL);
            bool carry2 = second < first;
            result = second;
            carry = carry1 || carry2;
        } else {
            uint64_t full = x + y + (carry_in ? 1ULL : 0ULL);
            carry = full > mask;
            result = full & mask;
        }
        uint64_t sign_bit = uint64_t{1} << (width - 1U);
        flag_carry = carry;
        flag_arm_carry = carry;
        flag_zero = result == 0;
        flag_sign = (result & sign_bit) != 0;
        flag_overflow = (((~(x ^ y)) & (x ^ result)) & sign_bit) != 0;
        return result & mask;
    };

    auto sub_flags = [&](uint64_t a, uint64_t b, bool borrow_in,
                         unsigned width) -> uint64_t {
        uint64_t mask = width_mask(width);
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
        flag_carry = borrow;
        flag_arm_carry = !borrow;
        flag_zero = result == 0;
        flag_sign = (result & sign_bit) != 0;
        flag_overflow = (((x ^ y) & (x ^ result)) & sign_bit) != 0;
        return result & mask;
    };

    auto checked_memory_address = [&](uint64_t address, uint64_t width) -> uint64_t {
        if (address + width < address) {
            throw Error("VM memory address overflow");
        }
        if (memory != nullptr) {
            if (memory->data == nullptr || memory->size < width) {
                throw Error("VM memory window is too small");
            }
            if (address < memory->base_address ||
                address - memory->base_address > memory->size - width) {
                throw Error("VM memory access out of window bounds");
            }
            return address - memory->base_address;
        }
        return address;
    };

    auto load_value = [&](uint64_t address, uint64_t width) -> uint64_t {
        uint64_t offset = checked_memory_address(address, width);
        const uint8_t* pointer = memory != nullptr
            ? memory->data + offset
            : reinterpret_cast<const uint8_t*>(address);
        uint64_t value = 0;
        for (uint64_t i = 0; i < width; ++i) {
            value |= static_cast<uint64_t>(pointer[i]) << (i * 8);
        }
        return value;
    };

    auto store_value = [&](uint64_t address, uint64_t width, uint64_t value) {
        uint64_t offset = checked_memory_address(address, width);
        uint8_t* pointer = memory != nullptr
            ? memory->data + offset
            : reinterpret_cast<uint8_t*>(address);
        for (uint64_t i = 0; i < width; ++i) {
            pointer[i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
        }
    };

    auto load_width = [](Kind kind) -> uint64_t {
        switch (kind) {
            case Kind::Load8: return 1;
            case Kind::Load16: return 2;
            case Kind::Load32: return 4;
            case Kind::Load64: return 8;
            default: return 0;
        }
    };
    auto store_width = [](Kind kind) -> uint64_t {
        switch (kind) {
            case Kind::Store8: return 1;
            case Kind::Store16: return 2;
            case Kind::Store32: return 4;
            case Kind::Store64: return 8;
            default: return 0;
        }
    };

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
        Instruction instruction = program.instructions[static_cast<size_t>(ip)];
        if (program.instruction_key != 0) {
            transform_instruction_fields(program.instruction_key,
                                         static_cast<uint32_t>(ip),
                                         instruction);
        }
        bool handled_native = false;
        if (native_handlers) {
            if (instruction.handler_index >= SLOT_COUNT) {
                throw Error("VM instruction references an invalid native handler slot");
            }
            uint16_t slot = instruction.handler_index;
            Kind slot_kind = native_handlers->kinds[slot];
            bool run_native = native_handlers->native_semantics[slot];
            if (run_native) {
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
            bool native_push =
                run_native &&
                (slot_kind == Kind::PushImm || slot_kind == Kind::PushReg);
            size_t original_stack_size = stack.size();
            if (native_push) {
                // Pre-grow within reserved capacity so the stub can write the
                // new slot directly; resizing afterwards would zero it.
                stack.resize(original_stack_size + 1);
            }
            NativeHandlerArgs native_args{};
            native_args.registers = registers.data();
            native_args.stack_data = stack.data();
            uint64_t native_stack_size = original_stack_size;
            native_args.stack_size = &native_stack_size;
            native_args.flags = nullptr;
            native_args.immediate = instruction.immediate;
            native_args.target = instruction.target;
            native_args.r0 = instruction.registers[0];
            native_args.r1 = instruction.registers[1];
            native_args.r2 = instruction.registers[2];
            uint64_t token =
                run_native
                    ? native_handlers->thunks[slot](&native_args)
                    : native_handlers->check_thunks[slot](&native_args);
            if (token != native_handlers->tokens[slot]) {
                throw Error("VM native handler token mismatch");
            }
            instruction.kind = slot_kind;
            if (run_native) {
                stack.resize(static_cast<size_t>(native_stack_size));
                handled_native = true;
            }
        }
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
                registers[instruction.registers[0]] = pop_stack();
                ++ip;
                break;
            case Kind::Load8:
            case Kind::Load16:
            case Kind::Load32:
            case Kind::Load64: {
                uint8_t destination = instruction.registers[0];
                uint64_t address = registers[instruction.registers[1]] +
                                   registers[instruction.registers[2]];
                registers[destination] = load_value(address, load_width(instruction.kind));
                ++ip;
                break;
            }
            case Kind::Store8:
            case Kind::Store16:
            case Kind::Store32:
            case Kind::Store64: {
                uint64_t address = registers[instruction.registers[0]] +
                                   registers[instruction.registers[2]];
                store_value(address, store_width(instruction.kind),
                            registers[instruction.registers[1]]);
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
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                uint64_t result = 0;
                switch (instruction.kind) {
                    case Kind::Add: result = a + b; break;
                    case Kind::Sub: result = a - b; break;
                    case Kind::Xor: result = a ^ b; break;
                    case Kind::And: result = a & b; break;
                    case Kind::Or: result = a | b; break;
                    case Kind::Nor: result = ~(a | b); break;
                    case Kind::Nand: result = ~(a & b); break;
                    case Kind::Shl: result = a << (b & 63ULL); break;
                    case Kind::Shr: result = a >> (b & 63ULL); break;
                    case Kind::Sar: {
                        unsigned shift = static_cast<unsigned>(b & 63ULL);
                        result = static_cast<uint64_t>(
                            static_cast<int64_t>(a) >> shift);
                        break;
                    }
                    case Kind::Rol: {
                        unsigned shift = static_cast<unsigned>(b & 63ULL);
                        result = shift == 0 ? a : ((a << shift) | (a >> (64 - shift)));
                        break;
                    }
                    case Kind::Ror: {
                        unsigned shift = static_cast<unsigned>(b & 63ULL);
                        result = shift == 0 ? a : ((a >> shift) | (a << (64 - shift)));
                        break;
                    }
                    case Kind::Mul: result = a * b; break;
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
            case Kind::AddF8:
            case Kind::AddF16:
            case Kind::AddF32:
            case Kind::AddF64:
            case Kind::SubF8:
            case Kind::SubF16:
            case Kind::SubF32:
            case Kind::SubF64:
            case Kind::AdcF8:
            case Kind::AdcF16:
            case Kind::AdcF32:
            case Kind::AdcF64:
            case Kind::SbbF8:
            case Kind::SbbF16:
            case Kind::SbbF32:
            case Kind::SbbF64: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                unsigned width = 64;
                bool is_add = true;
                bool uses_carry = false;
                switch (instruction.kind) {
                    case Kind::AddF8: width = 8; break;
                    case Kind::AddF16: width = 16; break;
                    case Kind::AddF32: width = 32; break;
                    case Kind::AddF64: width = 64; break;
                    case Kind::SubF8: width = 8; is_add = false; break;
                    case Kind::SubF16: width = 16; is_add = false; break;
                    case Kind::SubF32: width = 32; is_add = false; break;
                    case Kind::SubF64: width = 64; is_add = false; break;
                    case Kind::AdcF8: width = 8; uses_carry = true; break;
                    case Kind::AdcF16: width = 16; uses_carry = true; break;
                    case Kind::AdcF32: width = 32; uses_carry = true; break;
                    case Kind::AdcF64: width = 64; uses_carry = true; break;
                    case Kind::SbbF8: width = 8; is_add = false; uses_carry = true; break;
                    case Kind::SbbF16: width = 16; is_add = false; uses_carry = true; break;
                    case Kind::SbbF32: width = 32; is_add = false; uses_carry = true; break;
                    case Kind::SbbF64: width = 64; is_add = false; uses_carry = true; break;
                    default: break;
                }
                bool carry_in = uses_carry && flag_carry;
                uint64_t result = is_add
                    ? add_flags(a, b, carry_in, width)
                    : sub_flags(a, b, carry_in, width);
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::Udiv32:
            case Kind::Udiv64: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                uint64_t result = 0;
                if (b != 0) {
                    result = instruction.kind == Kind::Udiv32
                        ? static_cast<uint32_t>(a) / static_cast<uint32_t>(b)
                        : a / b;
                }
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::Sdiv32:
            case Kind::Sdiv64: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                uint64_t result = 0;
                if (b != 0) {
                    if (instruction.kind == Kind::Sdiv32) {
                        int32_t x = static_cast<int32_t>(static_cast<uint32_t>(a));
                        int32_t y = static_cast<int32_t>(static_cast<uint32_t>(b));
                        if (x == std::numeric_limits<int32_t>::min() && y == -1) {
                            result = static_cast<uint32_t>(x);
                        } else {
                            result = static_cast<uint32_t>(x / y);
                        }
                    } else {
                        int64_t x = static_cast<int64_t>(a);
                        int64_t y = static_cast<int64_t>(b);
                        if (x == std::numeric_limits<int64_t>::min() && y == -1) {
                            result = static_cast<uint64_t>(x);
                        } else {
                            result = static_cast<uint64_t>(x / y);
                        }
                    }
                }
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::AndF8:
            case Kind::AndF16:
            case Kind::AndF32:
            case Kind::AndF64: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                unsigned width = 64;
                switch (instruction.kind) {
                    case Kind::AndF8: width = 8; break;
                    case Kind::AndF16: width = 16; break;
                    case Kind::AndF32: width = 32; break;
                    default: width = 64; break;
                }
                uint64_t mask = width_mask(width);
                uint64_t result = (a & b) & mask;
                flag_carry = false;
                flag_arm_carry = false;
                flag_overflow = false;
                flag_zero = result == 0;
                flag_sign = (result & (uint64_t{1} << (width - 1U))) != 0;
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::IncF8:
            case Kind::IncF16:
            case Kind::IncF32:
            case Kind::IncF64:
            case Kind::DecF8:
            case Kind::DecF16:
            case Kind::DecF32:
            case Kind::DecF64: {
                uint64_t a = pop_stack();
                unsigned width = 64;
                bool is_inc = true;
                switch (instruction.kind) {
                    case Kind::IncF8: width = 8; break;
                    case Kind::IncF16: width = 16; break;
                    case Kind::IncF32: width = 32; break;
                    case Kind::IncF64: width = 64; break;
                    case Kind::DecF8: width = 8; is_inc = false; break;
                    case Kind::DecF16: width = 16; is_inc = false; break;
                    case Kind::DecF32: width = 32; is_inc = false; break;
                    case Kind::DecF64: width = 64; is_inc = false; break;
                    default: break;
                }
                bool saved_carry = flag_carry;
                bool saved_arm_carry = flag_arm_carry;
                uint64_t result = is_inc
                    ? add_flags(a, 1ULL, false, width)
                    : sub_flags(a, 1ULL, false, width);
                flag_carry = saved_carry;
                flag_arm_carry = saved_arm_carry;
                stack.push_back(result);
                ++ip;
                break;
            }
            case Kind::ShlF8:
            case Kind::ShlF16:
            case Kind::ShlF32:
            case Kind::ShlF64:
            case Kind::ShrF8:
            case Kind::ShrF16:
            case Kind::ShrF32:
            case Kind::ShrF64:
            case Kind::SarF8:
            case Kind::SarF16:
            case Kind::SarF32:
            case Kind::SarF64:
            case Kind::RolF8:
            case Kind::RolF16:
            case Kind::RolF32:
            case Kind::RolF64:
            case Kind::RorF8:
            case Kind::RorF16:
            case Kind::RorF32:
            case Kind::RorF64: {
                uint64_t count_value = pop_stack();
                uint64_t value = pop_stack();
                unsigned width = 64;
                unsigned shift_kind = 0; // 0 shl,1 shr,2 sar,3 rol,4 ror
                switch (instruction.kind) {
                    case Kind::ShlF8: width = 8; shift_kind = 0; break;
                    case Kind::ShlF16: width = 16; shift_kind = 0; break;
                    case Kind::ShlF32: width = 32; shift_kind = 0; break;
                    case Kind::ShlF64: width = 64; shift_kind = 0; break;
                    case Kind::ShrF8: width = 8; shift_kind = 1; break;
                    case Kind::ShrF16: width = 16; shift_kind = 1; break;
                    case Kind::ShrF32: width = 32; shift_kind = 1; break;
                    case Kind::ShrF64: width = 64; shift_kind = 1; break;
                    case Kind::SarF8: width = 8; shift_kind = 2; break;
                    case Kind::SarF16: width = 16; shift_kind = 2; break;
                    case Kind::SarF32: width = 32; shift_kind = 2; break;
                    case Kind::SarF64: width = 64; shift_kind = 2; break;
                    case Kind::RolF8: width = 8; shift_kind = 3; break;
                    case Kind::RolF16: width = 16; shift_kind = 3; break;
                    case Kind::RolF32: width = 32; shift_kind = 3; break;
                    case Kind::RolF64: width = 64; shift_kind = 3; break;
                    case Kind::RorF8: width = 8; shift_kind = 4; break;
                    case Kind::RorF16: width = 16; shift_kind = 4; break;
                    case Kind::RorF32: width = 32; shift_kind = 4; break;
                    case Kind::RorF64: width = 64; shift_kind = 4; break;
                    default: break;
                }
                uint64_t mask = width_mask(width);
                uint64_t masked = value & mask;
                unsigned count = static_cast<unsigned>(
                    count_value & static_cast<uint64_t>(width - 1U));
                if (count == 0) {
                    stack.push_back(masked);
                    ++ip;
                    break;
                }
                uint64_t result = 0;
                bool carry = false;
                bool overflow = false;
                if (shift_kind == 0) {
                    result = (masked << count) & mask;
                    carry = ((masked >> (width - count)) & 1ULL) != 0;
                    if (count == 1) {
                        bool msb = ((result >> (width - 1U)) & 1ULL) != 0;
                        overflow = msb != carry;
                    }
                    flag_zero = result == 0;
                    flag_sign = ((result >> (width - 1U)) & 1ULL) != 0;
                    flag_carry = carry;
                    flag_overflow = overflow;
                    flag_arm_carry = carry;
                } else if (shift_kind == 1) {
                    result = masked >> count;
                    carry = ((masked >> (count - 1U)) & 1ULL) != 0;
                    if (count == 1) {
                        overflow = ((masked >> (width - 1U)) & 1ULL) != 0;
                    }
                    flag_zero = result == 0;
                    flag_sign = ((result >> (width - 1U)) & 1ULL) != 0;
                    flag_carry = carry;
                    flag_overflow = overflow;
                    flag_arm_carry = carry;
                } else if (shift_kind == 2) {
                    uint64_t sign_bit = uint64_t{1} << (width - 1U);
                    int64_t signed_value = (masked & sign_bit) != 0
                        ? static_cast<int64_t>(masked | ~mask)
                        : static_cast<int64_t>(masked);
                    result = static_cast<uint64_t>(signed_value >> count) & mask;
                    carry = ((static_cast<uint64_t>(signed_value) >>
                              (count - 1U)) & 1ULL) != 0;
                    flag_zero = result == 0;
                    flag_sign = ((result >> (width - 1U)) & 1ULL) != 0;
                    flag_carry = carry;
                    flag_overflow = false;
                    flag_arm_carry = carry;
                } else if (shift_kind == 3) {
                    result = ((masked << count) |
                              (masked >> (width - count))) & mask;
                    carry = (result & 1ULL) != 0;
                    if (count == 1) {
                        bool msb = ((result >> (width - 1U)) & 1ULL) != 0;
                        overflow = msb != carry;
                    }
                    flag_carry = carry;
                    flag_overflow = overflow;
                    flag_arm_carry = carry;
                } else {
                    result = ((masked >> count) |
                              (masked << (width - count))) & mask;
                    carry = ((result >> (width - 1U)) & 1ULL) != 0;
                    if (count == 1) {
                        bool msb = ((result >> (width - 1U)) & 1ULL) != 0;
                        bool msb1 = ((result >> (width - 2U)) & 1ULL) != 0;
                        overflow = msb != msb1;
                    }
                    flag_carry = carry;
                    flag_overflow = overflow;
                    flag_arm_carry = carry;
                }
                stack.push_back(result & mask);
                ++ip;
                break;
            }
            case Kind::MulExtU8:
            case Kind::MulExtU16:
            case Kind::MulExtU32:
            case Kind::MulExtU64:
            case Kind::MulExtS8:
            case Kind::MulExtS16:
            case Kind::MulExtS32:
            case Kind::MulExtS64: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                unsigned width = 64;
                bool is_signed = false;
                switch (instruction.kind) {
                    case Kind::MulExtU8: width = 8; break;
                    case Kind::MulExtU16: width = 16; break;
                    case Kind::MulExtU32: width = 32; break;
                    case Kind::MulExtU64: width = 64; break;
                    case Kind::MulExtS8: width = 8; is_signed = true; break;
                    case Kind::MulExtS16: width = 16; is_signed = true; break;
                    case Kind::MulExtS32: width = 32; is_signed = true; break;
                    case Kind::MulExtS64: width = 64; is_signed = true; break;
                    default: break;
                }
                uint64_t mask = width_mask(width);
                uint64_t low = 0;
                uint64_t high = 0;
                if (width == 64) {
                    WideU128 product;
                    if (!is_signed) {
                        product = multiply_wide(a, b);
                    } else {
                        bool neg_a = (a >> 63) != 0;
                        bool neg_b = (b >> 63) != 0;
                        uint64_t mag_a = neg_a ? (0ULL - a) : a;
                        uint64_t mag_b = neg_b ? (0ULL - b) : b;
                        product = multiply_wide(mag_a, mag_b);
                        if (neg_a != neg_b) {
                            negate_wide(product);
                        }
                    }
                    low = product.lo;
                    high = product.hi;
                    flag_carry = !is_signed ? (high != 0)
                                            : (high != ((low >> 63) != 0 ? ~0ULL : 0ULL));
                    flag_overflow = flag_carry;
                } else {
                    uint64_t av = a & mask;
                    uint64_t bv = b & mask;
                    uint64_t product = 0;
                    if (!is_signed) {
                        product = av * bv;
                        low = product & mask;
                        high = (product >> width) & mask;
                        flag_carry = high != 0;
                    } else {
                        uint64_t sign_bit = uint64_t{1} << (width - 1U);
                        int64_t sa = (av & sign_bit) != 0
                            ? static_cast<int64_t>(av | ~mask)
                            : static_cast<int64_t>(av);
                        int64_t sb = (bv & sign_bit) != 0
                            ? static_cast<int64_t>(bv | ~mask)
                            : static_cast<int64_t>(bv);
                        int64_t signed_product = sa * sb;
                        uint64_t raw = static_cast<uint64_t>(signed_product);
                        low = raw & mask;
                        high = (raw >> width) & mask;
                        uint64_t expected_high =
                            (low & sign_bit) != 0 ? mask : 0ULL;
                        flag_carry = high != expected_high;
                    }
                    flag_overflow = flag_carry;
                }
                stack.push_back(low);
                stack.push_back(high);
                ++ip;
                break;
            }
            case Kind::DivExtU8:
            case Kind::DivExtU16:
            case Kind::DivExtU32:
            case Kind::DivExtU64:
            case Kind::DivExtS8:
            case Kind::DivExtS16:
            case Kind::DivExtS32:
            case Kind::DivExtS64: {
                uint64_t divisor_raw = pop_stack();
                uint64_t low_raw = pop_stack();
                uint64_t high_raw = pop_stack();
                unsigned width = 64;
                bool is_signed = false;
                switch (instruction.kind) {
                    case Kind::DivExtU8: width = 8; break;
                    case Kind::DivExtU16: width = 16; break;
                    case Kind::DivExtU32: width = 32; break;
                    case Kind::DivExtU64: width = 64; break;
                    case Kind::DivExtS8: width = 8; is_signed = true; break;
                    case Kind::DivExtS16: width = 16; is_signed = true; break;
                    case Kind::DivExtS32: width = 32; is_signed = true; break;
                    case Kind::DivExtS64: width = 64; is_signed = true; break;
                    default: break;
                }
                uint64_t mask = width_mask(width);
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
                        uint64_t fit = 0;
                        if (!divide_wide(high, low, divisor, fit, quotient,
                                         remainder)) {
                            throw Error("VM division overflow");
                        }
                    } else {
                        bool neg_dividend = (high >> 63) != 0;
                        bool neg_divisor = (divisor >> 63) != 0;
                        WideU128 dividend{low, high};
                        if (neg_dividend) {
                            negate_wide(dividend);
                        }
                        uint64_t divisor_mag =
                            neg_divisor ? (0ULL - divisor) : divisor;
                        uint64_t fit = 0;
                        uint64_t q_mag = 0;
                        uint64_t r_mag = 0;
                        if (!divide_wide(dividend.hi, dividend.lo,
                                         divisor_mag, fit, q_mag, r_mag)) {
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
                    uint64_t sign_bit = uint64_t{1} << (width - 1U);
                    uint64_t dividend_raw = (high << width) | low;
                    int64_t dividend = (dividend_raw & (uint64_t{1} << (2U * width - 1U))) != 0
                        ? static_cast<int64_t>(dividend_raw |
                              ~mask_bits(2U * width))
                        : static_cast<int64_t>(dividend_raw);
                    int64_t signed_divisor = (divisor & sign_bit) != 0
                        ? static_cast<int64_t>(divisor | ~mask)
                        : static_cast<int64_t>(divisor);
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
                ++ip;
                break;
            }
            case Kind::PushFlags: {
                uint64_t packed = (flag_carry ? 1ULL : 0ULL) |
                                  (flag_overflow ? 2ULL : 0ULL) |
                                  (flag_zero ? 4ULL : 0ULL) |
                                  (flag_sign ? 8ULL : 0ULL) |
                                  (flag_arm_carry ? 16ULL : 0ULL);
                stack.push_back(packed);
                ++ip;
                break;
            }
            case Kind::PopFlags: {
                uint64_t packed = pop_stack();
                flag_carry = (packed & 1ULL) != 0;
                flag_overflow = (packed & 2ULL) != 0;
                flag_zero = (packed & 4ULL) != 0;
                flag_sign = (packed & 8ULL) != 0;
                flag_arm_carry = (packed & 16ULL) != 0;
                ++ip;
                break;
            }
            case Kind::Cmp: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                (void)sub_flags(a, b, false, 64);
                ++ip;
                break;
            }
            case Kind::Cmp32: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                (void)sub_flags(a, b, false, 32);
                ++ip;
                break;
            }
            case Kind::Cmp8: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                (void)sub_flags(a, b, false, 8);
                ++ip;
                break;
            }
            case Kind::Cmp16: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                (void)sub_flags(a, b, false, 16);
                ++ip;
                break;
            }
            case Kind::Jmp:
                ip = instruction.target;
                break;
            case Kind::Je:
                ip = flag_zero ? instruction.target : ip + 1;
                break;
            case Kind::Jne:
                ip = flag_zero ? ip + 1 : instruction.target;
                break;
            case Kind::Jlt:
                ip = flag_carry ? instruction.target : ip + 1;
                break;
            case Kind::Jgt:
                ip = (!flag_carry && !flag_zero) ? instruction.target : ip + 1;
                break;
            case Kind::Jle:
                ip = (flag_carry || flag_zero) ? instruction.target : ip + 1;
                break;
            case Kind::Jge:
                ip = !flag_carry ? instruction.target : ip + 1;
                break;
            case Kind::JSlt:
                ip = (flag_sign != flag_overflow) ? instruction.target : ip + 1;
                break;
            case Kind::JSle:
                ip = ((flag_sign != flag_overflow) || flag_zero)
                    ? instruction.target : ip + 1;
                break;
            case Kind::JSgt:
                ip = ((flag_sign == flag_overflow) && !flag_zero)
                    ? instruction.target : ip + 1;
                break;
            case Kind::JSge:
                ip = (flag_sign == flag_overflow) ? instruction.target : ip + 1;
                break;
            case Kind::Jcs:
                ip = flag_arm_carry ? instruction.target : ip + 1;
                break;
            case Kind::Jcc:
                ip = !flag_arm_carry ? instruction.target : ip + 1;
                break;
            case Kind::Jhi:
                ip = (flag_arm_carry && !flag_zero)
                    ? instruction.target : ip + 1;
                break;
            case Kind::Jls:
                ip = (!flag_arm_carry || flag_zero)
                    ? instruction.target : ip + 1;
                break;
            case Kind::Jmi:
                ip = flag_sign ? instruction.target : ip + 1;
                break;
            case Kind::Jpl:
                ip = !flag_sign ? instruction.target : ip + 1;
                break;
            case Kind::Jvs:
                ip = flag_overflow ? instruction.target : ip + 1;
                break;
            case Kind::Jvc:
                ip = !flag_overflow ? instruction.target : ip + 1;
                break;
            case Kind::Call:
                call_stack.push_back(ip + 1);
                ip = instruction.target;
                break;
            case Kind::CallNative: {
                if (native == nullptr) {
                    throw Error("VM native call executed without a NativeBridge");
                }
                uint64_t address = native->image_base + instruction.immediate;
                native->invoke(address, registers);
                ++ip;
                break;
            }
            case Kind::CallNativeReg: {
                if (native == nullptr) {
                    throw Error("VM native call executed without a NativeBridge");
                }
                uint64_t address = registers[instruction.registers[0]];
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
                auto apply_binary_float = [&](uint64_t sel, float a, float b,
                                              float* out) -> bool {
                    switch (sel) {
                        case ext::AddSS: *out = a + b; return true;
                        case ext::SubSS: *out = a - b; return true;
                        case ext::MulSS: *out = a * b; return true;
                        case ext::DivSS: *out = a / b; return true;
                        case ext::MinSS: *out = (a < b) ? a : b; return true;
                        case ext::MaxSS: *out = (a > b) ? a : b; return true;
                        default: return false;
                    }
                };
                uint64_t sel = instruction.immediate;
                if (sel >= ext::AtomicBase &&
                    sel < ext::AtomicBase +
                          ext::AtomicOpCount * ext::AtomicWidthCount) {
                    uint64_t relative = sel - ext::AtomicBase;
                    uint64_t operation = relative / ext::AtomicWidthCount;
                    unsigned width_index =
                        static_cast<unsigned>(relative % ext::AtomicWidthCount);
                    uint64_t width_bytes = uint64_t{1} << width_index;
                    uint64_t width_mask =
                        width_bytes * 8ULL == 64ULL ? ~0ULL
                        : ((uint64_t{1} << (width_bytes * 8ULL)) - 1ULL);

                    auto atomic_pointer = [&](uint64_t address,
                                              uint64_t bytes) -> uint8_t* {
                        uint64_t offset = checked_memory_address(address, bytes);
                        return memory != nullptr
                            ? memory->data + offset
                            : reinterpret_cast<uint8_t*>(
                                static_cast<uintptr_t>(address));
                    };
                    auto atomic_load_for = [&](uint64_t address,
                                               uint64_t bytes) -> uint64_t {
                        uint8_t* pointer = atomic_pointer(address, bytes);
                        switch (bytes) {
                            case 1: return atomic_load_value<uint8_t>(pointer);
                            case 2: return atomic_load_value<uint16_t>(pointer);
                            case 4: return atomic_load_value<uint32_t>(pointer);
                            default: return atomic_load_value<uint64_t>(pointer);
                        }
                    };
                    auto atomic_store_for = [&](uint64_t address, uint64_t bytes,
                                                uint64_t value) {
                        uint8_t* pointer = atomic_pointer(address, bytes);
                        switch (bytes) {
                            case 1: atomic_store_value<uint8_t>(pointer, value); break;
                            case 2: atomic_store_value<uint16_t>(pointer, value); break;
                            case 4: atomic_store_value<uint32_t>(pointer, value); break;
                            default: atomic_store_value<uint64_t>(pointer, value); break;
                        }
                    };
                    auto atomic_rmw_for = [&](uint64_t address, uint64_t bytes,
                                              uint64_t argument,
                                              uint64_t op) -> uint64_t {
                        uint8_t* pointer = atomic_pointer(address, bytes);
                        switch (bytes) {
                            case 1: return atomic_rmw_value<uint8_t>(pointer, argument, op);
                            case 2: return atomic_rmw_value<uint16_t>(pointer, argument, op);
                            case 4: return atomic_rmw_value<uint32_t>(pointer, argument, op);
                            default: return atomic_rmw_value<uint64_t>(pointer, argument, op);
                        }
                    };
                    auto atomic_cas_for = [&](uint64_t address, uint64_t bytes,
                                              uint64_t expected,
                                              uint64_t desired) -> uint64_t {
                        uint8_t* pointer = atomic_pointer(address, bytes);
                        switch (bytes) {
                            case 1: return atomic_cas_value<uint8_t>(
                                pointer, expected, desired);
                            case 2: return atomic_cas_value<uint16_t>(
                                pointer, expected, desired);
                            case 4: return atomic_cas_value<uint32_t>(
                                pointer, expected, desired);
                            default: return atomic_cas_value<uint64_t>(
                                pointer, expected, desired);
                        }
                    };
                    auto atomic_pair_load_for = [&](uint64_t address,
                                                    uint64_t bytes,
                                                    uint64_t& low_value,
                                                    uint64_t& high_value) {
                        uint8_t* pointer = atomic_pointer(address, bytes * 2ULL);
                        switch (bytes) {
                            case 1: atomic_pair_load<uint8_t>(
                                pointer, low_value, high_value); break;
                            case 2: atomic_pair_load<uint16_t>(
                                pointer, low_value, high_value); break;
                            case 4: atomic_pair_load<uint32_t>(
                                pointer, low_value, high_value); break;
                            default: atomic_pair_load<uint64_t>(
                                pointer, low_value, high_value); break;
                        }
                    };
                    auto atomic_pair_cas_for = [&](uint64_t address,
                                                   uint64_t bytes,
                                                   uint64_t expected_low,
                                                   uint64_t expected_high,
                                                   uint64_t desired_low,
                                                   uint64_t desired_high,
                                                   uint64_t& actual_low,
                                                   uint64_t& actual_high) -> bool {
                        uint8_t* pointer = atomic_pointer(address, bytes * 2ULL);
                        switch (bytes) {
                            case 1: return atomic_pair_cas<uint8_t>(
                                pointer, expected_low, expected_high,
                                desired_low, desired_high,
                                actual_low, actual_high);
                            case 2: return atomic_pair_cas<uint16_t>(
                                pointer, expected_low, expected_high,
                                desired_low, desired_high,
                                actual_low, actual_high);
                            case 4: return atomic_pair_cas<uint32_t>(
                                pointer, expected_low, expected_high,
                                desired_low, desired_high,
                                actual_low, actual_high);
                            default: return atomic_pair_cas<uint64_t>(
                                pointer, expected_low, expected_high,
                                desired_low, desired_high,
                                actual_low, actual_high);
                        }
                    };
                    auto get_aux = [&](uint8_t index) -> uint64_t {
                        return index < registers.size() ? registers[index] : 0ULL;
                    };
                    auto set_aux = [&](uint8_t index, uint64_t value) {
                        if (index < registers.size()) {
                            registers[index] = value;
                        }
                    };

                    if (operation == ext::AtomicFence) {
                        std::atomic_thread_fence(std::memory_order_seq_cst);
                    } else if (operation == ext::AtomicLoad) {
                        uint64_t address = pop_stack();
                        stack.push_back(atomic_load_for(address, width_bytes));
                    } else if (operation == ext::AtomicStore) {
                        uint64_t value = pop_stack();
                        uint64_t address = pop_stack();
                        atomic_store_for(address, width_bytes, value);
                    } else if (operation == ext::AtomicCas) {
                        uint64_t desired = pop_stack();
                        uint64_t expected = pop_stack();
                        uint64_t address = pop_stack();
                        stack.push_back(atomic_cas_for(
                            address, width_bytes, expected & width_mask,
                            desired & width_mask));
                    } else if (operation == ext::AtomicCasPair) {
                        uint64_t desired_high = pop_stack();
                        uint64_t desired_low = pop_stack();
                        uint64_t expected_high = pop_stack();
                        uint64_t expected_low = pop_stack();
                        uint64_t address = pop_stack();
                        uint64_t actual_low = 0;
                        uint64_t actual_high = 0;
                        bool success = atomic_pair_cas_for(
                            address, width_bytes, expected_low & width_mask,
                            expected_high & width_mask,
                            desired_low & width_mask,
                            desired_high & width_mask,
                            actual_low, actual_high);
                        stack.push_back(actual_low & width_mask);
                        stack.push_back(actual_high & width_mask);
                        stack.push_back(success ? 1ULL : 0ULL);
                    } else if (operation == ext::AtomicReserveLoad) {
                        uint64_t address = pop_stack();
                        uint64_t value = atomic_load_for(address, width_bytes);
                        set_aux(aux::ATOMIC_RESERVE_ADDR, address);
                        set_aux(aux::ATOMIC_RESERVE_LOW, value & width_mask);
                        set_aux(aux::ATOMIC_RESERVE_HIGH, 0);
                        set_aux(aux::ATOMIC_RESERVE_VALID, 1);
                        stack.push_back(value & width_mask);
                    } else if (operation == ext::AtomicExclusiveStore) {
                        uint64_t desired = pop_stack();
                        uint64_t address = pop_stack();
                        uint64_t valid = get_aux(aux::ATOMIC_RESERVE_VALID);
                        uint64_t reserved_address =
                            get_aux(aux::ATOMIC_RESERVE_ADDR);
                        uint64_t expected =
                            get_aux(aux::ATOMIC_RESERVE_LOW) & width_mask;
                        uint64_t status = 1;
                        if (valid != 0 && reserved_address == address) {
                            uint64_t old = atomic_cas_for(
                                address, width_bytes, expected,
                                desired & width_mask);
                            status = (old & width_mask) == expected ? 0ULL : 1ULL;
                        }
                        set_aux(aux::ATOMIC_RESERVE_VALID, 0);
                        stack.push_back(status);
                    } else if (operation == ext::AtomicReserveLoadPair) {
                        uint64_t address = pop_stack();
                        uint64_t low_value = 0;
                        uint64_t high_value = 0;
                        atomic_pair_load_for(address, width_bytes,
                                             low_value, high_value);
                        set_aux(aux::ATOMIC_RESERVE_ADDR, address);
                        set_aux(aux::ATOMIC_RESERVE_LOW, low_value & width_mask);
                        set_aux(aux::ATOMIC_RESERVE_HIGH, high_value & width_mask);
                        set_aux(aux::ATOMIC_RESERVE_VALID, 1);
                        stack.push_back(low_value & width_mask);
                        stack.push_back(high_value & width_mask);
                    } else if (operation == ext::AtomicExclusiveStorePair) {
                        uint64_t desired_high = pop_stack();
                        uint64_t desired_low = pop_stack();
                        uint64_t address = pop_stack();
                        uint64_t valid = get_aux(aux::ATOMIC_RESERVE_VALID);
                        uint64_t reserved_address =
                            get_aux(aux::ATOMIC_RESERVE_ADDR);
                        uint64_t expected_low =
                            get_aux(aux::ATOMIC_RESERVE_LOW) & width_mask;
                        uint64_t expected_high =
                            get_aux(aux::ATOMIC_RESERVE_HIGH) & width_mask;
                        bool success = false;
                        if (valid != 0 && reserved_address == address) {
                            uint64_t actual_low = 0;
                            uint64_t actual_high = 0;
                            success = atomic_pair_cas_for(
                                address, width_bytes, expected_low,
                                expected_high, desired_low & width_mask,
                                desired_high & width_mask,
                                actual_low, actual_high);
                        }
                        set_aux(aux::ATOMIC_RESERVE_VALID, 0);
                        stack.push_back(success ? 0ULL : 1ULL);
                    } else {
                        uint64_t argument = pop_stack();
                        uint64_t address = pop_stack();
                        stack.push_back(atomic_rmw_for(
                            address, width_bytes, argument & width_mask,
                            operation));
                    }
                } else if (sel == ext::AddSS || sel == ext::SubSS ||
                    sel == ext::MulSS || sel == ext::DivSS ||
                    sel == ext::MinSS || sel == ext::MaxSS) {
                    uint64_t b = pop_stack();
                    uint64_t a = pop_stack();
                    float out = 0.0f;
                    apply_binary_float(sel, to_float(a), to_float(b), &out);
                    stack.push_back(float_bits(out));
                } else if (sel == ext::AddSD || sel == ext::SubSD ||
                           sel == ext::MulSD || sel == ext::DivSD ||
                           sel == ext::MinSD || sel == ext::MaxSD) {
                    uint64_t b = pop_stack();
                    uint64_t a = pop_stack();
                    double out = 0.0;
                    switch (sel) {
                        case ext::AddSD: out = to_double(a) + to_double(b); break;
                        case ext::SubSD: out = to_double(a) - to_double(b); break;
                        case ext::MulSD: out = to_double(a) * to_double(b); break;
                        case ext::DivSD: out = to_double(a) / to_double(b); break;
                        case ext::MinSD: out = (to_double(a) < to_double(b)) ? to_double(a) : to_double(b); break;
                        default: out = (to_double(a) > to_double(b)) ? to_double(a) : to_double(b); break;
                    }
                    stack.push_back(double_bits(out));
                } else if (sel == ext::SqrtSS) {
                    uint64_t a = pop_stack();
                    stack.push_back(float_bits(std::sqrt(to_float(a))));
                } else if (sel == ext::SqrtSD) {
                    uint64_t a = pop_stack();
                    stack.push_back(double_bits(std::sqrt(to_double(a))));
                } else if (sel == ext::CmpSS) {
                    uint64_t b = pop_stack();
                    uint64_t a = pop_stack();
                    float fa = to_float(a);
                    float fb = to_float(b);
                    bool unordered = std::isnan(fa) || std::isnan(fb);
                    flag_zero = unordered || fa == fb;
                    flag_carry = unordered || fa < fb;
                    flag_sign = false;
                    flag_overflow = false;
                    flag_arm_carry = !flag_carry;
                } else if (sel == ext::CmpSD) {
                    uint64_t b = pop_stack();
                    uint64_t a = pop_stack();
                    double da = to_double(a);
                    double db = to_double(b);
                    bool unordered = std::isnan(da) || std::isnan(db);
                    flag_zero = unordered || da == db;
                    flag_carry = unordered || da < db;
                    flag_sign = false;
                    flag_overflow = false;
                    flag_arm_carry = !flag_carry;
                } else if (sel == ext::ArmCmpSS || sel == ext::ArmCmpSD) {
                    uint64_t b = pop_stack();
                    uint64_t a = pop_stack();
                    double da = sel == ext::ArmCmpSS
                        ? static_cast<double>(to_float(a)) : to_double(a);
                    double db = sel == ext::ArmCmpSS
                        ? static_cast<double>(to_float(b)) : to_double(b);
                    bool unordered = std::isnan(da) || std::isnan(db);
                    bool equal = !unordered && da == db;
                    bool less = !unordered && da < db;
                    bool greater = !unordered && da > db;
                    flag_zero = equal;
                    flag_arm_carry = greater || equal || unordered;
                    flag_sign = less;
                    flag_overflow = unordered;
                    flag_carry = less;
                } else if (sel == ext::CvtSS2SD) {
                    uint64_t a = pop_stack();
                    stack.push_back(double_bits(static_cast<double>(to_float(a))));
                } else if (sel == ext::CvtSD2SS) {
                    uint64_t a = pop_stack();
                    stack.push_back(float_bits(static_cast<float>(to_double(a))));
                } else if (sel == ext::Cvtsi2SS32) {
                    uint64_t a = pop_stack();
                    stack.push_back(float_bits(
                        static_cast<float>(static_cast<int32_t>(static_cast<uint32_t>(a)))));
                } else if (sel == ext::Cvtsi2SS64) {
                    uint64_t a = pop_stack();
                    stack.push_back(float_bits(static_cast<float>(static_cast<int64_t>(a))));
                } else if (sel == ext::Cvtsi2SD32) {
                    uint64_t a = pop_stack();
                    stack.push_back(double_bits(
                        static_cast<double>(static_cast<int32_t>(static_cast<uint32_t>(a)))));
                } else if (sel == ext::Cvtsi2SD64) {
                    uint64_t a = pop_stack();
                    stack.push_back(double_bits(static_cast<double>(static_cast<int64_t>(a))));
                } else if (sel == ext::Cvtsi2SS32U) {
                    uint64_t a = pop_stack();
                    stack.push_back(float_bits(
                        static_cast<float>(static_cast<uint32_t>(a))));
                } else if (sel == ext::Cvtsi2SS64U) {
                    uint64_t a = pop_stack();
                    stack.push_back(float_bits(static_cast<float>(a)));
                } else if (sel == ext::Cvtsi2SD32U) {
                    uint64_t a = pop_stack();
                    stack.push_back(double_bits(
                        static_cast<double>(static_cast<uint32_t>(a))));
                } else if (sel == ext::Cvtsi2SD64U) {
                    uint64_t a = pop_stack();
                    stack.push_back(double_bits(static_cast<double>(a)));
                } else if (sel >= ext::CvttSS2UI32 && sel <= ext::CvttSD2UI64) {
                    uint64_t a = pop_stack();
                    bool single = sel == ext::CvttSS2UI32 || sel == ext::CvttSS2UI64;
                    double value = single
                        ? static_cast<double>(to_float(a)) : to_double(a);
                    if (single) {
                        value = static_cast<double>(static_cast<float>(value));
                    }
                    bool wide = sel == ext::CvttSS2UI64 || sel == ext::CvttSD2UI64;
                    if (!wide) {
                        if (std::isnan(value) || value < 0.0) {
                            stack.push_back(0);
                        } else if (value >= 4294967296.0) {
                            stack.push_back(0xffffffffULL);
                        } else {
                            stack.push_back(static_cast<uint32_t>(value));
                        }
                    } else {
                        if (std::isnan(value) || value < 0.0) {
                            stack.push_back(0);
                        } else if (value >= 18446744073709551616.0) {
                            stack.push_back(0xffffffffffffffffULL);
                        } else {
                            stack.push_back(static_cast<uint64_t>(value));
                        }
                    }
                } else if (sel >= ext::CvttSS2SI32 && sel <= ext::CvtSD2SI64) {
                    uint64_t a = pop_stack();
                    double value = (sel == ext::CvttSS2SI32 || sel == ext::CvttSS2SI64 ||
                                    sel == ext::CvtSS2SI32 || sel == ext::CvtSS2SI64)
                        ? static_cast<double>(to_float(a))
                        : to_double(a);
                    bool truncating = sel <= ext::CvttSD2SI64;
                    if (!truncating) {
                        value = std::nearbyint(value);
                    }
                    bool wide = sel == ext::CvttSS2SI64 || sel == ext::CvttSD2SI64 ||
                                sel == ext::CvtSS2SI64 || sel == ext::CvtSD2SI64;
                    if (!wide) {
                        if (std::isnan(value) || value < -2147483648.0 ||
                            value >= 2147483648.0) {
                            stack.push_back(0x80000000ULL);
                        } else {
                            stack.push_back(static_cast<uint32_t>(
                                static_cast<int32_t>(value)));
                        }
                    } else {
                        if (std::isnan(value) ||
                            value < -9223372036854775808.0 ||
                            value >= 9223372036854775808.0) {
                            stack.push_back(0x8000000000000000ULL);
                        } else {
                            stack.push_back(static_cast<uint64_t>(
                                static_cast<int64_t>(value)));
                        }
                    }
                } else if (sel >= ext::CvtPlusSS2UI64 &&
                           sel <= ext::CvtMinusSD2SI32) {
                    uint64_t a = pop_stack();
                    bool single = sel == ext::CvtPlusSS2UI64 ||
                                  sel == ext::CvtMinusSS2UI64 ||
                                  sel == ext::CvtPlusSS2SI64 ||
                                  sel == ext::CvtMinusSS2SI64 ||
                                  sel == ext::CvtPlusSS2UI32 ||
                                  sel == ext::CvtMinusSS2UI32 ||
                                  sel == ext::CvtPlusSS2SI32 ||
                                  sel == ext::CvtMinusSS2SI32;
                    bool is_unsigned = sel == ext::CvtPlusSS2UI64 ||
                                       sel == ext::CvtMinusSS2UI64 ||
                                       sel == ext::CvtPlusSD2UI64 ||
                                       sel == ext::CvtMinusSD2UI64 ||
                                       sel == ext::CvtPlusSS2UI32 ||
                                       sel == ext::CvtMinusSS2UI32 ||
                                       sel == ext::CvtPlusSD2UI32 ||
                                       sel == ext::CvtMinusSD2UI32;
                    bool wide = sel == ext::CvtPlusSS2UI64 ||
                                sel == ext::CvtMinusSS2UI64 ||
                                sel == ext::CvtPlusSD2UI64 ||
                                sel == ext::CvtMinusSD2UI64 ||
                                sel == ext::CvtPlusSS2SI64 ||
                                sel == ext::CvtMinusSS2SI64 ||
                                sel == ext::CvtPlusSD2SI64 ||
                                sel == ext::CvtMinusSD2SI64;
                    bool round_up = sel == ext::CvtPlusSS2UI64 ||
                                    sel == ext::CvtPlusSD2UI64 ||
                                    sel == ext::CvtPlusSS2SI64 ||
                                    sel == ext::CvtPlusSD2SI64 ||
                                    sel == ext::CvtPlusSS2UI32 ||
                                    sel == ext::CvtPlusSD2UI32 ||
                                    sel == ext::CvtPlusSS2SI32 ||
                                    sel == ext::CvtPlusSD2SI32;
                    double value = single
                        ? static_cast<double>(to_float(a)) : to_double(a);
                    if (round_up) {
                        value = std::ceil(value);
                    } else {
                        value = std::floor(value);
                    }
                    if (is_unsigned) {
                        if (!wide) {
                            if (std::isnan(value) || value < 0.0) {
                                stack.push_back(0);
                            } else if (value >= 4294967296.0) {
                                stack.push_back(0xffffffffULL);
                            } else {
                                stack.push_back(static_cast<uint32_t>(value));
                            }
                        } else {
                            if (std::isnan(value) || value < 0.0) {
                                stack.push_back(0);
                            } else if (value >= 18446744073709551616.0) {
                                stack.push_back(0xffffffffffffffffULL);
                            } else {
                                stack.push_back(static_cast<uint64_t>(value));
                            }
                        }
                    } else {
                        if (!wide) {
                            if (std::isnan(value) || value < -2147483648.0 ||
                                value >= 2147483648.0) {
                                stack.push_back(0x80000000ULL);
                            } else {
                                stack.push_back(static_cast<uint32_t>(
                                    static_cast<int32_t>(value)));
                            }
                        } else {
                            if (std::isnan(value) ||
                                value < -9223372036854775808.0 ||
                                value >= 9223372036854775808.0) {
                                stack.push_back(0x8000000000000000ULL);
                            } else {
                                stack.push_back(static_cast<uint64_t>(
                                    static_cast<int64_t>(value)));
                            }
                        }
                    }
                } else if ((sel >= ext::RoundSSNearest &&
                            sel <= ext::RoundSDTrunc) ||
                           sel == ext::RoundSSAway || sel == ext::RoundSDAway) {
                    uint64_t a = pop_stack();
                    bool single = sel == ext::RoundSSAway ||
                                  (sel >= ext::RoundSSNearest &&
                                   sel <= ext::RoundSSTrunc);
                    double value = single
                        ? static_cast<double>(to_float(a)) : to_double(a);
                    if (sel == ext::RoundSSAway || sel == ext::RoundSDAway) {
                        value = std::round(value);
                    } else {
                        int mode = single
                            ? static_cast<int>(sel - ext::RoundSSNearest)
                            : static_cast<int>(sel - ext::RoundSDNearest);
                        if (mode == 0) value = std::nearbyint(value);
                        else if (mode == 1) value = std::floor(value);
                        else if (mode == 2) value = std::ceil(value);
                        else value = std::trunc(value);
                    }
                    if (single) {
                        stack.push_back(float_bits(static_cast<float>(value)));
                    } else {
                        stack.push_back(double_bits(value));
                    }
                } else if (sel >= ext::FmaSS && sel <= ext::FnmsubSD) {
                    uint64_t rm_bits = pop_stack();
                    uint64_t rn_bits = pop_stack();
                    uint64_t ra_bits = pop_stack();
                    bool single = sel == ext::FmaSS || sel == ext::FmsSS ||
                                  sel == ext::FnmaddSS || sel == ext::FnmsubSS;
                    bool neg_addend = sel == ext::FmsSS || sel == ext::FmsSD ||
                                      sel == ext::FnmsubSS || sel == ext::FnmsubSD;
                    bool neg_result = sel == ext::FmsSS || sel == ext::FmsSD ||
                                      sel == ext::FnmaddSS || sel == ext::FnmaddSD;
                    if (single) {
                        float rn = to_float(rn_bits);
                        float rm = to_float(rm_bits);
                        float ra = to_float(ra_bits);
                        float result = std::fmaf(rn, rm, neg_addend ? -ra : ra);
                        if (neg_result) {
                            result = -result;
                        }
                        stack.push_back(float_bits(result));
                    } else {
                        double rn = to_double(rn_bits);
                        double rm = to_double(rm_bits);
                        double ra = to_double(ra_bits);
                        double result = std::fma(rn, rm, neg_addend ? -ra : ra);
                        if (neg_result) {
                            result = -result;
                        }
                        stack.push_back(double_bits(result));
                    }
                } else if (sel >= ext::Add2F && sel <= ext::Max2F) {
                    uint64_t b = pop_stack();
                    uint64_t a = pop_stack();
                    auto operate_lane = [&](uint32_t x, uint32_t y) -> uint32_t {
                        float fx = std::bit_cast<float>(x);
                        float fy = std::bit_cast<float>(y);
                        float out = 0.0f;
                        switch (sel) {
                            case ext::Add2F: out = fx + fy; break;
                            case ext::Sub2F: out = fx - fy; break;
                            case ext::Mul2F: out = fx * fy; break;
                            case ext::Div2F: out = fx / fy; break;
                            case ext::Sqrt2F: out = std::sqrt(fx); break;
                            case ext::Min2F: out = (fx < fy) ? fx : fy; break;
                            default: out = (fx > fy) ? fx : fy; break;
                        }
                        return std::bit_cast<uint32_t>(out);
                    };
                    uint32_t a0 = static_cast<uint32_t>(a);
                    uint32_t a1 = static_cast<uint32_t>(a >> 32);
                    uint32_t b0 = static_cast<uint32_t>(b);
                    uint32_t b1 = static_cast<uint32_t>(b >> 32);
                    uint64_t result = static_cast<uint64_t>(operate_lane(a0, b0)) |
                        (static_cast<uint64_t>(operate_lane(a1, b1)) << 32);
                    stack.push_back(result);
                } else {
                    throw Error("invalid VM extended operation selector");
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
