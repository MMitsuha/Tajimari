#include "tajimari/vm.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cmath>
#include <cstdint>
#include <limits>
#include <numeric>
#include <random>
#include <string>
#include <unordered_map>
#include <vector>

#include "tajimari/base.hpp"

namespace tajimari::vm {

namespace {

constexpr uint32_t VM_MAGIC = 0x4D564A54U;  // little-endian bytes "TJVM"
constexpr uint16_t VM_VERSION = 1;
constexpr uint8_t VARIANT_COUNT = 2;
constexpr size_t HEADER_WIRE_SIZE = 22;  // magic(4)+version(2)+regs(2)+handlers(2)+instrs(4)+entry(4)+stream(4)
constexpr size_t HANDLER_WIRE_SIZE = 19;     // id(1) + kind(1) + rot(1) + xor(8) + add(8)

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

uint64_t crypt_encode(const HandlerDescriptor& handler, uint64_t value, unsigned bits) {
    uint64_t mask = mask_bits(bits);
    uint64_t v = value & mask;
    v = rotate_left_masked(v, bits, handler.rotation);
    v = (v ^ handler.xor_key) & mask;
    v = (v + handler.add_key) & mask;
    return v;
}

uint64_t crypt_decode(const HandlerDescriptor& handler, uint64_t encoded, unsigned bits) {
    uint64_t mask = mask_bits(bits);
    uint64_t v = encoded & mask;
    v = (v - handler.add_key) & mask;
    v = (v ^ handler.xor_key) & mask;
    v = rotate_right_masked(v, bits, handler.rotation);
    return v & mask;
}

size_t operand_bytes(Kind kind) {
    switch (kind) {
        case Kind::PushImm: return 8;
        case Kind::PushReg:
        case Kind::PopReg: return 1;
        case Kind::Load8:
        case Kind::Load16:
        case Kind::Load32:
        case Kind::Load64:
        case Kind::Store8:
        case Kind::Store16:
        case Kind::Store32:
        case Kind::Store64: return 3;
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
        case Kind::Call: return 4;
        case Kind::CallNative:
        case Kind::ExtOp: return 8;
        case Kind::CallNativeReg: return 1;
        default: return 0;
    }
}



Kind kind_from_index(size_t index) {
    if (index >= static_cast<size_t>(Kind::Count)) {
        throw Error("invalid VM handler kind");
    }
    return static_cast<Kind>(index);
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

std::vector<uint8_t> serialize_program(const Program& program) {
    if (program.register_count == 0 || program.register_count > 256) {
        throw Error("VM program register count must be in 1..256");
    }
    if (program.handlers.size() > 256) {
        throw Error("VM program has more than 256 handlers");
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

    std::array<int, 256> seen{};
    seen.fill(-1);
    for (size_t i = 0; i < program.handlers.size(); ++i) {
        const HandlerDescriptor& handler = program.handlers[i];
        if (static_cast<size_t>(handler.kind) >= static_cast<size_t>(Kind::Count)) {
            throw Error("VM handler has an invalid kind");
        }
        if (seen[handler.encoded_id] != -1) {
            throw Error("VM handlers have duplicate encoded ids");
        }
        seen[handler.encoded_id] = static_cast<int>(i);
    }

    std::vector<uint8_t> stream;
    std::vector<uint32_t> offsets;
    offsets.reserve(program.instructions.size());

    for (const Instruction& instruction : program.instructions) {
        if (instruction.handler_index >= program.handlers.size()) {
            throw Error("VM instruction references an invalid handler");
        }
        const HandlerDescriptor& handler = program.handlers[instruction.handler_index];
        if (handler.kind != instruction.kind) {
            throw Error("VM instruction kind does not match its handler");
        }
        if (stream.size() + 1 + operand_bytes(instruction.kind) >
            std::numeric_limits<uint32_t>::max()) {
            throw Error("VM bytecode stream is too large");
        }
        offsets.push_back(static_cast<uint32_t>(stream.size()));
        stream.push_back(handler.encoded_id);

        switch (instruction.kind) {
            case Kind::PushImm: {
                uint64_t encoded = crypt_encode(handler, instruction.immediate, 64);
                append_u64(stream, encoded);
                break;
            }
            case Kind::PushReg:
            case Kind::PopReg: {
                if (instruction.registers[0] >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
                stream.push_back(static_cast<uint8_t>(
                    crypt_encode(handler, instruction.registers[0], 8)));
                break;
            }
            case Kind::Load8:
            case Kind::Load16:
            case Kind::Load32:
            case Kind::Load64:
            case Kind::Store8:
            case Kind::Store16:
            case Kind::Store32:
            case Kind::Store64: {
                for (uint8_t reg : instruction.registers) {
                    if (reg >= program.register_count) {
                        throw Error("VM register operand is out of range");
                    }
                    stream.push_back(static_cast<uint8_t>(
                        crypt_encode(handler, reg, 8)));
                }
                break;
            }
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
            case Kind::Call: {
                if (instruction.target >= program.instructions.size()) {
                    throw Error("VM branch target is out of range");
                }
                append_u32(stream,
                           static_cast<uint32_t>(
                               crypt_encode(handler, instruction.target, 32)));
                break;
            }
            case Kind::CallNative:
            case Kind::ExtOp: {
                uint64_t encoded = crypt_encode(handler, instruction.immediate, 64);
                append_u64(stream, encoded);
                break;
            }
            case Kind::CallNativeReg: {
                if (instruction.registers[0] >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
                stream.push_back(static_cast<uint8_t>(
                    crypt_encode(handler, instruction.registers[0], 8)));
                break;
            }
            default:
                break;
        }
    }

    if (stream.size() > std::numeric_limits<uint32_t>::max()) {
        throw Error("VM bytecode stream is too large");
    }

    std::vector<uint8_t> blob;
    blob.reserve(HEADER_WIRE_SIZE + program.handlers.size() * HANDLER_WIRE_SIZE +
                 offsets.size() * 4 + stream.size());
    append_u32(blob, VM_MAGIC);
    append_u16(blob, VM_VERSION);
    append_u16(blob, program.register_count);
    append_u16(blob, static_cast<uint16_t>(program.handlers.size()));
    append_u32(blob, static_cast<uint32_t>(program.instructions.size()));
    append_u32(blob, program.entry);
    append_u32(blob, static_cast<uint32_t>(stream.size()));

    for (const HandlerDescriptor& handler : program.handlers) {
        append_u8(blob, handler.encoded_id);
        append_u8(blob, static_cast<uint8_t>(handler.kind));
        append_u8(blob, handler.rotation);
        append_u64(blob, handler.xor_key);
        append_u64(blob, handler.add_key);
    }
    for (uint32_t offset : offsets) {
        append_u32(blob, offset);
    }
    append_bytes(blob, stream);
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

    std::array<uint8_t, 256> encoded_ids{};
    std::iota(encoded_ids.begin(), encoded_ids.end(), static_cast<uint8_t>(0));
    std::shuffle(encoded_ids.begin(), encoded_ids.end(), rng);

    const size_t handler_count = static_cast<size_t>(Kind::Count) * VARIANT_COUNT;
    program.handlers.reserve(handler_count);
    for (size_t kind_index = 0; kind_index < static_cast<size_t>(Kind::Count); ++kind_index) {
        for (uint8_t variant = 0; variant < VARIANT_COUNT; ++variant) {
            HandlerDescriptor handler;
            handler.encoded_id = encoded_ids[kind_index * VARIANT_COUNT + variant];
            handler.kind = kind_from_index(kind_index);
            handler.rotation = static_cast<uint8_t>(rng() % 64);
            handler.xor_key = rng();
            handler.add_key = rng();
            program.handlers.push_back(handler);
        }
    }

    program.instructions.reserve(parsed.instructions.size());
    for (const RawInstruction& raw : parsed.instructions) {
        Instruction instruction;
        instruction.kind = raw.kind;
        instruction.immediate = raw.immediate;
        instruction.registers = raw.registers;
        instruction.target = raw.target;
        uint8_t variant = static_cast<uint8_t>(rng() % VARIANT_COUNT);
        instruction.handler_index =
            static_cast<uint16_t>(static_cast<size_t>(raw.kind) * VARIANT_COUNT + variant);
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
    require_range(blob, 0, HEADER_WIRE_SIZE, "VM program header");
    if (read_u32(blob, 0, "VM magic") != VM_MAGIC) {
        throw Error("invalid VM program magic");
    }
    uint16_t version = read_u16(blob, 4, "VM version");
    if (version != VM_VERSION) {
        throw Error("unsupported VM program version");
    }

    uint16_t register_count = read_u16(blob, 6, "VM register count");
    uint16_t handler_count = read_u16(blob, 8, "VM handler count");
    uint32_t instruction_count = read_u32(blob, 10, "VM instruction count");
    uint32_t entry = read_u32(blob, 14, "VM entry");
    uint32_t stream_size = read_u32(blob, 18, "VM stream size");

    if (register_count == 0 || register_count > 256) {
        throw Error("VM program register count must be in 1..256");
    }
    if (handler_count > 256) {
        throw Error("VM program has more than 256 handlers");
    }
    if (instruction_count > 2'000'000) {
        throw Error("VM program has an unreasonable instruction count");
    }
    if (instruction_count == 0 && entry != 0) {
        throw Error("empty VM program must have entry 0");
    }
    if (instruction_count == 0 && stream_size != 0) {
        throw Error("empty VM program has unconsumed bytecode stream");
    }
    if (instruction_count != 0 && entry >= instruction_count) {
        throw Error("VM entry index is out of range");
    }

    size_t cursor = HEADER_WIRE_SIZE;
    Program program;
    program.register_count = register_count;
    program.entry = entry;

    require_range(blob, cursor,
                  static_cast<size_t>(handler_count) * HANDLER_WIRE_SIZE,
                  "VM handler table");
    program.handlers.reserve(handler_count);
    for (uint16_t i = 0; i < handler_count; ++i) {
        HandlerDescriptor handler;
        handler.encoded_id = read_u8(blob, cursor, "VM handler encoded id");
        uint8_t kind_index = read_u8(blob, cursor + 1, "VM handler kind");
        handler.rotation = read_u8(blob, cursor + 2, "VM handler rotation");
        handler.xor_key = read_u64(blob, cursor + 3, "VM handler xor key");
        handler.add_key = read_u64(blob, cursor + 11, "VM handler add key");
        handler.kind = kind_from_index(kind_index);
        program.handlers.push_back(handler);
        cursor += HANDLER_WIRE_SIZE;
    }

    std::array<int, 256> dispatch{};
    dispatch.fill(-1);
    for (size_t i = 0; i < program.handlers.size(); ++i) {
        uint8_t id = program.handlers[i].encoded_id;
        if (dispatch[id] != -1) {
            throw Error("VM handler table contains duplicate encoded ids");
        }
        dispatch[id] = static_cast<int>(i);
    }

    require_range(blob, cursor, static_cast<size_t>(instruction_count) * 4,
                  "VM instruction offsets");
    std::vector<uint32_t> offsets(instruction_count);
    for (uint32_t i = 0; i < instruction_count; ++i) {
        offsets[i] = read_u32(blob, cursor, "VM instruction offset");
        cursor += 4;
        if (offsets[i] > stream_size) {
            throw Error("VM instruction offset exceeds stream size");
        }
    }
    if (instruction_count != 0 && offsets[0] != 0) {
        throw Error("VM first instruction offset must be zero");
    }

    require_range(blob, cursor, stream_size, "VM bytecode stream");
    std::span<const uint8_t> stream = blob.subspan(cursor, stream_size);
    cursor += stream_size;
    if (cursor != blob.size()) {
        throw Error("VM program blob has trailing bytes");
    }

    program.instructions.reserve(instruction_count);
    for (uint32_t i = 0; i < instruction_count; ++i) {
        size_t position = offsets[i];
        if (position >= stream.size()) {
            throw Error("VM instruction points outside bytecode stream");
        }
        uint8_t encoded_opcode = read_u8(stream, position, "VM encoded opcode");
        ++position;
        int handler_index = dispatch[encoded_opcode];
        if (handler_index < 0) {
            throw Error("VM bytecode uses an unknown handler id");
        }
        const HandlerDescriptor& handler =
            program.handlers[static_cast<size_t>(handler_index)];

        Instruction instruction;
        instruction.kind = handler.kind;
        instruction.handler_index = static_cast<uint16_t>(handler_index);

        auto decode_byte = [&](const std::string& context) -> uint8_t {
            return static_cast<uint8_t>(
                crypt_decode(handler, read_u8(stream, position, context), 8));
        };

        switch (instruction.kind) {
            case Kind::PushImm: {
                uint64_t encoded = read_u64(stream, position, "VM immediate");
                instruction.immediate = crypt_decode(handler, encoded, 64);
                position += 8;
                break;
            }
            case Kind::PushReg:
            case Kind::PopReg: {
                instruction.registers[0] = decode_byte("VM register operand");
                position += 1;
                if (instruction.registers[0] >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
                break;
            }
            case Kind::Load8:
            case Kind::Load16:
            case Kind::Load32:
            case Kind::Load64:
            case Kind::Store8:
            case Kind::Store16:
            case Kind::Store32:
            case Kind::Store64: {
                for (int r = 0; r < 3; ++r) {
                    instruction.registers[r] = decode_byte("VM register operand");
                    ++position;
                    if (instruction.registers[r] >= program.register_count) {
                        throw Error("VM register operand is out of range");
                    }
                }
                break;
            }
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
            case Kind::Call: {
                uint32_t encoded = read_u32(stream, position, "VM branch target");
                instruction.target = static_cast<uint32_t>(
                    crypt_decode(handler, encoded, 32));
                position += 4;
                if (instruction.target >= instruction_count) {
                    throw Error("VM branch target is out of range");
                }
                break;
            }
            case Kind::CallNative:
            case Kind::ExtOp: {
                uint64_t encoded = read_u64(stream, position, "VM extended immediate");
                instruction.immediate = crypt_decode(handler, encoded, 64);
                position += 8;
                break;
            }
            case Kind::CallNativeReg: {
                instruction.registers[0] = decode_byte("VM register operand");
                position += 1;
                if (instruction.registers[0] >= program.register_count) {
                    throw Error("VM register operand is out of range");
                }
                break;
            }
            default:
                break;
        }

        size_t expected_bytes = operand_bytes(instruction.kind);
        if (position != offsets[i] + 1 + expected_bytes) {
            throw Error("VM instruction length mismatch");
        }
        if (i + 1 < instruction_count) {
            if (offsets[i + 1] != position) {
                throw Error("VM instruction offsets are not contiguous");
            }
        } else if (position != stream.size()) {
            throw Error("VM bytecode stream has unconsumed bytes");
        }

        program.instructions.push_back(instruction);
    }

    return program;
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
        const Instruction& instruction = program.instructions[static_cast<size_t>(ip)];
        ++steps;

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
                if (sel == ext::AddSS || sel == ext::SubSS ||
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
