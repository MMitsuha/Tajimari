#include "tajimari/vm.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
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
constexpr uint8_t VARIANT_COUNT = 4;
constexpr size_t HEADER_WIRE_SIZE = 22;  // magic(4)+version(2)+regs(2)+handlers(2)+instrs(4)+entry(4)+stream(4)
constexpr size_t HANDLER_WIRE_SIZE = 19;     // id(1) + kind(1) + rot(1) + xor(8) + add(8)

uint64_t mask_bits(unsigned bits) {
    if (bits == 64) {
        return std::numeric_limits<uint64_t>::max();
    }
    return (uint64_t{1} << bits) - 1;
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
        case Kind::Call: return 4;
        case Kind::CallNative: return 8;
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
        name == "div") {
        return {true, binary_op_kind(name)};
    }
    if (name == "cmp") return {true, Kind::Cmp};
    if (name == "cmp32") return {true, Kind::Cmp32};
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
    if (name == "call") return {true, Kind::Call};
    if (name == "callnative") return {true, Kind::CallNative};
    if (name == "callnativereg") return {true, Kind::CallNativeReg};
    if (name == "nop") return {true, Kind::Nop};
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
            named.kind == Kind::JSge || named.kind == Kind::Call) {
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

        if (named.kind == Kind::Cmp || named.kind == Kind::Cmp32) {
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
    if (!program.instructions.empty() && program.entry >= program.instructions.size()) {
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
            case Kind::Call: {
                if (instruction.target >= program.instructions.size()) {
                    throw Error("VM branch target is out of range");
                }
                append_u32(stream,
                           static_cast<uint32_t>(
                               crypt_encode(handler, instruction.target, 32)));
                break;
            }
            case Kind::CallNative: {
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
            case Kind::CallNative: {
                uint64_t encoded = read_u64(stream, position, "VM native call offset");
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
                      const NativeBridge* native) {
    if (input_registers.size() > program.register_count) {
        throw Error("VM input has more registers than the program declares");
    }
    if (program.instructions.empty()) {
        if (entry_instruction != 0) {
            throw Error("VM entry instruction is out of range");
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

    bool flag_equal = false;
    bool flag_unsigned_less = false;
    bool flag_unsigned_greater = false;
    bool flag_signed_less = false;
    bool flag_signed_greater = false;

    uint64_t ip = entry_instruction;

    auto pop_stack = [&]() -> uint64_t {
        if (stack.empty()) {
            throw Error("VM stack underflow");
        }
        uint64_t value = stack.back();
        stack.pop_back();
        return value;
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
            case Kind::Cmp: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                flag_equal = a == b;
                flag_unsigned_less = a < b;
                flag_unsigned_greater = a > b;
                int64_t signed_a = static_cast<int64_t>(a);
                int64_t signed_b = static_cast<int64_t>(b);
                flag_signed_less = signed_a < signed_b;
                flag_signed_greater = signed_a > signed_b;
                ++ip;
                break;
            }
            case Kind::Cmp32: {
                uint64_t b = pop_stack();
                uint64_t a = pop_stack();
                uint32_t a32 = static_cast<uint32_t>(a);
                uint32_t b32 = static_cast<uint32_t>(b);
                flag_equal = a32 == b32;
                flag_unsigned_less = a32 < b32;
                flag_unsigned_greater = a32 > b32;
                int32_t signed_a = static_cast<int32_t>(a32);
                int32_t signed_b = static_cast<int32_t>(b32);
                flag_signed_less = signed_a < signed_b;
                flag_signed_greater = signed_a > signed_b;
                ++ip;
                break;
            }
            case Kind::Jmp:
                ip = instruction.target;
                break;
            case Kind::Je:
                ip = flag_equal ? instruction.target : ip + 1;
                break;
            case Kind::Jne:
                ip = flag_equal ? ip + 1 : instruction.target;
                break;
            case Kind::Jlt:
                ip = flag_unsigned_less ? instruction.target : ip + 1;
                break;
            case Kind::Jgt:
                ip = flag_unsigned_greater ? instruction.target : ip + 1;
                break;
            case Kind::Jle:
                ip = (flag_unsigned_less || flag_equal) ? instruction.target : ip + 1;
                break;
            case Kind::Jge:
                ip = (flag_unsigned_greater || flag_equal) ? instruction.target : ip + 1;
                break;
            case Kind::JSlt:
                ip = flag_signed_less ? instruction.target : ip + 1;
                break;
            case Kind::JSle:
                ip = (flag_signed_less || flag_equal) ? instruction.target : ip + 1;
                break;
            case Kind::JSgt:
                ip = flag_signed_greater ? instruction.target : ip + 1;
                break;
            case Kind::JSge:
                ip = (flag_signed_greater || flag_equal) ? instruction.target : ip + 1;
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
                    return stack.empty() ? 0 : stack.back();
                }
                break;
            case Kind::Nop:
                ++ip;
                break;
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
