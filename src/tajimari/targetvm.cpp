#include "tajimari/targetvm.hpp"

#include <algorithm>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "tajimari/base.hpp"

namespace tajimari::targetvm {

namespace {

// ARM64 VM register layout.
constexpr uint8_t ARM_SP_REG = 31;
constexpr uint8_t ARM_BASE_REG = 32;
constexpr uint8_t ARM_ZERO_REG = 33;
constexpr uint8_t ARM_TEMP_REG = 34;
constexpr uint8_t ARM_DISCARD_REG = 35;
constexpr uint8_t ARM_OFF8_REG = 36;

inline std::string vm_reg(uint8_t index) {
    return "r" + std::to_string(index);
}

inline std::string hex_imm(uint64_t value) {
    return "0x" + hex_u64(value);
}

// Locate the file offset for a virtual address in a parsed image. The address
// must lie within a section's file-backed bytes.
size_t address_to_file_offset(std::span<const uint8_t> target,
                              const binary::BinaryInfo& info,
                              uint64_t address,
                              size_t length) {
    for (const binary::Section& section : info.sections) {
        if (address < section.address) {
            continue;
        }
        uint64_t delta = address - section.address;
        uint64_t section_limit = std::max(section.size, section.file_size);
        if (delta >= section_limit) {
            continue;
        }
        if (delta + length > section.file_size) {
            throw Error("instruction range extends past raw section data");
        }
        uint64_t file_offset = section.file_offset + delta;
        if (file_offset + length > target.size()) {
            throw Error("instruction range extends past target file");
        }
        return static_cast<size_t>(file_offset);
    }
    throw Error("virtual address 0x" + hex_u64(address) +
                " is not in any file-backed section");
}

// Translate ARM64 registers used as data operands. Register 31 means XZR.
inline uint8_t arm_data_index(uint8_t reg, bool uses_sp = false) {
    if (reg == 31) {
        return uses_sp ? ARM_SP_REG : ARM_ZERO_REG;
    }
    return reg;
}

inline uint8_t arm_write_index(uint8_t reg) {
    return reg == 31 ? ARM_DISCARD_REG : reg;
}

inline std::string arm_data_reg(uint8_t reg, bool uses_sp) {
    return vm_reg(arm_data_index(reg, uses_sp));
}

inline std::string arm_base_reg(uint8_t reg) {
    // Rn=31 in memory instructions denotes SP.
    return reg == 31 ? vm_reg(ARM_SP_REG) : vm_reg(reg);
}

std::string branch_label(uint64_t address) {
    return "L_" + hex_u64(address);
}

struct ArmBlock {
    uint64_t address = 0;
    uint32_t word = 0;
    std::vector<std::string> lines;
};

// ARM64 condition codes used in B.cond.
enum class CondBranch : uint8_t {
    Je, Jne, Jle, Jge, Jlt, Jgt, JSle, JSge, JSlt, JSgt, Jmp, Unknown
};

CondBranch decode_cond(int code) {
    switch (code) {
        case 0: return CondBranch::Je;      // EQ
        case 1: return CondBranch::Jne;     // NE
        case 2: return CondBranch::Jge;     // HS/CS (unsigned >=)
        case 3: return CondBranch::Jlt;     // LO/CC (unsigned <)
        case 8: return CondBranch::Jgt;     // HI (unsigned >)
        case 9: return CondBranch::Jle;     // LS (unsigned <=)
        case 10: return CondBranch::JSge;   // GE (signed >=)
        case 11: return CondBranch::JSlt;   // LT (signed <)
        case 12: return CondBranch::JSgt;   // GT (signed >)
        case 13: return CondBranch::JSle;   // LE (signed <=)
        case 14: return CondBranch::Jmp;    // AL
        default: return CondBranch::Unknown;
    }
}

std::string cond_mnemonic(CondBranch cond) {
    switch (cond) {
        case CondBranch::Je: return "je";
        case CondBranch::Jne: return "jne";
        case CondBranch::Jle: return "jle";
        case CondBranch::Jge: return "jge";
        case CondBranch::Jlt: return "jlt";
        case CondBranch::Jgt: return "jgt";
        case CondBranch::JSle: return "jsle";
        case CondBranch::JSge: return "jsge";
        case CondBranch::JSlt: return "jslt";
        case CondBranch::JSgt: return "jsgt";
        case CondBranch::Jmp: return "jmp";
        default: throw Error("unsupported ARM64 condition code");
    }
}

uint64_t rotate_right64(uint64_t value, unsigned rotation) {
    rotation %= 64U;
    if (rotation == 0) {
        return value;
    }
    return (value >> rotation) | (value << (64U - rotation));
}

uint32_t rotate_right32(uint32_t value, unsigned rotation) {
    rotation %= 32U;
    if (rotation == 0) {
        return value;
    }
    return (value >> rotation) | (value << (32U - rotation));
}

uint64_t decode_arm64_block(uint32_t word, uint64_t pc,
                            const binary::BinaryInfo& info,
                            std::vector<std::string>& lines,
                            std::string& required_label) {
    const uint32_t mode = word >> 22;
    const uint32_t top = word >> 24;
    const uint32_t len = 4;

    // RET
    if (word == 0xD65F03C0U) {
        lines.push_back("ret r0");
        return pc + 4;
    }

    // BLR / BR
    if ((word & 0xFFFFFC00U) == 0xD63F0000U) {
        uint8_t reg = static_cast<uint8_t>((word >> 5) & 31U);
        lines.push_back("callnativereg " + vm_reg(reg));
        return pc + 4;
    }
    if ((word & 0xFFFFFC00U) == 0xD61F0000U) {
        uint8_t reg = static_cast<uint8_t>((word >> 5) & 31U);
        lines.push_back("callnativereg " + vm_reg(reg));
        lines.push_back("ret r0");
        return pc + 4;
    }

    // Unconditional B / BL: bits [31:26] = 5 (B) or 37 (BL).
    const uint32_t branch_kind = word >> 26;
    if (branch_kind == 5 || branch_kind == 37) {
        uint32_t imm26 = word & 0x03FFFFFFU;
        int64_t imm = static_cast<int64_t>(imm26);
        if (imm & (1LL << 25)) {
            imm -= (1LL << 26);
        }
        uint64_t target = pc + static_cast<uint64_t>(imm * 4LL);
        if (branch_kind == 5) {
            required_label = branch_label(target);
            lines.push_back("jmp " + required_label);
        } else {
            uint64_t offset = target - info.image_base;
            lines.push_back("callnative " + hex_imm(offset));
        }
        return pc + 4;
    }

    // Conditional B.cond: top byte 0x54; imm19 [23:5], cond [3:0].
    if (top == 0x54U) {
        int condition = static_cast<int>(word & 0x0FU);
        CondBranch cond = decode_cond(condition);
        if (cond == CondBranch::Unknown) {
            throw Error("unsupported ARM64 conditional branch cond=" +
                        std::to_string(condition) + " at 0x" + hex_u64(pc));
        }
        uint32_t imm19 = (word >> 5) & 0x7FFFFU;
        int64_t imm = static_cast<int64_t>(imm19);
        if (imm & (1LL << 18)) {
            imm -= (1LL << 19);
        }
        uint64_t target = pc + static_cast<uint64_t>(imm * 4LL);
        required_label = branch_label(target);
        lines.push_back(cond_mnemonic(cond) + " " + required_label);
        return pc + 4;
    }

    // CBZ / CBNZ X: top byte 0xB4 / 0xB5, imm19 [23:5], register [4:0].
    if (top == 0xB4U || top == 0xB5U) {
        uint8_t reg = static_cast<uint8_t>(word & 31U);
        uint32_t imm19 = (word >> 5) & 0x7FFFFU;
        int64_t imm = static_cast<int64_t>(imm19);
        if (imm & (1LL << 18)) {
            imm -= (1LL << 19);
        }
        uint64_t target = pc + static_cast<uint64_t>(imm * 4LL);
        required_label = branch_label(target);
        std::string source = arm_data_reg(reg, false);
        lines.push_back("cmp " + source + ", 0");
        lines.push_back((top == 0xB4U ? "je " : "jne ") + required_label);
        return pc + 4;
    }

    // TBZ / TBNZ W: top byte 0x36 / 0x37, imm14 [18:5], bit [23:19].
    if (top == 0x36U || top == 0x37U) {
        uint8_t reg = static_cast<uint8_t>(word & 31U);
        uint32_t imm14 = (word >> 5) & 0x3FFFU;
        int64_t imm = static_cast<int64_t>(imm14);
        if (imm & (1LL << 13)) {
            imm -= (1LL << 14);
        }
        uint32_t bit = (word >> 19) & 31U;
        uint64_t target = pc + static_cast<uint64_t>(imm * 4LL);
        required_label = branch_label(target);
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string source = arm_data_reg(reg, false);
        lines.push_back("mov " + temp + ", " + source);
        lines.push_back("shr " + temp + ", " + std::to_string(bit));
        lines.push_back("and " + temp + ", 1");
        lines.push_back("cmp32 " + temp + ", 0");
        lines.push_back((top == 0x36U ? "je " : "jne ") + required_label);
        return pc + 4;
    }

    // ADD/SUB immediate family, including SUBS CMP and ADDS CMN aliases.
    enum ImmOpcode { AddW, AddSW, AddX, AddSX, SubW, SubSW, SubX, SubSX };
    ImmOpcode opcode = ImmOpcode::AddW;
    bool matched_imm = false;
    switch (mode) {
        case 68:  opcode = ImmOpcode::AddW;  matched_imm = true; break;
        case 196: opcode = ImmOpcode::AddSW; matched_imm = true; break;
        case 324: opcode = ImmOpcode::SubW;  matched_imm = true; break;
        case 452: opcode = ImmOpcode::SubSW; matched_imm = true; break;
        case 580: opcode = ImmOpcode::AddX;  matched_imm = true; break;
        case 708: opcode = ImmOpcode::AddSX; matched_imm = true; break;
        case 836: opcode = ImmOpcode::SubX;  matched_imm = true; break;
        case 964: opcode = ImmOpcode::SubSX; matched_imm = true; break;
        default: break;
    }
    if (matched_imm) {
        uint32_t imm12 = (word >> 10) & 0xFFFU;
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        bool is_sub = opcode == ImmOpcode::SubW || opcode == ImmOpcode::SubSW ||
                      opcode == ImmOpcode::SubX || opcode == ImmOpcode::SubSX;
        bool sets_flags = opcode == ImmOpcode::AddSW || opcode == ImmOpcode::AddSX ||
                          opcode == ImmOpcode::SubSW || opcode == ImmOpcode::SubSX;
        bool is_w = opcode == ImmOpcode::AddW || opcode == ImmOpcode::AddSW ||
                    opcode == ImmOpcode::SubW || opcode == ImmOpcode::SubSW;

        std::string src = arm_base_reg(rn);  // Rn=31 denotes SP here.

        if (sets_flags && rd == 31) {
            std::string mnemonic = is_w ? "cmp32" : "cmp";
            uint64_t compare_value = imm12;
            if (!is_sub) {
                // CMN compares Rn + imm against zero == compare Rn, -imm.
                compare_value = static_cast<uint64_t>(
                    static_cast<int64_t>(-static_cast<int64_t>(imm12)));
            }
            lines.push_back(mnemonic + " " + src + ", " + hex_imm(compare_value));
            return pc + 4;
        }

        std::string dst;
        if (rd == 31) {
            dst = is_w ? vm_reg(ARM_DISCARD_REG) : vm_reg(ARM_SP_REG);
        } else {
            dst = vm_reg(rd);
        }

        if (dst != src) {
            lines.push_back("mov " + dst + ", " + src);
        }
        lines.push_back((is_sub ? "sub " : "add ") + dst + ", " + hex_imm(imm12));
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        if (sets_flags) {
            lines.push_back((is_w ? "cmp32 " : "cmp ") + dst + ", 0");
        }
        return pc + 4;
    }

    // MOVZ / MOVK / MOVN. bit23 is fixed 1 for this family; top byte selects opc.
    if (((word >> 23) & 1U) != 0 &&
        (top == 0xD2 || top == 0x52 || top == 0xF2 || top == 0x72 ||
         top == 0x92 || top == 0x12)) {
        bool is_movz = top == 0xD2 || top == 0x52;
        bool is_movn = top == 0x92 || top == 0x12;
        bool is_w = top == 0x52 || top == 0x72 || top == 0x12;
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint64_t imm16 = (word >> 5) & 0xFFFFU;
        uint32_t shift = ((word >> 21) & 3U) * 16U;
        uint64_t width_mask = is_w ? 0xFFFFFFFFULL : ~0ULL;
        uint64_t shifted = (imm16 << shift) & width_mask;
        uint8_t dst_index = arm_write_index(rd);
        std::string dst = vm_reg(dst_index);

        if (is_movz) {
            lines.push_back("mov " + dst + ", " + hex_imm(shifted));
        } else if (is_movn) {
            lines.push_back("mov " + dst + ", " +
                            hex_imm((~shifted) & width_mask));
        } else {
            uint64_t lowered = (0xFFFFULL << shift) & width_mask;
            uint64_t clear_mask = width_mask & ~lowered;
            lines.push_back("and " + dst + ", " + hex_imm(clear_mask));
            lines.push_back("mov " + vm_reg(ARM_TEMP_REG) + ", " +
                            hex_imm(shifted));
            lines.push_back("or " + dst + ", " + vm_reg(ARM_TEMP_REG));
        }
        return pc + 4;
    }

    // ADD / SUB register forms (shifted register with shift 0), including
    // SUBS CMP and ADDS CMN aliases.
    ImmOpcode reg_op = ImmOpcode::AddW;
    bool matched_reg = false;
    switch (mode) {
        case 44:  reg_op = ImmOpcode::AddW;  matched_reg = true; break;
        case 172: reg_op = ImmOpcode::AddSW; matched_reg = true; break;
        case 300: reg_op = ImmOpcode::SubW;  matched_reg = true; break;
        case 428: reg_op = ImmOpcode::SubSW; matched_reg = true; break;
        case 556: reg_op = ImmOpcode::AddX;  matched_reg = true; break;
        case 684: reg_op = ImmOpcode::AddSX; matched_reg = true; break;
        case 812: reg_op = ImmOpcode::SubX;  matched_reg = true; break;
        case 940: reg_op = ImmOpcode::SubSX; matched_reg = true; break;
        default: break;
    }
    if (matched_reg && ((word >> 10) & 0x3FU) == 0) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        bool is_sub = reg_op == ImmOpcode::SubW || reg_op == ImmOpcode::SubSW ||
                      reg_op == ImmOpcode::SubX || reg_op == ImmOpcode::SubSX;
        bool sets_flags = reg_op == ImmOpcode::AddSW || reg_op == ImmOpcode::AddSX ||
                          reg_op == ImmOpcode::SubSW || reg_op == ImmOpcode::SubSX;
        bool is_w = reg_op == ImmOpcode::AddW || reg_op == ImmOpcode::AddSW ||
                    reg_op == ImmOpcode::SubW || reg_op == ImmOpcode::SubSW;

        uint8_t src_n = arm_data_index(rn, false);
        uint8_t src_m = arm_data_index(rm, false);
        std::string src_n_name = vm_reg(src_n);
        std::string src_m_name = vm_reg(src_m);

        if (sets_flags && rd == 31) {
            std::string mnemonic = is_w ? "cmp32" : "cmp";
            if (is_sub) {
                lines.push_back(mnemonic + " " + src_n_name + ", " + src_m_name);
            } else {
                // CMN Rn, Rm compares Rn + Rm with zero.
                std::string temp = vm_reg(ARM_TEMP_REG);
                lines.push_back("mov " + temp + ", 0");
                lines.push_back("sub " + temp + ", " + src_m_name);
                lines.push_back(mnemonic + " " + src_n_name + ", " + temp);
            }
            return pc + 4;
        }

        uint8_t dst_idx = (rd == 31 ? ARM_SP_REG : rd);
        std::string dst = vm_reg(dst_idx);
        std::string op = is_sub ? "sub" : "add";
        if (dst_idx == src_n) {
            lines.push_back(op + " " + dst + ", " + src_m_name);
        } else if (dst_idx == src_m) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " + src_m_name);
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(op + " " + dst + ", " + temp);
        } else {
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(op + " " + dst + ", " + src_m_name);
        }
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        if (sets_flags) {
            lines.push_back((is_w ? "cmp32 " : "cmp ") + dst + ", 0");
        }
        return pc + 4;
    }

    // Logical register forms: AND/ORR/EOR W/X with shift zero (MOV alias is ORR).
    std::string logical_op;
    bool logical_w = false;
    bool matched_logical = false;
    switch (mode) {
        case 40:  logical_op = "and"; logical_w = true;  matched_logical = true; break;
        case 168: logical_op = "or";  logical_w = true;  matched_logical = true; break;
        case 296: logical_op = "xor"; logical_w = true;  matched_logical = true; break;
        case 552: logical_op = "and"; logical_w = false; matched_logical = true; break;
        case 680: logical_op = "or";  logical_w = false; matched_logical = true; break;
        case 808: logical_op = "xor"; logical_w = false; matched_logical = true; break;
        default: break;
    }
    if (matched_logical && ((word >> 10) & 0x3FU) == 0) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint8_t dst_idx = arm_write_index(rd);
        uint8_t src_n = arm_data_index(rn, false);
        uint8_t src_m = arm_data_index(rm, false);
        std::string dst = vm_reg(dst_idx);
        std::string src_n_name = vm_reg(src_n);
        std::string src_m_name = vm_reg(src_m);

        if (dst_idx == src_n) {
            lines.push_back(logical_op + " " + dst + ", " + src_m_name);
        } else if (dst_idx == src_m) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " + src_m_name);
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(logical_op + " " + dst + ", " + temp);
        } else {
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(logical_op + " " + dst + ", " + src_m_name);
        }
        if (logical_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    // Logical immediate forms: ORR X (713/712), AND X (585/584), AND W (72).
    if (mode == 713 || mode == 712 || mode == 585 || mode == 584 || mode == 72) {
        std::string op = (mode == 713 || mode == 712) ? "or" : "and";
        bool is_w = mode == 72;
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint64_t immr = (word >> 16) & 0x3FU;
        uint64_t imms = (word >> 10) & 0x3FU;
        uint32_t immN = (word >> 22) & 1U;

        uint64_t mask = 0;
        if (is_w) {
            uint64_t length = imms + 1U;
            uint32_t base = length >= 32U ? 0xFFFFFFFFU
                                          : static_cast<uint32_t>((1ULL << length) - 1ULL);
            mask = rotate_right32(base, static_cast<unsigned>(immr));
        } else {
            if (immN == 0) {
                throw Error("unsupported X-register N=0 logical immediate at 0x" +
                            hex_u64(pc));
            }
            uint64_t length = imms + 1U;
            uint64_t base = length >= 64U ? ~0ULL : ((1ULL << length) - 1ULL);
            mask = rotate_right64(base, static_cast<unsigned>(immr));
        }

        uint8_t dst_idx = arm_write_index(rd);
        uint8_t src_idx = arm_data_index(rn, false);
        std::string dst = vm_reg(dst_idx);
        if (dst_idx != src_idx) {
            lines.push_back("mov " + dst + ", " + vm_reg(src_idx));
        }
        lines.push_back(op + " " + dst + ", " + hex_imm(mask));
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    // CSEL X, Rd, Rn, Rm, cond. cond resides in bits [15:12].
    if (mode == 618) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        int condition = static_cast<int>((word >> 12) & 0x0FU);
        CondBranch cond = decode_cond(condition);
        if (cond == CondBranch::Unknown) {
            throw Error("unsupported CSEL condition cond=" +
                        std::to_string(condition) + " at 0x" + hex_u64(pc));
        }

        uint8_t dst_idx = arm_write_index(rd);
        uint8_t rn_idx = arm_data_index(rn, false);
        uint8_t rm_idx = arm_data_index(rm, false);
        std::string dst = vm_reg(dst_idx);
        std::string rn_name = vm_reg(rn_idx);
        std::string rm_name = vm_reg(rm_idx);

        std::string local_label = "CS_" + hex_u64(pc) + "_end";
        std::string temp = vm_reg(ARM_TEMP_REG);

        // Capture aliased operands before writing the destination.
        if (dst_idx == rm_idx) {
            lines.push_back("mov " + temp + ", " + rm_name);
            rm_name = temp;
        }
        lines.push_back("mov " + dst + ", " + rn_name);
        lines.push_back(cond_mnemonic(cond) + " " + local_label);
        lines.push_back("mov " + dst + ", " + rm_name);
        lines.push_back(local_label + ":");
        return pc + 4;
    }

    // SBFM/SXT aliases: mode 76 = W, mode 589 = X, immr bits [21:16], imms [15:10].
    if (mode == 76 || mode == 589) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 5) & 31U);
        uint64_t immr = (word >> 16) & 0x3FU;
        uint64_t imms = (word >> 10) & 0x3FU;
        if (immr != 0) {
            throw Error("unsupported SBFM immr=" + std::to_string(immr) +
                        " at 0x" + hex_u64(pc));
        }
        uint32_t source_bits = static_cast<uint32_t>(imms + 1U);
        if (source_bits > 64U) {
            throw Error("invalid SBFM source width at 0x" + hex_u64(pc));
        }
        bool is_w = mode == 76;
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string source = arm_data_reg(rm, false);
        lines.push_back("mov " + temp + ", " + source);
        uint64_t source_mask = source_bits >= 64U ? ~0ULL
            : ((uint64_t{1} << source_bits) - 1ULL);
        lines.push_back("and " + temp + ", " + hex_imm(source_mask));
        lines.push_back("shl " + temp + ", " + std::to_string(64U - source_bits));
        lines.push_back("sar " + temp + ", " + std::to_string(64U - source_bits));
        if (is_w) {
            lines.push_back("and " + temp + ", 0xffffffff");
        }
        lines.push_back("mov " + vm_reg(arm_write_index(rd)) + ", " + temp);
        return pc + 4;
    }

    // ADRP.
    if ((word & 0x9F000000U) == 0x90000000U) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint64_t immhi = (word >> 5) & 0x7FFFFU;
        uint64_t immlo = (word >> 29) & 3U;
        uint64_t imm_pages = (immhi << 2) | immlo;
        if (imm_pages & (1ULL << 20)) {
            imm_pages -= (1ULL << 21);
        }
        uint64_t page_base = pc & ~0xFFFULL;
        uint64_t target_page = page_base +
            static_cast<uint64_t>(static_cast<int64_t>(imm_pages) * 4096LL);
        uint64_t offset = target_page - info.image_base;
        std::string dst = vm_reg(arm_write_index(rd));
        lines.push_back("mov " + dst + ", " + vm_reg(ARM_BASE_REG));
        if (offset != 0) {
            lines.push_back("add " + dst + ", " + hex_imm(offset));
        }
        return pc + 4;
    }

    auto load_op_for_width = [](uint32_t width) -> std::string {
        switch (width) {
            case 8: return "load8";
            case 16: return "load16";
            case 32: return "load32";
            case 64: return "load64";
            default: return "load64";
        }
    };
    auto store_op_for_width = [](uint32_t width) -> std::string {
        switch (width) {
            case 8: return "store8";
            case 16: return "store16";
            case 32: return "store32";
            case 64: return "store64";
            default: return "store64";
        }
    };
    auto data_destination = [](uint8_t reg) -> std::string {
        return reg == 31 ? vm_reg(ARM_DISCARD_REG) : vm_reg(reg);
    };
    auto data_source = [](uint8_t reg) -> std::string {
        return arm_data_reg(reg, false);
    };

    auto emit_base_rn = [](uint8_t rn) -> std::string {
        return arm_base_reg(rn);
    };

    // LDR/STR unsigned immediate offsets by access size.
    // LDR X 997, STR X 996; LDR W 741, STR W 740;
    // LDRB W 229, STRB W 228; LDRSB W 231.
    if (mode == 997 || mode == 996 || mode == 741 || mode == 740 ||
        mode == 229 || mode == 228 || mode == 231) {
        uint32_t width;
        uint32_t scale;
        bool is_load;
        bool signed_byte = mode == 231;
        switch (mode) {
            case 997: width = 64; scale = 8; is_load = true; break;
            case 996: width = 64; scale = 8; is_load = false; break;
            case 741: width = 32; scale = 4; is_load = true; break;
            case 740: width = 32; scale = 4; is_load = false; break;
            case 229: width = 8;  scale = 1; is_load = true; break;
            case 228: width = 8;  scale = 1; is_load = false; break;
            case 231: width = 8;  scale = 1; is_load = true; break;
            default: throw Error("internal ARM64 load/store mode");
        }
        uint8_t rt = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint64_t imm12 = (word >> 10) & 0xFFFU;
        uint64_t offset = imm12 * scale;
        std::string temp = vm_reg(ARM_TEMP_REG);
        lines.push_back("mov " + temp + ", " + hex_imm(offset));
        std::string base = emit_base_rn(rn);
        if (is_load) {
            std::string dst = data_destination(rt);
            lines.push_back(load_op_for_width(width) + " " + dst + ", " + base +
                            ", " + temp);
            if (signed_byte) {
                lines.push_back("shl " + dst + ", 56");
                lines.push_back("sar " + dst + ", 56");
                lines.push_back("and " + dst + ", 0xffffffff");
            }
        } else {
            std::string src = data_source(rt);
            lines.push_back(store_op_for_width(width) + " " + base + ", " + src +
                            ", " + temp);
        }
        return pc + 4;
    }

    // Load/store register offset (LSL #0/#3) or signed imm9 offset.
    // X: LDR 993, STR 992. W: LDR 737, STR 736. Byte register forms LDRB 225,
    // STRB 224.
    if (mode == 993 || mode == 992 || mode == 737 || mode == 736 ||
        mode == 225 || mode == 224) {
        uint32_t width;
        bool is_load;
        uint32_t shift_for_lsl;
        switch (mode) {
            case 993: width = 64; is_load = true;  shift_for_lsl = 3; break;
            case 992: width = 64; is_load = false; shift_for_lsl = 3; break;
            case 737: width = 32; is_load = true;  shift_for_lsl = 2; break;
            case 736: width = 32; is_load = false; shift_for_lsl = 2; break;
            case 225: width = 8;  is_load = true;  shift_for_lsl = 0; break;
            case 224: width = 8;  is_load = false; shift_for_lsl = 0; break;
            default: throw Error("internal ARM64 register load/store mode");
        }

        uint8_t rt = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string base = emit_base_rn(rn);

        // Register-offset encoding has option bits [15:13] = 3 (LSL) and
        // bits [11:10] = 2; signed imm9 uses imm9 bits [20:12] with [11:10]=0.
        bool register_offset = (((word >> 10) & 3U) == 2U) &&
                               (((word >> 13) & 7U) == 3U);

        if (register_offset) {
            uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
            uint32_t scale = ((word >> 12) & 1U) ? shift_for_lsl : 0U;
            std::string offset_reg = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + offset_reg + ", " + arm_data_reg(rm, false));
            if (scale != 0) {
                lines.push_back("shl " + offset_reg + ", " + std::to_string(scale));
            }
            if (is_load) {
                std::string dst = data_destination(rt);
                lines.push_back(load_op_for_width(width) + " " + dst + ", " + base +
                                ", " + offset_reg);
            } else {
                std::string src = data_source(rt);
                lines.push_back(store_op_for_width(width) + " " + base + ", " + src +
                                ", " + offset_reg);
            }
        } else {
            uint32_t imm9 = (word >> 12) & 0x1FFU;
            int64_t signed_imm = static_cast<int64_t>(imm9);
            if (signed_imm & 0x100LL) {
                signed_imm -= 512LL;
            }
            uint64_t offset = static_cast<uint64_t>(signed_imm);
            lines.push_back("mov " + temp + ", " + hex_imm(offset));
            if (is_load) {
                std::string dst = data_destination(rt);
                lines.push_back(load_op_for_width(width) + " " + dst + ", " + base +
                                ", " + temp);
            } else {
                std::string src = data_source(rt);
                lines.push_back(store_op_for_width(width) + " " + base + ", " + src +
                                ", " + temp);
            }
        }
        return pc + 4;
    }

    // LDP/STP immediate forms. Modes 674..679.
    if (mode >= 674 && mode <= 679) {
        bool is_load = (mode & 1U) != 0;
        bool is_post = mode == 674 || mode == 675;
        bool is_pre = mode == 678 || mode == 679;

        uint8_t rt1 = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rt2 = static_cast<uint8_t>((word >> 10) & 31U);
        uint32_t imm7 = (word >> 15) & 0x7FU;
        int64_t signed_imm = static_cast<int64_t>(imm7);
        if (signed_imm >= 64) {
            signed_imm -= 128;
        }
        int64_t offset = signed_imm * 8LL;
        uint64_t offset_u = static_cast<uint64_t>(offset);

        std::string base_rn = emit_base_rn(rn);
        std::string address_base;
        if (is_post) {
            address_base = base_rn;
        } else {
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " + hex_imm(offset_u));
            lines.push_back("add " + temp + ", " + base_rn);
            address_base = temp;
            if (is_pre) {
                lines.push_back("mov " + base_rn + ", " + temp);
            }
        }

        std::string first = data_source(rt1);
        std::string second = data_source(rt2);
        std::string zero = vm_reg(ARM_ZERO_REG);
        std::string off8 = vm_reg(ARM_OFF8_REG);
        if (is_load) {
            if (rt1 != 31) {
                lines.push_back("load64 " + vm_reg(rt1) + ", " + address_base +
                                ", " + zero);
            }
            if (rt2 != 31) {
                lines.push_back("load64 " + vm_reg(rt2) + ", " + address_base +
                                ", " + off8);
            }
        } else {
            lines.push_back("store64 " + address_base + ", " + first +
                            ", " + zero);
            lines.push_back("store64 " + address_base + ", " + second +
                            ", " + off8);
        }

        if (is_post && offset != 0) {
            lines.push_back("add " + base_rn + ", " + hex_imm(offset_u));
        }
        (void)len;
        return pc + 4;
    }

    throw Error("unsupported ARM64 instruction 0x" + hex_u64(word) +
                " at 0x" + hex_u64(pc));
}

}  // namespace

// ---------------------------------------------------------------------------
// Target VM bundle serialization and all-user-function discovery
// ---------------------------------------------------------------------------

constexpr uint32_t BUNDLE_MAGIC = 0x424D4A54U;  // little-endian bytes "TJMB"
constexpr uint16_t BUNDLE_VERSION = 1;
constexpr size_t BUNDLE_HEADER_SIZE = 14;       // magic(4)+version(2)+programSize(4)+count(4)
constexpr size_t BUNDLE_ENTRY_SIZE = 12;        // image_offset(8)+vm_entry(4)

std::vector<uint8_t> serialize_bundle(const vm::Program& program,
                                      const std::vector<BundleEntry>& entries) {
    std::vector<uint8_t> program_blob = vm::serialize_program(program);
    if (program_blob.size() > std::numeric_limits<uint32_t>::max()) {
        throw Error("serialized target VM program is too large");
    }
    if (entries.size() > 100000) {
        throw Error("target VM bundle has too many function entries");
    }

    std::vector<uint8_t> blob;
    blob.reserve(BUNDLE_HEADER_SIZE + entries.size() * BUNDLE_ENTRY_SIZE +
                 program_blob.size());
    append_u32(blob, BUNDLE_MAGIC);
    append_u16(blob, BUNDLE_VERSION);
    append_u32(blob, static_cast<uint32_t>(program_blob.size()));
    append_u32(blob, static_cast<uint32_t>(entries.size()));
    for (const BundleEntry& entry : entries) {
        append_u64(blob, entry.image_offset);
        append_u32(blob, entry.vm_entry);
    }
    append_bytes(blob, program_blob);
    return blob;
}

ParsedBundle parse_bundle(std::span<const uint8_t> blob) {
    require_range(blob, 0, BUNDLE_HEADER_SIZE, "target VM bundle header");
    if (read_u32(blob, 0, "bundle magic") != BUNDLE_MAGIC) {
        throw Error("invalid target VM bundle magic");
    }
    uint16_t version = read_u16(blob, 4, "bundle version");
    if (version != BUNDLE_VERSION) {
        throw Error("unsupported target VM bundle version");
    }
    uint32_t program_size = read_u32(blob, 6, "bundle program size");
    uint32_t entry_count = read_u32(blob, 10, "bundle function entry count");
    if (entry_count > 100000) {
        throw Error("target VM bundle has too many function entries");
    }

    size_t cursor = BUNDLE_HEADER_SIZE;
    require_range(blob, cursor,
                  static_cast<size_t>(entry_count) * BUNDLE_ENTRY_SIZE,
                  "target VM bundle entries");
    std::vector<BundleEntry> entries;
    entries.reserve(entry_count);
    for (uint32_t i = 0; i < entry_count; ++i) {
        BundleEntry entry;
        entry.image_offset = read_u64(blob, cursor, "bundle function image offset");
        entry.vm_entry = read_u32(blob, cursor + 8, "bundle function VM entry");
        cursor += BUNDLE_ENTRY_SIZE;
        entries.push_back(entry);
    }

    require_range(blob, cursor, program_size, "bundle VM program");
    ParsedBundle result;
    result.program = vm::parse_blob(blob.subspan(cursor, program_size));
    cursor += program_size;
    if (cursor != blob.size()) {
        throw Error("target VM bundle has trailing bytes");
    }

    for (const BundleEntry& entry : entries) {
        if (entry.vm_entry >= result.program.instructions.size()) {
            throw Error("bundle function VM entry index is out of range");
        }
    }
    result.entries = std::move(entries);
    return result;
}

std::vector<std::pair<uint64_t, uint64_t>> user_code_ranges(const binary::BinaryInfo& info) {
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (const binary::Section& section : info.sections) {
        if (!section.executable) {
            continue;
        }
        if (section.name != ".text" && section.name != "__text") {
            continue;
        }
        uint64_t size = section.file_size != 0 ? section.file_size : section.size;
        if (size == 0) {
            continue;
        }
        ranges.emplace_back(section.address, section.address + size);
    }
    return ranges;
}

bool address_in_user_code(uint64_t address,
                          const std::vector<std::pair<uint64_t, uint64_t>>& ranges) {
    for (const auto& range : ranges) {
        if (address >= range.first && address < range.second) {
            return true;
        }
    }
    return false;
}

template <typename Block>
std::vector<uint64_t> discover_function_offsets(
    const binary::BinaryInfo& info,
    const std::vector<Block>& blocks,
    const std::unordered_set<uint64_t>& decoded_addresses,
    const std::vector<std::pair<uint64_t, uint64_t>>& ranges) {
    std::unordered_set<uint64_t> offsets;

    auto add_function_address = [&](uint64_t virtual_address) {
        if (!address_in_user_code(virtual_address, ranges)) {
            return;
        }
        if (decoded_addresses.find(virtual_address) == decoded_addresses.end()) {
            return;
        }
        offsets.insert(virtual_address - info.image_base);
    };

    // Entry point is always a virtualized function entry.
    add_function_address(info.entry_point);

    // Every direct native call whose target lies in user code is a user
    // function entry (BL/CALL rel). Calls to stubs/imports stay native.
    for (const Block& block : blocks) {
        for (const std::string& line : block.lines) {
            if (line.rfind("callnative ", 0) != 0) {
                continue;
            }
            std::string operand = line.substr(11);
            uint64_t offset = 0;
            try {
                offset = std::stoull(operand, nullptr, 16);
            } catch (const std::exception&) {
                throw Error("invalid generated native-call offset: " + operand);
            }
            add_function_address(info.image_base + offset);
        }
    }

    // Exported symbol addresses inside executable user code are also entries.
    for (const binary::Export& exported : info.exports) {
        add_function_address(exported.address);
    }

    std::vector<uint64_t> result(offsets.begin(), offsets.end());
    std::sort(result.begin(), result.end());
    return result;
}

std::vector<BundleEntry> make_bundle_entries(
    const binary::BinaryInfo& info,
    const std::vector<uint64_t>& offsets,
    const vm::AssembledVm& assembled) {
    std::vector<BundleEntry> entries;
    entries.reserve(offsets.size());
    for (uint64_t offset : offsets) {
        uint64_t virtual_address = info.image_base + offset;
        std::string label = branch_label(virtual_address);
        auto it = assembled.labels.find(label);
        if (it == assembled.labels.end()) {
            throw Error("no VM label found for target function at 0x" +
                        hex_u64(virtual_address));
        }
        BundleEntry entry;
        entry.image_offset = offset;
        entry.vm_entry = it->second;
        entries.push_back(entry);
    }
    return entries;
}

Translation translate_arm64_entry(std::span<const uint8_t> target,
                                 const binary::BinaryInfo& info,
                                 uint64_t seed) {
    if (info.architecture != binary::Architecture::ARM_64 || !info.is_64) {
        throw Error("target entry machine-code virtualization currently supports "
                    "64-bit ARM64 entry functions");
    }
    if (info.entry_point == 0) {
        throw Error("target has no entry point");
    }

    std::vector<std::pair<uint64_t, uint64_t>> ranges = user_code_ranges(info);
    if (ranges.empty()) {
        throw Error("ARM64 target has no user executable code section (.text/__text)");
    }

    std::vector<ArmBlock> blocks;
    std::unordered_set<uint64_t> decoded_addresses;
    const size_t max_instructions = 500000;

    for (const auto& range : ranges) {
        uint64_t pc = range.first;
        while (pc + 4 <= range.second) {
            if (blocks.size() >= max_instructions) {
                throw Error("ARM64 user code has too many instructions");
            }
            size_t file_offset = address_to_file_offset(target, info, pc, 4);
            uint32_t word = read_u32(target, file_offset,
                                     "ARM64 instruction at 0x" + hex_u64(pc));

            ArmBlock block;
            block.address = pc;
            block.word = word;

            std::string required_label;
            decode_arm64_block(word, pc, info, block.lines, required_label);
            decoded_addresses.insert(pc);
            blocks.push_back(std::move(block));
            pc += 4;
        }
    }

    if (blocks.empty()) {
        throw Error("ARM64 user code section contains no instructions");
    }

    // Validate that every translated branch points to a decoded block.
    std::string script;
    script.reserve(blocks.size() * 16);
    script += "mov r" + std::to_string(ARM_ZERO_REG) + ", 0\n";
    script += "mov r" + std::to_string(ARM_OFF8_REG) + ", 8\n";

    for (const ArmBlock& block : blocks) {
        script += branch_label(block.address) + ":\n";
        for (const std::string& line : block.lines) {
            script += line + "\n";
            // Check branch label references by extracting the operand after the
            // branch mnemonic. A label may refer to a forward block; all blocks
            // have already been collected.
            size_t space = line.find(' ');
            if (space == std::string::npos) {
                continue;
            }
            std::string operand = line.substr(space + 1);
            if (operand.rfind("L_", 0) == 0) {
                uint64_t target_address = 0;
                try {
                    target_address = std::stoull(operand.substr(2), nullptr, 16);
                } catch (const std::exception&) {
                    throw Error("invalid generated ARM64 branch label: " + operand);
                }
                if (decoded_addresses.find(target_address) == decoded_addresses.end()) {
                    throw Error("ARM64 branch target 0x" + hex_u64(target_address) +
                                " lies outside the decoded entry function");
                }
            }
        }
    }

    vm::AssembledVm assembled = vm::assemble_script_labeled(script, seed);

    std::vector<uint64_t> offsets =
        discover_function_offsets(info, blocks, decoded_addresses, ranges);
    std::vector<BundleEntry> entries = make_bundle_entries(info, offsets, assembled);

    std::string entry_label = branch_label(info.entry_point);
    auto entry_it = assembled.labels.find(entry_label);
    if (entry_it == assembled.labels.end()) {
        throw Error("ARM64 entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.blob = serialize_bundle(translation.program, entries);
    translation.entry_address = info.entry_point;
    translation.entry_instruction = entry_it->second;
    translation.architecture = "arm64";
    translation.functions = std::move(entries);
    return translation;
}

}  // namespace tajimari::targetvm

namespace tajimari::targetvm {

namespace {

// x86-64 VM register layout follows the architectural register encoding:
// 0=RAX, 1=RCX, 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8..15=R8..R15.
constexpr uint8_t X86_BASE_REG = 16;
constexpr uint8_t X86_ADDR_REG = 17;
constexpr uint8_t X86_VAL_REG = 18;
constexpr uint8_t X86_ZERO_REG = 19;
constexpr uint8_t X86_EXTRA_REG = 20;

struct X86Operand {
    bool is_register = false;
    uint8_t register_index = 0;

    bool is_memory = false;
    bool rip_relative = false;
    bool has_base = false;
    uint8_t base_reg = 0;
    bool has_index = false;
    uint8_t index_reg = 0;
    unsigned scale = 0;
    int64_t displacement = 0;
};

struct ModRmDecoded {
    X86Operand operand;
    uint8_t reg_field = 0;
    uint8_t selector = 0;
};

uint64_t x86_read_u32(std::span<const uint8_t> target,
                      const binary::BinaryInfo& info, uint64_t address) {
    size_t offset = address_to_file_offset(target, info, address, 4);
    return read_u32(target, offset, "x86 instruction word");
}

uint64_t x86_read_u64(std::span<const uint8_t> target,
                      const binary::BinaryInfo& info, uint64_t address) {
    size_t offset = address_to_file_offset(target, info, address, 8);
    return read_u64(target, offset, "x86 instruction qword");
}


std::string x86_cond_mnemonic(int code) {
    switch (code) {
        case 0x74: return "je";
        case 0x75: return "jne";
        case 0x72: return "jlt";   // JB
        case 0x73: return "jge";   // JAE
        case 0x76: return "jle";   // JBE
        case 0x77: return "jgt";   // JA
        case 0x7C: return "jslt";  // JL
        case 0x7D: return "jsge";  // JGE
        case 0x7E: return "jsle";  // JLE
        case 0x7F: return "jsgt";  // JG
        case 0x84: return "je";
        case 0x85: return "jne";
        case 0x82: return "jlt";
        case 0x83: return "jge";
        case 0x86: return "jle";
        case 0x87: return "jgt";
        case 0x8C: return "jslt";
        case 0x8D: return "jsge";
        case 0x8E: return "jsle";
        case 0x8F: return "jsgt";
        default: return "";
    }
}

uint64_t bit_mask(unsigned bits) {
    return bits == 64 ? ~0ULL : ((uint64_t{1} << bits) - 1ULL);
}

Translation translate_x86_entry(std::span<const uint8_t> target,
                                const binary::BinaryInfo& info,
                                uint64_t seed) {
    if (info.architecture != binary::Architecture::X86_64 || !info.is_64) {
        throw Error("x86 translator requires a 64-bit x86-64 image");
    }
    if (info.entry_point == 0) {
        throw Error("target has no entry point");
    }

    auto byte_at = [&](uint64_t address) -> uint8_t {
        size_t offset = address_to_file_offset(target, info, address, 1);
        return target[offset];
    };

    struct X86Block {
        uint64_t address = 0;
        std::vector<std::string> lines;
        bool is_ret = false;
    };

    struct DecodedInstruction {
        uint64_t next_pc = 0;
        bool is_ret = false;
        uint64_t branch_target = 0;
        bool has_branch_target = false;
    };

    auto decode_one = [&](uint64_t pc, std::vector<std::string>& lines)
        -> DecodedInstruction {
        size_t len = 0;
        uint32_t rex = 0;
        bool operand16 = false;
        bool rep = false;

        // Prefixes.
        while (true) {
            uint8_t prefix = byte_at(pc + len);
            if (prefix >= 0x40 && prefix <= 0x4F) {
                rex = prefix & 0x0FU;
                ++len;
                continue;
            }
            if (prefix == 0x66) {
                operand16 = true;
                ++len;
                continue;
            }
            if (prefix == 0x67) {
                ++len;
                continue;
            }
            if (prefix == 0xF3) {
                rep = true;
                ++len;
                continue;
            }
            if (prefix == 0x2E || prefix == 0x3E || prefix == 0x26 ||
                prefix == 0x64 || prefix == 0x65) {
                ++len;
                continue;
            }
            break;
        }

        uint32_t operand_size = (operand16 && !(rex & 8U))
            ? 16U : ((rex & 8U) ? 64U : 32U);
        (void)rep;

        uint8_t opcode = byte_at(pc + len);
        ++len;

        auto reg_vm = [](uint8_t reg) -> std::string {
            return vm_reg(reg);
        };

        auto parse_modrm = [&](uint32_t rex_prefix) -> ModRmDecoded {
            uint8_t modrm = byte_at(pc + len);
            ++len;
            uint8_t mod = static_cast<uint8_t>(modrm >> 6);
            uint8_t selector = static_cast<uint8_t>((modrm >> 3) & 7U);
            uint8_t reg_field = static_cast<uint8_t>(selector |
                                                     ((rex_prefix & 4U) ? 8U : 0U));
            uint8_t rm_raw = static_cast<uint8_t>(modrm & 7U);
            uint8_t rex_b = (rex_prefix & 1U) ? 8U : 0U;
            uint8_t rex_x = (rex_prefix & 2U) ? 8U : 0U;

            ModRmDecoded decoded;
            decoded.reg_field = reg_field;
            decoded.selector = selector;

            if (mod == 3) {
                decoded.operand.is_register = true;
                decoded.operand.register_index = static_cast<uint8_t>(rm_raw | rex_b);
                return decoded;
            }

            decoded.operand.is_memory = true;
            if (rm_raw == 4) {
                uint8_t sib = byte_at(pc + len);
                ++len;
                decoded.operand.scale = static_cast<unsigned>(sib >> 6);
                uint8_t idx_raw = static_cast<uint8_t>((sib >> 3) & 7U);
                uint8_t base_raw = static_cast<uint8_t>(sib & 7U);
                if (!(idx_raw == 4 && rex_x == 0)) {
                    decoded.operand.has_index = true;
                    decoded.operand.index_reg =
                        static_cast<uint8_t>(idx_raw | rex_x);
                }
                if (!(base_raw == 5 && mod == 0)) {
                    decoded.operand.has_base = true;
                    decoded.operand.base_reg =
                        static_cast<uint8_t>(base_raw | rex_b);
                }
            } else if (rm_raw == 5 && mod == 0) {
                decoded.operand.rip_relative = true;
            } else {
                decoded.operand.has_base = true;
                decoded.operand.base_reg = static_cast<uint8_t>(rm_raw | rex_b);
            }

            if (mod == 1) {
                int8_t disp = static_cast<int8_t>(byte_at(pc + len));
                ++len;
                decoded.operand.displacement = disp;
            } else if (mod == 2) {
                decoded.operand.displacement =
                    static_cast<int32_t>(x86_read_u32(target, info, pc + len));
                len += 4;
            } else if (mod == 0 &&
                       ((rm_raw == 5) ||
                        (rm_raw == 4 && !decoded.operand.has_base))) {
                decoded.operand.displacement =
                    static_cast<int32_t>(x86_read_u32(target, info, pc + len));
                len += 4;
            }
            return decoded;
        };

        // Emit a register write, honoring x86 partial-register semantics.
        auto emit_write_reg = [&](uint8_t dst, const std::string& source,
                                  uint32_t width) {
            std::string d = reg_vm(dst);
            if (width == 64) {
                lines.push_back("mov " + d + ", " + source);
            } else if (width == 32) {
                lines.push_back("mov " + d + ", " + source);
                lines.push_back("and " + d + ", 0xffffffff");
            } else {
                uint64_t mask = bit_mask(width);
                uint64_t keep = ~mask;
                std::string temp = vm_reg(X86_VAL_REG);
                lines.push_back("mov " + temp + ", " + source);
                lines.push_back("and " + temp + ", " + hex_imm(mask));
                lines.push_back("and " + d + ", " + hex_imm(keep));
                lines.push_back("or " + d + ", " + temp);
            }
        };

        auto emit_write_reg_imm = [&](uint8_t dst, uint64_t value,
                                      uint32_t width) {
            emit_write_reg(dst, hex_imm(value), width);
        };

        auto emit_address = [&](const X86Operand& operand) {
            std::string address = vm_reg(X86_ADDR_REG);
            if (operand.rip_relative) {
                uint64_t target_virtual =
                    pc + len + static_cast<uint64_t>(operand.displacement);
                uint64_t offset = target_virtual - info.image_base;
                lines.push_back("mov " + address + ", " + vm_reg(X86_BASE_REG));
                if (offset != 0) {
                    lines.push_back("add " + address + ", " + hex_imm(offset));
                }
            } else if (operand.has_base) {
                lines.push_back("mov " + address + ", " +
                                vm_reg(operand.base_reg));
                if (operand.displacement != 0) {
                    lines.push_back("add " + address + ", " +
                                    hex_imm(static_cast<uint64_t>(
                                        operand.displacement)));
                }
                if (operand.has_index) {
                    std::string extra = vm_reg(X86_EXTRA_REG);
                    lines.push_back("mov " + extra + ", " +
                                    vm_reg(operand.index_reg));
                    if (operand.scale != 0) {
                        lines.push_back("shl " + extra + ", " +
                                        std::to_string(operand.scale));
                    }
                    lines.push_back("add " + address + ", " + extra);
                }
            } else {
                uint64_t virtual_address =
                    static_cast<uint64_t>(operand.displacement);
                uint64_t offset = virtual_address - info.image_base;
                lines.push_back("mov " + address + ", " + vm_reg(X86_BASE_REG));
                if (offset != 0) {
                    lines.push_back("add " + address + ", " + hex_imm(offset));
                }
                if (operand.has_index) {
                    std::string extra = vm_reg(X86_EXTRA_REG);
                    lines.push_back("mov " + extra + ", " +
                                    vm_reg(operand.index_reg));
                    if (operand.scale != 0) {
                        lines.push_back("shl " + extra + ", " +
                                        std::to_string(operand.scale));
                    }
                    lines.push_back("add " + address + ", " + extra);
                }
            }
            return address;
        };

        auto load_opcode = [](uint32_t bits) -> std::string {
            switch (bits) {
                case 8: return "load8";
                case 16: return "load16";
                case 32: return "load32";
                case 64: return "load64";
                default: return "load64";
            }
        };
        auto store_opcode = [](uint32_t bits) -> std::string {
            switch (bits) {
                case 8: return "store8";
                case 16: return "store16";
                case 32: return "store32";
                case 64: return "store64";
                default: return "store64";
            }
        };

        auto emit_load_mem_value = [&](uint8_t dst_vm, const X86Operand& operand,
                                       uint32_t width) {
            std::string address = emit_address(operand);
            lines.push_back(load_opcode(width) + " " + vm_reg(dst_vm) +
                            ", " + address + ", " + vm_reg(X86_ZERO_REG));
        };

        auto emit_load_to_x86_reg = [&](uint8_t dst, const X86Operand& operand,
                                        uint32_t width) {
            if (width >= 32) {
                emit_load_mem_value(dst, operand, width);
            } else {
                emit_load_mem_value(X86_VAL_REG, operand, width);
                emit_write_reg(dst, vm_reg(X86_VAL_REG), width);
            }
        };

        auto emit_store_vm_reg = [&](uint8_t source_vm, const X86Operand& operand,
                                     uint32_t width) {
            std::string address = emit_address(operand);
            lines.push_back(store_opcode(width) + " " + address + ", " +
                            vm_reg(source_vm) + ", " + vm_reg(X86_ZERO_REG));
        };

        auto emit_flag_zero = [&](uint8_t vm_index, uint32_t width) {
            if (width == 64) {
                lines.push_back("cmp " + vm_reg(vm_index) + ", 0");
            } else {
                lines.push_back("cmp32 " + vm_reg(vm_index) + ", 0");
            }
        };

        auto emit_compare_vm = [&](uint8_t a_vm, uint8_t b_vm, uint32_t width) {
            if (width == 64) {
                lines.push_back("cmp " + vm_reg(a_vm) + ", " + vm_reg(b_vm));
            } else {
                lines.push_back("cmp32 " + vm_reg(a_vm) + ", " + vm_reg(b_vm));
            }
        };

        auto emit_compare_imm = [&](uint8_t a_vm, uint64_t imm, uint32_t width) {
            if (width == 64) {
                lines.push_back("cmp " + vm_reg(a_vm) + ", " + hex_imm(imm));
            } else {
                lines.push_back("cmp32 " + vm_reg(a_vm) + ", " + hex_imm(imm));
            }
        };

        auto emit_binary_vm = [&](const std::string& op, uint8_t dst_vm,
                                  uint8_t src_vm, uint32_t width,
                                  bool update_flags, bool preserve_upper) {
            std::string dst = vm_reg(dst_vm);
            std::string src = vm_reg(src_vm);
            if (width == 64) {
                lines.push_back(op + " " + dst + ", " + src);
            } else if (width == 32) {
                if (op == "sar") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("shl " + temp + ", 32");
                    lines.push_back("sar " + temp + ", 32");
                    std::string count = vm_reg(X86_EXTRA_REG);
                    lines.push_back("mov " + count + ", " + src);
                    lines.push_back("and " + count + ", 0x1f");
                    lines.push_back("sar " + temp + ", " + count);
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else if (op == "shr") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    std::string count = vm_reg(X86_EXTRA_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("mov " + count + ", " + src);
                    lines.push_back("and " + count + ", 0x1f");
                    lines.push_back("shr " + temp + ", " + count);
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else if (op == "shl") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    std::string count = vm_reg(X86_EXTRA_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("mov " + count + ", " + src);
                    lines.push_back("and " + count + ", 0x1f");
                    lines.push_back("shl " + temp + ", " + count);
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else {
                    lines.push_back(op + " " + dst + ", " + src);
                    if (dst_vm < 16 && preserve_upper) {
                        lines.push_back("and " + dst + ", 0xffffffff");
                    } else {
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                }
            } else if (width < 32) {
                uint64_t mask = bit_mask(width);
                std::string value = vm_reg(X86_VAL_REG);
                std::string other = vm_reg(X86_EXTRA_REG);
                lines.push_back("mov " + value + ", " + dst);
                lines.push_back("and " + value + ", " + hex_imm(mask));
                lines.push_back("mov " + other + ", " + src);
                lines.push_back("and " + other + ", " + hex_imm(mask));
                lines.push_back(op + " " + value + ", " + other);
                lines.push_back("and " + value + ", " + hex_imm(mask));
                if (dst_vm < 16 && preserve_upper) {
                    emit_write_reg(dst_vm, value, width);
                } else {
                    lines.push_back("mov " + dst + ", " + value);
                }
                emit_flag_zero(X86_VAL_REG, 32);
                return;
            }
            if (update_flags) {
                emit_flag_zero(dst_vm, width);
            }
        };

        auto emit_binary_imm = [&](const std::string& op, uint8_t dst_vm,
                                   uint64_t imm, uint32_t width,
                                   bool update_flags, bool preserve_upper) {
            std::string dst = vm_reg(dst_vm);
            if (width == 64) {
                lines.push_back(op + " " + dst + ", " + hex_imm(imm));
            } else if (width == 32) {
                uint64_t count = imm;
                if (op == "shl" || op == "shr" || op == "sar" ||
                    op == "rol" || op == "ror") {
                    count = imm & 0x1fULL;
                }
                if (op == "sar") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("shl " + temp + ", 32");
                    lines.push_back("sar " + temp + ", 32");
                    lines.push_back("sar " + temp + ", " + hex_imm(count));
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else if (op == "shr") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("shr " + temp + ", " + hex_imm(count));
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else if (op == "shl") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("shl " + temp + ", " + hex_imm(count));
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else {
                    lines.push_back(op + " " + dst + ", " + hex_imm(imm));
                    lines.push_back("and " + dst + ", 0xffffffff");
                }
            } else {
                uint64_t mask = bit_mask(width);
                uint64_t imm_mask = imm & mask;
                if (op == "shl" || op == "shr" || op == "sar" ||
                    op == "rol" || op == "ror") {
                    imm_mask = imm & (mask);
                    // shift count is masked to the operand width
                    imm_mask = imm & (uint64_t)(width - 1);
                }
                std::string value = vm_reg(X86_VAL_REG);
                lines.push_back("mov " + value + ", " + dst);
                lines.push_back("and " + value + ", " + hex_imm(mask));
                lines.push_back(op + " " + value + ", " + hex_imm(imm_mask));
                lines.push_back("and " + value + ", " + hex_imm(mask));
                if (dst_vm < 16 && preserve_upper) {
                    emit_write_reg(dst_vm, value, width);
                } else {
                    lines.push_back("mov " + dst + ", " + value);
                }
                emit_flag_zero(X86_VAL_REG, 32);
                return;
            }
            if (update_flags) {
                emit_flag_zero(dst_vm, width);
            }
        };

        auto emit_push_vm = [&](uint8_t source_vm) {
            lines.push_back("sub " + vm_reg(4) + ", 8");
            lines.push_back("store64 " + vm_reg(4) + ", " + vm_reg(source_vm) +
                            ", " + vm_reg(X86_ZERO_REG));
        };

        auto emit_pop_x86 = [&](uint8_t dst) {
            lines.push_back("load64 " + vm_reg(dst) + ", " + vm_reg(4) +
                            ", " + vm_reg(X86_ZERO_REG));
            lines.push_back("add " + vm_reg(4) + ", 8");
        };

        auto emit_ret = [&]() {
            lines.push_back("ret r0");
        };

        DecodedInstruction decoded;
        decoded.is_ret = false;

        auto finish = [&](bool ret, bool has_target, uint64_t target_addr) {
            decoded.next_pc = pc + len;
            decoded.is_ret = ret;
            decoded.has_branch_target = has_target;
            decoded.branch_target = target_addr;
            return decoded;
        };

        // RET forms.
        if (opcode == 0xC3) {
            emit_ret();
            return finish(true, false, 0);
        }
        if (opcode == 0xC2) {
            len += 2;  // RET imm16; the stack adjustment is immaterial to VM result
            emit_ret();
            return finish(true, false, 0);
        }

        // Two-byte opcodes beginning with 0F.
        if (opcode == 0x0F) {
            uint8_t second = byte_at(pc + len);
            ++len;

            if (second == 0x1E) {
                uint8_t third = byte_at(pc + len);
                ++len;
                if (third == 0xFA) {
                    lines.push_back("nop");  // ENDBR64
                    return finish(false, false, 0);
                }
                throw Error("unsupported 0F 1E prefix at 0x" + hex_u64(pc));
            }
            if (second == 0x1F) {
                // Multi-byte NOP; consume its ModRM/displacement bytes.
                parse_modrm(rex);
                lines.push_back("nop");
                return finish(false, false, 0);
            }

            std::string mnemonic = x86_cond_mnemonic(second);
            if (!mnemonic.empty()) {
                int32_t rel = static_cast<int32_t>(
                    x86_read_u32(target, info, pc + len));
                len += 4;
                uint64_t target_addr =
                    pc + len + static_cast<uint64_t>(rel);
                lines.push_back(mnemonic + " " + branch_label(target_addr));
                return finish(false, true, target_addr);
            }

            if (second == 0xB6 || second == 0xB7 ||
                second == 0xBE || second == 0xBF) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t destination = modrm.reg_field;
                uint32_t source_width = (second == 0xB6 || second == 0xBE) ? 8U : 16U;
                uint32_t destination_width = (rex & 8U) ? 64U : 32U;
                std::string value = vm_reg(X86_VAL_REG);

                if (modrm.operand.is_register) {
                    lines.push_back("mov " + value + ", " +
                                    reg_vm(modrm.operand.register_index));
                    lines.push_back("and " + value + ", " +
                                    hex_imm(bit_mask(source_width)));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, source_width);
                }

                bool signed_extend = second == 0xBE || second == 0xBF;
                if (signed_extend) {
                    // Sign-extend from source_width to 64 bits, then reduce to
                    // the destination register width.
                    lines.push_back("shl " + value + ", " +
                                    std::to_string(64U - source_width));
                    lines.push_back("sar " + value + ", " +
                                    std::to_string(64U - source_width));
                }
                emit_write_reg(destination, value, destination_width);
                return finish(false, false, 0);
            }

            throw Error("unsupported x86-64 0F opcode 0x" + hex_u64(second) +
                        " at 0x" + hex_u64(pc));
        }

        // Short conditional and short unconditional jumps.
        if (opcode >= 0x70 && opcode <= 0x7F) {
            std::string mnemonic = x86_cond_mnemonic(opcode);
            if (mnemonic.empty()) {
                throw Error("unsupported x86 conditional jump 0x" +
                            hex_u64(opcode) + " at 0x" + hex_u64(pc));
            }
            int8_t rel = static_cast<int8_t>(byte_at(pc + len));
            ++len;
            uint64_t target_addr = pc + len + static_cast<uint64_t>(rel);
            lines.push_back(mnemonic + " " + branch_label(target_addr));
            return finish(false, true, target_addr);
        }

        if (opcode == 0xEB) {  // jmp rel8
            int8_t rel = static_cast<int8_t>(byte_at(pc + len));
            ++len;
            uint64_t target_addr = pc + len + static_cast<uint64_t>(rel);
            lines.push_back("jmp " + branch_label(target_addr));
            return finish(false, true, target_addr);
        }

        if (opcode == 0xE8) {  // call rel32
            int32_t rel = static_cast<int32_t>(
                x86_read_u32(target, info, pc + len));
            len += 4;
            uint64_t target_addr = pc + len + static_cast<uint64_t>(rel);
            uint64_t offset = target_addr - info.image_base;
            lines.push_back("callnative " + hex_imm(offset));
            return finish(false, false, 0);
        }

        if (opcode == 0xE9) {  // jmp rel32
            int32_t rel = static_cast<int32_t>(
                x86_read_u32(target, info, pc + len));
            len += 4;
            uint64_t target_addr = pc + len + static_cast<uint64_t>(rel);
            lines.push_back("jmp " + branch_label(target_addr));
            return finish(false, true, target_addr);
        }

        // MOV immediate to register (B8+r .. BF).
        if (opcode >= 0xB8 && opcode <= 0xBF) {
            uint8_t destination =
                static_cast<uint8_t>((opcode - 0xB8) | ((rex & 1U) ? 8U : 0U));
            uint32_t width = (rex & 8U) ? 64U : operand_size;
            uint64_t value = 0;
            if (width == 64) {
                value = x86_read_u64(target, info, pc + len);
                len += 8;
            } else if (width == 32) {
                value = x86_read_u32(target, info, pc + len);
                len += 4;
            } else {
                value = static_cast<uint16_t>(byte_at(pc + len)) |
                        (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                len += 2;
            }
            emit_write_reg_imm(destination, value, width);
            return finish(false, false, 0);
        }

        // Push/pop register forms.
        if (opcode >= 0x50 && opcode <= 0x57) {
            uint8_t reg =
                static_cast<uint8_t>((opcode - 0x50) | ((rex & 1U) ? 8U : 0U));
            emit_push_vm(reg);
            return finish(false, false, 0);
        }
        if (opcode >= 0x58 && opcode <= 0x5F) {
            uint8_t reg =
                static_cast<uint8_t>((opcode - 0x58) | ((rex & 1U) ? 8U : 0U));
            emit_pop_x86(reg);
            return finish(false, false, 0);
        }

        if (opcode == 0x68) {  // push imm32 (sign-extended to 64)
            int32_t imm = static_cast<int32_t>(
                x86_read_u32(target, info, pc + len));
            len += 4;
            lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " +
                            hex_imm(static_cast<uint64_t>(static_cast<int64_t>(imm))));
            emit_push_vm(X86_VAL_REG);
            return finish(false, false, 0);
        }
        if (opcode == 0x6A) {  // push imm8 sign-extended to 64
            int8_t imm = static_cast<int8_t>(byte_at(pc + len));
            ++len;
            lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " +
                            hex_imm(static_cast<uint64_t>(static_cast<int64_t>(imm))));
            emit_push_vm(X86_VAL_REG);
            return finish(false, false, 0);
        }

        if (opcode == 0x90) {  // NOP
            lines.push_back("nop");
            return finish(false, false, 0);
        }

        // MOV load/store forms.
        if (opcode == 0x88 || opcode == 0x8A || opcode == 0x89 || opcode == 0x8B) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode == 0x88 || opcode == 0x8A) ? 8U : operand_size;

            if (opcode == 0x89 || opcode == 0x88) {
                // MOV r/m, reg: destination is r/m, source is reg_field.
                if (modrm.operand.is_register) {
                    emit_write_reg(modrm.operand.register_index,
                                   reg_vm(modrm.reg_field), width);
                } else {
                    emit_store_vm_reg(modrm.reg_field, modrm.operand, width);
                }
            } else {
                // MOV reg, r/m: destination is reg_field, source is r/m.
                if (modrm.operand.is_register) {
                    emit_write_reg(modrm.reg_field,
                                   reg_vm(modrm.operand.register_index), width);
                } else {
                    emit_load_to_x86_reg(modrm.reg_field, modrm.operand, width);
                }
            }
            return finish(false, false, 0);
        }

        if (opcode == 0x8D) {  // LEA
            ModRmDecoded modrm = parse_modrm(rex);
            if (!modrm.operand.is_memory) {
                throw Error("LEA requires a memory operand at 0x" + hex_u64(pc));
            }
            emit_address(modrm.operand);
            emit_write_reg(modrm.reg_field, vm_reg(X86_ADDR_REG), operand_size);
            return finish(false, false, 0);
        }

        if (opcode == 0x63) {  // MOVSXD
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t destination_width = (rex & 8U) ? 64U : operand_size;
            std::string value = vm_reg(X86_VAL_REG);
            if (modrm.operand.is_register) {
                lines.push_back("mov " + value + ", " +
                                reg_vm(modrm.operand.register_index));
                lines.push_back("and " + value + ", 0xffffffff");
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, 32U);
            }
            lines.push_back("shl " + value + ", 32");
            lines.push_back("sar " + value + ", 32");
            emit_write_reg(modrm.reg_field, value, destination_width);
            return finish(false, false, 0);
        }

        if (opcode == 0xC7) {  // MOV r/m, imm32
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector != 0) {
                throw Error("unsupported C7 selector at 0x" + hex_u64(pc));
            }
            int32_t imm = static_cast<int32_t>(
                x86_read_u32(target, info, pc + len));
            len += 4;
            uint32_t width = operand_size;
            uint64_t value = static_cast<uint64_t>(static_cast<int64_t>(imm));
            if (modrm.operand.is_register) {
                emit_write_reg_imm(modrm.operand.register_index, value, width);
            } else {
                lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " + hex_imm(value));
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
            return finish(false, false, 0);
        }

        // Shift imm forms C0/C1 and shift-by-1 / shift-by-CL forms D0-D3.
        if (opcode == 0xC0 || opcode == 0xC1 ||
            opcode == 0xD0 || opcode == 0xD1 ||
            opcode == 0xD2 || opcode == 0xD3) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode == 0xC0 || opcode == 0xD0 ||
                              opcode == 0xD2) ? 8U : operand_size;
            uint8_t selector = modrm.selector;  // group selector

            std::string mnemonic;
            switch (selector) {
                case 4: mnemonic = "shl"; break;
                case 5: mnemonic = "shr"; break;
                case 6: mnemonic = "shl"; break;  // SAL
                case 7: mnemonic = "sar"; break;
                case 0: mnemonic = "rol"; break;
                case 1: mnemonic = "ror"; break;
                default:
                    throw Error("unsupported x86 shift selector at 0x" + hex_u64(pc));
            }

            if (opcode == 0xC0 || opcode == 0xC1) {
                uint8_t count_byte = byte_at(pc + len);
                ++len;
                uint64_t count = count_byte & (width - 1U);
                if (modrm.operand.is_register) {
                    emit_binary_imm(mnemonic, modrm.operand.register_index,
                                    count, width, false, true);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_imm(mnemonic, X86_VAL_REG, count, width, false, false);
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
            } else {
                if (modrm.operand.is_register) {
                    uint64_t count;
                    if (opcode == 0xD0 || opcode == 0xD1) {
                        count = 1;
                        emit_binary_imm(mnemonic, modrm.operand.register_index,
                                        count, width, false, true);
                    } else {
                        // Count comes from CL (the low portion of RCX).
                        lines.push_back("mov " + vm_reg(X86_EXTRA_REG) + ", " +
                                        vm_reg(1));
                        lines.push_back("and " + vm_reg(X86_EXTRA_REG) + ", " +
                                        hex_imm(width - 1U));
                        emit_binary_vm(mnemonic, modrm.operand.register_index,
                                       X86_EXTRA_REG, width, false, true);
                    }
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    if (opcode == 0xD0 || opcode == 0xD1) {
                        emit_binary_imm(mnemonic, X86_VAL_REG, 1, width, false, false);
                    } else {
                        lines.push_back("mov " + vm_reg(X86_EXTRA_REG) + ", " +
                                        vm_reg(1));
                        lines.push_back("and " + vm_reg(X86_EXTRA_REG) + ", " +
                                        hex_imm(width - 1U));
                        emit_binary_vm(mnemonic, X86_VAL_REG, X86_EXTRA_REG,
                                       width, false, false);
                    }
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
            }
            return finish(false, false, 0);
        }

        // Immediate arithmetic group 80/81/83.
        if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode == 0x80) ? 8U : operand_size;
            uint8_t selector = modrm.selector;
            uint64_t imm = 0;
            if (opcode == 0x81) {
                int32_t v = static_cast<int32_t>(
                    x86_read_u32(target, info, pc + len));
                len += 4;
                imm = static_cast<uint64_t>(static_cast<int64_t>(v));
            } else {
                int8_t v = static_cast<int8_t>(byte_at(pc + len));
                ++len;
                imm = static_cast<uint64_t>(static_cast<int64_t>(v));
            }

            if (selector == 7) {
                if (modrm.operand.is_register) {
                    emit_compare_imm(modrm.operand.register_index, imm, width);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_compare_imm(X86_VAL_REG, imm, width);
                }
                return finish(false, false, 0);
            }

            std::string mnemonic;
            switch (selector) {
                case 0: mnemonic = "add"; break;
                case 1: mnemonic = "or"; break;
                case 2: mnemonic = "add"; break;  // ADC approximation
                case 3: mnemonic = "sub"; break;  // SBB approximation
                case 4: mnemonic = "and"; break;
                case 5: mnemonic = "sub"; break;
                case 6: mnemonic = "xor"; break;
                default:
                    throw Error("unsupported x86 arithmetic selector at 0x" +
                                hex_u64(pc));
            }

            if (modrm.operand.is_register) {
                emit_binary_imm(mnemonic, modrm.operand.register_index,
                                imm, width, true, true);
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                emit_binary_imm(mnemonic, X86_VAL_REG, imm, width, true, false);
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
            return finish(false, false, 0);
        }

        // Register/memory arithmetic, compare, and test opcodes.
        auto decode_arithmetic_op = [&](uint8_t opcode_value) -> std::string {
            switch (opcode_value) {
                case 0x01: case 0x03: return "add";
                case 0x29: case 0x2B: return "sub";
                case 0x31: case 0x33: return "xor";
                case 0x09: case 0x0B: return "or";
                case 0x21: case 0x23: return "and";
                default: return "";
            }
        };

        std::string arithmetic = decode_arithmetic_op(opcode);
        if (!arithmetic.empty()) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = operand_size;
            bool dest_is_regfield =
                opcode == 0x03 || opcode == 0x2B ||
                opcode == 0x33 || opcode == 0x0B || opcode == 0x23;

            if (dest_is_regfield) {
                // destination = ModRM.reg, source = r/m
                uint8_t dest = modrm.reg_field;
                if (modrm.operand.is_register) {
                    emit_binary_vm(arithmetic, dest,
                                   modrm.operand.register_index, width, true, true);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_vm(arithmetic, dest, X86_VAL_REG, width, true, true);
                }
            } else {
                // destination = r/m, source = ModRM.reg
                if (modrm.operand.is_register) {
                    emit_binary_vm(arithmetic, modrm.operand.register_index,
                                   modrm.reg_field, width, true, true);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_vm(arithmetic, X86_VAL_REG,
                                   modrm.reg_field, width, true, false);
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
            }
            return finish(false, false, 0);
        }

        if (opcode == 0x39 || opcode == 0x3B) {  // CMP
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = operand_size;
            if (opcode == 0x39) {
                // CMP r/m, reg
                if (modrm.operand.is_register) {
                    emit_compare_vm(modrm.operand.register_index,
                                    modrm.reg_field, width);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_compare_vm(X86_VAL_REG, modrm.reg_field, width);
                }
            } else {
                // CMP reg, r/m
                if (modrm.operand.is_register) {
                    emit_compare_vm(modrm.reg_field,
                                    modrm.operand.register_index, width);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_compare_vm(modrm.reg_field, X86_VAL_REG, width);
                }
            }
            return finish(false, false, 0);
        }

        if (opcode == 0x85) {  // TEST r/m, reg
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = operand_size;
            std::string value = vm_reg(X86_VAL_REG);
            if (modrm.operand.is_register) {
                lines.push_back("mov " + value + ", " +
                                reg_vm(modrm.operand.register_index));
                if (width == 32) {
                    lines.push_back("and " + value + ", 0xffffffff");
                } else if (width < 32) {
                    lines.push_back("and " + value + ", " +
                                    hex_imm(bit_mask(width)));
                }
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
            }
            lines.push_back("and " + value + ", " + reg_vm(modrm.reg_field));
            if (width == 32) {
                lines.push_back("and " + value + ", 0xffffffff");
            } else if (width < 32) {
                lines.push_back("and " + value + ", " + hex_imm(bit_mask(width)));
            }
            emit_flag_zero(X86_VAL_REG, width);
            return finish(false, false, 0);
        }

        // FF group: inc, dec, indirect call, indirect jump, push.
        if (opcode == 0xFF) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint8_t selector = modrm.selector;
            uint32_t width = operand_size;

            if (selector == 0 || selector == 1) {
                std::string mnemonic = selector == 0 ? "add" : "sub";
                if (modrm.operand.is_register) {
                    emit_binary_imm(mnemonic, modrm.operand.register_index,
                                    1ULL, width, true, true);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_imm(mnemonic, X86_VAL_REG, 1ULL, width,
                                    true, false);
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
                return finish(false, false, 0);
            }

            if (selector == 2) {  // CALL r/m64
                if (modrm.operand.is_register) {
                    lines.push_back("callnativereg " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, 64U);
                    lines.push_back("callnativereg " + vm_reg(X86_VAL_REG));
                }
                return finish(false, false, 0);
            }

            if (selector == 4) {  // JMP r/m64: native tail call approximation
                if (modrm.operand.is_register) {
                    lines.push_back("callnativereg " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, 64U);
                    lines.push_back("callnativereg " + vm_reg(X86_VAL_REG));
                }
                emit_ret();
                return finish(true, false, 0);
            }

            if (selector == 6) {  // PUSH r/m64
                if (modrm.operand.is_register) {
                    emit_push_vm(modrm.operand.register_index);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, 64U);
                    emit_push_vm(X86_VAL_REG);
                }
                return finish(false, false, 0);
            }

            throw Error("unsupported FF selector at 0x" + hex_u64(pc));
        }

        if (opcode == 0xF7) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint8_t selector = modrm.selector;
            uint32_t width = operand_size;
            auto apply_unary = [&](const std::string& op_name) {
                if (modrm.operand.is_register) {
                    emit_binary_imm(op_name, modrm.operand.register_index,
                                    0ULL, width, true, true);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_imm(op_name, X86_VAL_REG, 0ULL, width,
                                    true, false);
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
            };
            if (selector == 2) {
                // NOT x == NOR x, 0
                apply_unary("nor");
                return finish(false, false, 0);
            }
            if (selector == 3) {
                // NEG x == 0 - x
                if (modrm.operand.is_register) {
                    lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", 0");
                    emit_binary_vm("sub", X86_VAL_REG,
                                   modrm.operand.register_index, width,
                                   true, false);
                    emit_write_reg(modrm.operand.register_index,
                                   vm_reg(X86_VAL_REG), width);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    lines.push_back("mov " + vm_reg(X86_EXTRA_REG) + ", 0");
                    emit_binary_vm("sub", X86_EXTRA_REG, X86_VAL_REG, width,
                                   true, false);
                    emit_flag_zero(X86_EXTRA_REG, width);
                    emit_store_vm_reg(X86_EXTRA_REG, modrm.operand, width);
                }
                return finish(false, false, 0);
            }
            throw Error("unsupported F7 selector at 0x" + hex_u64(pc));
        }

        throw Error("unsupported x86-64 instruction opcode 0x" +
                    hex_u64(opcode) + " at 0x" + hex_u64(pc));
    };

    std::vector<std::pair<uint64_t, uint64_t>> ranges = user_code_ranges(info);
    if (ranges.empty()) {
        throw Error("x86-64 target has no user executable code section (.text/__text)");
    }

    std::vector<X86Block> blocks;
    std::unordered_set<uint64_t> decoded_addresses;
    const size_t max_instructions = 500000;

    for (const auto& range : ranges) {
        uint64_t pc = range.first;
        while (pc < range.second) {
            if (blocks.size() >= max_instructions) {
                throw Error("x86-64 user code has too many instructions");
            }
            X86Block block;
            block.address = pc;
            DecodedInstruction decoded = decode_one(pc, block.lines);
            if (decoded.next_pc <= pc || decoded.next_pc > range.second) {
                throw Error("x86-64 instruction crosses user section boundary at 0x" +
                            hex_u64(pc));
            }
            block.is_ret = decoded.is_ret;
            decoded_addresses.insert(pc);
            blocks.push_back(std::move(block));
            pc = decoded.next_pc;
        }
    }

    if (blocks.empty()) {
        throw Error("x86-64 user code section contains no instructions");
    }

    std::string script;
    script.reserve(blocks.size() * 16);
    script += "mov r" + std::to_string(X86_ZERO_REG) + ", 0\n";

    for (const X86Block& block : blocks) {
        script += branch_label(block.address) + ":\n";
        for (const std::string& line : block.lines) {
            script += line + "\n";
            size_t space = line.find(' ');
            if (space == std::string::npos) {
                continue;
            }
            std::string operand = line.substr(space + 1);
            if (operand.rfind("L_", 0) == 0) {
                uint64_t target_address = 0;
                try {
                    target_address = std::stoull(operand.substr(2), nullptr, 16);
                } catch (const std::exception&) {
                    throw Error("invalid generated x86 branch label: " + operand);
                }
                if (decoded_addresses.find(target_address) == decoded_addresses.end()) {
                    throw Error("x86 branch target 0x" + hex_u64(target_address) +
                                " lies outside the decoded entry function");
                }
            }
        }
    }

    vm::AssembledVm assembled = vm::assemble_script_labeled(script, seed);

    std::vector<uint64_t> offsets =
        discover_function_offsets(info, blocks, decoded_addresses, ranges);
    std::vector<BundleEntry> entries = make_bundle_entries(info, offsets, assembled);

    std::string entry_label = branch_label(info.entry_point);
    auto entry_it = assembled.labels.find(entry_label);
    if (entry_it == assembled.labels.end()) {
        throw Error("x86-64 entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.blob = serialize_bundle(translation.program, entries);
    translation.entry_address = info.entry_point;
    translation.entry_instruction = entry_it->second;
    translation.architecture = "x86-64";
    translation.functions = std::move(entries);
    return translation;
}

}  // namespace

Translation translate_entry(std::span<const uint8_t> target,
                           const binary::BinaryInfo& info,
                           uint64_t seed) {
    if (info.architecture == binary::Architecture::ARM_64 && info.is_64) {
        return translate_arm64_entry(target, info, seed);
    }
    if (info.architecture == binary::Architecture::X86_64 && info.is_64) {
        return translate_x86_entry(target, info, seed);
    }
    throw Error("target entry machine-code virtualization supports 64-bit "
                "ARM64 and x86-64 images");
}

}  // namespace tajimari::targetvm
