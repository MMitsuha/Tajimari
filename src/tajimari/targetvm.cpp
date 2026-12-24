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
constexpr uint8_t ARM_TEMP2_REG = 37;
constexpr uint8_t ARM_VREG_BASE = 40;  // low qword of vN = base + 2*N

inline std::string vm_reg(uint8_t index) {
    std::string name = "r";
    name += std::to_string(index);
    return name;
}

inline std::string arm_vec_low(uint8_t index) {
    return vm_reg(static_cast<uint8_t>(ARM_VREG_BASE + index * 2U));
}

inline std::string arm_vec_high(uint8_t index) {
    return vm_reg(static_cast<uint8_t>(ARM_VREG_BASE + index * 2U + 1U));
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

// ARM64 condition codes used in B.cond/CSEL.
enum class CondBranch : uint8_t {
    Je, Jne, Jle, Jge, Jlt, Jgt, JSle, JSge, JSlt, JSgt,
    Jcs, Jcc, Jhi, Jls, Jmi, Jpl, Jvs, Jvc, Jmp, Unknown
};

CondBranch decode_cond(int code) {
    switch (code) {
        case 0: return CondBranch::Je;      // EQ
        case 1: return CondBranch::Jne;     // NE
        case 2: return CondBranch::Jcs;     // CS/HS (ARM carry set)
        case 3: return CondBranch::Jcc;     // CC/LO (ARM carry clear)
        case 4: return CondBranch::Jmi;     // MI (negative)
        case 5: return CondBranch::Jpl;     // PL (non-negative)
        case 6: return CondBranch::Jvs;     // VS (overflow)
        case 7: return CondBranch::Jvc;     // VC (no overflow)
        case 8: return CondBranch::Jhi;     // HI (C set and Z clear)
        case 9: return CondBranch::Jls;     // LS (C clear or Z set)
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
        case CondBranch::Jcs: return "jcs";
        case CondBranch::Jcc: return "jcc";
        case CondBranch::Jhi: return "jhi";
        case CondBranch::Jls: return "jls";
        case CondBranch::Jmi: return "jmi";
        case CondBranch::Jpl: return "jpl";
        case CondBranch::Jvs: return "jvs";
        case CondBranch::Jvc: return "jvc";
        case CondBranch::Jmp: return "jmp";
        default: throw Error("unsupported ARM64 condition code");
    }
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

    // CBZ / CBNZ X (top byte 0xB4 / 0xB5) and W (top byte 0x34 / 0x35).
    if (top == 0xB4U || top == 0xB5U || top == 0x34U || top == 0x35U) {
        bool is_w = top == 0x34U || top == 0x35U;
        bool is_zero = top == 0xB4U || top == 0x34U;
        uint8_t reg = static_cast<uint8_t>(word & 31U);
        uint32_t imm19 = (word >> 5) & 0x7FFFFU;
        int64_t imm = static_cast<int64_t>(imm19);
        if (imm & (1LL << 18)) {
            imm -= (1LL << 19);
        }
        uint64_t target = pc + static_cast<uint64_t>(imm * 4LL);
        required_label = branch_label(target);
        std::string source = arm_data_reg(reg, false);
        lines.push_back(std::string(is_w ? "cmp32 " : "cmp ") + source + ", 0");
        lines.push_back((is_zero ? "je " : "jne ") + required_label);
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
        std::string suffix = hex_u64(pc);
        std::string taken_label = "TBZ_" + suffix + "_taken";
        std::string end_label = "TBZ_" + suffix + "_end";
        // TBZ/TBNZ do not modify flags: preserve them around the internal test.
        lines.push_back("pushflags");
        lines.push_back("mov " + temp + ", " + source);
        lines.push_back("shr " + temp + ", " + std::to_string(bit));
        lines.push_back("and " + temp + ", 1");
        lines.push_back("cmp32 " + temp + ", 0");
        lines.push_back((top == 0x36U ? "je " : "jne ") + taken_label);
        lines.push_back("popflags");
        lines.push_back("jmp " + end_label);
        lines.push_back(taken_label + ":");
        lines.push_back("popflags");
        lines.push_back("jmp " + required_label);
        lines.push_back(end_label + ":");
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

        if (sets_flags) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string flag_op = std::string(is_sub ? "subf" : "addf") +
                                  (is_w ? "32" : "64");
            if (rd == 31) {
                if (is_sub) {
                    // CMP alias: compare operands directly for exact flags.
                    lines.push_back(std::string(is_w ? "cmp32 " : "cmp ") + src +
                                    ", " + hex_imm(imm12));
                } else {
                    // CMN alias: add into scratch and keep the flags.
                    lines.push_back("mov " + temp + ", " + src);
                    lines.push_back(flag_op + " " + temp + ", " + hex_imm(imm12));
                }
                return pc + 4;
            }
            std::string dst = vm_reg(rd);
            if (dst != src) {
                lines.push_back("mov " + dst + ", " + src);
            }
            lines.push_back(flag_op + " " + dst + ", " + hex_imm(imm12));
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
    // ADD/SUB extended register forms: bit21=1 selects extension rather than
    // a shifted register. Option bits [15:13] and imm3 [12:10] encode UXTB/
    // UXTH/UXTW/UXTX/SXTB/SXTH/SXTW/SXTX and an optional left shift.
    if (matched_reg && ((word >> 21) & 1U) != 0 && ((word >> 22) & 3U) == 0) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint32_t option = (word >> 13) & 7U;
        uint32_t imm3 = (word >> 10) & 7U;
        bool is_sub = reg_op == ImmOpcode::SubW || reg_op == ImmOpcode::SubSW ||
                      reg_op == ImmOpcode::SubX || reg_op == ImmOpcode::SubSX;
        bool sets_flags = reg_op == ImmOpcode::AddSW || reg_op == ImmOpcode::AddSX ||
                          reg_op == ImmOpcode::SubSW || reg_op == ImmOpcode::SubSX;
        bool is_w = reg_op == ImmOpcode::AddW || reg_op == ImmOpcode::AddSW ||
                    reg_op == ImmOpcode::SubW || reg_op == ImmOpcode::SubSW;

        std::string temp = vm_reg(ARM_TEMP_REG);
        lines.push_back("mov " + temp + ", " + arm_data_reg(rm, false));
        switch (option) {
            case 0: lines.push_back("and " + temp + ", 0xff"); break;      // UXTB
            case 1: lines.push_back("and " + temp + ", 0xffff"); break;    // UXTH
            case 2: lines.push_back("and " + temp + ", 0xffffffff"); break; // UXTW
            case 3: break;                                                 // UXTX
            case 4:                                                        // SXTB
                lines.push_back("shl " + temp + ", 56");
                lines.push_back("sar " + temp + ", 56");
                break;
            case 5:                                                        // SXTH
                lines.push_back("shl " + temp + ", 48");
                lines.push_back("sar " + temp + ", 48");
                break;
            case 6:                                                        // SXTW
                lines.push_back("shl " + temp + ", 32");
                lines.push_back("sar " + temp + ", 32");
                break;
            default: break;                                                // SXTX
        }
        if (imm3 != 0) {
            lines.push_back("shl " + temp + ", " + std::to_string(imm3));
        }

        std::string src_n_name = arm_base_reg(rn);
        if (sets_flags) {
            std::string flag_op = std::string(is_sub ? "subf" : "addf") +
                                  (is_w ? "32" : "64");
            std::string result = vm_reg(ARM_TEMP2_REG);
            lines.push_back("mov " + result + ", " + src_n_name);
            lines.push_back(flag_op + " " + result + ", " + temp);
            if (rd != 31) {
                lines.push_back("mov " + vm_reg(rd) + ", " + result);
            }
            return pc + 4;
        }

        uint8_t dst_idx = rd == 31 ? ARM_SP_REG : rd;
        std::string dst = vm_reg(dst_idx);
        if (dst_idx == rn) {
            lines.push_back(std::string(is_sub ? "sub " : "add ") + dst +
                            ", " + temp);
        } else {
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(std::string(is_sub ? "sub " : "add ") + dst +
                            ", " + temp);
        }
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    if (matched_reg && ((word >> 21) & 1U) == 0 && ((word >> 10) & 0x3FU) == 0) {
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

        if (sets_flags) {
            std::string flag_op = std::string(is_sub ? "subf" : "addf") +
                                  (is_w ? "32" : "64");
            if (rd == 31) {
                std::string temp = vm_reg(ARM_TEMP_REG);
                lines.push_back("mov " + temp + ", " + src_n_name);
                lines.push_back(flag_op + " " + temp + ", " + src_m_name);
                return pc + 4;
            }
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " + src_n_name);
            lines.push_back(flag_op + " " + temp + ", " + src_m_name);
            lines.push_back("mov " + vm_reg(rd) + ", " + temp);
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
        return pc + 4;
    }

    // Logical shifted register forms: AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS with
    // LSL/LSR/ASR/ROR immediate shifts. bits [28:24] = 01010; opc [30:29],
    // shift [23:22], N [21] (invert), imm6 [15:10].
    if ((word & 0x1F000000U) == 0x0A000000U) {
        bool is_w = (word >> 31) == 0;
        uint32_t opc = (word >> 29) & 3U;
        uint32_t shift = (word >> 22) & 3U;
        bool invert = ((word >> 21) & 1U) != 0;
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint32_t imm6 = (word >> 10) & 0x3FU;
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t dst_idx = arm_write_index(rd);
        uint32_t width = is_w ? 32U : 64U;
        if (imm6 >= width) {
            throw Error("invalid ARM64 logical shift amount at 0x" + hex_u64(pc));
        }

        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string dst = vm_reg(dst_idx);
        std::string src_n_name = vm_reg(arm_data_index(rn, false));
        lines.push_back("mov " + temp + ", " + vm_reg(arm_data_index(rm, false)));
        if (is_w) {
            lines.push_back("and " + temp + ", 0xffffffff");
        }
        if (imm6 != 0) {
            if (shift == 0) {
                lines.push_back("shl " + temp + ", " + std::to_string(imm6));
            } else if (shift == 1) {
                lines.push_back("shr " + temp + ", " + std::to_string(imm6));
            } else if (shift == 2) {
                if (is_w) {
                    // Sign-extend the low 32 bits before arithmetic shifting.
                    lines.push_back("shl " + temp + ", 32");
                    lines.push_back("sar " + temp + ", " +
                                    std::to_string(32U + imm6));
                } else {
                    lines.push_back("sar " + temp + ", " + std::to_string(imm6));
                }
            } else {
                if (is_w) {
                    std::string rotated = vm_reg(ARM_TEMP2_REG);
                    lines.push_back("mov " + rotated + ", " + temp);
                    lines.push_back("shl " + rotated + ", " +
                                    std::to_string(32U - imm6));
                    lines.push_back("shr " + temp + ", " + std::to_string(imm6));
                    lines.push_back("or " + temp + ", " + rotated);
                } else {
                    lines.push_back("ror " + temp + ", " + std::to_string(imm6));
                }
            }
        }
        if (is_w) {
            lines.push_back("and " + temp + ", 0xffffffff");
        }
        if (invert) {
            lines.push_back("nor " + temp + ", 0");
        }

        std::string logical_op = "and";
        if (opc == 1) {
            logical_op = "or";
        } else if (opc == 2) {
            logical_op = "xor";
        }

        if (dst_idx == arm_data_index(rn, false)) {
            lines.push_back(logical_op + " " + dst + ", " + temp);
        } else {
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(logical_op + " " + dst + ", " + temp);
        }
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        if (opc == 3) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " + dst);
            lines.push_back(std::string(is_w ? "andf32 " : "andf64 ") + temp +
                            ", " + hex_imm(~0ULL));
        }
        return pc + 4;
    }

    // Logical immediate forms (AND/ORR/EOR/ANDS, W/X), decoded with the full
    // ARM DecodeBitMasks algorithm. Encoding: sf opc 100100 N immr imms Rn Rd.
    if (((word >> 23) & 0x3FU) == 0x24U) {
        bool is_w = (word >> 31) == 0;
        uint32_t opc = (word >> 29) & 3U;
        uint32_t immN = (word >> 22) & 1U;
        uint32_t immr = (word >> 16) & 0x3FU;
        uint32_t imms = (word >> 10) & 0x3FU;
        uint32_t combined = (immN << 6) | ((~imms) & 0x3FU);
        int highest = -1;
        for (int bit = 6; bit >= 0; --bit) {
            if (((combined >> bit) & 1U) != 0) {
                highest = bit;
                break;
            }
        }
        if (highest < 1 || (is_w && highest > 5)) {
            throw Error("invalid ARM64 logical immediate at 0x" + hex_u64(pc));
        }
        uint32_t esize = 1U << static_cast<uint32_t>(highest);
        uint32_t S = imms & (esize - 1U);
        uint32_t R = immr & (esize - 1U);
        uint32_t ones_bits = S + 1U;
        uint64_t ones = ones_bits >= 64U
            ? ~0ULL
            : ((uint64_t{1} << ones_bits) - 1ULL);
        uint64_t element_mask = esize >= 64U
            ? ~0ULL
            : ((uint64_t{1} << esize) - 1ULL);
        uint64_t element = ones & element_mask;
        if (R != 0) {
            element = ((element >> R) |
                       (element << (esize - R))) & element_mask;
        }
        uint64_t mask = 0;
        for (uint32_t shift = 0; shift < 64U; shift += esize) {
            mask |= element << shift;
        }
        if (is_w) {
            mask &= 0xffffffffULL;
        }

        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t dst_idx = arm_write_index(rd);
        uint8_t src_idx = arm_data_index(rn, false);
        std::string dst = vm_reg(dst_idx);
        std::string op = opc == 1 ? "or" : (opc == 2 ? "xor" : "and");
        if (dst_idx != src_idx) {
            lines.push_back("mov " + dst + ", " + vm_reg(src_idx));
        }
        lines.push_back(op + " " + dst + ", " + hex_imm(mask));
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        if (opc == 3) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " + dst);
            lines.push_back(std::string(is_w ? "andf32 " : "andf64 ") + temp +
                            ", " + hex_imm(~0ULL));
        }
        return pc + 4;
    }

    // MADD / MSUB (including MUL alias with Ra=31): bits [31:21] encode
    // sf + 00 + 11011 + 000; bit15 selects subtract, bit10.. no.
    if ((word & 0xFFE00000U) == 0x1B000000U ||
        (word & 0xFFE00000U) == 0x9B000000U) {
        bool is_w = (word >> 31) == 0;
        bool is_sub = ((word >> 15) & 1U) != 0;
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t ra = static_cast<uint8_t>((word >> 10) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);

        uint8_t dst_idx = arm_write_index(rd);
        uint8_t ra_idx = arm_data_index(ra, false);
        std::string dst = vm_reg(dst_idx);
        std::string temp = vm_reg(ARM_TEMP_REG);
        lines.push_back("mov " + temp + ", " + vm_reg(arm_data_index(rn, false)));
        lines.push_back("mul " + temp + ", " + vm_reg(arm_data_index(rm, false)));
        if (!is_sub) {
            if (dst_idx == ra_idx) {
                lines.push_back("add " + dst + ", " + temp);
            } else {
                lines.push_back("mov " + dst + ", " + temp);
                lines.push_back("add " + dst + ", " + vm_reg(ra_idx));
            }
        } else {
            if (dst_idx == ra_idx) {
                lines.push_back("sub " + dst + ", " + temp);
            } else {
                lines.push_back("mov " + dst + ", " + vm_reg(ra_idx));
                lines.push_back("sub " + dst + ", " + temp);
            }
        }
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    // CSEL / CSINC / CSINV / CSNEG X and W. cond resides in bits [15:12];
    // bit10 selects the increment/negate variant and bit30 inverts Rm.
    if (mode == 618 || mode == 106 || mode == 874 || mode == 362) {
        bool is_w = mode == 106 || mode == 362;
        bool is_invert = mode == 874 || mode == 362;
        bool is_increment = ((word >> 10) & 1U) != 0;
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
        if (is_invert && is_increment) {
            // CSNEG: cond ? Rn : -Rm.
            std::string neg = vm_reg(ARM_TEMP2_REG);
            lines.push_back("mov " + neg + ", 0");
            lines.push_back("sub " + neg + ", " + dst);
            lines.push_back("mov " + dst + ", " + neg);
        } else if (is_invert) {
            lines.push_back("nor " + dst + ", 0");
        } else if (is_increment) {
            lines.push_back("add " + dst + ", 1");
        }
        lines.push_back(local_label + ":");
        if (is_w) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    // UBFM / SBFM (aliases: UBFX, SBFX, UBFIZ, SBFIZ, LSL/LSR/ASR immediate,
    // SXTB/SXTH/SXTW). Encoding: sf opc(00 SBFM, 10 UBFM) 100110 N immr imms.
    if (((word >> 23) & 0x3FU) == 0x26U) {
        uint32_t sf = word >> 31;
        uint32_t opc = (word >> 29) & 3U;
        uint32_t n = (word >> 22) & 1U;
        if ((opc == 0 || opc == 2) && n == sf) {
            bool is_w = sf == 0;
            bool is_signed = opc == 0;
            uint32_t width = is_w ? 32U : 64U;
            uint32_t immr = (word >> 16) & 0x3FU;
            uint32_t imms = (word >> 10) & 0x3FU;
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd = static_cast<uint8_t>(word & 31U);
            if (immr >= width || imms >= width) {
                throw Error("invalid ARM64 bitfield immediate at 0x" +
                            hex_u64(pc));
            }
            std::string temp = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + temp + ", " +
                            vm_reg(arm_data_index(rn, false)));
            if (is_w) {
                lines.push_back("and " + temp + ", 0xffffffff");
            }
            uint32_t sign_bit = 0;
            if (imms >= immr) {
                uint32_t field_bits = imms - immr + 1U;
                if (immr != 0) {
                    lines.push_back("shr " + temp + ", " +
                                    std::to_string(immr));
                }
                if (field_bits < width) {
                    uint64_t mask = (uint64_t{1} << field_bits) - 1ULL;
                    lines.push_back("and " + temp + ", " + hex_imm(mask));
                }
                if (is_signed) {
                    sign_bit = field_bits - 1U;
                }
            } else {
                uint32_t shift_left = width - immr;
                uint32_t source_bits = imms + 1U;
                if (source_bits < width) {
                    uint64_t mask = (uint64_t{1} << source_bits) - 1ULL;
                    lines.push_back("and " + temp + ", " + hex_imm(mask));
                }
                lines.push_back("shl " + temp + ", " +
                                std::to_string(shift_left));
                if (is_signed) {
                    sign_bit = imms + shift_left;
                }
            }
            if (is_w) {
                lines.push_back("and " + temp + ", 0xffffffff");
            }
            if (is_signed && sign_bit < width - 1U) {
                uint32_t shift_amount = 63U - sign_bit;
                lines.push_back("shl " + temp + ", " +
                                std::to_string(shift_amount));
                lines.push_back("sar " + temp + ", " +
                                std::to_string(shift_amount));
                if (is_w) {
                    lines.push_back("and " + temp + ", 0xffffffff");
                }
            }
            lines.push_back("mov " + vm_reg(arm_write_index(rd)) + ", " +
                            temp);
            return pc + 4;
        }
        if (opc == 1 && n == sf) {
            // BFM (aliases BFI, BFXIL, BFC).
            bool is_w = sf == 0;
            uint32_t width = is_w ? 32U : 64U;
            uint32_t immr = (word >> 16) & 0x3FU;
            uint32_t imms = (word >> 10) & 0x3FU;
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd = static_cast<uint8_t>(word & 31U);
            if (immr >= width || imms >= width) {
                throw Error("invalid ARM64 BFM immediate at 0x" +
                            hex_u64(pc));
            }
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string temp2 = vm_reg(ARM_TEMP2_REG);
            lines.push_back("mov " + temp + ", " +
                            vm_reg(arm_data_index(rn, false)));
            if (is_w) {
                lines.push_back("and " + temp + ", 0xffffffff");
            }
            if (immr != 0) {
                if (sf != 0) {
                    lines.push_back("ror " + temp + ", " +
                                    std::to_string(immr));
                } else {
                    lines.push_back("mov " + temp2 + ", " + temp);
                    lines.push_back("shl " + temp2 + ", " +
                                    std::to_string(32U - immr));
                    lines.push_back("shr " + temp + ", " +
                                    std::to_string(immr));
                    lines.push_back("or " + temp + ", " + temp2);
                }
            }
            uint64_t mask = 0;
            if (imms >= immr) {
                uint32_t bits = imms - immr + 1U;
                mask = bits >= 64U ? ~0ULL : ((uint64_t{1} << bits) - 1ULL);
            } else {
                uint32_t shift = width - immr;
                uint32_t bits = imms + 1U;
                uint64_t base = bits >= 64U ? ~0ULL
                                             : ((uint64_t{1} << bits) - 1ULL);
                mask = base << shift;
            }
            if (is_w) {
                mask &= 0xffffffffULL;
            }
            lines.push_back("and " + temp + ", " + hex_imm(mask));
            if (rd != 31) {
                std::string dst = vm_reg(rd);
                uint64_t keep = (~mask) &
                    (sf != 0 ? ~0ULL : 0xffffffffULL);
                lines.push_back("and " + dst + ", " + hex_imm(keep));
                lines.push_back("or " + dst + ", " + temp);
                if (is_w) {
                    lines.push_back("and " + dst + ", 0xffffffff");
                }
            }
            return pc + 4;
        }
    }

    // UDIV/SDIV: bits [30:21] = 00 11010110, opcode [15:10] = 2 (UDIV) or
    // 3 (SDIV). ARM defines division by zero to yield zero.
    if ((word & 0x7FE00000U) == 0x1AC00000U &&
        (((word >> 10) & 0x3FU) == 2U || ((word >> 10) & 0x3FU) == 3U)) {
        bool is_w = (word >> 31) == 0;
        bool is_signed = ((word >> 10) & 0x3FU) == 3U;
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint8_t dst_idx = arm_write_index(rd);
        std::string dst = vm_reg(dst_idx);
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string divisor = vm_reg(ARM_TEMP2_REG);
        lines.push_back("mov " + temp + ", " +
                        vm_reg(arm_data_index(rn, false)));
        lines.push_back("mov " + divisor + ", " +
                        vm_reg(arm_data_index(rm, false)));
        std::string op_name = std::string(is_signed ? "sdiv" : "udiv") +
                              (is_w ? "32 " : "64 ");
        lines.push_back(op_name + temp + ", " + divisor);
        lines.push_back("mov " + dst + ", " + temp);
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

    // ADR: PC-relative byte address (imm21).
    if ((word & 0x9F000000U) == 0x10000000U) {
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint64_t immhi = (word >> 5) & 0x7FFFFU;
        uint64_t immlo = (word >> 29) & 3U;
        uint64_t imm21 = (immhi << 2) | immlo;
        if (imm21 & (1ULL << 20)) {
            imm21 -= (1ULL << 21);
        }
        uint64_t target = pc + imm21;
        uint64_t offset = target - info.image_base;
        std::string dst = vm_reg(arm_write_index(rd));
        lines.push_back("mov " + dst + ", " + vm_reg(ARM_BASE_REG));
        if (offset != 0) {
            lines.push_back("add " + dst + ", " + hex_imm(offset));
        }
        return pc + 4;
    }

    // EXTR (aliases ROR immediate): sf 00 100111 N 0 Rm imms Rn Rd.
    if (((word >> 23) & 0x3FU) == 0x27U &&
        ((word >> 29) & 3U) == 0U && ((word >> 21) & 1U) == 0U) {
        uint32_t sf = word >> 31;
        uint32_t n = (word >> 22) & 1U;
        if (n == sf) {
            bool is_w = sf == 0;
            uint32_t width = is_w ? 32U : 64U;
            uint32_t lsb = (word >> 10) & 0x3FU;
            if (lsb >= width) {
                throw Error("invalid ARM64 EXTR immediate at 0x" + hex_u64(pc));
            }
            uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd = static_cast<uint8_t>(word & 31U);
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string dst = vm_reg(arm_write_index(rd));
            if (lsb == 0) {
                lines.push_back("mov " + dst + ", " + vm_reg(rn));
            } else {
                std::string temp2 = vm_reg(ARM_TEMP2_REG);
                lines.push_back("mov " + temp + ", " + vm_reg(rn));
                if (is_w) {
                    lines.push_back("and " + temp + ", 0xffffffff");
                }
                lines.push_back("shr " + temp + ", " + std::to_string(lsb));
                lines.push_back("mov " + temp2 + ", " + vm_reg(rm));
                lines.push_back("shl " + temp2 + ", " +
                                std::to_string(width - lsb));
                lines.push_back("or " + temp + ", " + temp2);
                lines.push_back("mov " + dst + ", " + temp);
            }
            if (is_w) {
                lines.push_back("and " + dst + ", 0xffffffff");
            }
            return pc + 4;
        }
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
    // LDRB W 229, STRB W 228; LDRSB W 231, LDRSB X 230, LDRSW X 742;
    // STRH 484, LDRH 485, LDRSH X 486, LDRSH W 487.
    if (mode == 997 || mode == 996 || mode == 741 || mode == 740 ||
        mode == 229 || mode == 228 || mode == 231 || mode == 230 ||
        mode == 742 || mode == 484 || mode == 485 || mode == 486 ||
        mode == 487) {
        uint32_t width;
        uint32_t scale;
        bool is_load;
        uint32_t sign_extend_bits = 0;
        bool result_is_w = true;
        switch (mode) {
            case 997: width = 64; scale = 8; is_load = true; break;
            case 996: width = 64; scale = 8; is_load = false; break;
            case 741: width = 32; scale = 4; is_load = true; break;
            case 740: width = 32; scale = 4; is_load = false; break;
            case 229: width = 8;  scale = 1; is_load = true; break;
            case 228: width = 8;  scale = 1; is_load = false; break;
            case 231: width = 8;  scale = 1; is_load = true;
                      sign_extend_bits = 8; result_is_w = true; break;
            case 230: width = 8;  scale = 1; is_load = true;
                      sign_extend_bits = 8; result_is_w = false; break;
            case 742: width = 32; scale = 4; is_load = true;
                      sign_extend_bits = 32; result_is_w = false; break;
            case 484: width = 16; scale = 2; is_load = false; break;
            case 485: width = 16; scale = 2; is_load = true; break;
            case 486: width = 16; scale = 2; is_load = true;
                      sign_extend_bits = 16; result_is_w = false; break;
            case 487: width = 16; scale = 2; is_load = true;
                      sign_extend_bits = 16; result_is_w = true; break;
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
            if (sign_extend_bits != 0) {
                uint32_t shift = 64U - sign_extend_bits;
                lines.push_back("shl " + dst + ", " + std::to_string(shift));
                lines.push_back("sar " + dst + ", " + std::to_string(shift));
                if (result_is_w) {
                    lines.push_back("and " + dst + ", 0xffffffff");
                }
            }
        } else {
            std::string src = data_source(rt);
            lines.push_back(store_op_for_width(width) + " " + base + ", " + src +
                            ", " + temp);
        }
        return pc + 4;
    }

    // Load/store register offset or signed imm9 offset.
    // X: LDR 993, STR 992. W: LDR 737, STR 736. Byte forms LDRB 225, STRB 224,
    // LDRSB W 227, LDRSB X 226, LDRSW X 738. Halfword forms STRH 480,
    // LDRH 481, LDRSH X 482, LDRSH W 483.
    if (mode == 993 || mode == 992 || mode == 737 || mode == 736 ||
        mode == 225 || mode == 224 || mode == 227 || mode == 226 ||
        mode == 738 || mode == 480 || mode == 481 || mode == 482 ||
        mode == 483) {
        uint32_t width;
        bool is_load;
        uint32_t shift_for_lsl;
        uint32_t sign_extend_bits = 0;
        bool result_is_w = true;
        switch (mode) {
            case 993: width = 64; is_load = true;  shift_for_lsl = 3; break;
            case 992: width = 64; is_load = false; shift_for_lsl = 3; break;
            case 737: width = 32; is_load = true;  shift_for_lsl = 2; break;
            case 736: width = 32; is_load = false; shift_for_lsl = 2; break;
            case 225: width = 8;  is_load = true;  shift_for_lsl = 0; break;
            case 224: width = 8;  is_load = false; shift_for_lsl = 0; break;
            case 227: width = 8;  is_load = true;  shift_for_lsl = 0;
                      sign_extend_bits = 8; result_is_w = true; break;
            case 226: width = 8;  is_load = true;  shift_for_lsl = 0;
                      sign_extend_bits = 8; result_is_w = false; break;
            case 738: width = 32; is_load = true;  shift_for_lsl = 2;
                      sign_extend_bits = 32; result_is_w = false; break;
            case 480: width = 16; is_load = false; shift_for_lsl = 1; break;
            case 481: width = 16; is_load = true;  shift_for_lsl = 1; break;
            case 482: width = 16; is_load = true;  shift_for_lsl = 1;
                      sign_extend_bits = 16; result_is_w = false; break;
            case 483: width = 16; is_load = true;  shift_for_lsl = 1;
                      sign_extend_bits = 16; result_is_w = true; break;
            default: throw Error("internal ARM64 register load/store mode");
        }

        uint8_t rt = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string base = emit_base_rn(rn);
        auto apply_load_extension = [&](const std::string& dst) {
            if (sign_extend_bits == 0) {
                return;
            }
            uint32_t shift = 64U - sign_extend_bits;
            lines.push_back("shl " + dst + ", " + std::to_string(shift));
            lines.push_back("sar " + dst + ", " + std::to_string(shift));
            if (result_is_w) {
                lines.push_back("and " + dst + ", 0xffffffff");
            }
        };

        // Register-offset encoding has bits [11:10] = 2, option bits [15:13]
        // (UXTB/UXTH/UXTW/UXTX/SXTB/SXTH/SXTW/SXTX) and S bit12.
        bool register_offset = ((word >> 10) & 3U) == 2U;

        if (register_offset) {
            uint32_t option = (word >> 13) & 7U;
            uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
            uint32_t scale = ((word >> 12) & 1U) ? shift_for_lsl : 0U;
            std::string offset_reg = vm_reg(ARM_TEMP_REG);
            lines.push_back("mov " + offset_reg + ", " + arm_data_reg(rm, false));
            switch (option) {
                case 0: lines.push_back("and " + offset_reg + ", 0xff"); break;
                case 1: lines.push_back("and " + offset_reg + ", 0xffff"); break;
                case 2: lines.push_back("and " + offset_reg + ", 0xffffffff"); break;
                case 3: break;
                case 4:
                    lines.push_back("shl " + offset_reg + ", 56");
                    lines.push_back("sar " + offset_reg + ", 56");
                    break;
                case 5:
                    lines.push_back("shl " + offset_reg + ", 48");
                    lines.push_back("sar " + offset_reg + ", 48");
                    break;
                case 6:
                    lines.push_back("shl " + offset_reg + ", 32");
                    lines.push_back("sar " + offset_reg + ", 32");
                    break;
                default: break;
            }
            if (scale != 0) {
                lines.push_back("shl " + offset_reg + ", " + std::to_string(scale));
            }
            if (is_load) {
                std::string dst = data_destination(rt);
                lines.push_back(load_op_for_width(width) + " " + dst + ", " + base +
                                ", " + offset_reg);
                apply_load_extension(dst);
            } else {
                std::string src = data_source(rt);
                lines.push_back(store_op_for_width(width) + " " + base + ", " + src +
                                ", " + offset_reg);
            }
        } else {
            // Immediate address forms: bits [11:10] = 00 unscaled imm9,
            // 01 post-index, 11 pre-index. Base is written back for pre/post.
            uint32_t addressing = (word >> 10) & 3U;
            uint32_t imm9 = (word >> 12) & 0x1FFU;
            int64_t signed_imm = static_cast<int64_t>(imm9);
            if (signed_imm & 0x100LL) {
                signed_imm -= 512LL;
            }
            uint64_t offset = static_cast<uint64_t>(signed_imm);
            bool post_index = addressing == 1;
            bool pre_index = addressing == 3;
            std::string zero = vm_reg(ARM_ZERO_REG);
            std::string address_base = base;
            if (!post_index) {
                if (offset != 0) {
                    lines.push_back("mov " + temp + ", " + hex_imm(offset));
                    lines.push_back("add " + temp + ", " + base);
                } else {
                    lines.push_back("mov " + temp + ", " + base);
                }
                address_base = temp;
                if (pre_index) {
                    lines.push_back("mov " + base + ", " + temp);
                }
            }
            if (is_load) {
                std::string dst = data_destination(rt);
                lines.push_back(load_op_for_width(width) + " " + dst + ", " +
                                address_base + ", " + zero);
                apply_load_extension(dst);
            } else {
                std::string src = data_source(rt);
                lines.push_back(store_op_for_width(width) + " " + address_base +
                                ", " + src + ", " + zero);
            }
            if (post_index && offset != 0) {
                lines.push_back("add " + base + ", " + hex_imm(offset));
            }
        }
        return pc + 4;
    }

    // LDP/STP immediate forms. 64-bit modes 674..679, 32-bit modes 162..167.
    if ((mode >= 674 && mode <= 679) || (mode >= 162 && mode <= 167)) {
        bool is_w = mode >= 162 && mode <= 167;
        uint32_t local = is_w ? mode - 162 : mode - 674;
        bool is_load = (local & 1U) != 0;
        bool is_post = local == 0 || local == 1;
        bool is_pre = local == 4 || local == 5;
        uint32_t element_size = is_w ? 4U : 8U;

        uint8_t rt1 = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rt2 = static_cast<uint8_t>((word >> 10) & 31U);
        uint32_t imm7 = (word >> 15) & 0x7FU;
        int64_t signed_imm = static_cast<int64_t>(imm7);
        if (signed_imm >= 64) {
            signed_imm -= 128;
        }
        int64_t offset = signed_imm * static_cast<int64_t>(element_size);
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
        std::string second_offset;
        if (is_w) {
            second_offset = vm_reg(ARM_TEMP2_REG);
            lines.push_back("mov " + second_offset + ", 4");
        } else {
            second_offset = vm_reg(ARM_OFF8_REG);
        }
        const std::string load_mnemonic = is_w ? "load32 " : "load64 ";
        const std::string store_mnemonic = is_w ? "store32 " : "store64 ";
        if (is_load) {
            if (rt1 != 31) {
                lines.push_back(load_mnemonic + vm_reg(rt1) + ", " + address_base +
                                ", " + zero);
            }
            if (rt2 != 31) {
                lines.push_back(load_mnemonic + vm_reg(rt2) + ", " + address_base +
                                ", " + second_offset);
            }
        } else {
            lines.push_back(store_mnemonic + address_base + ", " + first +
                            ", " + zero);
            lines.push_back(store_mnemonic + address_base + ", " + second +
                            ", " + second_offset);
        }

        if (is_post && offset != 0) {
            lines.push_back("add " + base_rn + ", " + hex_imm(offset_u));
        }
        (void)len;
        return pc + 4;
    }

    // Floating-point scalar loads/stores (LDR/STR S/D).
    {
        bool fp_store_unsigned = mode == 1012 || mode == 756;
        bool fp_load_unsigned = mode == 1013 || mode == 757;
        bool fp_store_other = mode == 1008 || mode == 752;
        bool fp_load_other = mode == 1009 || mode == 753;
        bool fp_load = fp_load_unsigned || fp_load_other;
        bool fp_store = fp_store_unsigned || fp_store_other;
        if (fp_load || fp_store) {
            bool is_double = mode == 1012 || mode == 1013 ||
                             mode == 1008 || mode == 1009;
            uint8_t vt = static_cast<uint8_t>(word & 31U);
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            std::string base = arm_base_reg(rn);
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string zero = vm_reg(ARM_ZERO_REG);
            auto emit_fp_load = [&](const std::string& address,
                                    const std::string& offset) {
                lines.push_back(std::string(is_double ? "load64 " : "load32 ") +
                                arm_vec_low(vt) + ", " + address + ", " + offset);
                lines.push_back("mov " + arm_vec_high(vt) + ", 0");
            };
            auto emit_fp_store = [&](const std::string& address,
                                     const std::string& offset) {
                lines.push_back(std::string(is_double ? "store64 " : "store32 ") +
                                address + ", " + arm_vec_low(vt) + ", " + offset);
            };
            if (fp_load_unsigned || fp_store_unsigned) {
                uint64_t imm12 = (word >> 10) & 0xFFFU;
                uint64_t offset = imm12 * (is_double ? 8ULL : 4ULL);
                lines.push_back("mov " + temp + ", " + hex_imm(offset));
                if (fp_load) {
                    emit_fp_load(base, temp);
                } else {
                    emit_fp_store(base, temp);
                }
                return pc + 4;
            }

            uint32_t addressing = (word >> 10) & 3U;
            bool register_offset = addressing == 2U;
            if (register_offset) {
                uint32_t option = (word >> 13) & 7U;
                uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
                uint32_t scale = ((word >> 12) & 1U)
                    ? (is_double ? 3U : 2U) : 0U;
                lines.push_back("mov " + temp + ", " +
                                arm_data_reg(rm, false));
                switch (option) {
                    case 0: lines.push_back("and " + temp + ", 0xff"); break;
                    case 1: lines.push_back("and " + temp + ", 0xffff"); break;
                    case 2: lines.push_back("and " + temp + ", 0xffffffff"); break;
                    case 3: break;
                    case 4:
                        lines.push_back("shl " + temp + ", 56");
                        lines.push_back("sar " + temp + ", 56");
                        break;
                    case 5:
                        lines.push_back("shl " + temp + ", 48");
                        lines.push_back("sar " + temp + ", 48");
                        break;
                    case 6:
                        lines.push_back("shl " + temp + ", 32");
                        lines.push_back("sar " + temp + ", 32");
                        break;
                    default: break;
                }
                if (scale != 0) {
                    lines.push_back("shl " + temp + ", " +
                                    std::to_string(scale));
                }
                if (fp_load) {
                    emit_fp_load(base, temp);
                } else {
                    emit_fp_store(base, temp);
                }
                return pc + 4;
            }

            if (addressing == 2U) {
                throw Error("unsupported ARM64 FP register-offset extension at 0x" +
                            hex_u64(pc));
            }
            uint32_t imm9 = (word >> 12) & 0x1FFU;
            int64_t signed_imm = static_cast<int64_t>(imm9);
            if (signed_imm & 0x100LL) {
                signed_imm -= 512LL;
            }
            uint64_t offset = static_cast<uint64_t>(signed_imm);
            bool post_index = addressing == 1U;
            bool pre_index = addressing == 3U;
            std::string address_base = base;
            if (!post_index) {
                if (offset != 0) {
                    lines.push_back("mov " + temp + ", " + hex_imm(offset));
                    lines.push_back("add " + temp + ", " + base);
                } else {
                    lines.push_back("mov " + temp + ", " + base);
                }
                address_base = temp;
                if (pre_index) {
                    lines.push_back("mov " + base + ", " + temp);
                }
            }
            if (fp_load) {
                emit_fp_load(address_base, zero);
            } else {
                emit_fp_store(address_base, zero);
            }
            if (post_index && offset != 0) {
                lines.push_back("add " + base + ", " + hex_imm(offset));
            }
            return pc + 4;
        }
    }

    // Scalar floating-point data processing and conversions.
    {
        uint8_t top8 = static_cast<uint8_t>(word >> 24);
        if (top8 == 0x1EU || top8 == 0x9EU) {
            // FP data-processing (2 source): FMUL/FDIV/FADD/FSUB S/D.
            if ((word & 0x00A00C00U) == 0x00200800U) {
                bool is_double = ((word >> 22) & 1U) != 0;
                uint32_t opcode = (word >> 12) & 3U;
                uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
                uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
                uint8_t rd = static_cast<uint8_t>(word & 31U);
                uint64_t selector = 0;
                switch (opcode) {
                    case 0: selector = is_double ? vm::ext::MulSD : vm::ext::MulSS; break;
                    case 1: selector = is_double ? vm::ext::DivSD : vm::ext::DivSS; break;
                    case 2: selector = is_double ? vm::ext::AddSD : vm::ext::AddSS; break;
                    default: selector = is_double ? vm::ext::SubSD : vm::ext::SubSS; break;
                }
                lines.push_back("push " + arm_vec_low(rn));
                lines.push_back("push " + arm_vec_low(rm));
                lines.push_back("extop " + std::to_string(selector));
                lines.push_back("pop " + arm_vec_low(rd));
                lines.push_back("mov " + arm_vec_high(rd) + ", 0");
                return pc + 4;
            }
            // FCMP/FCMPE scalar.
            if ((word & 0xFFE0FC00U) == 0x1E602000U ||
                (word & 0xFFE0FC00U) == 0x1E202000U) {
                bool is_double = (word & 0xFFE0FC00U) == 0x1E602000U;
                uint32_t variant = word & 0x1FU;
                bool compare_zero = (variant & 8U) != 0;
                uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
                uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
                uint64_t selector = is_double ? vm::ext::ArmCmpSD
                                              : vm::ext::ArmCmpSS;
                lines.push_back("push " + arm_vec_low(rn));
                if (compare_zero) {
                    lines.push_back("push 0");
                } else {
                    lines.push_back("push " + arm_vec_low(rm));
                }
                lines.push_back("extop " + std::to_string(selector));
                return pc + 4;
            }

            uint32_t key = word & 0xFFFFFC00U;
            uint8_t rn_field = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd_field = static_cast<uint8_t>(word & 31U);
            auto push_v = [&](uint64_t selector, bool result_double) {
                lines.push_back("push " + arm_vec_low(rn_field));
                lines.push_back("extop " + std::to_string(selector));
                lines.push_back("pop " + arm_vec_low(rd_field));
                lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                (void)result_double;
            };
            switch (key) {
                case 0x1E61C000U: push_v(vm::ext::SqrtSD, true); return pc + 4;
                case 0x1E21C000U: push_v(vm::ext::SqrtSS, false); return pc + 4;
                case 0x1E60C000U:  // fabs d
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    arm_vec_low(rn_field));
                    lines.push_back("and " + arm_vec_low(rd_field) +
                                    ", 0x7fffffffffffffff");
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E20C000U:  // fabs s
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    arm_vec_low(rn_field));
                    lines.push_back("and " + arm_vec_low(rd_field) + ", 0x7fffffff");
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E614000U:  // fneg d
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    arm_vec_low(rn_field));
                    lines.push_back("xor " + arm_vec_low(rd_field) +
                                    ", 0x8000000000000000");
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E214000U:  // fneg s
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    arm_vec_low(rn_field));
                    lines.push_back("xor " + arm_vec_low(rd_field) + ", 0x80000000");
                    lines.push_back("and " + arm_vec_low(rd_field) + ", 0xffffffff");
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E604000U:  // fmov d
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    arm_vec_low(rn_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E204000U:  // fmov s
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    arm_vec_low(rn_field));
                    lines.push_back("and " + arm_vec_low(rd_field) + ", 0xffffffff");
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E22C000U: push_v(vm::ext::CvtSS2SD, true); return pc + 4;
                case 0x1E624000U: push_v(vm::ext::CvtSD2SS, false); return pc + 4;
                case 0x9E620000U: {  // scvtf d, x
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SD64));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x1E220000U: {  // scvtf s, w
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SS32));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x9E630000U: {  // ucvtf d, x
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SD64U));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x1E230000U: {  // ucvtf s, w
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SS32U));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x9E780000U: {  // fcvtzs x, d
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSD2SI64));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x9E380000U: {  // fcvtzs x, s
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSS2SI64));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x1E380000U: {  // fcvtzs w, s
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSS2SI32));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x1E780000U: {  // fcvtzs w, d
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSD2SI32));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x9E790000U: {  // fcvtzu x, d
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSD2UI64));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x9E390000U: {  // fcvtzu x, s
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSS2UI64));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x1E390000U: {  // fcvtzu w, s
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSS2UI32));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x1E790000U: {  // fcvtzu w, d
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(vm::ext::CvttSD2UI32));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    return pc + 4;
                }
                case 0x9E660000U:  // fmov x, d
                    lines.push_back("mov " + vm_reg(arm_write_index(rd_field)) +
                                    ", " + arm_vec_low(rn_field));
                    return pc + 4;
                case 0x1E260000U:  // fmov w, s
                    lines.push_back("mov " + vm_reg(arm_write_index(rd_field)) +
                                    ", " + arm_vec_low(rn_field));
                    lines.push_back("and " + vm_reg(arm_write_index(rd_field)) +
                                    ", 0xffffffff");
                    return pc + 4;
                case 0x9E670000U:  // fmov d, x
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                case 0x1E270000U:  // fmov s, w
                    lines.push_back("mov " + arm_vec_low(rd_field) + ", " +
                                    vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("and " + arm_vec_low(rd_field) + ", 0xffffffff");
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                default:
                    break;
            }
        }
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

    std::vector<uint64_t> offsets =
        discover_function_offsets(info, blocks, decoded_addresses, ranges);
    std::unordered_set<uint64_t> entry_addresses;
    entry_addresses.reserve(offsets.size());
    for (uint64_t offset : offsets) {
        entry_addresses.insert(info.image_base + offset);
    }

    // Validate that every translated branch points to a decoded block.
    std::string script;
    script.reserve(blocks.size() * 16);

    for (const ArmBlock& block : blocks) {
        script += branch_label(block.address) + ":\n";
        if (entry_addresses.find(block.address) != entry_addresses.end()) {
            // Every virtualized function entry initializes the translator's
            // scratch registers so execute_from can start directly at it.
            script += "mov r" + std::to_string(ARM_ZERO_REG) + ", 0\n";
            script += "mov r" + std::to_string(ARM_OFF8_REG) + ", 8\n";
        }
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
    std::vector<BundleEntry> entries = make_bundle_entries(info, offsets, assembled);

    std::string entry_label = branch_label(info.entry_point);
    auto entry_it = assembled.labels.find(entry_label);
    if (entry_it == assembled.labels.end()) {
        throw Error("ARM64 entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.program.entry = entry_it->second;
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
constexpr uint8_t X86_TEMP_A = 21;
constexpr uint8_t X86_TEMP_B = 22;
constexpr uint8_t X86_TEMP_C = 23;
constexpr uint8_t X86_TEMP_D = 24;
constexpr uint8_t X86_TEMP_E = 25;
constexpr uint8_t X86_XMM_BASE = 32;  // low qword of xmmN = base + 2*N

struct X86Operand {
    bool is_register = false;
    uint8_t register_index = 0;
    bool high_byte = false;  // AH/CH/DH/BH encoding (no REX, index 4..7)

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
    bool reg_field_high_byte = false;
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
        case 0x70: return "jvs";   // JO (overflow flag set)
        case 0x71: return "jvc";   // JNO
        case 0x74: return "je";
        case 0x75: return "jne";
        case 0x72: return "jlt";   // JB (CF set)
        case 0x73: return "jge";   // JAE (CF clear)
        case 0x76: return "jle";   // JBE (CF or ZF)
        case 0x77: return "jgt";   // JA (!CF and !ZF)
        case 0x78: return "jmi";   // JS (SF set)
        case 0x79: return "jpl";   // JNS
        case 0x7C: return "jslt";  // JL
        case 0x7D: return "jsge";  // JGE
        case 0x7E: return "jsle";  // JLE
        case 0x7F: return "jsgt";  // JG
        case 0x80: return "jvs";
        case 0x81: return "jvc";
        case 0x84: return "je";
        case 0x85: return "jne";
        case 0x82: return "jlt";
        case 0x83: return "jge";
        case 0x86: return "jle";
        case 0x87: return "jgt";
        case 0x88: return "jmi";
        case 0x89: return "jpl";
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
        bool rex_seen = false;
        bool operand16 = false;
        bool prefix66 = false;
        bool prefixF2 = false;
        bool prefixF3 = false;
        bool rep = false;

        // Prefixes.
        while (true) {
            uint8_t prefix = byte_at(pc + len);
            if (prefix >= 0x40 && prefix <= 0x4F) {
                rex = prefix & 0x0FU;
                rex_seen = true;
                ++len;
                continue;
            }
            if (prefix == 0x66) {
                operand16 = true;
                prefix66 = true;
                ++len;
                continue;
            }
            if (prefix == 0x67) {
                ++len;
                continue;
            }
            if (prefix == 0xF2) {
                prefixF2 = true;
                ++len;
                continue;
            }
            if (prefix == 0xF3) {
                rep = true;
                prefixF3 = true;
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
            uint8_t raw_selector = static_cast<uint8_t>((modrm >> 3) & 7U);
            decoded.reg_field_high_byte =
                !rex_seen && raw_selector >= 4U && raw_selector <= 7U;

            if (mod == 3) {
                decoded.operand.is_register = true;
                decoded.operand.register_index = static_cast<uint8_t>(rm_raw | rex_b);
                decoded.operand.high_byte =
                    !rex_seen && rm_raw >= 4U && rm_raw <= 7U;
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

        // 8-bit high-byte aliases (AH/CH/DH/BH) map to bits 8..15 of
        // RAX/RCX/RDX/RBX when no REX prefix is present.
        auto emit_read_byte_reg = [&](uint8_t reg_index, bool high,
                                      uint8_t dst_vm) {
            uint8_t base = high ? static_cast<uint8_t>(reg_index - 4U)
                                : reg_index;
            std::string dst = vm_reg(dst_vm);
            lines.push_back("mov " + dst + ", " + vm_reg(base));
            if (high) {
                lines.push_back("shr " + dst + ", 8");
            }
            lines.push_back("and " + dst + ", 0xff");
        };

        auto emit_write_byte_reg = [&](uint8_t reg_index, bool high,
                                       const std::string& source) {
            if (!high) {
                emit_write_reg(reg_index, source, 8);
                return;
            }
            uint8_t base = static_cast<uint8_t>(reg_index - 4U);
            std::string temp = vm_reg(X86_TEMP_E);
            lines.push_back("mov " + temp + ", " + source);
            lines.push_back("and " + temp + ", 0xff");
            lines.push_back("shl " + temp + ", 8");
            lines.push_back("and " + vm_reg(base) + ", 0xffffffffffff00ff");
            lines.push_back("or " + vm_reg(base) + ", " + temp);
        };

        auto load_byte_operand = [&](const X86Operand& operand, uint8_t dst_vm) {
            if (operand.is_register) {
                emit_read_byte_reg(operand.register_index,
                                   operand.high_byte, dst_vm);
            } else {
                emit_load_mem_value(dst_vm, operand, 8U);
            }
        };



        auto xmm_low_index = [](uint8_t xmm) -> uint8_t {
            return static_cast<uint8_t>(X86_XMM_BASE + xmm * 2U);
        };
        auto xmm_high_index = [](uint8_t xmm) -> uint8_t {
            return static_cast<uint8_t>(X86_XMM_BASE + xmm * 2U + 1U);
        };
        auto emit_load_mem128 = [&](uint8_t lo_vm, uint8_t hi_vm,
                                    const X86Operand& operand) {
            std::string address = emit_address(operand);
            std::string eight = vm_reg(X86_TEMP_E);
            lines.push_back("mov " + eight + ", 8");
            lines.push_back("load64 " + vm_reg(lo_vm) + ", " + address +
                            ", " + vm_reg(X86_ZERO_REG));
            lines.push_back("load64 " + vm_reg(hi_vm) + ", " + address +
                            ", " + eight);
        };
        auto emit_store_mem128 = [&](uint8_t lo_vm, uint8_t hi_vm,
                                     const X86Operand& operand) {
            std::string address = emit_address(operand);
            std::string eight = vm_reg(X86_TEMP_E);
            lines.push_back("mov " + eight + ", 8");
            lines.push_back("store64 " + address + ", " + vm_reg(lo_vm) +
                            ", " + vm_reg(X86_ZERO_REG));
            lines.push_back("store64 " + address + ", " + vm_reg(hi_vm) +
                            ", " + eight);
        };
        auto emit_load_scalar_mem = [&](uint8_t dst_vm,
                                        const X86Operand& operand,
                                        uint32_t width) {
            std::string address = emit_address(operand);
            lines.push_back(std::string(width == 32 ? "load32 " : "load64 ") +
                            vm_reg(dst_vm) + ", " + address + ", " +
                            vm_reg(X86_ZERO_REG));
        };
        auto emit_store_scalar_mem = [&](uint8_t source_vm,
                                         const X86Operand& operand,
                                         uint32_t width) {
            std::string address = emit_address(operand);
            lines.push_back(std::string(width == 32 ? "store32 " : "store64 ") +
                            address + ", " + vm_reg(source_vm) + ", " +
                            vm_reg(X86_ZERO_REG));
        };
        auto emit_extop_binary = [&](uint64_t selector, uint8_t dst_vm,
                                     uint8_t src_vm) {
            lines.push_back("push " + vm_reg(dst_vm));
            lines.push_back("push " + vm_reg(src_vm));
            lines.push_back("extop " + std::to_string(selector));
            lines.push_back("pop " + vm_reg(dst_vm));
        };
        auto emit_extop_unary = [&](uint64_t selector, uint8_t dst_vm,
                                    uint8_t src_vm) {
            lines.push_back("push " + vm_reg(src_vm));
            lines.push_back("extop " + std::to_string(selector));
            lines.push_back("pop " + vm_reg(dst_vm));
        };

        auto emit_flag_zero = [&](uint8_t vm_index, uint32_t width) {
            uint8_t temp_index =
                vm_index == X86_TEMP_A ? X86_TEMP_B : X86_TEMP_A;
            std::string temp = vm_reg(temp_index);
            lines.push_back("mov " + temp + ", " + vm_reg(vm_index));
            lines.push_back("andf" + std::to_string(width) + " " + temp +
                            ", " + hex_imm(~0ULL));
        };

        auto emit_compare_vm = [&](uint8_t a_vm, uint8_t b_vm, uint32_t width) {
            if (width == 64) {
                lines.push_back("cmp " + vm_reg(a_vm) + ", " + vm_reg(b_vm));
            } else if (width == 32) {
                lines.push_back("cmp32 " + vm_reg(a_vm) + ", " + vm_reg(b_vm));
            } else if (width == 8) {
                lines.push_back("cmp8 " + vm_reg(a_vm) + ", " + vm_reg(b_vm));
            } else {
                lines.push_back("cmp16 " + vm_reg(a_vm) + ", " + vm_reg(b_vm));
            }
        };

        auto emit_compare_imm = [&](uint8_t a_vm, uint64_t imm, uint32_t width) {
            if (width == 64) {
                lines.push_back("cmp " + vm_reg(a_vm) + ", " + hex_imm(imm));
            } else if (width == 32) {
                lines.push_back("cmp32 " + vm_reg(a_vm) + ", " + hex_imm(imm));
            } else if (width == 8) {
                lines.push_back("cmp8 " + vm_reg(a_vm) + ", " + hex_imm(imm));
            } else {
                lines.push_back("cmp16 " + vm_reg(a_vm) + ", " + hex_imm(imm));
            }
        };

        auto flag_op_name = [](const std::string& op, uint32_t width) {
            if (op == "add" || op == "sub" || op == "adc" || op == "sbb") {
                return op + "f" + std::to_string(width);
            }
            return std::string();
        };

        auto emit_rotate_to_temp = [&](const std::string& op,
                                       const std::string& source,
                                       const std::string& count,
                                       uint32_t width) -> std::string {
            std::string value = vm_reg(X86_TEMP_A);
            std::string complement = vm_reg(X86_TEMP_B);
            std::string masked_count = vm_reg(X86_TEMP_C);
            std::string temp = vm_reg(X86_TEMP_D);
            lines.push_back("mov " + value + ", " + source);
            lines.push_back("mov " + masked_count + ", " + count);
            lines.push_back("and " + masked_count + ", " + hex_imm(width - 1U));
            lines.push_back("mov " + complement + ", " + hex_imm(width));
            lines.push_back("sub " + complement + ", " + masked_count);
            if (op == "ror") {
                lines.push_back("mov " + temp + ", " + value);
                lines.push_back("shr " + temp + ", " + masked_count);
                lines.push_back("shl " + value + ", " + complement);
                lines.push_back("or " + value + ", " + temp);
            } else {
                lines.push_back("mov " + temp + ", " + value);
                lines.push_back("shl " + temp + ", " + masked_count);
                lines.push_back("shr " + value + ", " + complement);
                lines.push_back("or " + value + ", " + temp);
            }
            if (width < 64) {
                lines.push_back("and " + value + ", " + hex_imm(bit_mask(width)));
            }
            return value;
        };

        auto emit_write_result = [&](uint8_t dst_vm, const std::string& source,
                                     uint32_t width, bool preserve_upper) {
            if (width < 32 && dst_vm < 16 && preserve_upper) {
                emit_write_reg(dst_vm, source, width);
            } else {
                lines.push_back("mov " + vm_reg(dst_vm) + ", " + source);
            }
        };

        auto emit_flag_binary_reg = [&](const std::string& op, uint8_t dst_vm,
                                        uint8_t src_vm, uint32_t width,
                                        bool preserve_upper) {
            std::string kind = flag_op_name(op, width);
            if (width < 32 && dst_vm < 16 && preserve_upper) {
                std::string temp = vm_reg(X86_TEMP_A);
                lines.push_back("mov " + temp + ", " + vm_reg(dst_vm));
                lines.push_back(kind + " " + temp + ", " + vm_reg(src_vm));
                emit_write_reg(dst_vm, temp, width);
            } else {
                lines.push_back(kind + " " + vm_reg(dst_vm) + ", " +
                                vm_reg(src_vm));
            }
        };

        auto emit_flag_binary_imm = [&](const std::string& op, uint8_t dst_vm,
                                        uint64_t imm, uint32_t width,
                                        bool preserve_upper) {
            std::string kind = flag_op_name(op, width);
            if (width < 32 && dst_vm < 16 && preserve_upper) {
                std::string temp = vm_reg(X86_TEMP_A);
                lines.push_back("mov " + temp + ", " + vm_reg(dst_vm));
                lines.push_back(kind + " " + temp + ", " + hex_imm(imm));
                emit_write_reg(dst_vm, temp, width);
            } else {
                lines.push_back(kind + " " + vm_reg(dst_vm) + ", " +
                                hex_imm(imm));
            }
        };

        auto emit_shift_imm = [&](const std::string& op,
                                  const ModRmDecoded& modrm,
                                  uint32_t width, uint64_t count) {
            std::string kind = op + "f" + std::to_string(width);
            if (modrm.operand.is_register &&
                width == 8 && modrm.operand.high_byte) {
                emit_read_byte_reg(modrm.operand.register_index, true,
                                   X86_VAL_REG);
                lines.push_back(kind + " " + vm_reg(X86_VAL_REG) + ", " +
                                hex_imm(count));
                emit_write_byte_reg(modrm.operand.register_index, true,
                                    vm_reg(X86_VAL_REG));
            } else if (modrm.operand.is_register && width < 32) {
                std::string temp = vm_reg(X86_TEMP_A);
                lines.push_back("mov " + temp + ", " +
                                vm_reg(modrm.operand.register_index));
                lines.push_back(kind + " " + temp + ", " + hex_imm(count));
                emit_write_reg(modrm.operand.register_index, temp, width);
            } else if (modrm.operand.is_register) {
                lines.push_back(kind + " " +
                                vm_reg(modrm.operand.register_index) + ", " +
                                hex_imm(count));
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                lines.push_back(kind + " " + vm_reg(X86_VAL_REG) + ", " +
                                hex_imm(count));
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
        };

        auto emit_shift_reg = [&](const std::string& op,
                                  const ModRmDecoded& modrm,
                                  uint32_t width, uint8_t count_vm) {
            std::string kind = op + "f" + std::to_string(width);
            std::string count = vm_reg(count_vm);
            if (modrm.operand.is_register &&
                width == 8 && modrm.operand.high_byte) {
                emit_read_byte_reg(modrm.operand.register_index, true,
                                   X86_VAL_REG);
                lines.push_back(kind + " " + vm_reg(X86_VAL_REG) + ", " +
                                count);
                emit_write_byte_reg(modrm.operand.register_index, true,
                                    vm_reg(X86_VAL_REG));
            } else if (modrm.operand.is_register && width < 32) {
                std::string temp = vm_reg(X86_TEMP_A);
                lines.push_back("mov " + temp + ", " +
                                vm_reg(modrm.operand.register_index));
                lines.push_back(kind + " " + temp + ", " + count);
                emit_write_reg(modrm.operand.register_index, temp, width);
            } else if (modrm.operand.is_register) {
                lines.push_back(kind + " " +
                                vm_reg(modrm.operand.register_index) + ", " +
                                count);
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                lines.push_back(kind + " " + vm_reg(X86_VAL_REG) + ", " +
                                count);
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
        };

        auto emit_incdec = [&](const std::string& op,
                               const ModRmDecoded& modrm, uint32_t width) {
            std::string kind = op + "f" + std::to_string(width);
            if (modrm.operand.is_register &&
                width == 8 && modrm.operand.high_byte) {
                emit_read_byte_reg(modrm.operand.register_index, true,
                                   X86_VAL_REG);
                lines.push_back("push " + vm_reg(X86_VAL_REG));
                lines.push_back(kind);
                lines.push_back("pop " + vm_reg(X86_VAL_REG));
                emit_write_byte_reg(modrm.operand.register_index, true,
                                    vm_reg(X86_VAL_REG));
            } else if (modrm.operand.is_register && width < 32) {
                std::string temp = vm_reg(X86_TEMP_A);
                lines.push_back("mov " + temp + ", " +
                                vm_reg(modrm.operand.register_index));
                lines.push_back("push " + temp);
                lines.push_back(kind);
                lines.push_back("pop " + temp);
                emit_write_reg(modrm.operand.register_index, temp, width);
            } else if (modrm.operand.is_register) {
                std::string dst = vm_reg(modrm.operand.register_index);
                lines.push_back("push " + dst);
                lines.push_back(kind);
                lines.push_back("pop " + dst);
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                lines.push_back("push " + vm_reg(X86_VAL_REG));
                lines.push_back(kind);
                lines.push_back("pop " + vm_reg(X86_VAL_REG));
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
        };

        auto emit_binary_vm = [&](const std::string& op, uint8_t dst_vm,
                                  uint8_t src_vm, uint32_t width,
                                  bool update_flags, bool preserve_upper) {
            std::string dst = vm_reg(dst_vm);
            std::string src = vm_reg(src_vm);
            if (update_flags && !flag_op_name(op, width).empty()) {
                emit_flag_binary_reg(op, dst_vm, src_vm, width, preserve_upper);
                return;
            }
            if (width == 64) {
                if (op == "rol" || op == "ror") {
                    std::string result =
                        emit_rotate_to_temp(op, dst, src, width);
                    lines.push_back("mov " + dst + ", " + result);
                } else {
                    lines.push_back(op + " " + dst + ", " + src);
                }
            } else if (width == 32) {
                if (op == "rol" || op == "ror") {
                    std::string result =
                        emit_rotate_to_temp(op, dst, src, width);
                    lines.push_back("mov " + dst + ", " + result);
                } else if (op == "sar") {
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
                } else if (op == "shr" || op == "shl") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    std::string count = vm_reg(X86_EXTRA_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back("mov " + count + ", " + src);
                    lines.push_back("and " + count + ", 0x1f");
                    lines.push_back(op + " " + temp + ", " + count);
                    if (dst_vm < 16 && preserve_upper) {
                        emit_write_reg(dst_vm, temp, 32);
                    } else {
                        lines.push_back("mov " + dst + ", " + temp);
                        lines.push_back("and " + dst + ", 0xffffffff");
                    }
                } else {
                    lines.push_back(op + " " + dst + ", " + src);
                    lines.push_back("and " + dst + ", 0xffffffff");
                }
            } else {
                uint64_t mask = bit_mask(width);
                std::string value = vm_reg(X86_VAL_REG);
                std::string other = vm_reg(X86_EXTRA_REG);
                lines.push_back("mov " + value + ", " + dst);
                lines.push_back("and " + value + ", " + hex_imm(mask));
                bool shift_like = op == "shl" || op == "shr" || op == "sar" ||
                                  op == "rol" || op == "ror";
                lines.push_back("mov " + other + ", " + src);
                lines.push_back("and " + other + ", " + hex_imm(
                    shift_like ? static_cast<uint64_t>(width - 1U) : mask));
                if (op == "rol" || op == "ror") {
                    std::string result =
                        emit_rotate_to_temp(op, value, other, width);
                    if (update_flags) {
                        emit_flag_zero(X86_TEMP_A, width);
                    }
                    emit_write_result(dst_vm, result, width, preserve_upper);
                    return;
                }
                if (op == "sar") {
                    uint32_t shift = 64U - width;
                    lines.push_back("shl " + value + ", " + std::to_string(shift));
                    lines.push_back("sar " + value + ", " + std::to_string(shift));
                    lines.push_back("sar " + value + ", " + other);
                } else {
                    lines.push_back(op + " " + value + ", " + other);
                }
                lines.push_back("and " + value + ", " + hex_imm(mask));
                if (update_flags) {
                    emit_flag_zero(X86_VAL_REG, width);
                }
                emit_write_result(dst_vm, value, width, preserve_upper);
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
            if (update_flags && !flag_op_name(op, width).empty()) {
                emit_flag_binary_imm(op, dst_vm, imm, width, preserve_upper);
                return;
            }
            if (width == 64) {
                if (op == "rol" || op == "ror") {
                    std::string count = vm_reg(X86_TEMP_E);
                    lines.push_back("mov " + count + ", " + hex_imm(imm));
                    std::string result =
                        emit_rotate_to_temp(op, dst, count, width);
                    lines.push_back("mov " + dst + ", " + result);
                } else {
                    lines.push_back(op + " " + dst + ", " + hex_imm(imm));
                }
            } else if (width == 32) {
                uint64_t count = imm;
                if (op == "shl" || op == "shr" || op == "sar" ||
                    op == "rol" || op == "ror") {
                    count = imm & 0x1fULL;
                }
                if (op == "rol" || op == "ror") {
                    std::string count_reg = vm_reg(X86_TEMP_E);
                    lines.push_back("mov " + count_reg + ", " + hex_imm(count));
                    std::string result =
                        emit_rotate_to_temp(op, dst, count_reg, width);
                    lines.push_back("mov " + dst + ", " + result);
                } else if (op == "sar") {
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
                } else if (op == "shr" || op == "shl") {
                    std::string temp = vm_reg(X86_VAL_REG);
                    lines.push_back("mov " + temp + ", " + dst);
                    lines.push_back("and " + temp + ", 0xffffffff");
                    lines.push_back(op + " " + temp + ", " + hex_imm(count));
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
                    imm_mask = imm & static_cast<uint64_t>(width - 1U);
                }
                if (op == "rol" || op == "ror") {
                    std::string count_reg = vm_reg(X86_TEMP_E);
                    lines.push_back("mov " + count_reg + ", " + hex_imm(imm_mask));
                    std::string source = vm_reg(X86_VAL_REG);
                    lines.push_back("mov " + source + ", " + dst);
                    lines.push_back("and " + source + ", " + hex_imm(mask));
                    std::string result =
                        emit_rotate_to_temp(op, source, count_reg, width);
                    if (update_flags) {
                        emit_flag_zero(X86_TEMP_A, width);
                    }
                    emit_write_result(dst_vm, result, width, preserve_upper);
                    return;
                }
                std::string value = vm_reg(X86_VAL_REG);
                lines.push_back("mov " + value + ", " + dst);
                lines.push_back("and " + value + ", " + hex_imm(mask));
                if (op == "sar") {
                    uint32_t shift = 64U - width;
                    lines.push_back("shl " + value + ", " + std::to_string(shift));
                    lines.push_back("sar " + value + ", " + std::to_string(shift));
                    lines.push_back("sar " + value + ", " + hex_imm(imm_mask));
                } else {
                    lines.push_back(op + " " + value + ", " + hex_imm(imm_mask));
                }
                lines.push_back("and " + value + ", " + hex_imm(mask));
                if (update_flags) {
                    emit_flag_zero(X86_VAL_REG, width);
                }
                emit_write_result(dst_vm, value, width, preserve_upper);
                return;
            }
            if (update_flags) {
                emit_flag_zero(dst_vm, width);
            }
        };

        auto emit_push_vm = [&](uint8_t source_vm) {
            if (source_vm == 4) {
                std::string saved = vm_reg(X86_TEMP_A);
                lines.push_back("mov " + saved + ", " + vm_reg(4));
                lines.push_back("sub " + vm_reg(4) + ", 8");
                lines.push_back("store64 " + vm_reg(4) + ", " + saved +
                                ", " + vm_reg(X86_ZERO_REG));
            } else {
                lines.push_back("sub " + vm_reg(4) + ", 8");
                lines.push_back("store64 " + vm_reg(4) + ", " +
                                vm_reg(source_vm) + ", " +
                                vm_reg(X86_ZERO_REG));
            }
        };

        auto emit_pop_x86 = [&](uint8_t dst) {
            if (dst == 4) {
                std::string temp = vm_reg(X86_TEMP_A);
                lines.push_back("load64 " + temp + ", " + vm_reg(4) +
                                ", " + vm_reg(X86_ZERO_REG));
                lines.push_back("mov " + vm_reg(4) + ", " + temp);
            } else {
                lines.push_back("load64 " + vm_reg(dst) + ", " + vm_reg(4) +
                                ", " + vm_reg(X86_ZERO_REG));
                lines.push_back("add " + vm_reg(4) + ", 8");
            }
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

            if (second == 0x0B) {  // UD2: trap when actually executed
                lines.push_back("trap");
                return finish(false, false, 0);
            }

            // CMOVcc r, r/m.
            if (second >= 0x40 && second <= 0x4F) {
                std::string condition =
                    x86_cond_mnemonic(0x70 | (second & 0x0F));
                if (condition.empty()) {
                    throw Error("unsupported x86 CMOVcc opcode 0x" +
                                hex_u64(second) + " at 0x" + hex_u64(pc));
                }
                ModRmDecoded modrm = parse_modrm(rex);
                uint32_t width = operand_size;
                if (width != 32 && width != 64) {
                    throw Error("unsupported x86 CMOV width at 0x" + hex_u64(pc));
                }
                std::string source = vm_reg(X86_VAL_REG);
                if (modrm.operand.is_register) {
                    lines.push_back("mov " + source + ", " +
                                    reg_vm(modrm.operand.register_index));
                    if (width == 32) {
                        lines.push_back("and " + source + ", 0xffffffff");
                    }
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                }
                std::string label_base = "CMOV_" + hex_u64(pc);
                lines.push_back(condition + " " + label_base + "_move");
                lines.push_back("jmp " + label_base + "_end");
                lines.push_back(label_base + "_move:");
                emit_write_reg(modrm.reg_field, source, width);
                lines.push_back(label_base + "_end:");
                return finish(false, false, 0);
            }

            // SETcc r/m8.
            if (second >= 0x90 && second <= 0x9F) {
                std::string condition =
                    x86_cond_mnemonic(0x70 | (second & 0x0F));
                if (condition.empty()) {
                    throw Error("unsupported x86 SETcc opcode 0x" +
                                hex_u64(second) + " at 0x" + hex_u64(pc));
                }
                ModRmDecoded modrm = parse_modrm(rex);
                std::string value = vm_reg(X86_VAL_REG);
                std::string label_base = "SETCC_" + hex_u64(pc);
                lines.push_back("mov " + value + ", 0");
                lines.push_back(condition + " " + label_base + "_true");
                lines.push_back("jmp " + label_base + "_end");
                lines.push_back(label_base + "_true:");
                lines.push_back("mov " + value + ", 1");
                lines.push_back(label_base + "_end:");
                if (modrm.operand.is_register) {
                    emit_write_byte_reg(modrm.operand.register_index,
                                        modrm.operand.high_byte, value);
                } else {
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, 8);
                }
                return finish(false, false, 0);
            }

            // IMUL r, r/m (two-operand form).
            if (second == 0xAF) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint32_t width = operand_size;
                if (width != 16 && width != 32 && width != 64) {
                    throw Error("unsupported x86 IMUL width at 0x" + hex_u64(pc));
                }
                if (modrm.operand.is_register) {
                    lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                }
                lines.push_back("mov " + vm_reg(X86_TEMP_A) + ", " +
                                reg_vm(modrm.reg_field));
                lines.push_back("push " + vm_reg(X86_TEMP_A));
                lines.push_back("push " + vm_reg(X86_VAL_REG));
                lines.push_back("mulexts" + std::to_string(width));
                lines.push_back("pop " + vm_reg(X86_TEMP_B));
                lines.push_back("pop " + vm_reg(X86_TEMP_A));
                emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), width);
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
                    if (source_width == 8) {
                        emit_read_byte_reg(modrm.operand.register_index,
                                           modrm.operand.high_byte,
                                           X86_VAL_REG);
                    } else {
                        lines.push_back("mov " + value + ", " +
                                        reg_vm(modrm.operand.register_index));
                        lines.push_back("and " + value + ", " +
                                        hex_imm(bit_mask(source_width)));
                    }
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

            // SSE/SSE2 data movement (MOVUPS/PD/SS/SD, MOVAPS/APD,
            // MOVDQA/DQU, MOVD/MOVQ).
            if (second == 0x10 || second == 0x11 || second == 0x28 ||
                second == 0x29 || second == 0x6F || second == 0x7F) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t reg_xmm = modrm.reg_field;
                bool is_store = second == 0x11 || second == 0x29 ||
                                second == 0x7F;
                bool scalar = (second == 0x10 || second == 0x11) &&
                              (prefixF2 || prefixF3);
                uint32_t scalar_bits = prefixF3 ? 32U : 64U;
                if (scalar) {
                    uint8_t xmm_low = xmm_low_index(reg_xmm);
                    uint8_t xmm_high = xmm_high_index(reg_xmm);
                    if (!is_store) {
                        if (modrm.operand.is_register) {
                            uint8_t src_low =
                                xmm_low_index(modrm.operand.register_index);
                            if (prefixF3) {
                                std::string keep = vm_reg(X86_TEMP_A);
                                std::string value = vm_reg(X86_TEMP_B);
                                lines.push_back("mov " + keep + ", " +
                                                vm_reg(xmm_low));
                                lines.push_back("and " + keep +
                                                ", 0xffffffff00000000");
                                lines.push_back("mov " + value + ", " +
                                                vm_reg(src_low));
                                lines.push_back("and " + value + ", 0xffffffff");
                                lines.push_back("or " + keep + ", " + value);
                                lines.push_back("mov " + vm_reg(xmm_low) + ", " +
                                                keep);
                            } else {
                                lines.push_back("mov " + vm_reg(xmm_low) + ", " +
                                                vm_reg(src_low));
                            }
                        } else {
                            emit_load_scalar_mem(X86_TEMP_A, modrm.operand,
                                                 scalar_bits);
                            lines.push_back("mov " + vm_reg(xmm_low) + ", " +
                                            vm_reg(X86_TEMP_A));
                            lines.push_back("mov " + vm_reg(xmm_high) + ", 0");
                        }
                    } else if (modrm.operand.is_register) {
                        uint8_t dst_low =
                            xmm_low_index(modrm.operand.register_index);
                        lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                        vm_reg(xmm_low));
                    } else {
                        emit_store_scalar_mem(xmm_low, modrm.operand,
                                              scalar_bits);
                    }
                } else if (!is_store) {
                    uint8_t dst_low = xmm_low_index(reg_xmm);
                    uint8_t dst_high = xmm_high_index(reg_xmm);
                    if (modrm.operand.is_register) {
                        uint8_t src_low =
                            xmm_low_index(modrm.operand.register_index);
                        uint8_t src_high =
                            xmm_high_index(modrm.operand.register_index);
                        lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                        vm_reg(src_low));
                        lines.push_back("mov " + vm_reg(dst_high) + ", " +
                                        vm_reg(src_high));
                    } else {
                        emit_load_mem128(dst_low, dst_high, modrm.operand);
                    }
                } else {
                    uint8_t src_low = xmm_low_index(reg_xmm);
                    uint8_t src_high = xmm_high_index(reg_xmm);
                    if (modrm.operand.is_register) {
                        uint8_t dst_low =
                            xmm_low_index(modrm.operand.register_index);
                        uint8_t dst_high =
                            xmm_high_index(modrm.operand.register_index);
                        lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                        vm_reg(src_low));
                        lines.push_back("mov " + vm_reg(dst_high) + ", " +
                                        vm_reg(src_high));
                    } else {
                        emit_store_mem128(src_low, src_high, modrm.operand);
                    }
                }
                return finish(false, false, 0);
            }

            // MOVD/MOVQ between GPR/memory and XMM.
            if (second == 0x6E) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint32_t width = (rex & 8U) ? 64U : 32U;
                if (modrm.operand.is_register) {
                    lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " +
                                    reg_vm(modrm.operand.register_index));
                    if (width == 32) {
                        lines.push_back("and " + vm_reg(X86_VAL_REG) +
                                        ", 0xffffffff");
                    }
                } else {
                    emit_load_scalar_mem(X86_VAL_REG, modrm.operand, width);
                }
                lines.push_back("mov " +
                                vm_reg(xmm_low_index(modrm.reg_field)) + ", " +
                                vm_reg(X86_VAL_REG));
                lines.push_back("mov " +
                                vm_reg(xmm_high_index(modrm.reg_field)) + ", 0");
                return finish(false, false, 0);
            }
            if (second == 0x7E) {
                ModRmDecoded modrm = parse_modrm(rex);
                if (prefixF3) {
                    // MOVQ xmm, xmm/m64
                    uint8_t dst_low = xmm_low_index(modrm.reg_field);
                    uint8_t dst_high = xmm_high_index(modrm.reg_field);
                    if (modrm.operand.is_register) {
                        lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                        vm_reg(xmm_low_index(
                                            modrm.operand.register_index)));
                    } else {
                        emit_load_scalar_mem(dst_low, modrm.operand, 64U);
                    }
                    lines.push_back("mov " + vm_reg(dst_high) + ", 0");
                    return finish(false, false, 0);
                }
                if (prefix66) {
                    uint32_t width = (rex & 8U) ? 64U : 32U;
                    uint8_t src_low = xmm_low_index(modrm.reg_field);
                    if (modrm.operand.is_register) {
                        emit_write_reg(modrm.operand.register_index,
                                       vm_reg(src_low), width);
                    } else {
                        emit_store_scalar_mem(src_low, modrm.operand, width);
                    }
                    return finish(false, false, 0);
                }
                throw Error("unsupported x86-64 0F 7E form at 0x" +
                            hex_u64(pc));
            }
            if (second == 0xD6) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t src_low = xmm_low_index(modrm.reg_field);
                if (modrm.operand.is_register) {
                    uint8_t dst_low =
                        xmm_low_index(modrm.operand.register_index);
                    uint8_t dst_high =
                        xmm_high_index(modrm.operand.register_index);
                    lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                    vm_reg(src_low));
                    lines.push_back("mov " + vm_reg(dst_high) + ", 0");
                } else {
                    emit_store_scalar_mem(src_low, modrm.operand, 64U);
                }
                return finish(false, false, 0);
            }

            // SSE/SSE2 floating-point arithmetic, min/max and sqrt.
            if (second == 0x58 || second == 0x59 || second == 0x5C ||
                second == 0x5E || second == 0x5D || second == 0x5F ||
                second == 0x51) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint64_t ss_sel = 0;
                uint64_t sd_sel = 0;
                uint64_t packed_sel = 0;
                switch (second) {
                    case 0x58: ss_sel = tajimari::vm::ext::AddSS;
                               sd_sel = tajimari::vm::ext::AddSD;
                               packed_sel = tajimari::vm::ext::Add2F; break;
                    case 0x59: ss_sel = tajimari::vm::ext::MulSS;
                               sd_sel = tajimari::vm::ext::MulSD;
                               packed_sel = tajimari::vm::ext::Mul2F; break;
                    case 0x5C: ss_sel = tajimari::vm::ext::SubSS;
                               sd_sel = tajimari::vm::ext::SubSD;
                               packed_sel = tajimari::vm::ext::Sub2F; break;
                    case 0x5E: ss_sel = tajimari::vm::ext::DivSS;
                               sd_sel = tajimari::vm::ext::DivSD;
                               packed_sel = tajimari::vm::ext::Div2F; break;
                    case 0x5D: ss_sel = tajimari::vm::ext::MinSS;
                               sd_sel = tajimari::vm::ext::MinSD;
                               packed_sel = tajimari::vm::ext::Min2F; break;
                    case 0x5F: ss_sel = tajimari::vm::ext::MaxSS;
                               sd_sel = tajimari::vm::ext::MaxSD;
                               packed_sel = tajimari::vm::ext::Max2F; break;
                    default:   ss_sel = tajimari::vm::ext::SqrtSS;
                               sd_sel = tajimari::vm::ext::SqrtSD;
                               packed_sel = tajimari::vm::ext::Sqrt2F; break;
                }
                bool is_unary = second == 0x51;
                bool scalar_single = prefixF3;
                bool scalar_double = prefixF2;
                bool packed_double = prefix66 && !prefixF2 && !prefixF3;
                bool packed_single = !prefix66 && !prefixF2 && !prefixF3;
                uint8_t dest_low = xmm_low_index(modrm.reg_field);
                uint8_t dest_high = xmm_high_index(modrm.reg_field);
                if (scalar_single || scalar_double) {
                    uint8_t src_low = 0;
                    if (modrm.operand.is_register) {
                        src_low =
                            xmm_low_index(modrm.operand.register_index);
                    } else {
                        emit_load_scalar_mem(X86_TEMP_A, modrm.operand,
                                             scalar_single ? 32U : 64U);
                        src_low = X86_TEMP_A;
                    }
                    uint64_t selector = scalar_single ? ss_sel : sd_sel;
                    if (scalar_single) {
                        std::string keep = vm_reg(X86_TEMP_A);
                        std::string result = vm_reg(X86_TEMP_D);
                        lines.push_back("mov " + keep + ", " +
                                        vm_reg(dest_low));
                        if (!is_unary) {
                            lines.push_back("push " + vm_reg(dest_low));
                        }
                        lines.push_back("push " + vm_reg(src_low));
                        lines.push_back("extop " + std::to_string(selector));
                        lines.push_back("pop " + result);
                        lines.push_back("and " + keep +
                                        ", 0xffffffff00000000");
                        lines.push_back("and " + result + ", 0xffffffff");
                        lines.push_back("or " + keep + ", " + result);
                        lines.push_back("mov " + vm_reg(dest_low) + ", " +
                                        keep);
                    } else if (is_unary) {
                        lines.push_back("push " + vm_reg(src_low));
                        lines.push_back("extop " + std::to_string(selector));
                        lines.push_back("pop " + vm_reg(dest_low));
                    } else {
                        emit_extop_binary(selector, dest_low, src_low);
                    }
                } else if (packed_single) {
                    uint8_t src_low = 0;
                    uint8_t src_high = 0;
                    if (modrm.operand.is_register) {
                        src_low =
                            xmm_low_index(modrm.operand.register_index);
                        src_high =
                            xmm_high_index(modrm.operand.register_index);
                    } else {
                        emit_load_mem128(X86_TEMP_A, X86_TEMP_B,
                                         modrm.operand);
                        src_low = X86_TEMP_A;
                        src_high = X86_TEMP_B;
                    }
                    if (is_unary) {
                        lines.push_back("push " + vm_reg(src_low));
                        lines.push_back("push " + vm_reg(src_low));
                        lines.push_back("extop " + std::to_string(packed_sel));
                        lines.push_back("pop " + vm_reg(dest_low));
                        lines.push_back("push " + vm_reg(src_high));
                        lines.push_back("push " + vm_reg(src_high));
                        lines.push_back("extop " + std::to_string(packed_sel));
                        lines.push_back("pop " + vm_reg(dest_high));
                    } else {
                        emit_extop_binary(packed_sel, dest_low, src_low);
                        emit_extop_binary(packed_sel, dest_high, src_high);
                    }
                } else if (packed_double) {
                    uint8_t src_low = 0;
                    uint8_t src_high = 0;
                    if (modrm.operand.is_register) {
                        src_low =
                            xmm_low_index(modrm.operand.register_index);
                        src_high =
                            xmm_high_index(modrm.operand.register_index);
                    } else {
                        emit_load_mem128(X86_TEMP_A, X86_TEMP_B,
                                         modrm.operand);
                        src_low = X86_TEMP_A;
                        src_high = X86_TEMP_B;
                    }
                    if (is_unary) {
                        emit_extop_unary(sd_sel, dest_low, src_low);
                        emit_extop_unary(sd_sel, dest_high, src_high);
                    } else {
                        emit_extop_binary(sd_sel, dest_low, src_low);
                        emit_extop_binary(sd_sel, dest_high, src_high);
                    }
                } else {
                    throw Error("unsupported SSE prefix combination at 0x" +
                                hex_u64(pc));
                }
                return finish(false, false, 0);
            }

            // COMISS/COMISD/UCOMISS/UCOMISD.
            if (second == 0x2E || second == 0x2F) {
                ModRmDecoded modrm = parse_modrm(rex);
                bool double_precision = prefix66 || prefixF2;
                uint32_t width = double_precision ? 64U : 32U;
                uint8_t dest_low = xmm_low_index(modrm.reg_field);
                uint8_t src_low = 0;
                if (modrm.operand.is_register) {
                    src_low = xmm_low_index(modrm.operand.register_index);
                } else {
                    emit_load_scalar_mem(X86_TEMP_A, modrm.operand, width);
                    src_low = X86_TEMP_A;
                }
                lines.push_back("push " + vm_reg(dest_low));
                lines.push_back("push " + vm_reg(src_low));
                lines.push_back("extop " + std::to_string(
                    double_precision ? tajimari::vm::ext::CmpSD
                                     : tajimari::vm::ext::CmpSS));
                return finish(false, false, 0);
            }

            // Scalar FP conversions.
            if (second == 0x5A) {
                ModRmDecoded modrm = parse_modrm(rex);
                bool to_double = prefixF3;
                bool to_single = prefixF2;
                if (!to_double && !to_single) {
                    throw Error("unsupported packed convert at 0x" +
                                hex_u64(pc));
                }
                uint32_t src_width = to_double ? 32U : 64U;
                uint8_t src_low = 0;
                if (modrm.operand.is_register) {
                    src_low = xmm_low_index(modrm.operand.register_index);
                } else {
                    emit_load_scalar_mem(X86_TEMP_A, modrm.operand, src_width);
                    src_low = X86_TEMP_A;
                }
                uint8_t dest_low = xmm_low_index(modrm.reg_field);
                uint64_t selector = to_double ? tajimari::vm::ext::CvtSS2SD
                                              : tajimari::vm::ext::CvtSD2SS;
                if (to_double) {
                    emit_extop_unary(selector, dest_low, src_low);
                } else {
                    std::string keep = vm_reg(X86_TEMP_A);
                    std::string result = vm_reg(X86_TEMP_D);
                    lines.push_back("mov " + keep + ", " + vm_reg(dest_low));
                    lines.push_back("push " + vm_reg(src_low));
                    lines.push_back("extop " + std::to_string(selector));
                    lines.push_back("pop " + result);
                    lines.push_back("and " + keep + ", 0xffffffff00000000");
                    lines.push_back("and " + result + ", 0xffffffff");
                    lines.push_back("or " + keep + ", " + result);
                    lines.push_back("mov " + vm_reg(dest_low) + ", " + keep);
                }
                return finish(false, false, 0);
            }
            if (second == 0x2A) {
                ModRmDecoded modrm = parse_modrm(rex);
                bool to_single = prefixF3;
                bool to_double = prefixF2;
                if (!to_single && !to_double) {
                    throw Error("unsupported CVTSI2 form at 0x" + hex_u64(pc));
                }
                uint32_t width = (rex & 8U) ? 64U : 32U;
                if (modrm.operand.is_register) {
                    lines.push_back("mov " + vm_reg(X86_TEMP_A) + ", " +
                                    reg_vm(modrm.operand.register_index));
                    if (width == 32) {
                        lines.push_back("and " + vm_reg(X86_TEMP_A) +
                                        ", 0xffffffff");
                    }
                } else {
                    emit_load_scalar_mem(X86_TEMP_A, modrm.operand, width);
                }
                uint64_t selector = to_single
                    ? (width == 64 ? tajimari::vm::ext::Cvtsi2SS64
                                   : tajimari::vm::ext::Cvtsi2SS32)
                    : (width == 64 ? tajimari::vm::ext::Cvtsi2SD64
                                   : tajimari::vm::ext::Cvtsi2SD32);
                uint8_t dest_low = xmm_low_index(modrm.reg_field);
                lines.push_back("push " + vm_reg(X86_TEMP_A));
                lines.push_back("extop " + std::to_string(selector));
                if (to_double) {
                    lines.push_back("pop " + vm_reg(dest_low));
                } else {
                    std::string keep = vm_reg(X86_TEMP_A);
                    std::string result = vm_reg(X86_TEMP_D);
                    lines.push_back("pop " + result);
                    lines.push_back("mov " + keep + ", " + vm_reg(dest_low));
                    lines.push_back("and " + keep + ", 0xffffffff00000000");
                    lines.push_back("and " + result + ", 0xffffffff");
                    lines.push_back("or " + keep + ", " + result);
                    lines.push_back("mov " + vm_reg(dest_low) + ", " + keep);
                }
                return finish(false, false, 0);
            }
            if (second == 0x2C || second == 0x2D) {
                ModRmDecoded modrm = parse_modrm(rex);
                bool single = prefixF3;
                bool double_precision = prefixF2;
                if (!single && !double_precision) {
                    throw Error("unsupported CVT round form at 0x" + hex_u64(pc));
                }
                uint32_t src_width = single ? 32U : 64U;
                uint8_t src_low = 0;
                if (modrm.operand.is_register) {
                    src_low = xmm_low_index(modrm.operand.register_index);
                } else {
                    emit_load_scalar_mem(X86_TEMP_A, modrm.operand, src_width);
                    src_low = X86_TEMP_A;
                }
                bool wide_dest = (rex & 8U) != 0;
                uint64_t selector;
                if (second == 0x2C) {
                    selector = single
                        ? (wide_dest ? tajimari::vm::ext::CvttSS2SI64
                                     : tajimari::vm::ext::CvttSS2SI32)
                        : (wide_dest ? tajimari::vm::ext::CvttSD2SI64
                                     : tajimari::vm::ext::CvttSD2SI32);
                } else {
                    selector = single
                        ? (wide_dest ? tajimari::vm::ext::CvtSS2SI64
                                     : tajimari::vm::ext::CvtSS2SI32)
                        : (wide_dest ? tajimari::vm::ext::CvtSD2SI64
                                     : tajimari::vm::ext::CvtSD2SI32);
                }
                lines.push_back("push " + vm_reg(src_low));
                lines.push_back("extop " + std::to_string(selector));
                lines.push_back("pop " + vm_reg(X86_TEMP_D));
                emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_D),
                               wide_dest ? 64U : 32U);
                return finish(false, false, 0);
            }

            // SSE/SSE2 128-bit bitwise operations.
            if (second == 0x54 || second == 0x55 || second == 0x56 ||
                second == 0x57 || second == 0xDB || second == 0xDF ||
                second == 0xEB || second == 0xEF) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t src_low = 0;
                uint8_t src_high = 0;
                if (modrm.operand.is_register) {
                    src_low = xmm_low_index(modrm.operand.register_index);
                    src_high = xmm_high_index(modrm.operand.register_index);
                } else {
                    emit_load_mem128(X86_TEMP_A, X86_TEMP_B, modrm.operand);
                    src_low = X86_TEMP_A;
                    src_high = X86_TEMP_B;
                }
                uint8_t dst_low = xmm_low_index(modrm.reg_field);
                uint8_t dst_high = xmm_high_index(modrm.reg_field);
                bool is_and = second == 0x54 || second == 0xDB;
                bool is_andn = second == 0x55 || second == 0xDF;
                bool is_or = second == 0x56 || second == 0xEB;
                bool is_xor = second == 0x57 || second == 0xEF;
                auto apply_half = [&](uint8_t dst_vm, uint8_t src_vm) {
                    if (is_xor) {
                        lines.push_back("xor " + vm_reg(dst_vm) + ", " +
                                        vm_reg(src_vm));
                    } else if (is_and) {
                        lines.push_back("and " + vm_reg(dst_vm) + ", " +
                                        vm_reg(src_vm));
                    } else if (is_or) {
                        lines.push_back("or " + vm_reg(dst_vm) + ", " +
                                        vm_reg(src_vm));
                    } else if (is_andn) {
                        std::string temp = vm_reg(X86_TEMP_D);
                        lines.push_back("mov " + temp + ", " +
                                        vm_reg(dst_vm));
                        lines.push_back("nor " + temp + ", 0");
                        lines.push_back("and " + temp + ", " +
                                        vm_reg(src_vm));
                        lines.push_back("mov " + vm_reg(dst_vm) + ", " +
                                        temp);
                    }
                };
                apply_half(dst_low, src_low);
                apply_half(dst_high, src_high);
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

        // MOV r8, imm8 (B0+r .. B7).
        if (opcode >= 0xB0 && opcode <= 0xB7) {
            uint8_t raw = static_cast<uint8_t>(opcode - 0xB0);
            bool high_byte = !rex_seen && raw >= 4U && raw <= 7U;
            uint8_t destination =
                static_cast<uint8_t>(raw | ((rex & 1U) ? 8U : 0U));
            uint64_t value = byte_at(pc + len);
            ++len;
            if (high_byte) {
                emit_write_byte_reg(destination, true, hex_imm(value));
            } else {
                emit_write_reg_imm(destination, value, 8);
            }
            return finish(false, false, 0);
        }

        // CBW / CWDE / CDQE and CWD / CDQ / CQO.
        if (opcode == 0x98) {
            uint32_t width = operand_size;
            std::string value = vm_reg(X86_VAL_REG);
            lines.push_back("mov " + value + ", " + reg_vm(0));
            if (width == 16) {
                lines.push_back("shl " + value + ", 56");
                lines.push_back("sar " + value + ", 56");
                emit_write_reg(0, value, 16);
            } else if (width == 32) {
                lines.push_back("shl " + value + ", 48");
                lines.push_back("sar " + value + ", 48");
                emit_write_reg(0, value, 32);
            } else {
                lines.push_back("shl " + value + ", 32");
                lines.push_back("sar " + value + ", 32");
                emit_write_reg(0, value, 64);
            }
            return finish(false, false, 0);
        }
        if (opcode == 0x99) {
            uint32_t width = operand_size;
            std::string value = vm_reg(X86_VAL_REG);
            lines.push_back("mov " + value + ", " + reg_vm(0));
            if (width == 16) {
                lines.push_back("shl " + value + ", 48");
                lines.push_back("sar " + value + ", 63");
                emit_write_reg(2, value, 16);
            } else if (width == 32) {
                lines.push_back("shl " + value + ", 32");
                lines.push_back("sar " + value + ", 63");
                emit_write_reg(2, value, 32);
            } else {
                lines.push_back("sar " + value + ", 63");
                emit_write_reg(2, value, 64);
            }
            return finish(false, false, 0);
        }

        // LEAVE: RSP = RBP; RBP = POP().
        if (opcode == 0xC9) {
            std::string temp = vm_reg(X86_TEMP_A);
            lines.push_back("mov " + vm_reg(4) + ", " + vm_reg(5));
            lines.push_back("load64 " + temp + ", " + vm_reg(4) + ", " +
                            vm_reg(X86_ZERO_REG));
            lines.push_back("add " + vm_reg(4) + ", 8");
            lines.push_back("mov " + vm_reg(5) + ", " + temp);
            return finish(false, false, 0);
        }

        // XCHG rAX, r (90+r) and XCHG r/m, r (86/87).
        if (opcode >= 0x90 && opcode <= 0x97) {
            uint8_t reg = static_cast<uint8_t>(
                (opcode - 0x90) | ((rex & 1U) ? 8U : 0U));
            uint32_t width = operand_size;
            if (reg == 0) {
                lines.push_back("nop");
            } else {
                std::string first = vm_reg(X86_TEMP_A);
                std::string second = vm_reg(X86_TEMP_B);
                lines.push_back("mov " + first + ", " + reg_vm(0));
                lines.push_back("mov " + second + ", " + reg_vm(reg));
                emit_write_reg(0, second, width);
                emit_write_reg(reg, first, width);
            }
            return finish(false, false, 0);
        }
        if (opcode == 0x86 || opcode == 0x87) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = opcode == 0x86 ? 8U : operand_size;
            if (width == 8) {
                if (modrm.operand.is_register) {
                    emit_read_byte_reg(modrm.operand.register_index,
                                       modrm.operand.high_byte, X86_TEMP_A);
                    emit_read_byte_reg(modrm.reg_field,
                                       modrm.reg_field_high_byte, X86_TEMP_B);
                    emit_write_byte_reg(modrm.operand.register_index,
                                        modrm.operand.high_byte,
                                        vm_reg(X86_TEMP_B));
                    emit_write_byte_reg(modrm.reg_field,
                                        modrm.reg_field_high_byte,
                                        vm_reg(X86_TEMP_A));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, 8U);
                    emit_read_byte_reg(modrm.reg_field,
                                       modrm.reg_field_high_byte, X86_TEMP_B);
                    emit_store_vm_reg(X86_TEMP_B, modrm.operand, 8U);
                    emit_write_byte_reg(modrm.reg_field,
                                        modrm.reg_field_high_byte,
                                        vm_reg(X86_VAL_REG));
                }
            } else if (modrm.operand.is_register) {
                std::string first = vm_reg(X86_TEMP_A);
                std::string second = vm_reg(X86_TEMP_B);
                lines.push_back("mov " + first + ", " +
                                reg_vm(modrm.operand.register_index));
                lines.push_back("mov " + second + ", " +
                                reg_vm(modrm.reg_field));
                emit_write_reg(modrm.operand.register_index, second, width);
                emit_write_reg(modrm.reg_field, first, width);
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                emit_store_vm_reg(modrm.reg_field, modrm.operand, width);
                emit_write_reg(modrm.reg_field, vm_reg(X86_VAL_REG), width);
            }
            return finish(false, false, 0);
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
            if (width == 8) {
                if (opcode == 0x88) {
                    // MOV r/m8, r8.
                    if (modrm.operand.is_register) {
                        emit_read_byte_reg(modrm.reg_field,
                                           modrm.reg_field_high_byte,
                                           X86_TEMP_A);
                        emit_write_byte_reg(modrm.operand.register_index,
                                            modrm.operand.high_byte,
                                            vm_reg(X86_TEMP_A));
                    } else {
                        emit_read_byte_reg(modrm.reg_field,
                                           modrm.reg_field_high_byte,
                                           X86_VAL_REG);
                        emit_store_vm_reg(X86_VAL_REG, modrm.operand, 8U);
                    }
                } else {
                    // MOV r8, r/m8.
                    if (modrm.operand.is_register) {
                        emit_read_byte_reg(modrm.operand.register_index,
                                           modrm.operand.high_byte,
                                           X86_VAL_REG);
                    } else {
                        emit_load_mem_value(X86_VAL_REG, modrm.operand, 8U);
                    }
                    emit_write_byte_reg(modrm.reg_field,
                                        modrm.reg_field_high_byte,
                                        vm_reg(X86_VAL_REG));
                }
                return finish(false, false, 0);
            }

            if (opcode == 0x89) {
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
            uint32_t width = operand_size;
            uint64_t value = 0;
            if (width == 16) {
                value = static_cast<uint16_t>(byte_at(pc + len)) |
                        (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                len += 2;
            } else {
                int32_t imm = static_cast<int32_t>(
                    x86_read_u32(target, info, pc + len));
                len += 4;
                value = static_cast<uint64_t>(static_cast<int64_t>(imm));
            }
            if (modrm.operand.is_register) {
                emit_write_reg_imm(modrm.operand.register_index, value, width);
            } else {
                lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " + hex_imm(value));
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
            return finish(false, false, 0);
        }

        if (opcode == 0xC6) {  // MOV r/m8, imm8
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector != 0) {
                throw Error("unsupported C6 selector at 0x" + hex_u64(pc));
            }
            uint64_t value = byte_at(pc + len);
            ++len;
            if (modrm.operand.is_register) {
                if (modrm.operand.high_byte) {
                    emit_write_byte_reg(modrm.operand.register_index, true,
                                        hex_imm(value));
                } else {
                    emit_write_reg_imm(modrm.operand.register_index, value, 8);
                }
            } else {
                lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " + hex_imm(value));
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, 8);
            }
            return finish(false, false, 0);
        }

        // IMUL r, r/m, imm8/imm32 (two/three-operand forms).
        if (opcode == 0x69 || opcode == 0x6B) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = operand_size;
            if (width != 16 && width != 32 && width != 64) {
                throw Error("unsupported x86 IMUL width at 0x" + hex_u64(pc));
            }
            uint64_t imm = 0;
            if (opcode == 0x69 && width == 16) {
                imm = static_cast<uint16_t>(byte_at(pc + len)) |
                      (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                len += 2;
            } else if (opcode == 0x69) {
                int32_t value = static_cast<int32_t>(
                    x86_read_u32(target, info, pc + len));
                len += 4;
                imm = static_cast<uint64_t>(static_cast<int64_t>(value));
            } else {
                int8_t value = static_cast<int8_t>(byte_at(pc + len));
                ++len;
                imm = static_cast<uint64_t>(static_cast<int64_t>(value));
            }
            std::string source = vm_reg(X86_VAL_REG);
            if (modrm.operand.is_register) {
                lines.push_back("mov " + source + ", " +
                                reg_vm(modrm.operand.register_index));
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
            }
            lines.push_back("push " + source);
            lines.push_back("push " + hex_imm(imm));
            lines.push_back("mulexts" + std::to_string(width));
            lines.push_back("pop " + vm_reg(X86_TEMP_B));
            lines.push_back("pop " + vm_reg(X86_TEMP_A));
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), width);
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
                emit_shift_imm(mnemonic, modrm, width, count);
            } else if (opcode == 0xD0 || opcode == 0xD1) {
                emit_shift_imm(mnemonic, modrm, width, 1);
            } else {
                lines.push_back("mov " + vm_reg(X86_EXTRA_REG) + ", " +
                                vm_reg(1));
                lines.push_back("and " + vm_reg(X86_EXTRA_REG) + ", " +
                                hex_imm(width - 1U));
                emit_shift_reg(mnemonic, modrm, width, X86_EXTRA_REG);
            }
            return finish(false, false, 0);
        }

        // Immediate arithmetic group 80/81/83.
        if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode == 0x80) ? 8U : operand_size;
            uint8_t selector = modrm.selector;
            uint64_t imm = 0;
            if (opcode == 0x81 && width == 16) {
                imm = static_cast<uint16_t>(byte_at(pc + len)) |
                      (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                len += 2;
            } else if (opcode == 0x81) {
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
                if (modrm.operand.is_register && width == 8 &&
                    modrm.operand.high_byte) {
                    emit_read_byte_reg(modrm.operand.register_index, true,
                                       X86_VAL_REG);
                    emit_compare_imm(X86_VAL_REG, imm, width);
                } else if (modrm.operand.is_register) {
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
                case 2: mnemonic = "adc"; break;
                case 3: mnemonic = "sbb"; break;
                case 4: mnemonic = "and"; break;
                case 5: mnemonic = "sub"; break;
                case 6: mnemonic = "xor"; break;
                default:
                    throw Error("unsupported x86 arithmetic selector at 0x" +
                                hex_u64(pc));
            }

            if (modrm.operand.is_register && width == 8 &&
                modrm.operand.high_byte) {
                emit_read_byte_reg(modrm.operand.register_index, true,
                                   X86_VAL_REG);
                emit_binary_imm(mnemonic, X86_VAL_REG, imm, width, true, false);
                emit_write_byte_reg(modrm.operand.register_index, true,
                                    vm_reg(X86_VAL_REG));
            } else if (modrm.operand.is_register) {
                emit_binary_imm(mnemonic, modrm.operand.register_index,
                                imm, width, true, true);
            } else {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                emit_binary_imm(mnemonic, X86_VAL_REG, imm, width, true, false);
                emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
            }
            return finish(false, false, 0);
        }

        // Accumulator immediate forms: 04/05 ADD, 0C/0D OR, 24/25 AND,
        // 2C/2D SUB, 34/35 XOR, 3C/3D CMP (AL/rAX, imm8/imm32).
        {
            uint8_t base_opcode = static_cast<uint8_t>(opcode & 0xFEU);
            std::string accumulator_op;
            if (base_opcode == 0x04) accumulator_op = "add";
            else if (base_opcode == 0x0C) accumulator_op = "or";
            else if (base_opcode == 0x14) accumulator_op = "adc";
            else if (base_opcode == 0x1C) accumulator_op = "sbb";
            else if (base_opcode == 0x24) accumulator_op = "and";
            else if (base_opcode == 0x2C) accumulator_op = "sub";
            else if (base_opcode == 0x34) accumulator_op = "xor";
            else if (base_opcode == 0x3C) accumulator_op = "cmp";
            bool byte_form = (opcode & 1U) == 0;
            if (!accumulator_op.empty() &&
                (byte_form || opcode == base_opcode + 1)) {
                uint32_t width = byte_form ? 8U : operand_size;
                uint64_t imm = 0;
                if (byte_form) {
                    imm = byte_at(pc + len);
                    ++len;
                } else if (operand_size == 16) {
                    imm = static_cast<uint16_t>(byte_at(pc + len)) |
                          (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                    len += 2;
                } else {
                    int32_t value = static_cast<int32_t>(
                        x86_read_u32(target, info, pc + len));
                    len += 4;
                    imm = width == 64
                        ? static_cast<uint64_t>(static_cast<int64_t>(value))
                        : static_cast<uint32_t>(value);
                }
                if (accumulator_op == "cmp") {
                    emit_compare_imm(0, imm, width);
                } else {
                    emit_binary_imm(accumulator_op, 0, imm, width, true, true);
                }
                return finish(false, false, 0);
            }
        }

        // Register/memory arithmetic, compare, and test opcodes.
        auto decode_arithmetic_op = [&](uint8_t opcode_value) -> std::string {
            switch (opcode_value) {
                case 0x00: case 0x01: case 0x02: case 0x03: return "add";
                case 0x10: case 0x11: case 0x12: case 0x13: return "adc";
                case 0x18: case 0x19: case 0x1A: case 0x1B: return "sbb";
                case 0x28: case 0x29: case 0x2A: case 0x2B: return "sub";
                case 0x30: case 0x31: case 0x32: case 0x33: return "xor";
                case 0x08: case 0x09: case 0x0A: case 0x0B: return "or";
                case 0x20: case 0x21: case 0x22: case 0x23: return "and";
                default: return "";
            }
        };

        std::string arithmetic = decode_arithmetic_op(opcode);
        if (!arithmetic.empty()) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode & 1U) == 0 ? 8U : operand_size;
            bool dest_is_regfield = (opcode & 0x02U) != 0;
            bool byte_wide = width == 8;

            if (dest_is_regfield) {
                uint8_t dest = modrm.reg_field;
                bool dest_high = byte_wide && modrm.reg_field_high_byte;
                uint8_t src_vm = modrm.operand.is_register
                    ? modrm.operand.register_index : X86_VAL_REG;
                if (modrm.operand.is_register) {
                    if (byte_wide && modrm.operand.high_byte) {
                        emit_read_byte_reg(modrm.operand.register_index, true,
                                           X86_TEMP_B);
                        src_vm = X86_TEMP_B;
                    }
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                }
                if (dest_high) {
                    emit_read_byte_reg(dest, true, X86_TEMP_A);
                    emit_binary_vm(arithmetic, X86_TEMP_A, src_vm, width,
                                   true, false);
                    emit_write_byte_reg(dest, true, vm_reg(X86_TEMP_A));
                } else {
                    emit_binary_vm(arithmetic, dest, src_vm, width, true, true);
                }
            } else {
                bool dest_high = byte_wide && modrm.operand.is_register &&
                                 modrm.operand.high_byte;
                uint8_t src_vm = modrm.reg_field;
                if (byte_wide && modrm.reg_field_high_byte) {
                    emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_B);
                    src_vm = X86_TEMP_B;
                }
                if (modrm.operand.is_register) {
                    if (dest_high) {
                        emit_read_byte_reg(modrm.operand.register_index, true,
                                           X86_TEMP_A);
                        emit_binary_vm(arithmetic, X86_TEMP_A, src_vm, width,
                                       true, false);
                        emit_write_byte_reg(modrm.operand.register_index, true,
                                            vm_reg(X86_TEMP_A));
                    } else {
                        emit_binary_vm(arithmetic,
                                       modrm.operand.register_index, src_vm,
                                       width, true, true);
                    }
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_vm(arithmetic, X86_VAL_REG, src_vm, width,
                                   true, false);
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
            }
            return finish(false, false, 0);
        }

        if (opcode == 0x38 || opcode == 0x39 ||
            opcode == 0x3A || opcode == 0x3B) {  // CMP (byte and word/dword/qword)
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode == 0x38 || opcode == 0x3A) ? 8U : operand_size;
            bool byte_wide = width == 8;
            uint8_t reg_vm_index = modrm.reg_field;
            uint8_t rm_vm_index = modrm.operand.is_register
                ? modrm.operand.register_index : X86_VAL_REG;
            if (byte_wide && modrm.operand.is_register &&
                modrm.operand.high_byte) {
                emit_read_byte_reg(modrm.operand.register_index, true,
                                   X86_TEMP_B);
                rm_vm_index = X86_TEMP_B;
            } else if (!modrm.operand.is_register) {
                emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
            }
            if (byte_wide && modrm.reg_field_high_byte) {
                emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_A);
                reg_vm_index = X86_TEMP_A;
            }
            if (opcode == 0x39 || opcode == 0x38) {
                emit_compare_vm(rm_vm_index, reg_vm_index, width);
            } else {
                emit_compare_vm(reg_vm_index, rm_vm_index, width);
            }
            return finish(false, false, 0);
        }

        if (opcode == 0xA8 || opcode == 0xA9) {  // TEST AL/rAX, imm
            uint32_t width = opcode == 0xA8 ? 8U : operand_size;
            uint64_t imm = 0;
            if (opcode == 0xA8) {
                imm = byte_at(pc + len);
                ++len;
            } else if (operand_size == 16) {
                imm = static_cast<uint16_t>(byte_at(pc + len)) |
                      (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                len += 2;
            } else {
                int32_t value =
                    static_cast<int32_t>(x86_read_u32(target, info, pc + len));
                len += 4;
                imm = width == 64
                    ? static_cast<uint64_t>(static_cast<int64_t>(value))
                    : static_cast<uint32_t>(value);
            }
            uint64_t mask = bit_mask(width);
            std::string value = vm_reg(X86_VAL_REG);
            lines.push_back("mov " + value + ", " + reg_vm(0));
            lines.push_back("and " + value + ", " + hex_imm(imm & mask));
            emit_flag_zero(X86_VAL_REG, width);
            return finish(false, false, 0);
        }

        if (opcode == 0x84 || opcode == 0x85) {  // TEST r/m, reg (byte and wider)
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = opcode == 0x84 ? 8U : operand_size;
            std::string value = vm_reg(X86_VAL_REG);
            if (width == 8) {
                load_byte_operand(modrm.operand, X86_VAL_REG);
                if (modrm.reg_field_high_byte) {
                    emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_B);
                    lines.push_back("and " + value + ", " +
                                    vm_reg(X86_TEMP_B));
                } else {
                    lines.push_back("and " + value + ", " +
                                    reg_vm(modrm.reg_field));
                }
                lines.push_back("and " + value + ", 0xff");
                emit_flag_zero(X86_VAL_REG, 8);
                return finish(false, false, 0);
            }
            if (modrm.operand.is_register) {
                lines.push_back("mov " + value + ", " +
                                reg_vm(modrm.operand.register_index));
                if (width == 32) {
                    lines.push_back("and " + value + ", 0xffffffff");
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

        // FE group: INC/DEC r/m8.
        if (opcode == 0xFE) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint8_t selector = modrm.selector;
            if (selector != 0 && selector != 1) {
                throw Error("unsupported FE selector at 0x" + hex_u64(pc));
            }
            emit_incdec(selector == 0 ? "inc" : "dec", modrm, 8U);
            return finish(false, false, 0);
        }

        // FF group: inc, dec, indirect call, indirect jump, push.
        if (opcode == 0xFF) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint8_t selector = modrm.selector;
            uint32_t width = operand_size;

            if (selector == 0 || selector == 1) {
                emit_incdec(selector == 0 ? "inc" : "dec", modrm, width);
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

        if (opcode == 0xF6 || opcode == 0xF7) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint8_t selector = modrm.selector;
            uint32_t width = opcode == 0xF6 ? 8U : operand_size;
            if (selector == 0 || selector == 1) {
                // TEST r/m, imm.
                uint64_t imm = 0;
                if (opcode == 0xF6) {
                    imm = byte_at(pc + len);
                    ++len;
                } else if (operand_size == 16) {
                    imm = static_cast<uint16_t>(byte_at(pc + len)) |
                          (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
                    len += 2;
                } else {
                    int32_t value = static_cast<int32_t>(
                        x86_read_u32(target, info, pc + len));
                    len += 4;
                    imm = width == 64
                        ? static_cast<uint64_t>(static_cast<int64_t>(value))
                        : static_cast<uint32_t>(value);
                }
                std::string value = vm_reg(X86_VAL_REG);
                if (width == 8) {
                    load_byte_operand(modrm.operand, X86_VAL_REG);
                } else if (modrm.operand.is_register) {
                    lines.push_back("mov " + value + ", " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                }
                uint64_t mask = bit_mask(width);
                lines.push_back("and " + value + ", " + hex_imm(imm & mask));
                emit_flag_zero(X86_VAL_REG, width);
                return finish(false, false, 0);
            }
            auto apply_unary = [&](const std::string& op_name,
                                   bool update_flags) {
                if (modrm.operand.is_register && width == 8 &&
                    modrm.operand.high_byte) {
                    emit_read_byte_reg(modrm.operand.register_index, true,
                                       X86_VAL_REG);
                    emit_binary_imm(op_name, X86_VAL_REG, 0ULL, width,
                                    update_flags, false);
                    emit_write_byte_reg(modrm.operand.register_index, true,
                                        vm_reg(X86_VAL_REG));
                } else if (modrm.operand.is_register) {
                    emit_binary_imm(op_name, modrm.operand.register_index,
                                    0ULL, width, update_flags, true);
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, width);
                    emit_binary_imm(op_name, X86_VAL_REG, 0ULL, width,
                                    update_flags, false);
                    emit_store_vm_reg(X86_VAL_REG, modrm.operand, width);
                }
            };
            if (selector == 2) {
                // NOT x == NOR x, 0; x86 NOT does not modify flags.
                apply_unary("nor", false);
                return finish(false, false, 0);
            }
            if (selector == 3) {
                // NEG x == 0 - x
                if (modrm.operand.is_register && width == 8 &&
                    modrm.operand.high_byte) {
                    emit_read_byte_reg(modrm.operand.register_index, true,
                                       X86_TEMP_B);
                    lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", 0");
                    emit_binary_vm("sub", X86_VAL_REG, X86_TEMP_B, width,
                                   true, false);
                    emit_write_byte_reg(modrm.operand.register_index, true,
                                        vm_reg(X86_VAL_REG));
                } else if (modrm.operand.is_register) {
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
                    emit_store_vm_reg(X86_EXTRA_REG, modrm.operand, width);
                }
                return finish(false, false, 0);
            }
            if (selector >= 4 && selector <= 7) {
                bool is_signed = selector == 5 || selector == 7;
                bool is_divide = selector >= 6;
                std::string width_text = std::to_string(width);
                if (width == 8) {
                    load_byte_operand(modrm.operand, X86_TEMP_A);
                } else if (modrm.operand.is_register) {
                    lines.push_back("mov " + vm_reg(X86_TEMP_A) + ", " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_TEMP_A, modrm.operand, width);
                }
                std::string op_name = (is_divide ? "divext" : "mulext") +
                    std::string(is_signed ? "s" : "u") + width_text;
                if (!is_divide) {
                    if (width == 64 || width == 32) {
                        lines.push_back("push " + reg_vm(0));
                        lines.push_back("push " + vm_reg(X86_TEMP_A));
                        lines.push_back(op_name);
                        lines.push_back("pop " + reg_vm(2));
                        lines.push_back("pop " + reg_vm(0));
                    } else if (width == 16) {
                        lines.push_back("push " + reg_vm(0));
                        lines.push_back("push " + vm_reg(X86_TEMP_A));
                        lines.push_back(op_name);
                        lines.push_back("pop " + vm_reg(X86_TEMP_B));
                        lines.push_back("pop " + vm_reg(X86_TEMP_A));
                        emit_write_reg(2, vm_reg(X86_TEMP_B), 16);
                        emit_write_reg(0, vm_reg(X86_TEMP_A), 16);
                    } else {
                        lines.push_back("push " + reg_vm(0));
                        lines.push_back("push " + vm_reg(X86_TEMP_A));
                        lines.push_back(op_name);
                        lines.push_back("pop " + vm_reg(X86_TEMP_B));
                        lines.push_back("pop " + vm_reg(X86_TEMP_A));
                        lines.push_back("shl " + vm_reg(X86_TEMP_B) + ", 8");
                        lines.push_back("or " + vm_reg(X86_TEMP_B) + ", " +
                                        vm_reg(X86_TEMP_A));
                        emit_write_reg(0, vm_reg(X86_TEMP_B), 16);
                    }
                } else if (width == 64 || width == 32) {
                    lines.push_back("push " + reg_vm(2));
                    lines.push_back("push " + reg_vm(0));
                    lines.push_back("push " + vm_reg(X86_TEMP_A));
                    lines.push_back(op_name);
                    lines.push_back("pop " + reg_vm(2));
                    lines.push_back("pop " + reg_vm(0));
                } else if (width == 16) {
                    lines.push_back("push " + reg_vm(2));
                    lines.push_back("push " + reg_vm(0));
                    lines.push_back("push " + vm_reg(X86_TEMP_A));
                    lines.push_back(op_name);
                    lines.push_back("pop " + vm_reg(X86_TEMP_B));
                    lines.push_back("pop " + vm_reg(X86_TEMP_A));
                    emit_write_reg(2, vm_reg(X86_TEMP_B), 16);
                    emit_write_reg(0, vm_reg(X86_TEMP_A), 16);
                } else {
                    lines.push_back("mov " + vm_reg(X86_TEMP_B) + ", " +
                                    reg_vm(0));
                    lines.push_back("and " + vm_reg(X86_TEMP_B) + ", 0xff");
                    lines.push_back("mov " + vm_reg(X86_TEMP_C) + ", " +
                                    reg_vm(0));
                    lines.push_back("shr " + vm_reg(X86_TEMP_C) + ", 8");
                    lines.push_back("and " + vm_reg(X86_TEMP_C) + ", 0xff");
                    lines.push_back("push " + vm_reg(X86_TEMP_C));
                    lines.push_back("push " + vm_reg(X86_TEMP_B));
                    lines.push_back("push " + vm_reg(X86_TEMP_A));
                    lines.push_back(op_name);
                    lines.push_back("pop " + vm_reg(X86_TEMP_D));
                    lines.push_back("pop " + vm_reg(X86_TEMP_A));
                    lines.push_back("shl " + vm_reg(X86_TEMP_D) + ", 8");
                    lines.push_back("or " + vm_reg(X86_TEMP_D) + ", " +
                                    vm_reg(X86_TEMP_A));
                    emit_write_reg(0, vm_reg(X86_TEMP_D), 16);
                }
                return finish(false, false, 0);
            }

            throw Error("unsupported F6/F7 selector at 0x" + hex_u64(pc));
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

    std::vector<uint64_t> offsets =
        discover_function_offsets(info, blocks, decoded_addresses, ranges);
    std::unordered_set<uint64_t> entry_addresses;
    entry_addresses.reserve(offsets.size());
    for (uint64_t offset : offsets) {
        entry_addresses.insert(info.image_base + offset);
    }

    std::string script;
    script.reserve(blocks.size() * 16);

    for (const X86Block& block : blocks) {
        script += branch_label(block.address) + ":\n";
        if (entry_addresses.find(block.address) != entry_addresses.end()) {
            script += "mov r" + std::to_string(X86_ZERO_REG) + ", 0\n";
        }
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
    std::vector<BundleEntry> entries = make_bundle_entries(info, offsets, assembled);

    std::string entry_label = branch_label(info.entry_point);
    auto entry_it = assembled.labels.find(entry_label);
    if (entry_it == assembled.labels.end()) {
        throw Error("x86-64 entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.program.entry = entry_it->second;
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
