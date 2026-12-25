#include "tajimari/targetvm.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if !defined(_WIN32)
#include <dlfcn.h>
#endif

#include "tajimari/base.hpp"
#include "tajimari/platform.hpp"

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

    // RET / RETAA / RETAB (pointer authentication is not enforced by the VM)
    if (word == 0xD65F03C0U || word == 0xD65F0BFFU || word == 0xD65F0FFFU) {
        lines.push_back("ret r0");
        return pc + 4;
    }

    // NOP, pointer-authentication prologue/epilogue markers and BTI landing
    // pads. They are all no-ops in the interpreted execution model.
    if (word == 0xD503201FU || word == 0xD503233FU ||
        word == 0xD50323BFU || word == 0xD503237FU ||
        word == 0xD50323FFU || word == 0xD503241FU ||
        word == 0xD503245FU || word == 0xD503249FU ||
        word == 0xD50324DFU) {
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
            bool target_in_text = false;
            for (const binary::Section& section : info.sections) {
                if (!section.executable ||
                    (section.name != ".text" && section.name != "__text")) {
                    continue;
                }
                uint64_t section_size =
                    section.file_size != 0 ? section.file_size : section.size;
                if (target >= section.address &&
                    target < section.address + section_size) {
                    target_in_text = true;
                    break;
                }
            }
            if (target_in_text) {
                required_label = branch_label(target);
                lines.push_back("jmp " + required_label);
            } else {
                // Tail branch to native code outside the virtualized section
                // (e.g., an ELF PLT stub or CRT helper): invoke it through the
                // native bridge and return its result.
                uint64_t offset = target - info.image_base;
                lines.push_back("callnative " + hex_imm(offset));
                lines.push_back("ret r0");
            }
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

    // TBZ / TBNZ W/X: top byte 0x36/0x37 (W) or 0xB6/0xB7 (X), imm14 [18:5],
    // bit index [23:19] plus bit31 as bit 5 for 64-bit registers.
    if (top == 0x36U || top == 0x37U || top == 0xB6U || top == 0xB7U) {
        bool is_x = top == 0xB6U || top == 0xB7U;
        uint8_t reg = static_cast<uint8_t>(word & 31U);
        uint32_t imm14 = (word >> 5) & 0x3FFFU;
        int64_t imm = static_cast<int64_t>(imm14);
        if (imm & (1LL << 13)) {
            imm -= (1LL << 14);
        }
        uint32_t bit = ((word >> 19) & 31U) | (is_x ? 32U : 0U);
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
        lines.push_back(((top & 0x7FU) == 0x36U ? "je " : "jne ") + taken_label);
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

    // BRK #imm: debug breakpoint / unreachable trap marker.
    if ((word & 0xFFE0001FU) == 0xD4200000U) {
        lines.push_back("trap");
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

    // ADD/SUB shifted register forms with any LSL/LSR/ASR/ROR immediate,
    // including ADDS/SUBS CMP/CMN aliases. Encoding: sf op S 01011 shift 0
    // Rm imm6 Rn Rd.
    if (((word >> 24) & 0x1FU) == 0x0BU && ((word >> 21) & 1U) == 0) {
        bool is_w = (word >> 31) == 0;
        bool is_sub = ((word >> 30) & 1U) != 0;
        bool sets_flags = ((word >> 29) & 1U) != 0;
        uint32_t shift = (word >> 22) & 3U;
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint32_t imm6 = (word >> 10) & 0x3FU;
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        if (imm6 >= (is_w ? 32U : 64U)) {
            throw Error("invalid ARM64 add/sub shift amount at 0x" + hex_u64(pc));
        }

        std::string temp = vm_reg(ARM_TEMP_REG);
        lines.push_back("mov " + temp + ", " +
                        vm_reg(arm_data_index(rm, false)));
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

        uint8_t src_n = arm_data_index(rn, false);
        std::string src_n_name = vm_reg(src_n);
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

        uint8_t dst_idx = rd == 31 ? ARM_DISCARD_REG : rd;
        std::string dst = vm_reg(dst_idx);
        std::string op = is_sub ? "sub" : "add";
        if (dst_idx == src_n) {
            lines.push_back(op + " " + dst + ", " + temp);
        } else {
            lines.push_back("mov " + dst + ", " + src_n_name);
            lines.push_back(op + " " + dst + ", " + temp);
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

    // CCMP / CCMN (conditional compare, immediate and register forms).
    if ((word & 0x3FE00410U) == 0x3A400000U) {
        bool is_w = (word >> 31) == 0;
        bool is_sub = ((word >> 30) & 1U) != 0;  // CCMP subtract / CCMN add
        bool is_immediate = ((word >> 11) & 1U) != 0;
        uint8_t operand_field = static_cast<uint8_t>((word >> 16) & 31U);
        int condition = static_cast<int>((word >> 12) & 0x0FU);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint32_t nzcv = word & 0x0FU;
        CondBranch cond = decode_cond(condition);
        if (cond == CondBranch::Unknown) {
            throw Error("unsupported CCMP condition cond=" +
                        std::to_string(condition) + " at 0x" + hex_u64(pc));
        }
        uint64_t packed_nzcv =
            (((nzcv >> 3) & 1U) << 3) |  // N -> sign
            (((nzcv >> 2) & 1U) << 2) |  // Z -> zero
            (((nzcv >> 1) & 1U) << 0) |  // C -> x86 carry
            (((nzcv >> 1) & 1U) << 4) |  // C -> ARM carry
            (((nzcv >> 0) & 1U) << 1);   // V -> overflow
        std::string execute_label = "CCMP_" + hex_u64(pc) + "_exec";
        std::string end_label = "CCMP_" + hex_u64(pc) + "_end";
        if (cond != CondBranch::Jmp) {
            lines.push_back(cond_mnemonic(cond) + " " + execute_label);
            lines.push_back("push " + std::to_string(packed_nzcv));
            lines.push_back("popflags");
            lines.push_back("jmp " + end_label);
            lines.push_back(execute_label + ":");
        }
        std::string temp = vm_reg(ARM_TEMP_REG);
        lines.push_back("mov " + temp + ", " +
                        arm_data_reg(rn, false));
        std::string flag_op =
            std::string(is_sub ? "subf" : "addf") + (is_w ? "32" : "64");
        if (is_immediate) {
            lines.push_back(flag_op + " " + temp + ", " +
                            hex_imm(static_cast<uint64_t>(operand_field)));
        } else {
            lines.push_back(flag_op + " " + temp + ", " +
                            arm_data_reg(operand_field, false));
        }
        if (cond != CondBranch::Jmp) {
            lines.push_back(end_label + ":");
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

    // SMADDL / SMSUBL / UMADDL / UMSUBL: 64-bit result of widening 32x32
    // multiply with optional accumulate/subtract (MSUBL/SMADDL with Ra=XZR
    // appear as smull/umull aliases).
    if ((word & 0xFFE00000U) == 0x9B200000U ||
        (word & 0xFFE00000U) == 0x9BA00000U) {
        bool is_unsigned = (word & 0xFFE00000U) == 0x9BA00000U;
        bool is_sub = ((word >> 15) & 1U) != 0;
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t ra = static_cast<uint8_t>((word >> 10) & 31U);
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint8_t dst_idx = arm_write_index(rd);
        std::string dst = vm_reg(dst_idx);
        std::string high = vm_reg(ARM_TEMP_REG);
        std::string low = vm_reg(ARM_TEMP2_REG);
        lines.push_back("push " + vm_reg(arm_data_index(rm, false)));
        lines.push_back("push " + vm_reg(arm_data_index(rn, false)));
        lines.push_back(is_unsigned ? "mulextu32" : "mulexts32");
        lines.push_back("pop " + high);
        lines.push_back("pop " + low);
        lines.push_back("shl " + high + ", 32");
        lines.push_back("or " + high + ", " + low);
        if (ra != 31) {
            std::string acc = vm_reg(arm_data_index(ra, false));
            if (is_sub) {
                lines.push_back("mov " + dst + ", " + acc);
                lines.push_back("sub " + dst + ", " + high);
            } else {
                lines.push_back("mov " + dst + ", " + high);
                lines.push_back("add " + dst + ", " + acc);
            }
        } else {
            lines.push_back("mov " + dst + ", " + high);
        }
        return pc + 4;
    }

    // SMULH / UMULH: high 64 bits of 64x64 product.
    if ((word & 0xFFE0FC00U) == 0x9B407C00U ||
        (word & 0xFFE0FC00U) == 0x9BC07C00U) {
        bool is_unsigned = (word & 0xFFE0FC00U) == 0x9BC07C00U;
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        lines.push_back("push " + vm_reg(arm_data_index(rm, false)));
        lines.push_back("push " + vm_reg(arm_data_index(rn, false)));
        lines.push_back(is_unsigned ? "mulextu64" : "mulexts64");
        lines.push_back("pop " + vm_reg(ARM_TEMP_REG));
        lines.push_back("pop " + vm_reg(ARM_TEMP2_REG));
        lines.push_back("mov " + vm_reg(arm_write_index(rd)) + ", " +
                        vm_reg(ARM_TEMP_REG));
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
        bool is_quad = mode == 246 || mode == 247 || mode == 242 || mode == 243;
        bool fp_store_unsigned = mode == 1012 || mode == 756 || mode == 246;
        bool fp_load_unsigned = mode == 1013 || mode == 757 || mode == 247;
        bool fp_store_other = mode == 1008 || mode == 752 || mode == 242;
        bool fp_load_other = mode == 1009 || mode == 753 || mode == 243;
        bool fp_load = fp_load_unsigned || fp_load_other;
        bool fp_store = fp_store_unsigned || fp_store_other;
        if (fp_load || fp_store) {
            bool is_double = mode == 1012 || mode == 1013 ||
                             mode == 1008 || mode == 1009;
            uint64_t fp_stride = is_quad ? 16ULL : (is_double ? 8ULL : 4ULL);
            uint8_t vt = static_cast<uint8_t>(word & 31U);
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            std::string base = arm_base_reg(rn);
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string temp2 = vm_reg(ARM_TEMP2_REG);
            std::string zero = vm_reg(ARM_ZERO_REG);
            auto emit_fp_load = [&](const std::string& address,
                                    const std::string& offset) {
                if (is_quad) {
                    lines.push_back("load64 " + arm_vec_low(vt) + ", " +
                                    address + ", " + offset);
                    lines.push_back("mov " + temp2 + ", " + offset);
                    lines.push_back("add " + temp2 + ", 8");
                    lines.push_back("load64 " + arm_vec_high(vt) + ", " +
                                    address + ", " + temp2);
                    return;
                }
                lines.push_back(std::string(is_double ? "load64 " : "load32 ") +
                                arm_vec_low(vt) + ", " + address + ", " + offset);
                lines.push_back("mov " + arm_vec_high(vt) + ", 0");
            };
            auto emit_fp_store = [&](const std::string& address,
                                     const std::string& offset) {
                if (is_quad) {
                    lines.push_back("store64 " + address + ", " +
                                    arm_vec_low(vt) + ", " + offset);
                    lines.push_back("mov " + temp2 + ", " + offset);
                    lines.push_back("add " + temp2 + ", 8");
                    lines.push_back("store64 " + address + ", " +
                                    arm_vec_high(vt) + ", " + temp2);
                    return;
                }
                lines.push_back(std::string(is_double ? "store64 " : "store32 ") +
                                address + ", " + arm_vec_low(vt) + ", " + offset);
            };
            if (fp_load_unsigned || fp_store_unsigned) {
                uint64_t imm12 = (word >> 10) & 0xFFFU;
                uint64_t offset = imm12 * fp_stride;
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
                    ? (is_quad ? 4U : (is_double ? 3U : 2U)) : 0U;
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
            // Unscaled/pre/post-index imm9 is already a signed byte offset.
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

    // SIMD&FP LDP/STP immediate forms (S/D/Q scalar registers).
    {
        uint32_t opc = (word >> 30) & 3U;
        uint32_t pair_group = (word >> 27) & 7U;
        bool is_vector = ((word >> 26) & 1U) != 0;
        uint32_t op = (word >> 23) & 3U;
        if (opc <= 2U && pair_group == 5U && is_vector &&
            ((word >> 25) & 1U) == 0U &&
            (op == 1U || op == 2U || op == 3U)) {
            bool is_load = ((word >> 22) & 1U) != 0;
            uint8_t rt = static_cast<uint8_t>(word & 31U);
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rt2 = static_cast<uint8_t>((word >> 10) & 31U);
            uint32_t imm7 = (word >> 15) & 0x7FU;
            int64_t signed_imm = imm7 >= 64
                ? static_cast<int64_t>(imm7) - 128
                : static_cast<int64_t>(imm7);
            uint32_t element_size = opc == 0U ? 4U : (opc == 1U ? 8U : 16U);
            int64_t offset =
                signed_imm * static_cast<int64_t>(element_size);
            uint64_t offset_u = static_cast<uint64_t>(offset);
            bool is_post = op == 1U;
            bool is_pre = op == 3U;

            std::string base = emit_base_rn(rn);
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string offset_reg = vm_reg(ARM_TEMP2_REG);
            std::string zero = vm_reg(ARM_ZERO_REG);

            std::string address_base;
            if (is_post) {
                address_base = base;
            } else {
                lines.push_back("mov " + temp + ", " + hex_imm(offset_u));
                lines.push_back("add " + temp + ", " + base);
                address_base = temp;
                if (is_pre) {
                    lines.push_back("mov " + base + ", " + temp);
                }
            }

            auto emit_element = [&](uint8_t vt, uint64_t byte_offset) {
                std::string offset_value = zero;
                if (byte_offset != 0) {
                    lines.push_back("mov " + offset_reg + ", " +
                                    hex_imm(byte_offset));
                    offset_value = offset_reg;
                }
                if (is_load) {
                    if (opc == 0U) {
                        lines.push_back("load32 " + arm_vec_low(vt) + ", " +
                                        address_base + ", " + offset_value);
                        lines.push_back("mov " + arm_vec_high(vt) + ", 0");
                    } else if (opc == 1U) {
                        lines.push_back("load64 " + arm_vec_low(vt) + ", " +
                                        address_base + ", " + offset_value);
                        lines.push_back("mov " + arm_vec_high(vt) + ", 0");
                    } else {
                        lines.push_back("load64 " + arm_vec_low(vt) + ", " +
                                        address_base + ", " + offset_value);
                        lines.push_back("mov " + offset_reg + ", " +
                                        hex_imm(byte_offset + 8U));
                        lines.push_back("load64 " + arm_vec_high(vt) + ", " +
                                        address_base + ", " + offset_reg);
                    }
                } else {
                    if (opc == 0U) {
                        lines.push_back("store32 " + address_base + ", " +
                                        arm_vec_low(vt) + ", " + offset_value);
                    } else if (opc == 1U) {
                        lines.push_back("store64 " + address_base + ", " +
                                        arm_vec_low(vt) + ", " + offset_value);
                    } else {
                        lines.push_back("store64 " + address_base + ", " +
                                        arm_vec_low(vt) + ", " + offset_value);
                        lines.push_back("mov " + offset_reg + ", " +
                                        hex_imm(byte_offset + 8U));
                        lines.push_back("store64 " + address_base + ", " +
                                        arm_vec_high(vt) + ", " + offset_reg);
                    }
                }
            };
            emit_element(rt, 0);
            emit_element(rt2, element_size);
            if (is_post && offset != 0) {
                lines.push_back("add " + base + ", " + hex_imm(offset_u));
            }
            return pc + 4;
        }
    }

    // Advanced SIMD modified immediate (MOVI/MVNI vector forms).
    if ((word & 0x9F800400U) == 0x0F000400U) {
        bool q = ((word >> 30) & 1U) != 0;
        bool op_bit = ((word >> 29) & 1U) != 0;
        uint32_t cmode = (word >> 12) & 0xFU;
        uint64_t imm8 = (((word >> 16) & 7U) << 5) | ((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint64_t low = 0;
        uint64_t high = 0;
        bool supported = true;
        if (cmode == 0xEU) {
            if (!op_bit) {
                low = imm8 * 0x0101010101010101ULL;
            } else {
                for (unsigned i = 0; i < 8; ++i) {
                    if (((imm8 >> i) & 1U) != 0) {
                        low |= 0xFFULL << (i * 8);
                    }
                }
            }
            high = q ? low : 0;
        } else if (cmode == 0U || cmode == 2U || cmode == 4U || cmode == 6U) {
            uint32_t shift = (cmode / 2U) * 8U;
            uint32_t lane = static_cast<uint32_t>(imm8 << shift);
            if (op_bit) {
                lane = ~lane;
            }
            low = static_cast<uint64_t>(lane) |
                  (static_cast<uint64_t>(lane) << 32);
            high = q ? low : 0;
        } else if (cmode == 8U || cmode == 10U) {
            uint32_t shift = cmode == 10U ? 8U : 0U;
            uint64_t lane = (imm8 << shift) & 0xFFFFULL;
            if (op_bit) {
                lane = (~lane) & 0xFFFFULL;
            }
            for (unsigned i = 0; i < 4; ++i) {
                low |= lane << (i * 16);
            }
            high = q ? low : 0;
        } else {
            supported = false;
        }
        if (supported) {
            lines.push_back("mov " + arm_vec_low(rd) + ", " + hex_imm(low));
            lines.push_back("mov " + arm_vec_high(rd) + ", " + hex_imm(high));
            return pc + 4;
        }
    }

    // Scalar floating-point data processing and conversions.
    {
        // FP data-processing (3 source): FMADD/FMSUB/FNMADD/FNMSUB S/D.
        if ((word & 0xFF800000U) == 0x1F000000U) {
            bool is_double = ((word >> 22) & 1U) != 0;
            bool negate = ((word >> 21) & 1U) != 0;
            bool subtract = ((word >> 15) & 1U) != 0;
            uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
            uint8_t ra = static_cast<uint8_t>((word >> 10) & 31U);
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd = static_cast<uint8_t>(word & 31U);
            uint64_t selector = 0;
            if (!negate && !subtract) {
                selector = is_double ? vm::ext::FmaSD : vm::ext::FmaSS;
            } else if (!negate && subtract) {
                selector = is_double ? vm::ext::FmsSD : vm::ext::FmsSS;
            } else if (negate && !subtract) {
                selector = is_double ? vm::ext::FnmaddSD : vm::ext::FnmaddSS;
            } else {
                selector = is_double ? vm::ext::FnmsubSD : vm::ext::FnmsubSS;
            }
            lines.push_back("push " + arm_vec_low(ra));
            lines.push_back("push " + arm_vec_low(rn));
            lines.push_back("push " + arm_vec_low(rm));
            lines.push_back("extop " + std::to_string(selector));
            lines.push_back("pop " + arm_vec_low(rd));
            lines.push_back("mov " + arm_vec_high(rd) + ", 0");
            return pc + 4;
        }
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
            // FMOV Sd/Dd, #imm (8-bit encoded floating-point immediate).
            if ((word & 0xFFA01FE0U) == 0x1E201000U) {
                bool is_double = (word & 0x00400000U) != 0;
                uint8_t imm8 = static_cast<uint8_t>((word >> 13) & 0xFFU);
                uint8_t rd = static_cast<uint8_t>(word & 31U);
                bool negative = (imm8 & 0x80U) != 0;
                bool high_exp = (imm8 & 0x40U) != 0;
                uint32_t exp8 = (high_exp ? 0x7CU : 0x80U) |
                                ((imm8 >> 4) & 0x03U);
                uint32_t fraction = imm8 & 0x0FU;
                if (is_double) {
                    uint64_t bits =
                        (negative ? (1ULL << 63) : 0ULL) |
                        (static_cast<uint64_t>(exp8 + 896U) << 52) |
                        (static_cast<uint64_t>(fraction) << 48);
                    lines.push_back("mov " + arm_vec_low(rd) + ", " +
                                    hex_imm(bits));
                } else {
                    uint32_t bits = (negative ? (1U << 31) : 0U) |
                                    (exp8 << 23) | (fraction << 19);
                    lines.push_back("mov " + arm_vec_low(rd) + ", " +
                                    hex_imm(static_cast<uint64_t>(bits)));
                }
                lines.push_back("mov " + arm_vec_high(rd) + ", 0");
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
                case 0x1E644000U: push_v(vm::ext::RoundSDNearest, true); return pc + 4;
                case 0x1E244000U: push_v(vm::ext::RoundSSNearest, false); return pc + 4;
                case 0x1E64C000U: push_v(vm::ext::RoundSDCeil, true); return pc + 4;
                case 0x1E24C000U: push_v(vm::ext::RoundSSCeil, false); return pc + 4;
                case 0x1E654000U: push_v(vm::ext::RoundSDFloor, true); return pc + 4;
                case 0x1E254000U: push_v(vm::ext::RoundSSFloor, false); return pc + 4;
                case 0x1E65C000U: push_v(vm::ext::RoundSDTrunc, true); return pc + 4;
                case 0x1E25C000U: push_v(vm::ext::RoundSSTrunc, false); return pc + 4;
                case 0x1E664000U: push_v(vm::ext::RoundSDAway, true); return pc + 4;
                case 0x1E264000U: push_v(vm::ext::RoundSSAway, false); return pc + 4;
                case 0x1E674000U: push_v(vm::ext::RoundSDNearest, true); return pc + 4;
                case 0x1E274000U: push_v(vm::ext::RoundSSNearest, false); return pc + 4;
                case 0x1E67C000U: push_v(vm::ext::RoundSDNearest, true); return pc + 4;
                case 0x1E27C000U: push_v(vm::ext::RoundSSNearest, false); return pc + 4;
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
                case 0x9E220000U: {  // scvtf s, x
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SS64));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x9E230000U: {  // ucvtf s, x
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SS64U));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x1E620000U: {  // scvtf d, w
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SD32));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x1E630000U: {  // ucvtf d, w
                    lines.push_back("push " + vm_reg(arm_data_index(rn_field, false)));
                    lines.push_back("extop " + std::to_string(vm::ext::Cvtsi2SD32U));
                    lines.push_back("pop " + arm_vec_low(rd_field));
                    lines.push_back("mov " + arm_vec_high(rd_field) + ", 0");
                    return pc + 4;
                }
                case 0x9E290000U:  // fcvtpu x, s
                case 0x9E280000U:  // fcvtps x, s
                case 0x9E310000U:  // fcvtmu x, s
                case 0x9E300000U:  // fcvtms x, s
                case 0x9E690000U:  // fcvtpu x, d
                case 0x9E680000U:  // fcvtps x, d
                case 0x9E710000U:  // fcvtmu x, d
                case 0x9E700000U:  // fcvtms x, d
                case 0x1E290000U:  // fcvtpu w, s
                case 0x1E280000U:  // fcvtps w, s
                case 0x1E310000U:  // fcvtmu w, s
                case 0x1E300000U:  // fcvtms w, s
                case 0x1E690000U:  // fcvtpu w, d
                case 0x1E680000U:  // fcvtps w, d
                case 0x1E710000U:  // fcvtmu w, d
                case 0x1E700000U:  // fcvtms w, d
                {
                    uint32_t key = word & 0xFFFFFC00U;
                    uint64_t selector = 0;
                    bool source_double = key == 0x9E690000U ||
                                         key == 0x9E680000U ||
                                         key == 0x9E710000U ||
                                         key == 0x9E700000U ||
                                         key == 0x1E690000U ||
                                         key == 0x1E680000U ||
                                         key == 0x1E710000U ||
                                         key == 0x1E700000U;
                    bool wide = key >= 0x9E000000U;
                    bool round_up = key == 0x9E290000U ||
                                    key == 0x9E690000U ||
                                    key == 0x1E290000U ||
                                    key == 0x1E690000U;
                    bool is_unsigned = key == 0x9E290000U ||
                                       key == 0x9E310000U ||
                                       key == 0x9E690000U ||
                                       key == 0x9E710000U ||
                                       key == 0x1E290000U ||
                                       key == 0x1E310000U ||
                                       key == 0x1E690000U ||
                                       key == 0x1E710000U;
                    if (wide && source_double) {
                        selector = round_up
                            ? (is_unsigned ? vm::ext::CvtPlusSD2UI64 : vm::ext::CvtPlusSD2SI64)
                            : (is_unsigned ? vm::ext::CvtMinusSD2UI64 : vm::ext::CvtMinusSD2SI64);
                    } else if (wide) {
                        selector = round_up
                            ? (is_unsigned ? vm::ext::CvtPlusSS2UI64 : vm::ext::CvtPlusSS2SI64)
                            : (is_unsigned ? vm::ext::CvtMinusSS2UI64 : vm::ext::CvtMinusSS2SI64);
                    } else if (source_double) {
                        selector = round_up
                            ? (is_unsigned ? vm::ext::CvtPlusSD2UI32 : vm::ext::CvtPlusSD2SI32)
                            : (is_unsigned ? vm::ext::CvtMinusSD2UI32 : vm::ext::CvtMinusSD2SI32);
                    } else {
                        selector = round_up
                            ? (is_unsigned ? vm::ext::CvtPlusSS2UI32 : vm::ext::CvtPlusSS2SI32)
                            : (is_unsigned ? vm::ext::CvtMinusSS2UI32 : vm::ext::CvtMinusSS2SI32);
                    }
                    lines.push_back("push " + arm_vec_low(rn_field));
                    lines.push_back("extop " + std::to_string(selector));
                    lines.push_back("pop " + vm_reg(arm_write_index(rd_field)));
                    if (!wide) {
                        lines.push_back("and " + vm_reg(arm_write_index(rd_field)) +
                                        ", 0xffffffff");
                    }
                    return pc + 4;
                }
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

    // Advanced SIMD three-same integer vector operations (ADD/SUB/AND/ORR/EOR).
    if ((word & 0xBF200400U) == 0x0E200400U) {
        bool q = ((word >> 30) & 1U) != 0;
        bool u = ((word >> 29) & 1U) != 0;
        uint32_t size = (word >> 22) & 3U;
        uint32_t opcode = (word >> 11) & 0x1FU;
        uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        std::string operation;
        bool bitwise = false;
        if (opcode == 16U) {
            operation = u ? "sub" : "add";
        } else if (opcode == 3U) {
            bitwise = true;
            if (!u && size == 0U) operation = "and";
            else if (!u && size == 2U) operation = "or";
            else if (u && size == 0U) operation = "xor";
        }
        if (!operation.empty()) {
            std::string t0 = vm_reg(38);
            std::string t1 = vm_reg(39);
            std::string t2 = vm_reg(ARM_TEMP_REG);
            uint32_t lane_bits = 8U << size;
            uint64_t lane_mask = lane_bits == 64U
                ? ~0ULL : ((uint64_t{1} << lane_bits) - 1ULL);
            auto emit_qword = [&](const std::string& dst,
                                  const std::string& lhs,
                                  const std::string& rhs) {
                if (bitwise) {
                    lines.push_back("mov " + t0 + ", " + lhs);
                    lines.push_back("mov " + t1 + ", " + rhs);
                    lines.push_back(operation + " " + t0 + ", " + t1);
                    lines.push_back("mov " + dst + ", " + t0);
                    return;
                }
                if (lane_bits == 64U) {
                    lines.push_back("mov " + t0 + ", " + lhs);
                    lines.push_back(operation + " " + t0 + ", " + rhs);
                    lines.push_back("mov " + dst + ", " + t0);
                    return;
                }
                uint32_t lanes = 64U / lane_bits;
                for (uint32_t lane = 0; lane < lanes; ++lane) {
                    uint32_t shift = lane * lane_bits;
                    lines.push_back("mov " + t1 + ", " + lhs);
                    lines.push_back("mov " + t2 + ", " + rhs);
                    if (shift != 0) {
                        lines.push_back("shr " + t1 + ", " +
                                        std::to_string(shift));
                        lines.push_back("shr " + t2 + ", " +
                                        std::to_string(shift));
                    }
                    lines.push_back("and " + t1 + ", " + hex_imm(lane_mask));
                    lines.push_back("and " + t2 + ", " + hex_imm(lane_mask));
                    lines.push_back(operation + " " + t1 + ", " + t2);
                    lines.push_back("and " + t1 + ", " + hex_imm(lane_mask));
                    if (shift != 0) {
                        lines.push_back("shl " + t1 + ", " +
                                        std::to_string(shift));
                    }
                    if (lane == 0) {
                        lines.push_back("mov " + t0 + ", " + t1);
                    } else {
                        lines.push_back("or " + t0 + ", " + t1);
                    }
                }
                lines.push_back("mov " + dst + ", " + t0);
            };
            emit_qword(arm_vec_low(rd), arm_vec_low(rn), arm_vec_low(rm));
            if (q) {
                emit_qword(arm_vec_high(rd), arm_vec_high(rn),
                           arm_vec_high(rm));
            } else {
                lines.push_back("mov " + arm_vec_high(rd) + ", 0");
            }
            return pc + 4;
        }
    }

    // ADDV (vector across-lanes sum) for 8/16/32-bit lanes.
    if ((word & 0x9F3FFC00U) == 0x0E31B800U) {
        uint32_t size = (word >> 22) & 3U;
        if (size <= 2U) {
            bool q = ((word >> 30) & 1U) != 0;
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd = static_cast<uint8_t>(word & 31U);
            uint32_t lane_bits = 8U << size;
            uint64_t lane_mask = (uint64_t{1} << lane_bits) - 1ULL;
            std::string sum = vm_reg(38);
            std::string temp = vm_reg(39);
            lines.push_back("mov " + sum + ", 0");
            auto add_qword = [&](const std::string& source) {
                uint32_t lanes = 64U / lane_bits;
                for (uint32_t lane = 0; lane < lanes; ++lane) {
                    uint32_t shift = lane * lane_bits;
                    lines.push_back("mov " + temp + ", " + source);
                    if (shift != 0) {
                        lines.push_back("shr " + temp + ", " +
                                        std::to_string(shift));
                    }
                    lines.push_back("and " + temp + ", " + hex_imm(lane_mask));
                    lines.push_back("add " + sum + ", " + temp);
                }
                lines.push_back("and " + sum + ", " + hex_imm(lane_mask));
            };
            add_qword(arm_vec_low(rn));
            if (q) add_qword(arm_vec_high(rn));
            lines.push_back("mov " + arm_vec_low(rd) + ", " + sum);
            lines.push_back("mov " + arm_vec_high(rd) + ", 0");
            return pc + 4;
        }
    }

    // INS (general): MOV Vd.<T>[index], Rn.
    if ((word & 0xFFE0FC00U) == 0x4E001C00U) {
        uint32_t imm5 = (word >> 16) & 0x1FU;
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        uint32_t size_code = imm5 & (~imm5 + 1U);
        if (size_code != 0 && (size_code & (size_code - 1U)) == 0) {
            uint32_t lane_bits = size_code * 8U;
            uint32_t shift_count = 0;
            uint32_t temp = size_code;
            while (temp > 1U) {
                temp >>= 1;
                ++shift_count;
            }
            uint32_t lane = imm5 >> (shift_count + 1U);
            uint64_t lane_mask = lane_bits == 64U
                ? ~0ULL : ((uint64_t{1} << lane_bits) - 1ULL);
            std::string source = vm_reg(arm_data_index(rn, lane_bits == 64U));
            std::string value = vm_reg(38);
            std::string temp_reg = vm_reg(39);
            lines.push_back("mov " + value + ", " + source);
            lines.push_back("and " + value + ", " + hex_imm(lane_mask));
            uint32_t lanes_per_qword = 64U / lane_bits;
            bool high_half = lane >= lanes_per_qword;
            uint32_t lane_in_half = high_half ? lane - lanes_per_qword : lane;
            uint32_t bit_shift = lane_in_half * lane_bits;
            if (bit_shift != 0) {
                lines.push_back("shl " + value + ", " +
                                std::to_string(bit_shift));
            }
            uint64_t shifted_mask = lane_mask << bit_shift;
            std::string destination =
                high_half ? arm_vec_high(rd) : arm_vec_low(rd);
            lines.push_back("mov " + temp_reg + ", " + destination);
            lines.push_back("and " + temp_reg + ", " + hex_imm(~shifted_mask));
            lines.push_back("or " + temp_reg + ", " + value);
            lines.push_back("mov " + destination + ", " + temp_reg);
            return pc + 4;
        }
    }

    // CLZ X/W: count leading zero bits without modifying flags.
    if ((word & 0xFFFFFC00U) == 0xDAC01000U ||
        (word & 0xFFFFFC00U) == 0x5AC01000U) {
        bool is_x = (word & 0xFFFFFC00U) == 0xDAC01000U;
        uint32_t width = is_x ? 64U : 32U;
        uint64_t mask = is_x ? ~0ULL : 0xFFFFFFFFULL;
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        std::string src = vm_reg(arm_data_index(rn, false));
        std::string dst = vm_reg(arm_write_index(rd));
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string top = vm_reg(ARM_TEMP2_REG);
        std::string result = vm_reg(38);
        std::string tag = "CLZ_" + hex_u64(pc);
        lines.push_back("pushflags");
        lines.push_back("mov " + temp + ", " + src);
        lines.push_back("and " + temp + ", " + hex_imm(mask));
        lines.push_back("mov " + result + ", 0");
        lines.push_back("cmp " + temp + ", 0");
        lines.push_back("jne " + tag + "_loop");
        lines.push_back("mov " + result + ", " + std::to_string(width));
        lines.push_back("jmp " + tag + "_done");
        lines.push_back(tag + "_loop:");
        lines.push_back("mov " + top + ", " + temp);
        lines.push_back("shr " + top + ", " + std::to_string(width - 1U));
        lines.push_back("cmp " + top + ", 0");
        lines.push_back("jne " + tag + "_done");
        lines.push_back("shl " + temp + ", 1");
        lines.push_back("and " + temp + ", " + hex_imm(mask));
        lines.push_back("add " + result + ", 1");
        lines.push_back("jmp " + tag + "_loop");
        lines.push_back(tag + "_done:");
        lines.push_back("popflags");
        lines.push_back("mov " + dst + ", " + result);
        if (!is_x) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    // RBIT X/W: reverse bit order without modifying flags.
    if ((word & 0xFFFFFC00U) == 0xDAC00000U ||
        (word & 0xFFFFFC00U) == 0x5AC00000U) {
        bool is_x = (word & 0xFFFFFC00U) == 0xDAC00000U;
        uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
        uint8_t rd = static_cast<uint8_t>(word & 31U);
        std::string temp = vm_reg(ARM_TEMP_REG);
        std::string other = vm_reg(ARM_TEMP2_REG);
        std::string dst = vm_reg(arm_write_index(rd));
        lines.push_back("mov " + temp + ", " +
                        vm_reg(arm_data_index(rn, false)));
        if (!is_x) {
            lines.push_back("and " + temp + ", 0xffffffff");
        }
        static constexpr uint64_t swap_masks[6] = {
            0x5555555555555555ULL, 0x3333333333333333ULL,
            0x0F0F0F0F0F0F0F0FULL, 0x00FF00FF00FF00FFULL,
            0x0000FFFF0000FFFFULL, 0x00000000FFFFFFFFULL};
        static constexpr unsigned swap_shifts[6] = {1, 2, 4, 8, 16, 32};
        unsigned stages = is_x ? 6U : 5U;
        for (unsigned stage = 0; stage < stages; ++stage) {
            unsigned shift = swap_shifts[stage];
            uint64_t mask = swap_masks[stage];
            lines.push_back("mov " + other + ", " + temp);
            lines.push_back("shr " + other + ", " + std::to_string(shift));
            lines.push_back("and " + other + ", " + hex_imm(mask));
            lines.push_back("mov " + dst + ", " + temp);
            lines.push_back("and " + dst + ", " + hex_imm(mask));
            lines.push_back("shl " + dst + ", " + std::to_string(shift));
            lines.push_back("or " + dst + ", " + other);
            lines.push_back("mov " + temp + ", " + dst);
        }
        if (!is_x) {
            lines.push_back("and " + dst + ", 0xffffffff");
        }
        return pc + 4;
    }

    // LSLV / LSRV / ASRV / RORV X/W (register-controlled shifts/rotates).
    {
        uint32_t key = word & 0xFFE0FC00U;
        bool is_w = (key & 0x80000000U) == 0;
        uint32_t base = key & 0x7FE0FC00U;
        if (base == 0x1AC02000U || base == 0x1AC02400U ||
            base == 0x1AC02800U || base == 0x1AC02C00U) {
            uint8_t rm = static_cast<uint8_t>((word >> 16) & 31U);
            uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
            uint8_t rd = static_cast<uint8_t>(word & 31U);
            std::string dst = vm_reg(arm_write_index(rd));
            std::string lhs = vm_reg(arm_data_index(rn, false));
            std::string rhs = vm_reg(arm_data_index(rm, false));
            std::string count = vm_reg(38);
            std::string temp = vm_reg(arm_data_index(ARM_TEMP_REG, false));
            lines.push_back("mov " + count + ", " + rhs);
            if (is_w) {
                lines.push_back("and " + count + ", 31");
            }
            lines.push_back("mov " + dst + ", " + lhs);
            if (is_w) {
                lines.push_back("and " + dst + ", 0xffffffff");
            }
            if (base == 0x1AC02000U) {
                lines.push_back("shl " + dst + ", " + count);
                if (is_w) lines.push_back("and " + dst + ", 0xffffffff");
            } else if (base == 0x1AC02400U) {
                lines.push_back("shr " + dst + ", " + count);
                if (is_w) lines.push_back("and " + dst + ", 0xffffffff");
            } else if (base == 0x1AC02800U) {
                if (is_w) {
                    lines.push_back("shl " + dst + ", 32");
                    lines.push_back("sar " + dst + ", 32");
                }
                lines.push_back("sar " + dst + ", " + count);
                if (is_w) lines.push_back("and " + dst + ", 0xffffffff");
            } else {
                if (is_w) {
                    lines.push_back("shl " + temp + ", " + dst + ", 32");
                    lines.push_back("or " + dst + ", " + temp);
                }
                lines.push_back("ror " + dst + ", " + count);
                if (is_w) lines.push_back("and " + dst + ", 0xffffffff");
            }
            return pc + 4;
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
constexpr uint16_t BUNDLE_VERSION = 2;
constexpr size_t BUNDLE_HEADER_SIZE = 18;  // magic(4)+version(2)+programSize(4)+entryCount(4)+instructionCount(4)
constexpr size_t BUNDLE_ENTRY_SIZE = 12;   // image_offset(8)+vm_entry(4)
constexpr size_t MAX_FUNCTION_ENTRIES = 100000;
constexpr size_t MAX_INSTRUCTION_ENTRIES = 500000;

void append_bundle_entries(std::vector<uint8_t>& blob,
                           const std::vector<BundleEntry>& entries) {
    for (const BundleEntry& entry : entries) {
        append_u64(blob, entry.image_offset);
        append_u32(blob, entry.vm_entry);
    }
}

std::vector<BundleEntry> read_bundle_entries(std::span<const uint8_t> blob,
                                             size_t& cursor, uint32_t count,
                                             const std::string& context) {
    require_range(blob, cursor,
                  static_cast<size_t>(count) * BUNDLE_ENTRY_SIZE, context);
    std::vector<BundleEntry> entries;
    entries.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        BundleEntry entry;
        entry.image_offset = read_u64(blob, cursor, "bundle entry image offset");
        entry.vm_entry = read_u32(blob, cursor + 8, "bundle entry VM index");
        cursor += BUNDLE_ENTRY_SIZE;
        entries.push_back(entry);
    }
    return entries;
}

std::vector<uint8_t> serialize_bundle(const vm::Program& program,
                                      const std::vector<BundleEntry>& entries,
                                      const std::vector<BundleEntry>& instruction_map) {
    std::vector<uint8_t> program_blob = vm::serialize_program(program);
    if (program_blob.size() > std::numeric_limits<uint32_t>::max()) {
        throw Error("serialized target VM program is too large");
    }
    if (entries.size() > MAX_FUNCTION_ENTRIES) {
        throw Error("target VM bundle has too many function entries");
    }
    if (instruction_map.size() > MAX_INSTRUCTION_ENTRIES) {
        throw Error("target VM bundle has too many instruction entries");
    }

    std::vector<uint8_t> blob;
    blob.reserve(BUNDLE_HEADER_SIZE +
                 (entries.size() + instruction_map.size()) * BUNDLE_ENTRY_SIZE +
                 program_blob.size());
    append_u32(blob, BUNDLE_MAGIC);
    append_u16(blob, BUNDLE_VERSION);
    append_u32(blob, static_cast<uint32_t>(program_blob.size()));
    append_u32(blob, static_cast<uint32_t>(entries.size()));
    append_u32(blob, static_cast<uint32_t>(instruction_map.size()));
    append_bundle_entries(blob, entries);
    append_bundle_entries(blob, instruction_map);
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
    uint32_t instruction_count = read_u32(blob, 14, "bundle instruction entry count");
    if (entry_count > MAX_FUNCTION_ENTRIES) {
        throw Error("target VM bundle has too many function entries");
    }
    if (instruction_count > MAX_INSTRUCTION_ENTRIES) {
        throw Error("target VM bundle has too many instruction entries");
    }

    size_t cursor = BUNDLE_HEADER_SIZE;
    std::vector<BundleEntry> entries =
        read_bundle_entries(blob, cursor, entry_count, "target VM bundle entries");
    std::vector<BundleEntry> instruction_map = read_bundle_entries(
        blob, cursor, instruction_count, "target VM bundle instruction map");

    require_range(blob, cursor, program_size, "bundle VM program");
    ParsedBundle result;
    result.program = vm::parse_blob(blob.subspan(cursor, program_size));
    cursor += program_size;
    if (cursor != blob.size()) {
        throw Error("target VM bundle has trailing bytes");
    }

    const size_t instruction_total = result.program.instructions.size();
    for (const BundleEntry& entry : entries) {
        if (entry.vm_entry >= instruction_total) {
            throw Error("bundle function VM entry index is out of range");
        }
    }
    for (const BundleEntry& entry : instruction_map) {
        if (entry.vm_entry >= instruction_total) {
            throw Error("bundle instruction VM entry index is out of range");
        }
    }
    result.entries = std::move(entries);
    result.instruction_map = std::move(instruction_map);
    return result;
}

void scrub_user_code(std::span<uint8_t> target, const binary::BinaryInfo& info,
                     uint64_t seed) {
    uint64_t state = seed != 0 ? seed : 0x9E3779B97F4A7C15ULL;
    bool scrubbed = false;
    for (const binary::Section& section : info.sections) {
        if (!section.executable) {
            continue;
        }
        if (section.name != ".text" && section.name != "__text") {
            continue;
        }
        if (section.file_size == 0) {
            continue;
        }
        if (section.file_offset > target.size() ||
            section.file_size > target.size() - section.file_offset) {
            throw Error("target code section extends past file data");
        }
        state = splitmix64(state) ^
                (section.address * 0x9E3779B97F4A7C15ULL);
        for (uint64_t i = 0; i < section.file_size; ++i) {
            target[static_cast<size_t>(section.file_offset + i)] =
                static_cast<uint8_t>(splitmix64(state) & 0xFF);
        }
        scrubbed = true;
    }
    if (!scrubbed) {
        throw Error("target has no file-backed executable user code section");
    }
}

namespace {

bool is_macho_init_section(const binary::Section& section) {
    uint32_t type = section.flags & 0xFFU;
    return section.name == "__init_offsets" || type == 0x16U ||
           section.name == "__mod_init_func" || type == 0x09U;
}

bool is_fat_macho(std::span<const uint8_t> payload) {
    return payload.size() >= 4 && payload[0] == 0xCA && payload[1] == 0xFE &&
           payload[2] == 0xBA && payload[3] == 0xBE;
}

bool is_pe_init_section(const std::string& name) {
    return name.rfind(".CRT$XC", 0) == 0 || name.rfind(".CRT$XI", 0) == 0 ||
           name == ".ctors" || name == ".init_array";
}

}  // namespace

std::vector<uint64_t> init_function_offsets(std::span<const uint8_t> payload,
                                            const binary::BinaryInfo& info) {
    std::vector<uint64_t> offsets;
    if (info.format == binary::Format::ELF) {
        bool executable_type = false;
        if (payload.size() >= 18 && payload[0] == 0x7F &&
            payload[1] == 'E' && payload[2] == 'L' && payload[3] == 'F') {
            executable_type =
                read_u16(payload, 16, "ELF type") == 2;  // ET_EXEC
        }
        uint64_t stride = info.is_64 ? 8U : 4U;
        for (const binary::Section& section : info.sections) {
            if (section.name != ".init_array" ||
                section.file_size < stride) {
                continue;
            }
            if (section.file_offset > payload.size() ||
                section.file_size > payload.size() - section.file_offset) {
                continue;
            }
            for (uint64_t pos = 0; pos + stride <= section.file_size;
                 pos += stride) {
                size_t at =
                    static_cast<size_t>(section.file_offset + pos);
                uint64_t value = info.is_64
                    ? read_u64(payload, at, "ELF init pointer")
                    : static_cast<uint64_t>(
                          read_u32(payload, at, "ELF init pointer"));
                if (value == 0) {
                    continue;
                }
                uint64_t offset = value;
                if (executable_type) {
                    if (value >= info.image_base) {
                        offset = value - info.image_base;
                    }
                } else if (info.image_base != 0 &&
                           value >= info.image_base) {
                    offset = value - info.image_base;
                }
                offsets.push_back(offset);
            }
        }
        return offsets;
    }
    if (info.format == binary::Format::PE) {
        uint64_t stride = info.is_64 ? 8U : 4U;
        for (const binary::Section& section : info.sections) {
            if (!is_pe_init_section(section.name) ||
                section.file_size < stride) {
                continue;
            }
            if (section.file_offset > payload.size() ||
                section.file_size > payload.size() - section.file_offset) {
                continue;
            }
            for (uint64_t pos = 0; pos + stride <= section.file_size;
                 pos += stride) {
                size_t at = static_cast<size_t>(section.file_offset + pos);
                uint64_t value = info.is_64
                    ? read_u64(payload, at, "PE init pointer")
                    : static_cast<uint64_t>(
                          read_u32(payload, at, "PE init pointer"));
                if (value == 0) {
                    continue;
                }
                offsets.push_back(value >= info.image_base
                                      ? value - info.image_base
                                      : value);
            }
        }
        return offsets;
    }
    if (info.format != binary::Format::MachO || is_fat_macho(payload)) {
        return offsets;
    }
    for (const binary::Section& section : info.sections) {
        if (!is_macho_init_section(section) || section.file_size == 0) {
            continue;
        }
        if (section.file_offset > payload.size() ||
            section.file_size > payload.size() - section.file_offset) {
            continue;
        }
        uint32_t type = section.flags & 0xFFU;
        bool offset_table =
            section.name == "__init_offsets" || type == 0x16U;
        if (offset_table) {
            for (uint64_t pos = 0; pos + 4 <= section.file_size; pos += 4) {
                uint32_t value = read_u32(
                    payload,
                    static_cast<size_t>(section.file_offset + pos),
                    "Mach-O init offset");
                if (value != 0) {
                    offsets.push_back(static_cast<uint64_t>(value));
                }
            }
        } else {
            uint64_t stride = info.is_64 ? 8U : 4U;
            for (uint64_t pos = 0; pos + stride <= section.file_size;
                 pos += stride) {
                size_t at =
                    static_cast<size_t>(section.file_offset + pos);
                uint64_t value = info.is_64
                    ? read_u64(payload, at, "Mach-O init pointer")
                    : static_cast<uint64_t>(
                          read_u32(payload, at, "Mach-O init pointer"));
                if (value == 0) {
                    continue;
                }
                offsets.push_back(value >= info.image_base
                                      ? value - info.image_base
                                      : value);
            }
        }
    }
    return offsets;
}

void neutralize_init_arrays(std::span<uint8_t> payload,
                            const binary::BinaryInfo& info) {
    if (info.format == binary::Format::ELF) {
        if (payload.size() < 52 || payload[0] != 0x7F ||
            payload[1] != 'E' || payload[2] != 'L' || payload[3] != 'F' ||
            payload[5] != 1) {
            return;
        }
        bool is64 = payload[4] == 2;
        uint64_t phoff = 0;
        uint32_t phentsize = 0;
        uint32_t phnum = 0;
        if (is64) {
            if (payload.size() < 64) {
                return;
            }
            phoff = read_u64(payload, 32, "ELF program header offset");
            phentsize = read_u16(payload, 54, "ELF program header size");
            phnum = read_u16(payload, 56, "ELF program header count");
            if (phentsize < 56) {
                return;
            }
        } else {
            phoff = read_u32(payload, 28, "ELF program header offset");
            phentsize = read_u16(payload, 42, "ELF program header size");
            phnum = read_u16(payload, 44, "ELF program header count");
            if (phentsize < 32) {
                return;
            }
        }
        if (phoff > payload.size() ||
            static_cast<uint64_t>(phentsize) * phnum >
                payload.size() - phoff) {
            return;
        }
        for (uint32_t i = 0; i < phnum; ++i) {
            uint64_t ph = phoff + static_cast<uint64_t>(i) * phentsize;
            if (read_u32(payload, static_cast<size_t>(ph),
                         "ELF segment type") != 2U) {
                continue;  // PT_DYNAMIC
            }
            uint64_t dynamic_offset = 0;
            uint64_t dynamic_size = 0;
            uint64_t entry_size = is64 ? 16U : 8U;
            if (is64) {
                dynamic_offset =
                    read_u64(payload, static_cast<size_t>(ph + 8),
                             "ELF dynamic offset");
                dynamic_size =
                    read_u64(payload, static_cast<size_t>(ph + 32),
                             "ELF dynamic size");
            } else {
                dynamic_offset =
                    read_u32(payload, static_cast<size_t>(ph + 4),
                             "ELF dynamic offset");
                dynamic_size =
                    read_u32(payload, static_cast<size_t>(ph + 16),
                             "ELF dynamic size");
            }
            if (dynamic_offset > payload.size() ||
                dynamic_size > payload.size() - dynamic_offset) {
                return;
            }
            for (uint64_t pos = 0; pos + entry_size <= dynamic_size;
                 pos += entry_size) {
                size_t at = static_cast<size_t>(dynamic_offset + pos);
                int64_t tag = is64
                    ? static_cast<int64_t>(
                          read_u64(payload, at, "ELF dynamic tag"))
                    : static_cast<int64_t>(static_cast<int32_t>(
                          read_u32(payload, at, "ELF dynamic tag")));
                if (tag == 0) {
                    break;
                }
                size_t value_at = at + (is64 ? 8U : 4U);
                size_t value_size = is64 ? 8U : 4U;
                if (tag == 0x0c || tag == 0x0d) {  // DT_INIT / DT_FINI
                    if (value_at + value_size > payload.size()) {
                        return;
                    }
                    uint64_t ignored_tag = 0x6000000fULL;
                    for (size_t b = 0; b < value_size; ++b) {
                        payload[at + b] =
                            static_cast<uint8_t>((ignored_tag >> (b * 8)) & 0xFFU);
                        payload[value_at + b] = 0;
                    }
                } else if (tag == 0x1b || tag == 0x1c) {  // INIT/FINI_ARRAYSZ
                    if (value_at + value_size > payload.size()) {
                        return;
                    }
                    for (size_t b = 0; b < value_size; ++b) {
                        payload[value_at + b] = 0;
                    }
                }
            }
            return;
        }
        return;
    }
    if (info.format == binary::Format::PE) {
        for (const binary::Section& section : info.sections) {
            if (!is_pe_init_section(section.name) || section.file_size == 0) {
                continue;
            }
            if (section.file_offset > payload.size() ||
                section.file_size > payload.size() - section.file_offset) {
                continue;
            }
            std::fill(payload.begin() +
                          static_cast<std::ptrdiff_t>(section.file_offset),
                      payload.begin() +
                          static_cast<std::ptrdiff_t>(section.file_offset +
                                                      section.file_size),
                      static_cast<uint8_t>(0));
        }
        return;
    }
    if (info.format != binary::Format::MachO || is_fat_macho(payload)) {
        return;
    }
    for (const binary::Section& section : info.sections) {
        uint32_t type = section.flags & 0xFFU;
        if (type != 0x16U && type != 0x09U) {
            continue;
        }
        uint64_t flags_offset =
            section.header_offset + (info.is_64 ? 64U : 56U);
        if (section.header_offset == 0 ||
            flags_offset + 4 > payload.size()) {
            continue;
        }
        uint32_t flags = read_u32(
            payload, static_cast<size_t>(flags_offset),
            "Mach-O section flags");
        flags &= ~0xFFU;
        for (int i = 0; i < 4; ++i) {
            payload[static_cast<size_t>(flags_offset) +
                    static_cast<size_t>(i)] =
                static_cast<uint8_t>((flags >> (i * 8)) & 0xFFU);
        }
    }
}


void fixup_loaded_elf_copy_relocations(std::span<const uint8_t> payload,
                                       const binary::BinaryInfo& info,
                                       uint64_t host_base) {
#if !defined(_WIN32)
    if (info.format != binary::Format::ELF || !info.is_64) {
        return;
    }
    if (payload.size() < 64 || payload[0] != 0x7F ||
        payload[1] != 'E' || payload[2] != 'L' || payload[3] != 'F' ||
        payload[4] != 2 || payload[5] != 1) {
        return;
    }
    uint64_t shoff = read_u64(payload, 40, "ELF section header offset");
    uint16_t shentsize = read_u16(payload, 58, "ELF section header size");
    uint16_t shnum = read_u16(payload, 60, "ELF section count");
    uint16_t shstrndx = read_u16(payload, 62, "ELF section string index");
    if (shentsize < 64 || shoff > payload.size() ||
        static_cast<uint64_t>(shentsize) * shnum > payload.size() - shoff ||
        shstrndx >= shnum) {
        return;
    }
    auto section_at = [&](uint16_t index) -> uint64_t {
        return shoff + static_cast<uint64_t>(index) * shentsize;
    };
    uint64_t shstr_hdr = section_at(shstrndx);
    if (shstr_hdr + 64 > payload.size()) {
        return;
    }
    uint64_t shstr_off =
        read_u64(payload, static_cast<size_t>(shstr_hdr + 24),
                 "ELF section string offset");
    uint64_t shstr_size =
        read_u64(payload, static_cast<size_t>(shstr_hdr + 32),
                 "ELF section string size");
    if (shstr_off > payload.size() ||
        shstr_size > payload.size() - shstr_off) {
        return;
    }
    auto string_length = [](const char* text, size_t max_length) {
        size_t length = 0;
        while (length < max_length && text[length] != '\0') {
            ++length;
        }
        return length;
    };
    auto section_name = [&](uint64_t header) -> std::string {
        uint32_t name_offset =
            read_u32(payload, static_cast<size_t>(header),
                     "ELF section name offset");
        if (name_offset >= shstr_size) {
            return {};
        }
        const char* text = reinterpret_cast<const char*>(
            payload.data() + shstr_off + name_offset);
        return std::string(
            text, string_length(text,
                                static_cast<size_t>(shstr_size - name_offset)));
    };

    uint64_t dynsym_off = 0;
    uint64_t dynsym_size = 0;
    uint64_t dynsym_entsize = 24;
    uint64_t dynstr_off = 0;
    uint64_t dynstr_size = 0;
    bool have_dynsym = false;
    for (uint16_t i = 0; i < shnum; ++i) {
        uint64_t header = section_at(i);
        if (header + 64 > payload.size()) {
            continue;
        }
        uint32_t type =
            read_u32(payload, static_cast<size_t>(header + 4),
                     "ELF section type");
        if (type != 11) {  // SHT_DYNSYM
            continue;
        }
        uint64_t offset =
            read_u64(payload, static_cast<size_t>(header + 24),
                     "ELF dynsym offset");
        uint64_t size =
            read_u64(payload, static_cast<size_t>(header + 32),
                     "ELF dynsym size");
        uint64_t entsize =
            read_u64(payload, static_cast<size_t>(header + 56),
                     "ELF dynsym entry size");
        uint32_t link =
            read_u32(payload, static_cast<size_t>(header + 40),
                     "ELF dynsym string link");
        if (link >= shnum || offset > payload.size() ||
            size > payload.size() - offset || entsize < 24) {
            continue;
        }
        uint64_t linked_header = section_at(static_cast<uint16_t>(link));
        if (linked_header + 64 > payload.size()) {
            continue;
        }
        uint64_t string_offset =
            read_u64(payload, static_cast<size_t>(linked_header + 24),
                     "ELF dynstr offset");
        uint64_t string_size =
            read_u64(payload, static_cast<size_t>(linked_header + 32),
                     "ELF dynstr size");
        if (string_offset > payload.size() ||
            string_size > payload.size() - string_offset) {
            continue;
        }
        dynsym_off = offset;
        dynsym_size = size;
        dynsym_entsize = entsize;
        dynstr_off = string_offset;
        dynstr_size = string_size;
        have_dynsym = true;
        break;
    }
    if (!have_dynsym) {
        return;
    }

    for (uint16_t i = 0; i < shnum; ++i) {
        uint64_t header = section_at(i);
        if (header + 64 > payload.size()) {
            continue;
        }
        uint32_t type =
            read_u32(payload, static_cast<size_t>(header + 4),
                     "ELF relocation section type");
        if (type != 4 && type != 9) {  // SHT_RELA / SHT_REL
            continue;
        }
        std::string section_name_str = section_name(header);
        if (section_name_str != ".rela.dyn" &&
            section_name_str != ".rel.dyn") {
            continue;
        }
        uint64_t offset =
            read_u64(payload, static_cast<size_t>(header + 24),
                     "ELF relocation offset");
        uint64_t size =
            read_u64(payload, static_cast<size_t>(header + 32),
                     "ELF relocation size");
        uint64_t entsize =
            read_u64(payload, static_cast<size_t>(header + 56),
                     "ELF relocation entry size");
        uint64_t minimum_entry = type == 4 ? 24U : 16U;
        if (entsize < minimum_entry || offset > payload.size() ||
            size > payload.size() - offset) {
            continue;
        }
        for (uint64_t pos = 0; pos + minimum_entry <= size;
             pos += entsize) {
            size_t at = static_cast<size_t>(offset + pos);
            uint64_t relocation_offset =
                read_u64(payload, at, "ELF relocation offset");
            uint64_t relocation_info =
                read_u64(payload, at + 8, "ELF relocation info");
            uint32_t relocation_type =
                static_cast<uint32_t>(relocation_info & 0xFFFFFFFFULL);
            uint32_t symbol_index =
                static_cast<uint32_t>(relocation_info >> 32);
            // R_X86_64_COPY == 5 and R_AARCH64_COPY == 1024.
            if (relocation_type != 5U && relocation_type != 1024U) {
                continue;
            }
            uint64_t symbol_at =
                static_cast<uint64_t>(symbol_index) * dynsym_entsize;
            if (symbol_at + 24 > dynsym_size) {
                continue;
            }
            size_t symbol_entry =
                static_cast<size_t>(dynsym_off + symbol_at);
            uint32_t symbol_name_offset =
                read_u32(payload, symbol_entry, "ELF symbol name offset");
            uint64_t symbol_size =
                read_u64(payload, symbol_entry + 16, "ELF symbol size");
            if (symbol_size == 0 || symbol_size > (1U << 20) ||
                symbol_name_offset >= dynstr_size) {
                continue;
            }
            const char* symbol_name = reinterpret_cast<const char*>(
                payload.data() + dynstr_off + symbol_name_offset);
            size_t symbol_name_length = string_length(
                symbol_name,
                static_cast<size_t>(dynstr_size - symbol_name_offset));
            if (symbol_name_length == 0) {
                continue;
            }
            std::string name_copy(symbol_name, symbol_name_length);
            void* source = ::dlsym(RTLD_DEFAULT, name_copy.c_str());
            if (source == nullptr ||
                relocation_offset < info.image_base) {
                continue;
            }
            uint64_t destination_offset =
                relocation_offset - info.image_base;
            if (destination_offset > UINT64_MAX - host_base) {
                continue;
            }
            void* destination = reinterpret_cast<void*>(
                static_cast<uintptr_t>(host_base + destination_offset));
            std::memcpy(destination, source,
                        static_cast<size_t>(symbol_size));
        }
    }
#else
    (void)payload;
    (void)info;
    (void)host_base;
#endif
}

void wipe_import_names(const binary::BinaryInfo& info, uint64_t host_base) {
    for (const binary::AddressRange& range : info.import_name_ranges) {
        if (range.size == 0 || range.size > (1U << 20)) {
            continue;
        }
        if (range.offset > UINT64_MAX - host_base) {
            continue;
        }
        void* address = reinterpret_cast<void*>(static_cast<uintptr_t>(
            host_base + range.offset));
        platform::MemoryWriteScope scope;
        if (!platform::begin_memory_write(address, static_cast<size_t>(range.size),
                                          &scope)) {
            continue;
        }
        std::memset(address, 0, static_cast<size_t>(range.size));
        platform::end_memory_write(scope);
    }
}

std::vector<std::pair<uint64_t, uint64_t>> user_code_ranges(const binary::BinaryInfo& info) {
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    for (const binary::Section& section : info.sections) {
        if (!section.executable) {
            continue;
        }
        // Mach-O symbol stubs (__stubs/__auth_stubs) load the resolved GOT
        // target and branch to it. Translating them lets weak/interposable
        // calls that resolve back into the target image re-enter the VM
        // instead of jumping into the scrubbed __text bytes, and lets calls
        // to external libraries still fall through to the native bridge.
        if (section.name != ".text" && section.name != "__text" &&
            section.name != "__stubs" && section.name != "__auth_stubs") {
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

template <typename Block>
std::vector<BundleEntry> make_instruction_map(
    const binary::BinaryInfo& info, const std::vector<Block>& blocks,
    const vm::AssembledVm& assembled) {
    std::vector<BundleEntry> map;
    map.reserve(blocks.size());
    for (const Block& block : blocks) {
        auto it = assembled.labels.find(branch_label(block.address));
        if (it == assembled.labels.end()) {
            throw Error("no VM label found for translated instruction at 0x" +
                        hex_u64(block.address));
        }
        BundleEntry entry;
        entry.image_offset = block.address - info.image_base;
        entry.vm_entry = it->second;
        map.push_back(entry);
    }
    return map;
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

    // Validate that every translated branch points to a decoded block.
    std::string script;
    script.reserve(blocks.size() * 16);

    for (const ArmBlock& block : blocks) {
        script += branch_label(block.address) + ":\n";
        // Every translated instruction is a potential VM entry point (the
        // native call bridge routes arbitrary instruction addresses here after
        // the original machine code is scrubbed), so initialize the
        // translator's constant scratch registers at every block.
        script += "mov r" + std::to_string(ARM_ZERO_REG) + ", 0\n";
        script += "mov r" + std::to_string(ARM_OFF8_REG) + ", 8\n";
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
    std::vector<BundleEntry> instruction_map =
        make_instruction_map(info, blocks, assembled);

    std::string entry_label = branch_label(info.entry_point);
    auto entry_it = assembled.labels.find(entry_label);
    if (entry_it == assembled.labels.end()) {
        throw Error("ARM64 entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.program.entry = entry_it->second;
    translation.blob =
        serialize_bundle(translation.program, entries, instruction_map);
    translation.entry_address = info.entry_point;
    translation.entry_instruction = entry_it->second;
    translation.architecture = "arm64";
    translation.functions = std::move(entries);
    translation.instruction_map = std::move(instruction_map);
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
constexpr uint8_t X86_TLS_REG = 26;    // host FS base for segment-override loads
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
        bool stop_decoding = false;
    };

    auto target_in_x86_user_code = [&](uint64_t target) -> bool {
        for (const binary::Section& section : info.sections) {
            if (!section.executable ||
                (section.name != ".text" && section.name != "__text")) {
                continue;
            }
            uint64_t size =
                section.file_size != 0 ? section.file_size : section.size;
            if (target >= section.address &&
                target < section.address + size) {
                return true;
            }
        }
        return false;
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
        uint8_t segment_override = 0;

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
            if (prefix == 0x64 || prefix == 0x65) {
                segment_override = prefix;
                ++len;
                continue;
            }
            if (prefix == 0x2E || prefix == 0x3E || prefix == 0x26) {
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
                // Absolute SIB/index addressing (no base, not RIP-relative):
                // the disp32 is a 64-bit-mode absolute displacement, most
                // commonly zero in `[index*scale + 0]`, not an
                // image-relative target address.
                lines.push_back(
                    "mov " + address + ", " +
                    hex_imm(static_cast<uint64_t>(operand.displacement)));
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
            if (segment_override == 0x64) {  // FS segment: host TLS base
                lines.push_back("add " + address + ", " +
                                vm_reg(X86_TLS_REG));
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

        if (opcode == 0xCC) {  // INT3 padding / unreachable marker
            DecodedInstruction padding = finish(false, false, 0);
            padding.stop_decoding = true;
            return padding;
        }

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

            // BSF/BSR and LZCNT/TZCNT (F3-prefixed) bit scans.
            if (second == 0xBC || second == 0xBD) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint32_t width = (rex & 8U) ? 64U : 32U;
                uint64_t mask = width == 64 ? ~0ULL : 0xFFFFFFFFULL;
                bool is_leading = second == 0xBD;
                std::string src = vm_reg(X86_TEMP_A);
                if (modrm.operand.is_register) {
                    lines.push_back("mov " + src + ", " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_TEMP_A, modrm.operand, width);
                }
                lines.push_back("and " + src + ", " + hex_imm(mask));
                std::string result = vm_reg(X86_TEMP_B);
                std::string temp = vm_reg(X86_TEMP_C);
                std::string bit = vm_reg(X86_TEMP_D);
                std::string tag = "BITSCAN_" + hex_u64(pc);
                lines.push_back("mov " + result + ", 0");
                if (prefixF3) {
                    // TZCNT / LZCNT.
                    if (!is_leading) {
                        lines.push_back("mov " + temp + ", " + src);
                        lines.push_back("cmp " + temp + ", 0");
                        lines.push_back("jne " + tag + "_loop");
                        lines.push_back("mov " + result + ", " +
                                        std::to_string(width));
                        lines.push_back("jmp " + tag + "_done");
                        lines.push_back(tag + "_loop:");
                        lines.push_back("mov " + bit + ", " + temp);
                        lines.push_back("and " + bit + ", 1");
                        lines.push_back("cmp " + bit + ", 0");
                        lines.push_back("jne " + tag + "_done");
                        lines.push_back("shr " + temp + ", 1");
                        lines.push_back("add " + result + ", 1");
                        lines.push_back("jmp " + tag + "_loop");
                    } else {
                        lines.push_back("mov " + temp + ", " + src);
                        lines.push_back("cmp " + temp + ", 0");
                        lines.push_back("jne " + tag + "_loop");
                        lines.push_back("mov " + result + ", " +
                                        std::to_string(width));
                        lines.push_back("jmp " + tag + "_done");
                        lines.push_back(tag + "_loop:");
                        lines.push_back("mov " + bit + ", " + temp);
                        lines.push_back("shr " + bit + ", " +
                                        std::to_string(width - 1U));
                        lines.push_back("cmp " + bit + ", 0");
                        lines.push_back("jne " + tag + "_done");
                        lines.push_back("shl " + temp + ", 1");
                        lines.push_back("and " + temp + ", " + hex_imm(mask));
                        lines.push_back("add " + result + ", 1");
                        lines.push_back("jmp " + tag + "_loop");
                    }
                    lines.push_back(tag + "_done:");
                } else if (is_leading) {
                    // BSR: highest set bit index (source zero keeps result 0).
                    lines.push_back("mov " + temp + ", " + src);
                    lines.push_back(tag + "_loop:");
                    lines.push_back("mov " + bit + ", " + temp);
                    lines.push_back("shr " + bit + ", 1");
                    lines.push_back("cmp " + bit + ", 0");
                    lines.push_back("je " + tag + "_done");
                    lines.push_back("mov " + temp + ", " + bit);
                    lines.push_back("add " + result + ", 1");
                    lines.push_back("jmp " + tag + "_loop");
                    lines.push_back(tag + "_done:");
                } else {
                    // BSF: lowest set bit index (source zero keeps result 0).
                    lines.push_back("mov " + temp + ", " + src);
                    lines.push_back("cmp " + temp + ", 0");
                    lines.push_back("je " + tag + "_done");
                    lines.push_back(tag + "_loop:");
                    lines.push_back("mov " + bit + ", " + temp);
                    lines.push_back("and " + bit + ", 1");
                    lines.push_back("cmp " + bit + ", 0");
                    lines.push_back("jne " + tag + "_done");
                    lines.push_back("shr " + temp + ", 1");
                    lines.push_back("add " + result + ", 1");
                    lines.push_back("jmp " + tag + "_loop");
                    lines.push_back(tag + "_done:");
                }
                lines.push_back("mov " + vm_reg(X86_VAL_REG) + ", " + src);
                lines.push_back(std::string("andf") +
                                (width == 64 ? "64" : "32") + " " +
                                vm_reg(X86_VAL_REG) + ", " + hex_imm(mask));
                emit_write_reg(modrm.reg_field, result, width);
                return finish(false, false, 0);
            }

            // Three-byte 0F 3A opcodes (SSE4.1 ROUNDSS/ROUNDSD subset).
            if (second == 0x3A) {
                uint8_t third = byte_at(pc + len);
                ++len;
                if ((third == 0x0A || third == 0x0B) && prefix66) {
                    ModRmDecoded modrm = parse_modrm(rex);
                    uint8_t immediate = byte_at(pc + len);
                    ++len;
                    bool single = third == 0x0A;
                    uint64_t selector = (single ? vm::ext::RoundSSNearest
                                                : vm::ext::RoundSDNearest) +
                                        (immediate & 3U);
                    std::string input = vm_reg(X86_TEMP_A);
                    if (modrm.operand.is_register) {
                        lines.push_back("mov " + input + ", " +
                                        vm_reg(xmm_low_index(
                                            modrm.operand.register_index)));
                    } else {
                        emit_load_scalar_mem(X86_TEMP_A, modrm.operand,
                                             single ? 32U : 64U);
                    }
                    lines.push_back("push " + input);
                    lines.push_back("extop " + std::to_string(selector));
                    lines.push_back("pop " + vm_reg(X86_TEMP_B));
                    uint8_t dst_low = xmm_low_index(modrm.reg_field);
                    if (single) {
                        lines.push_back("mov " + vm_reg(X86_TEMP_C) + ", " +
                                        vm_reg(dst_low));
                        lines.push_back("and " + vm_reg(X86_TEMP_C) +
                                        ", 0xffffffff00000000");
                        lines.push_back("mov " + vm_reg(X86_TEMP_B) + ", " +
                                        vm_reg(X86_TEMP_B));
                        lines.push_back("and " + vm_reg(X86_TEMP_B) +
                                        ", 0xffffffff");
                        lines.push_back("or " + vm_reg(X86_TEMP_B) + ", " +
                                        vm_reg(X86_TEMP_C));
                    }
                    lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                    vm_reg(X86_TEMP_B));
                    return finish(false, false, 0);
                }
                throw Error("unsupported x86-64 0F 3A opcode 0x" +
                            hex_u64(third) + " at 0x" + hex_u64(pc));
            }

            // Three-byte 0F 38 opcodes (SSE4.1/SSSE3 subset).
            if (second == 0x38) {
                uint8_t third = byte_at(pc + len);
                ++len;
                if (third == 0x29 && prefix66) {  // PCMPEQQ xmm, xmm/m128
                    ModRmDecoded modrm = parse_modrm(rex);
                    uint8_t dst_low = xmm_low_index(modrm.reg_field);
                    uint8_t dst_high = xmm_high_index(modrm.reg_field);
                    std::string src_low;
                    std::string src_high;
                    if (modrm.operand.is_register) {
                        src_low = vm_reg(xmm_low_index(
                            modrm.operand.register_index));
                        src_high = vm_reg(xmm_high_index(
                            modrm.operand.register_index));
                    } else {
                        emit_load_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
                        src_low = vm_reg(X86_TEMP_C);
                        src_high = vm_reg(X86_TEMP_D);
                    }
                    std::string temp_a = vm_reg(X86_TEMP_A);
                    std::string temp_b = vm_reg(X86_TEMP_B);
                    auto emit_equal_mask = [&](const std::string& destination,
                                               const std::string& lhs,
                                               const std::string& rhs) {
                        lines.push_back("mov " + temp_a + ", " + lhs);
                        lines.push_back("xor " + temp_a + ", " + rhs);
                        lines.push_back("mov " + temp_b + ", 0");
                        lines.push_back("sub " + temp_b + ", " + temp_a);
                        lines.push_back("or " + temp_a + ", " + temp_b);
                        lines.push_back("sar " + temp_a + ", 63");
                        lines.push_back("xor " + temp_a +
                                        ", 0xffffffffffffffff");
                        lines.push_back("mov " + destination + ", " + temp_a);
                    };
                    emit_equal_mask(vm_reg(dst_low), vm_reg(dst_low), src_low);
                    emit_equal_mask(vm_reg(dst_high), vm_reg(dst_high),
                                    src_high);
                    return finish(false, false, 0);
                }
                throw Error("unsupported x86-64 0F 38 opcode 0x" +
                            hex_u64(third) + " at 0x" + hex_u64(pc));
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

            if (second >= 0x80 && second <= 0x8F) {
                std::string mnemonic = x86_cond_mnemonic(second);
                if (!mnemonic.empty()) {
                    int32_t rel = static_cast<int32_t>(
                        x86_read_u32(target, info, pc + len));
                    len += 4;
                    uint64_t target_addr =
                        pc + len + static_cast<uint64_t>(rel);
                    if (target_in_x86_user_code(target_addr)) {
                        lines.push_back(mnemonic + " " + branch_label(target_addr));
                        return finish(false, true, target_addr);
                    }
                    std::string tag = "JCC_" + hex_u64(pc);
                    uint64_t offset = target_addr - info.image_base;
                    lines.push_back(mnemonic + " " + tag + "_taken");
                    lines.push_back("jmp " + tag + "_end");
                    lines.push_back(tag + "_taken:");
                    // The branch is a tail call: consume the return-address
                    // slot already present in the guest stack before the
                    // native bridge pushes its own call frame.
                    lines.push_back("add " + vm_reg(4) + ", 8");
                    lines.push_back("callnative " + hex_imm(offset));
                    lines.push_back("ret r0");
                    lines.push_back(tag + "_end:");
                    return finish(false, false, 0);
                }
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

            // MOVLPS/MOVHPS/MOVLPD/MOVHPD (64-bit low/high half moves).
            if ((second == 0x16 || second == 0x12 || second == 0x17 ||
                 second == 0x13) && !prefixF2 && !prefixF3) {
                ModRmDecoded modrm = parse_modrm(rex);
                bool high_half = second == 0x16 || second == 0x17;
                bool is_store = second == 0x17 || second == 0x13;
                uint8_t low = xmm_low_index(modrm.reg_field);
                uint8_t high = xmm_high_index(modrm.reg_field);
                if (!is_store) {
                    if (modrm.operand.is_register) {
                        uint8_t source_low =
                            xmm_low_index(modrm.operand.register_index);
                        uint8_t source_high =
                            xmm_high_index(modrm.operand.register_index);
                        if (high_half) {
                            lines.push_back("mov " + vm_reg(high) + ", " +
                                            vm_reg(source_high));
                        } else {
                            // MOVHLPS copies the source high quadword into the
                            // destination low quadword.
                            lines.push_back("mov " + vm_reg(low) + ", " +
                                            vm_reg(source_high));
                        }
                        (void)source_low;
                    } else {
                        emit_load_scalar_mem(high_half ? high : low,
                                             modrm.operand, 64U);
                    }
                } else {
                    emit_store_scalar_mem(high_half ? high : low,
                                          modrm.operand, 64U);
                }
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

            // Packed integer add/sub/logical and PSHUFD.
            {
                struct VecBinOp { int width; const char* op; bool bitwise; };
                VecBinOp vec_op{0, nullptr, false};
                if (prefix66 && !prefixF2 && !prefixF3) {
                    switch (second) {
                        case 0xFC: vec_op = {1, "add", false}; break;  // PADDB
                        case 0xFD: vec_op = {2, "add", false}; break;  // PADDW
                        case 0xFE: vec_op = {4, "add", false}; break;  // PADDD
                        case 0xD4: vec_op = {8, "add", false}; break;  // PADDQ
                        case 0xF8: vec_op = {1, "sub", false}; break;  // PSUBB
                        case 0xF9: vec_op = {2, "sub", false}; break;  // PSUBW
                        case 0xFA: vec_op = {4, "sub", false}; break;  // PSUBD
                        case 0xFB: vec_op = {8, "sub", false}; break;  // PSUBQ
                        case 0xDB: vec_op = {0, "and", true}; break;   // PAND
                        case 0xEB: vec_op = {0, "or", true}; break;    // POR
                        case 0xEF: vec_op = {0, "xor", true}; break;   // PXOR
                        default: break;
                    }
                }
                if (vec_op.op != nullptr) {
                    ModRmDecoded modrm = parse_modrm(rex);
                    uint8_t dst_low = xmm_low_index(modrm.reg_field);
                    uint8_t dst_high = xmm_high_index(modrm.reg_field);
                    std::string src_low;
                    std::string src_high;
                    if (modrm.operand.is_register) {
                        src_low = vm_reg(xmm_low_index(
                            modrm.operand.register_index));
                        src_high = vm_reg(xmm_high_index(
                            modrm.operand.register_index));
                    } else {
                        emit_load_mem128(X86_TEMP_D, X86_TEMP_E, modrm.operand);
                        src_low = vm_reg(X86_TEMP_D);
                        src_high = vm_reg(X86_TEMP_E);
                    }
                    std::string result = vm_reg(X86_TEMP_A);
                    std::string lane_a = vm_reg(X86_TEMP_B);
                    std::string lane_b = vm_reg(X86_TEMP_C);
                    uint64_t lane_mask = vec_op.width == 8
                        ? ~0ULL
                        : ((uint64_t{1} << (vec_op.width * 8)) - 1ULL);
                    auto emit_qword = [&](const std::string& dst,
                                          const std::string& lhs,
                                          const std::string& rhs) {
                        if (vec_op.bitwise) {
                            lines.push_back("mov " + result + ", " + lhs);
                            lines.push_back("mov " + lane_a + ", " + rhs);
                            lines.push_back(std::string(vec_op.op) + " " +
                                            result + ", " + lane_a);
                            lines.push_back("mov " + dst + ", " + result);
                            return;
                        }
                        if (vec_op.width == 8) {
                            lines.push_back("mov " + result + ", " + lhs);
                            lines.push_back(std::string(vec_op.op) + " " +
                                            result + ", " + rhs);
                            lines.push_back("mov " + dst + ", " + result);
                            return;
                        }
                        int lanes = 8 / vec_op.width;
                        for (int lane = 0; lane < lanes; ++lane) {
                            unsigned shift = static_cast<unsigned>(
                                lane * vec_op.width * 8);
                            lines.push_back("mov " + lane_a + ", " + lhs);
                            lines.push_back("mov " + lane_b + ", " + rhs);
                            if (shift != 0) {
                                lines.push_back("shr " + lane_a + ", " +
                                                std::to_string(shift));
                                lines.push_back("shr " + lane_b + ", " +
                                                std::to_string(shift));
                            }
                            lines.push_back("and " + lane_a + ", " +
                                            hex_imm(lane_mask));
                            lines.push_back("and " + lane_b + ", " +
                                            hex_imm(lane_mask));
                            lines.push_back(std::string(vec_op.op) + " " +
                                            lane_a + ", " + lane_b);
                            lines.push_back("and " + lane_a + ", " +
                                            hex_imm(lane_mask));
                            if (shift != 0) {
                                lines.push_back("shl " + lane_a + ", " +
                                                std::to_string(shift));
                            }
                            if (lane == 0) {
                                lines.push_back("mov " + result + ", " +
                                                lane_a);
                            } else {
                                lines.push_back("or " + result + ", " +
                                                lane_a);
                            }
                        }
                        lines.push_back("mov " + dst + ", " + result);
                    };
                    emit_qword(vm_reg(dst_low), vm_reg(dst_low), src_low);
                    emit_qword(vm_reg(dst_high), vm_reg(dst_high), src_high);
                    return finish(false, false, 0);
                }
            }
            if (second == 0x70 && prefix66 && !prefixF2 && !prefixF3) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t immediate = byte_at(pc + len);
                ++len;
                uint8_t dst_low = xmm_low_index(modrm.reg_field);
                uint8_t dst_high = xmm_high_index(modrm.reg_field);
                std::string src_low;
                std::string src_high;
                if (modrm.operand.is_register) {
                    src_low = vm_reg(xmm_low_index(
                        modrm.operand.register_index));
                    src_high = vm_reg(xmm_high_index(
                        modrm.operand.register_index));
                } else {
                    emit_load_mem128(X86_TEMP_D, X86_TEMP_E, modrm.operand);
                    src_low = vm_reg(X86_TEMP_D);
                    src_high = vm_reg(X86_TEMP_E);
                }
                std::string result_low = vm_reg(X86_TEMP_A);
                std::string result_high = vm_reg(X86_TEMP_B);
                std::string work = vm_reg(X86_TEMP_C);
                for (int lane = 0; lane < 4; ++lane) {
                    uint32_t source_lane =
                        (immediate >> (lane * 2)) & 3U;
                    const std::string& source =
                        source_lane < 2 ? src_low : src_high;
                    unsigned source_shift = (source_lane & 1U) * 32U;
                    unsigned output_shift = static_cast<unsigned>(lane) * 32U;
                    lines.push_back("mov " + work + ", " + source);
                    if (source_shift != 0) {
                        lines.push_back("shr " + work + ", " +
                                        std::to_string(source_shift));
                    }
                    lines.push_back("and " + work + ", 0xffffffff");
                    if (output_shift != 0) {
                        lines.push_back("shl " + work + ", " +
                                        std::to_string(output_shift));
                    }
                    std::string& accumulator =
                        lane < 2 ? result_low : result_high;
                    if ((lane & 1) == 0) {
                        lines.push_back("mov " + accumulator + ", " + work);
                    } else {
                        lines.push_back("or " + accumulator + ", " + work);
                    }
                }
                lines.push_back("mov " + vm_reg(dst_low) + ", " + result_low);
                lines.push_back("mov " + vm_reg(dst_high) + ", " + result_high);
                return finish(false, false, 0);
            }

            // PXOR (packed bitwise XOR).
            if (second == 0xEF && prefix66) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t dst_low = xmm_low_index(modrm.reg_field);
                uint8_t dst_high = xmm_high_index(modrm.reg_field);
                std::string src_low;
                std::string src_high;
                if (modrm.operand.is_register) {
                    src_low = vm_reg(xmm_low_index(modrm.operand.register_index));
                    src_high = vm_reg(xmm_high_index(modrm.operand.register_index));
                } else {
                    emit_load_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
                    src_low = vm_reg(X86_TEMP_C);
                    src_high = vm_reg(X86_TEMP_D);
                }
                lines.push_back("xor " + vm_reg(dst_low) + ", " + src_low);
                lines.push_back("xor " + vm_reg(dst_high) + ", " + src_high);
                return finish(false, false, 0);
            }

            // PACKSSDW (signed saturate pack 32-bit -> 16-bit).
            if (second == 0x6B && prefix66) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t dst_low_index = xmm_low_index(modrm.reg_field);
                uint8_t dst_high_index = xmm_high_index(modrm.reg_field);
                std::string result_low = vm_reg(X86_TEMP_A);
                std::string result_high = vm_reg(X86_TEMP_B);
                std::string work = vm_reg(X86_TEMP_C);
                std::string clamp = vm_reg(X86_TEMP_D);
                lines.push_back("mov " + result_low + ", 0");
                lines.push_back("mov " + result_high + ", 0");
                uint32_t lane_counter = 0;
                auto emit_lane = [&](const std::string& source,
                                     bool high_dword, const std::string& dest,
                                     uint32_t out_shift) {
                    std::string tag = "PACKSSDW_" + hex_u64(pc) + "_" +
                                      std::to_string(lane_counter++);
                    lines.push_back("mov " + work + ", " + source);
                    if (!high_dword) {
                        lines.push_back("shl " + work + ", 32");
                    }
                    lines.push_back("sar " + work + ", 32");
                    lines.push_back("mov " + clamp + ", 0x7fff");
                    lines.push_back("cmp " + work + ", " + clamp);
                    lines.push_back("jsle " + tag + "_lo");
                    lines.push_back("mov " + work + ", " + clamp);
                    lines.push_back("jmp " + tag + "_done");
                    lines.push_back(tag + "_lo:");
                    lines.push_back("mov " + clamp + ", 0xffffffffffff8000");
                    lines.push_back("cmp " + work + ", " + clamp);
                    lines.push_back("jsge " + tag + "_done");
                    lines.push_back("mov " + work + ", " + clamp);
                    lines.push_back(tag + "_done:");
                    lines.push_back("and " + work + ", 0xffff");
                    if (out_shift != 0) {
                        lines.push_back("shl " + work + ", " +
                                        std::to_string(out_shift));
                    }
                    lines.push_back("or " + dest + ", " + work);
                };
                emit_lane(vm_reg(dst_low_index), false, result_low, 0);
                emit_lane(vm_reg(dst_low_index), true, result_low, 16);
                emit_lane(vm_reg(dst_high_index), false, result_low, 32);
                emit_lane(vm_reg(dst_high_index), true, result_low, 48);
                std::string src_low;
                std::string src_high;
                if (modrm.operand.is_register) {
                    src_low = vm_reg(xmm_low_index(modrm.operand.register_index));
                    src_high = vm_reg(xmm_high_index(modrm.operand.register_index));
                    emit_lane(src_low, false, result_high, 0);
                    emit_lane(src_low, true, result_high, 16);
                    emit_lane(src_high, false, result_high, 32);
                    emit_lane(src_high, true, result_high, 48);
                } else {
                    emit_load_scalar_mem(X86_TEMP_E, modrm.operand, 64U);
                    emit_lane(vm_reg(X86_TEMP_E), false, result_high, 0);
                    emit_lane(vm_reg(X86_TEMP_E), true, result_high, 16);
                    X86Operand high_operand = modrm.operand;
                    high_operand.displacement += 8;
                    emit_load_scalar_mem(X86_TEMP_E, high_operand, 64U);
                    emit_lane(vm_reg(X86_TEMP_E), false, result_high, 32);
                    emit_lane(vm_reg(X86_TEMP_E), true, result_high, 48);
                }
                lines.push_back("mov " + vm_reg(dst_low_index) + ", " +
                                result_low);
                lines.push_back("mov " + vm_reg(dst_high_index) + ", " +
                                result_high);
                return finish(false, false, 0);
            }

            // PMOVMSKB (extract MSB of each byte to a GPR mask).
            if (second == 0xD7 && prefix66) {
                ModRmDecoded modrm = parse_modrm(rex);
                std::string src_low;
                std::string src_high;
                if (modrm.operand.is_register) {
                    src_low = vm_reg(xmm_low_index(modrm.operand.register_index));
                    src_high = vm_reg(xmm_high_index(modrm.operand.register_index));
                } else {
                    emit_load_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
                    src_low = vm_reg(X86_TEMP_C);
                    src_high = vm_reg(X86_TEMP_D);
                }
                std::string result = vm_reg(X86_TEMP_A);
                std::string work = vm_reg(X86_TEMP_B);
                lines.push_back("mov " + result + ", 0");
                for (uint32_t byte_index = 0; byte_index < 16; ++byte_index) {
                    const std::string& source =
                        byte_index < 8 ? src_low : src_high;
                    uint32_t within = byte_index < 8 ? byte_index
                                                     : byte_index - 8;
                    lines.push_back("mov " + work + ", " + source);
                    lines.push_back("shr " + work + ", " +
                                    std::to_string(within * 8 + 7));
                    lines.push_back("and " + work + ", 1");
                    lines.push_back("shl " + work + ", " +
                                    std::to_string(byte_index));
                    lines.push_back("or " + result + ", " + work);
                }
                emit_write_reg(modrm.reg_field, result, 32);
                return finish(false, false, 0);
            }

            // PUNPCKLQDQ / PUNPCKHQDQ (interleave low/high quadwords).
            if (second == 0x6C || second == 0x6D) {
                ModRmDecoded modrm = parse_modrm(rex);
                uint8_t dst_low = xmm_low_index(modrm.reg_field);
                uint8_t dst_high = xmm_high_index(modrm.reg_field);
                if (second == 0x6C) {
                    if (modrm.operand.is_register) {
                        uint8_t src_low =
                            xmm_low_index(modrm.operand.register_index);
                        lines.push_back("mov " + vm_reg(dst_high) + ", " +
                                        vm_reg(src_low));
                    } else {
                        emit_load_scalar_mem(X86_TEMP_A, modrm.operand, 64U);
                        lines.push_back("mov " + vm_reg(dst_high) + ", " +
                                        vm_reg(X86_TEMP_A));
                    }
                } else {
                    std::string source_high;
                    if (modrm.operand.is_register) {
                        source_high = vm_reg(
                            xmm_high_index(modrm.operand.register_index));
                    } else {
                        emit_load_mem128(X86_TEMP_A, X86_TEMP_B, modrm.operand);
                        source_high = vm_reg(X86_TEMP_B);
                    }
                    lines.push_back("mov " + vm_reg(X86_TEMP_C) + ", " +
                                    vm_reg(dst_high));
                    lines.push_back("mov " + vm_reg(dst_low) + ", " +
                                    vm_reg(X86_TEMP_C));
                    lines.push_back("mov " + vm_reg(dst_high) + ", " +
                                    source_high);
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
                        // Keep the destination's upper 32 bits in a scratch
                        // register distinct from X86_TEMP_A, which holds a
                        // loaded memory source.
                        std::string keep = vm_reg(X86_TEMP_C);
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
                    std::string keep = vm_reg(X86_TEMP_C);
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
            if (target_in_x86_user_code(target_addr)) {
                lines.push_back(mnemonic + " " + branch_label(target_addr));
                return finish(false, true, target_addr);
            }
            std::string tag = "JCC_" + hex_u64(pc);
            uint64_t offset = target_addr - info.image_base;
            lines.push_back(mnemonic + " " + tag + "_taken");
            lines.push_back("jmp " + tag + "_end");
            lines.push_back(tag + "_taken:");
            lines.push_back("callnative " + hex_imm(offset));
            lines.push_back("ret r0");
            lines.push_back(tag + "_end:");
            return finish(false, false, 0);
        }

        if (opcode == 0xEB) {  // jmp rel8
            int8_t rel = static_cast<int8_t>(byte_at(pc + len));
            ++len;
            uint64_t target_addr = pc + len + static_cast<uint64_t>(rel);
            if (target_in_x86_user_code(target_addr)) {
                lines.push_back("jmp " + branch_label(target_addr));
                return finish(false, true, target_addr);
            }
            uint64_t offset = target_addr - info.image_base;
            lines.push_back("add " + vm_reg(4) + ", 8");
            lines.push_back("callnative " + hex_imm(offset));
            lines.push_back("ret r0");
            return finish(true, false, 0);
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
            if (target_in_x86_user_code(target_addr)) {
                lines.push_back("jmp " + branch_label(target_addr));
                return finish(false, true, target_addr);
            }
            uint64_t offset = target_addr - info.image_base;
            lines.push_back("add " + vm_reg(4) + ", 8");
            lines.push_back("callnative " + hex_imm(offset));
            lines.push_back("ret r0");
            return finish(true, false, 0);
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
        if (opcode == 0xF4) {  // HLT (e.g., after __libc_start_main in _start)
            lines.push_back("trap");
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
                    lines.push_back("add " + vm_reg(4) + ", 8");
                    lines.push_back("callnativereg " +
                                    reg_vm(modrm.operand.register_index));
                } else {
                    emit_load_mem_value(X86_VAL_REG, modrm.operand, 64U);
                    lines.push_back("add " + vm_reg(4) + ", 8");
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

        // STOSB / STOSW / STOSD / STOSQ, optionally REP-prefixed.
        if (opcode == 0xAA || opcode == 0xAB) {
            uint32_t width = opcode == 0xAA
                ? 1U
                : (operand_size == 64 ? 8U
                                      : (operand_size == 16 ? 2U : 4U));
            std::string store_op = "store" + std::to_string(width * 8);
            if (rep) {
                std::string tag = "REP_STOS_" + hex_u64(pc);
                lines.push_back("pushflags");
                lines.push_back(tag + "_loop:");
                lines.push_back("cmp " + vm_reg(1) + ", 0");
                lines.push_back("je " + tag + "_done");
                lines.push_back(store_op + " " + reg_vm(7) + ", " +
                                reg_vm(0) + ", " + vm_reg(X86_ZERO_REG));
                lines.push_back("add " + reg_vm(7) + ", " +
                                std::to_string(width));
                lines.push_back("sub " + vm_reg(1) + ", 1");
                lines.push_back("jmp " + tag + "_loop");
                lines.push_back(tag + "_done:");
                lines.push_back("popflags");
            } else {
                lines.push_back(store_op + " " + reg_vm(7) + ", " +
                                reg_vm(0) + ", " + vm_reg(X86_ZERO_REG));
                lines.push_back("add " + reg_vm(7) + ", " +
                                std::to_string(width));
            }
            return finish(false, false, 0);
        }

        // MOVSB / MOVSW / MOVSD / MOVSQ, optionally REP-prefixed.
        if (opcode == 0xA4 || opcode == 0xA5) {
            uint32_t width = opcode == 0xA4 ? 1U : operand_size / 8U;
            std::string load_op = "load" + std::to_string(width * 8);
            std::string store_op = "store" + std::to_string(width * 8);
            auto emit_one = [&]() {
                lines.push_back(load_op + " " + vm_reg(X86_TEMP_A) + ", " +
                                reg_vm(6) + ", " + vm_reg(X86_ZERO_REG));
                lines.push_back(store_op + " " + reg_vm(7) + ", " +
                                vm_reg(X86_TEMP_A) + ", " +
                                vm_reg(X86_ZERO_REG));
                lines.push_back("add " + reg_vm(6) + ", " +
                                std::to_string(width));
                lines.push_back("add " + reg_vm(7) + ", " +
                                std::to_string(width));
            };
            if (rep) {
                std::string tag = "REP_MOVS_" + hex_u64(pc);
                lines.push_back("pushflags");
                lines.push_back(tag + "_loop:");
                lines.push_back("cmp " + vm_reg(1) + ", 0");
                lines.push_back("je " + tag + "_done");
                emit_one();
                lines.push_back("sub " + vm_reg(1) + ", 1");
                lines.push_back("jmp " + tag + "_loop");
                lines.push_back(tag + "_done:");
                lines.push_back("popflags");
            } else {
                emit_one();
            }
            return finish(false, false, 0);
        }

        throw Error("unsupported x86-64 instruction opcode 0x" +
                    hex_u64(opcode) + " at 0x" + hex_u64(pc));
    };

    std::vector<std::pair<uint64_t, uint64_t>> ranges = user_code_ranges(info);
    if (ranges.empty()) {
        throw Error("x86-64 target has no user executable code section (.text/__text)");
    }

    // Known entry points (entry/main/exports/static initializers) form hard
    // instruction boundaries. x86 code is variable-length, so padding bytes
    // before an aligned function can otherwise be decoded across its start
    // and make the function's bytes unreachable by the instruction map.
    std::vector<uint64_t> boundary_candidates;
    if (info.entry_point != 0) {
        boundary_candidates.push_back(info.entry_point);
    }
    if (info.main_entry_point != 0) {
        boundary_candidates.push_back(info.main_entry_point);
    }
    for (const binary::Export& exported : info.exports) {
        boundary_candidates.push_back(exported.address);
    }
    for (uint64_t function_address : info.function_addresses) {
        boundary_candidates.push_back(function_address);
    }
    for (uint64_t init_offset : init_function_offsets(target, info)) {
        boundary_candidates.push_back(info.image_base + init_offset);
    }

    std::vector<X86Block> blocks;
    std::unordered_set<uint64_t> decoded_addresses;
    const size_t max_instructions = 500000;

    for (const auto& range : ranges) {
        std::vector<uint64_t> range_boundaries;
        for (uint64_t candidate : boundary_candidates) {
            if (candidate >= range.first && candidate < range.second) {
                range_boundaries.push_back(candidate);
            }
        }
        std::sort(range_boundaries.begin(), range_boundaries.end());
        range_boundaries.erase(
            std::unique(range_boundaries.begin(), range_boundaries.end()),
            range_boundaries.end());
        size_t boundary_index = 0;
        uint64_t pc = range.first;
        while (pc < range.second) {
            if (blocks.size() >= max_instructions) {
                throw Error("x86-64 user code has too many instructions");
            }
            while (boundary_index < range_boundaries.size() &&
                   range_boundaries[boundary_index] <= pc) {
                ++boundary_index;
            }
            uint64_t next_boundary = boundary_index < range_boundaries.size()
                ? range_boundaries[boundary_index] : range.second;
            // Detect embedded switch jump tables (4-byte signed offsets
            // relative to the table start) that directly follow alignment
            // padding, before trying to decode them as instructions.
            if (pc != range.first && (pc & 3U) == 0U &&
                !std::binary_search(range_boundaries.begin(),
                                    range_boundaries.end(), pc)) {
                size_t previous_offset =
                    address_to_file_offset(target, info, pc - 1, 1);
                uint8_t previous = target[previous_offset];
                if (previous == 0x90 || previous == 0xCC || previous == 0x00) {
                    size_t valid_entries = 0;
                    for (uint64_t at = pc; at + 4 <= range.second; at += 4) {
                        int32_t relative = static_cast<int32_t>(
                            x86_read_u32(target, info, at));
                        uint64_t destination = pc + static_cast<uint64_t>(
                            static_cast<int64_t>(relative));
                        if (destination < range.first ||
                            destination >= range.second) {
                            break;
                        }
                        ++valid_entries;
                        if (valid_entries > 4096) break;
                    }
                    if (valid_entries >= 2) {
                        pc += valid_entries * 4;
                        continue;
                    }
                }
            }
            X86Block block;
            block.address = pc;
            DecodedInstruction decoded = decode_one(pc, block.lines);
            if (decoded.stop_decoding) {
                // INT3 padding ends the current code run; skip to the next
                // known function boundary (or the end of the section) so
                // embedded jump tables/data are not decoded as instructions.
                if (next_boundary <= pc || next_boundary >= range.second) {
                    pc = range.second;
                    break;
                }
                pc = next_boundary;
                continue;
            }
            if (decoded.next_pc <= pc || decoded.next_pc > range.second) {
                throw Error("x86-64 instruction crosses user section boundary at 0x" +
                            hex_u64(pc));
            }
            if (decoded.next_pc > next_boundary) {
                // Bytes before a known function start are alignment padding or
                // data; discard the would-be crossing instruction.
                pc = next_boundary;
                continue;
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

    std::string script;
    script.reserve(blocks.size() * 16);

    for (const X86Block& block : blocks) {
        script += branch_label(block.address) + ":\n";
        // Any decoded instruction is a valid VM entry point after scrubbing.
        script += "mov r" + std::to_string(X86_ZERO_REG) + ", 0\n";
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
                                " from 0x" + hex_u64(block.address) +
                                " (" + line + ") lies outside the decoded entry function");
                }
            }
        }
    }

    vm::AssembledVm assembled = vm::assemble_script_labeled(script, seed);
    std::vector<BundleEntry> entries = make_bundle_entries(info, offsets, assembled);
    std::vector<BundleEntry> instruction_map =
        make_instruction_map(info, blocks, assembled);

    std::string entry_label = branch_label(info.entry_point);
    auto entry_it = assembled.labels.find(entry_label);
    if (entry_it == assembled.labels.end()) {
        throw Error("x86-64 entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.program.entry = entry_it->second;
    translation.blob =
        serialize_bundle(translation.program, entries, instruction_map);
    translation.entry_address = info.entry_point;
    translation.entry_instruction = entry_it->second;
    translation.architecture = "x86-64";
    translation.functions = std::move(entries);
    translation.instruction_map = std::move(instruction_map);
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
