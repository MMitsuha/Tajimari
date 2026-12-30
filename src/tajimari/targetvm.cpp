#include "tajimari/targetvm.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <mutex>
#else
#include <cxxabi.h>
#endif

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/mutator.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::targetvm {

namespace {

// ---------------------------------------------------------------------------
// Shared formatting, bit manipulation, and binary-section helpers
// ---------------------------------------------------------------------------

inline std::string vm_reg(uint8_t index) {
    return "r" + std::to_string(index);
}

inline std::string hex_imm(uint64_t value) {
    return "0x" + hex_u64(value);
}

inline constexpr uint64_t bit_mask(unsigned bits) {
    return bits >= 64U ? ~0ULL : ((uint64_t{1} << bits) - 1ULL);
}

inline constexpr int64_t sign_extend(uint64_t value, unsigned bits) {
    const uint64_t sign_bit = uint64_t{1} << (bits - 1U);
    if ((value & sign_bit) != 0) {
        return static_cast<int64_t>(value - (sign_bit << 1));
    }
    return static_cast<int64_t>(value);
}

inline const char* load_op_for_width(uint32_t width_bits) {
    switch (width_bits) {
        case 8:  return "load8";
        case 16: return "load16";
        case 32: return "load32";
        default: return "load64";
    }
}

inline const char* store_op_for_width(uint32_t width_bits) {
    switch (width_bits) {
        case 8:  return "store8";
        case 16: return "store16";
        case 32: return "store32";
        default: return "store64";
    }
}

std::string branch_label(uint64_t address) {
    return "L_" + hex_u64(address);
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

bool address_in_text_sections(uint64_t address,
                              const binary::BinaryInfo& info) {
    for (const binary::Section& section : info.sections) {
        if (!section.executable ||
            (section.name != ".text" && section.name != "__text")) {
            continue;
        }
        uint64_t size =
            section.file_size != 0 ? section.file_size : section.size;
        if (address >= section.address && address < section.address + size) {
            return true;
        }
    }
    return false;
}

bool address_in_code_ranges(
    uint64_t address,
    const std::vector<std::pair<uint64_t, uint64_t>>& ranges) {
    for (const auto& range : ranges) {
        if (address >= range.first && address < range.second) {
            return true;
        }
    }
    return false;
}

bool is_compiler_local_label(std::string_view name) {
    if (name.empty()) return false;
    return name.starts_with("ltmp") || name.starts_with("Ltmp") ||
           name.starts_with("LBB") || name.starts_with(".L") ||
           name.starts_with("l_switch") || name.starts_with("GCC_except_table");
}

std::vector<uint64_t> collect_boundary_candidates(
    std::span<const uint8_t> target, const binary::BinaryInfo& info) {
    std::vector<uint64_t> candidates;
    if (info.entry_point != 0) {
        candidates.push_back(info.entry_point);
    }
    if (info.main_entry_point != 0) {
        candidates.push_back(info.main_entry_point);
    }
    for (const binary::Export& exported : info.exports) {
        candidates.push_back(exported.address);
    }
    for (uint64_t function_address : info.function_addresses) {
        candidates.push_back(function_address);
    }
    for (uint64_t init_offset : init_function_offsets(target, info)) {
        candidates.push_back(info.image_base + init_offset);
    }
    return candidates;
}

std::vector<uint64_t> sorted_boundaries_in_range(
    const std::vector<uint64_t>& candidates,
    std::pair<uint64_t, uint64_t> range) {
    std::vector<uint64_t> boundaries;
    for (uint64_t candidate : candidates) {
        if (candidate >= range.first && candidate < range.second) {
            boundaries.push_back(candidate);
        }
    }
    std::sort(boundaries.begin(), boundaries.end());
    boundaries.erase(std::unique(boundaries.begin(), boundaries.end()),
                     boundaries.end());
    return boundaries;
}

// ---------------------------------------------------------------------------
// ARM64 register layout and instruction decoder
// ---------------------------------------------------------------------------

constexpr uint8_t ARM_SP_REG = 31;
constexpr uint8_t ARM_BASE_REG = 32;
constexpr uint8_t ARM_ZERO_REG = 33;
constexpr uint8_t ARM_TEMP_REG = 34;
constexpr uint8_t ARM_DISCARD_REG = 35;
constexpr uint8_t ARM_OFF8_REG = 36;
constexpr uint8_t ARM_TEMP2_REG = 37;
constexpr uint8_t ARM_SCRATCH0 = 38;
constexpr uint8_t ARM_SCRATCH1 = 39;
constexpr uint8_t ARM_VREG_BASE = 40;  // low qword of vN = base + 2*N

inline std::string arm_vec_low(uint8_t index) {
    return vm_reg(static_cast<uint8_t>(ARM_VREG_BASE + index * 2U));
}

inline std::string arm_vec_high(uint8_t index) {
    return vm_reg(static_cast<uint8_t>(ARM_VREG_BASE + index * 2U + 1U));
}

inline uint8_t arm_data_index(uint8_t reg, bool uses_sp = false) {
    if (reg == 31) {
        return uses_sp ? ARM_SP_REG : ARM_ZERO_REG;
    }
    return reg;
}

inline uint8_t arm_write_index(uint8_t reg) {
    return reg == 31 ? ARM_DISCARD_REG : reg;
}

inline std::string arm_data_reg(uint8_t reg, bool uses_sp = false) {
    return vm_reg(arm_data_index(reg, uses_sp));
}

inline std::string arm_write_reg(uint8_t reg) {
    return vm_reg(arm_write_index(reg));
}

inline std::string arm_base_reg(uint8_t reg) {
    return reg == 31 ? vm_reg(ARM_SP_REG) : vm_reg(reg);
}

struct ArmBlock {
    uint64_t address = 0;
    uint32_t word = 0;
    std::vector<std::string> lines;
};

// ARM64 condition codes (0..14) -> VM branch mnemonics.
const char* arm_cond_mnemonic(int code) {
    static constexpr const char* kCondNames[15] = {
        "je",   "jne",  "jcs",  "jcc",  "jmi",
        "jpl",  "jvs",  "jvc",  "jhi",  "jls",
        "jsge", "jslt", "jsgt", "jsle", "jmp",
    };
    if (code < 0 || code > 14) {
        return nullptr;
    }
    return kCondNames[code];
}

// Decode ARM64 8-bit modified floating-point immediate to IEEE-754 bits.
uint64_t decode_arm_fp8(uint8_t imm8, bool is_double) {
    bool negative = (imm8 & 0x80U) != 0;
    bool high_exp = (imm8 & 0x40U) != 0;
    uint32_t exp8 = (high_exp ? 0x7CU : 0x80U) | ((imm8 >> 4) & 0x03U);
    uint32_t fraction = imm8 & 0x0FU;
    if (is_double) {
        return (negative ? (1ULL << 63) : 0ULL) |
               (static_cast<uint64_t>(exp8 + 896U) << 52) |
               (static_cast<uint64_t>(fraction) << 48);
    }
    uint32_t bits = (negative ? (1U << 31) : 0U) |
                    (exp8 << 23) | (fraction << 19);
    return static_cast<uint64_t>(bits);
}

// Decode ARM64 logical bitmask immediate (DecodeBitMasks).
uint64_t decode_arm_logical_mask(uint32_t immN, uint32_t immr, uint32_t imms,
                                 bool is_w, uint64_t pc) {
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
    uint64_t element_mask = bit_mask(esize);
    uint64_t element = bit_mask(S + 1U) & element_mask;
    if (R != 0) {
        element = ((element >> R) | (element << (esize - R))) & element_mask;
    }
    uint64_t mask = 0;
    for (uint32_t shift = 0; shift < 64U; shift += esize) {
        mask |= element << shift;
    }
    return is_w ? (mask & 0xFFFFFFFFULL) : mask;
}

struct Imm5Lane {
    uint32_t size_code = 0;
    uint32_t lane_bits = 0;
    uint32_t lane = 0;
    bool valid = false;
};

Imm5Lane decode_imm5_lane(uint32_t imm5) {
    Imm5Lane result;
    uint32_t size_code = imm5 & (~imm5 + 1U);
    if (size_code == 0 || (size_code & (size_code - 1U)) != 0) {
        return result;
    }
    uint32_t shift_count = 0;
    for (uint32_t t = size_code; t > 1U; t >>= 1) {
        ++shift_count;
    }
    result.size_code = size_code;
    result.lane_bits = size_code * 8U;
    result.lane = imm5 >> (shift_count + 1U);
    result.valid = true;
    return result;
}

struct ArmLoadStoreSpec {
    uint32_t mode_unsigned;
    uint32_t mode_other;
    uint32_t width;
    uint32_t scale_shift;
    bool is_load;
    uint32_t sign_extend_bits;
    bool result_is_w;
};

constexpr ArmLoadStoreSpec kArmLoadStoreSpecs[] = {
    {997, 993, 64, 3, true,  0,  true},   // LDR X
    {996, 992, 64, 3, false, 0,  true},   // STR X
    {741, 737, 32, 2, true,  0,  true},   // LDR W
    {740, 736, 32, 2, false, 0,  true},   // STR W
    {229, 225, 8,  0, true,  0,  true},   // LDRB W
    {228, 224, 8,  0, false, 0,  true},   // STRB W
    {231, 227, 8,  0, true,  8,  true},   // LDRSB W
    {230, 226, 8,  0, true,  8,  false},  // LDRSB X
    {742, 738, 32, 2, true,  32, false},  // LDRSW X
    {484, 480, 16, 1, false, 0,  true},   // STRH
    {485, 481, 16, 1, true,  0,  true},   // LDRH
    {486, 482, 16, 1, true,  16, false},  // LDRSH X
    {487, 483, 16, 1, true,  16, true},   // LDRSH W
};

struct Arm64Decoder {
    uint32_t word;
    uint64_t pc;
    const binary::BinaryInfo& info;
    std::vector<std::string>& lines;
    std::string& required_label;
    const std::vector<std::pair<uint64_t, uint64_t>>* active_ranges;
    uint32_t mode;
    uint32_t top;

    Arm64Decoder(uint32_t w, uint64_t addr, const binary::BinaryInfo& bin,
                 std::vector<std::string>& out, std::string& req_label,
                 const std::vector<std::pair<uint64_t, uint64_t>>* ranges = nullptr)
        : word(w),
          pc(addr),
          info(bin),
          lines(out),
          required_label(req_label),
          active_ranges(ranges),
          mode(w >> 22),
          top(w >> 24) {}

    bool target_in_vm(uint64_t addr) const {
        return active_ranges != nullptr
                   ? address_in_code_ranges(addr, *active_ranges)
                   : address_in_text_sections(addr, info);
    }

    // Field extractors.
    uint8_t rd() const { return static_cast<uint8_t>(word & 31U); }
    uint8_t rn() const { return static_cast<uint8_t>((word >> 5) & 31U); }
    uint8_t ra() const { return static_cast<uint8_t>((word >> 10) & 31U); }
    uint8_t rm() const { return static_cast<uint8_t>((word >> 16) & 31U); }

    void emit(const std::string& line) { lines.push_back(line); }
    void mov(const std::string& dst, const std::string& src) {
        emit("mov " + dst + ", " + src);
    }
    void alu(const char* op, const std::string& dst, const std::string& rhs) {
        emit(std::string(op) + " " + dst + ", " + rhs);
    }
    void mask32(const std::string& reg) { emit("and " + reg + ", 0xffffffff"); }

    void sign_extend_reg(const std::string& reg, uint32_t from_bits,
                         bool mask_to_32 = false) {
        if (from_bits < 64U) {
            std::string shift = std::to_string(64U - from_bits);
            emit("shl " + reg + ", " + shift);
            emit("sar " + reg + ", " + shift);
        }
        if (mask_to_32) {
            mask32(reg);
        }
    }

    // Emit extension UXTB/UXTH/UXTW/UXTX/SXTB/SXTH/SXTW/SXTX + optional shift.
    void emit_extend_reg(const std::string& dst, uint8_t reg, uint32_t option,
                         uint32_t lsl_shift) {
        mov(dst, arm_data_reg(reg));
        switch (option) {
            case 0: emit("and " + dst + ", 0xff"); break;
            case 1: emit("and " + dst + ", 0xffff"); break;
            case 2: mask32(dst); break;
            case 4: sign_extend_reg(dst, 8); break;
            case 5: sign_extend_reg(dst, 16); break;
            case 6: sign_extend_reg(dst, 32); break;
            default: break;  // UXTX (3) / SXTX (7)
        }
        if (lsl_shift != 0) {
            emit("shl " + dst + ", " + std::to_string(lsl_shift));
        }
    }

    // Emit 32-bit rotate right of `reg` by `imm` using `scratch`.
    void emit_ror32(const std::string& reg, const std::string& scratch,
                    uint32_t imm) {
        mov(scratch, reg);
        emit("shl " + scratch + ", " + std::to_string(32U - imm));
        emit("shr " + reg + ", " + std::to_string(imm));
        emit("or " + reg + ", " + scratch);
    }

    // Emit shifted register operand (LSL/LSR/ASR/ROR) into `dst`.
    void emit_shifted_reg(const std::string& dst, uint8_t reg, uint32_t shift,
                          uint32_t imm6, bool is_w) {
        mov(dst, arm_data_reg(reg));
        if (is_w) {
            mask32(dst);
        }
        if (imm6 != 0) {
            if (shift == 0) {
                emit("shl " + dst + ", " + std::to_string(imm6));
            } else if (shift == 1) {
                emit("shr " + dst + ", " + std::to_string(imm6));
            } else if (shift == 2) {
                if (is_w) {
                    emit("shl " + dst + ", 32");
                    emit("sar " + dst + ", " + std::to_string(32U + imm6));
                } else {
                    emit("sar " + dst + ", " + std::to_string(imm6));
                }
            } else {
                if (is_w) {
                    emit_ror32(dst, vm_reg(ARM_TEMP2_REG), imm6);
                } else {
                    emit("ror " + dst + ", " + std::to_string(imm6));
                }
            }
        }
        if (is_w) {
            mask32(dst);
        }
    }

    void emit_extop(uint64_t selector) {
        emit("extop " + std::to_string(selector));
    }

    void emit_atomic_op(uint64_t atomic_op, unsigned width_bits,
                        std::initializer_list<std::string> inputs,
                        std::initializer_list<std::string> outputs) {
        for (const std::string& in : inputs) {
            emit("push " + in);
        }
        emit_extop(vm::ext::atomic_selector(atomic_op, width_bits));
        for (const std::string& out : outputs) {
            emit("pop " + out);
        }
    }

    void emit_extract_lane(const std::string& dst, const std::string& src,
                           uint32_t shift, uint64_t mask) {
        mov(dst, src);
        if (shift != 0) {
            emit("shr " + dst + ", " + std::to_string(shift));
        }
        emit("and " + dst + ", " + hex_imm(mask));
    }

    void emit_insert_lane(const std::string& acc, const std::string& val,
                          uint32_t shift, bool first = false) {
        if (shift != 0) {
            emit("shl " + val + ", " + std::to_string(shift));
        }
        if (first) {
            mov(acc, val);
        } else {
            emit("or " + acc + ", " + val);
        }
    }

    template <typename Fn>
    void emit_vec_halves(uint8_t dst_v, bool q, Fn&& fn) {
        fn(arm_vec_low(dst_v), 0U);
        if (q) {
            fn(arm_vec_high(dst_v), 1U);
        } else {
            mov(arm_vec_high(dst_v), "0");
        }
    }

    void emit_fp_mem_op(uint8_t vt, const std::string& address,
                        const std::string& offset, uint32_t size_bytes,
                        bool is_load) {
        const std::string temp2 = vm_reg(ARM_TEMP2_REG);
        if (is_load) {
            if (size_bytes == 16U) {
                emit("load64 " + arm_vec_low(vt) + ", " + address + ", " +
                     offset);
                mov(temp2, offset);
                emit("add " + temp2 + ", 8");
                emit("load64 " + arm_vec_high(vt) + ", " + address + ", " +
                     temp2);
            } else {
                emit(std::string(size_bytes == 8U ? "load64 " : "load32 ") +
                     arm_vec_low(vt) + ", " + address + ", " + offset);
                mov(arm_vec_high(vt), "0");
            }
        } else {
            if (size_bytes == 16U) {
                emit("store64 " + address + ", " + arm_vec_low(vt) + ", " +
                     offset);
                mov(temp2, offset);
                emit("add " + temp2 + ", 8");
                emit("store64 " + address + ", " + arm_vec_high(vt) + ", " +
                     temp2);
            } else {
                emit(std::string(size_bytes == 8U ? "store64 " : "store32 ") +
                     address + ", " + arm_vec_low(vt) + ", " + offset);
            }
        }
    }

    // Compute address base for imm9 unscaled / pre-index / post-index loads and
    // stores; writes back base for pre-index and returns (address_base, offset).
    std::pair<std::string, uint64_t> emit_imm9_address(
        const std::string& base, uint32_t addressing, uint32_t imm9) {
        uint64_t offset = static_cast<uint64_t>(sign_extend(imm9, 9));
        bool post_index = addressing == 1U;
        bool pre_index = addressing == 3U;
        std::string address_base = base;
        if (!post_index) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            if (offset != 0) {
                mov(temp, hex_imm(offset));
                emit("add " + temp + ", " + base);
            } else {
                mov(temp, base);
            }
            address_base = temp;
            if (pre_index) {
                mov(base, temp);
            }
        }
        return {address_base, offset};
    }

    // Compute address base for LDP/STP (integer and SIMD&FP).
    std::pair<std::string, int64_t> emit_pair_address(
        const std::string& base, bool is_pre, bool is_post, uint32_t imm7,
        uint32_t element_size) {
        int64_t offset = sign_extend(imm7, 7) * static_cast<int64_t>(element_size);
        std::string address_base = base;
        if (!is_post) {
            std::string temp = vm_reg(ARM_TEMP_REG);
            mov(temp, hex_imm(static_cast<uint64_t>(offset)));
            emit("add " + temp + ", " + base);
            address_base = temp;
            if (is_pre) {
                mov(base, temp);
            }
        }
        return {address_base, offset};
    }

    // -----------------------------------------------------------------------
    // 1. System, hints, barriers, ADC/SBC, and atomic instructions
    // -----------------------------------------------------------------------
    bool try_system_and_atomic() {
        // RET / RETAA / RETAB.
        if (word == 0xD65F03C0U || word == 0xD65F0BFFU || word == 0xD65F0FFFU) {
            emit("ret r0");
            return true;
        }

        // NOP, hint, pointer-authentication markers, and BTI landing pads.
        static constexpr uint32_t kHintWords[] = {
            0xD503201FU, 0xD503203FU, 0xD503205FU, 0xD503207FU,
            0xD503209FU, 0xD50320BFU, 0xD503221FU, 0xD503229FU,
            0xD503233FU, 0xD50323BFU, 0xD503237FU, 0xD50323FFU,
            0xD503241FU, 0xD503245FU, 0xD503249FU, 0xD50324DFU,
        };
        for (uint32_t hint : kHintWords) {
            if (word == hint) {
                return true;
            }
        }

        // Memory barriers (DMB / DSB / ISB / SB) and CLREX.
        if ((word & 0xFFFFF0FFU) == 0xD50330BFU ||
            (word & 0xFFFFF0FFU) == 0xD503309FU ||
            (word & 0xFFFFF0FFU) == 0xD50330DFU ||
            word == 0xD50330FFU) {
            emit_extop(vm::ext::atomic_selector(vm::ext::AtomicFence, 8));
            return true;
        }
        if ((word & 0xFFFFF0FFU) == 0xD503305FU) {  // CLREX
            mov(vm_reg(vm::aux::ATOMIC_RESERVE_VALID), "0");
            return true;
        }

        // ADC / ADCS / SBC / SBCS X/W.
        if ((word & 0x1FE0FC00U) == 0x1A000000U) {
            bool is_w = (word >> 31) == 0U;
            bool is_sub = ((word >> 30) & 1U) != 0U;
            bool sets_flags = ((word >> 29) & 1U) != 0U;
            std::string lhs = arm_data_reg(rn());
            std::string rhs = arm_data_reg(rm());
            std::string dst = arm_write_reg(rd());
            std::string tmp_flags = vm_reg(ARM_SCRATCH0);
            std::string carry_bit = vm_reg(ARM_SCRATCH1);
            std::string acc = vm_reg(ARM_TEMP_REG);
            if (!sets_flags) {
                emit("pushflags");
            }
            // Map ARM C flag (bit 4) into VM carry/borrow (bit 0).
            emit("pushflags");
            emit("pop " + tmp_flags);
            mov(carry_bit, tmp_flags);
            emit("shr " + carry_bit + ", 4");
            emit("and " + carry_bit + ", 1");
            if (is_sub) {
                emit("xor " + carry_bit + ", 1");
            }
            emit("and " + tmp_flags + ", " + hex_imm(~1ULL));
            emit("or " + tmp_flags + ", " + carry_bit);
            emit("push " + tmp_flags);
            emit("popflags");
            std::string op_name = std::string(is_sub ? "sbbf" : "adcf") +
                                  (is_w ? "32" : "64");
            mov(acc, lhs);
            emit(op_name + " " + acc + ", " + rhs);
            mov(dst, acc);
            if (is_w) {
                mask32(dst);
            }
            if (!sets_flags) {
                emit("popflags");
            }
            return true;
        }

        const unsigned width_from_size = 8U << ((word >> 30) & 3U);
        const unsigned pair_width = ((word >> 30) & 1U) != 0 ? 64U : 32U;

        // LDAR*/LDLAR*/LDAPR*.
        if ((word & 0x3FFF7C00U) == 0x08DF7C00U ||
            (word & 0x3FFFFC00U) == 0x38BFC000U) {
            emit_atomic_op(vm::ext::AtomicLoad, width_from_size,
                           {arm_base_reg(rn())}, {arm_write_reg(rd())});
            return true;
        }
        // STLR*/STLLR*.
        if ((word & 0x3FFF7C00U) == 0x089F7C00U) {
            emit_atomic_op(vm::ext::AtomicStore, width_from_size,
                           {arm_base_reg(rn()), arm_data_reg(rd())}, {});
            return true;
        }
        // LDXR/LDAXR (B/H/W/X).
        if ((word & 0x3FFF7C00U) == 0x085F7C00U) {
            emit_atomic_op(vm::ext::AtomicReserveLoad, width_from_size,
                           {arm_base_reg(rn())}, {arm_write_reg(rd())});
            return true;
        }
        // STXR/STLXR (B/H/W/X).
        if ((word & 0x3FE07C00U) == 0x08007C00U) {
            emit_atomic_op(vm::ext::AtomicExclusiveStore, width_from_size,
                           {arm_base_reg(rn()), arm_data_reg(rd())},
                           {arm_write_reg(rm())});
            return true;
        }
        // LDXP/LDAXP (W/X pair).
        if ((word & 0xBFFF0000U) == 0x887F0000U) {
            emit_atomic_op(vm::ext::AtomicReserveLoadPair, pair_width,
                           {arm_base_reg(rn())},
                           {arm_write_reg(ra()), arm_write_reg(rd())});
            return true;
        }
        // STXP/STLXP (W/X pair).
        if ((word & 0xBFE00000U) == 0x88200000U) {
            emit_atomic_op(vm::ext::AtomicExclusiveStorePair, pair_width,
                           {arm_base_reg(rn()), arm_data_reg(rd()),
                            arm_data_reg(ra())},
                           {arm_write_reg(rm())});
            return true;
        }
        // LSE CAS/CASA/CASL/CASAL (B/H/W/X).
        if ((word & 0x3FA07C00U) == 0x08A07C00U) {
            emit_atomic_op(vm::ext::AtomicCas, width_from_size,
                           {arm_base_reg(rn()), arm_data_reg(rm()),
                            arm_data_reg(rd())},
                           {arm_write_reg(rm())});
            return true;
        }
        // LSE CASP/CASPA/CASPL/CASPAL (W/X pair).
        if ((word & 0xBFA07C00U) == 0x08207C00U) {
            uint8_t rs = rm();
            uint8_t rt = rd();
            if ((rs & 1U) == 0 && (rt & 1U) == 0) {
                emit_atomic_op(
                    vm::ext::AtomicCasPair, pair_width,
                    {arm_base_reg(rn()), arm_data_reg(rs),
                     arm_data_reg(static_cast<uint8_t>(rs + 1U)),
                     arm_data_reg(rt),
                     arm_data_reg(static_cast<uint8_t>(rt + 1U))},
                    {vm_reg(ARM_DISCARD_REG),
                     arm_write_reg(static_cast<uint8_t>(rs + 1U)),
                     arm_write_reg(rs)});
                return true;
            }
        }
        // LSE atomic RMW: LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP.
        if ((word & 0x3F200C00U) == 0x38200000U) {
            uint32_t opc = (word >> 12) & 0xFU;
            if (opc <= 8U) {
                static constexpr uint64_t kLseOps[9] = {
                    vm::ext::AtomicAdd,  vm::ext::AtomicClr,
                    vm::ext::AtomicXor,  vm::ext::AtomicOr,
                    vm::ext::AtomicMaxS, vm::ext::AtomicMinS,
                    vm::ext::AtomicMaxU, vm::ext::AtomicMinU,
                    vm::ext::AtomicSwap,
                };
                emit_atomic_op(kLseOps[opc], width_from_size,
                               {arm_base_reg(rn()), arm_data_reg(rm())},
                               {arm_write_reg(rd())});
                return true;
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // 2. Branch and trap instructions
    // -----------------------------------------------------------------------
    bool try_branch() {
        // BLR / BR.
        if ((word & 0xFFFFFC00U) == 0xD63F0000U) {
            emit("callnativereg " + vm_reg(rn()));
            return true;
        }
        if ((word & 0xFFFFFC00U) == 0xD61F0000U) {
            emit("callnativereg " + vm_reg(rn()));
            emit("ret r0");
            return true;
        }

        // Unconditional B (5) / BL (37).
        const uint32_t branch_kind = word >> 26;
        if (branch_kind == 5U || branch_kind == 37U) {
            int64_t imm = sign_extend(word & 0x03FFFFFFU, 26);
            uint64_t target = pc + static_cast<uint64_t>(imm * 4LL);
            if (branch_kind == 5U && target_in_vm(target)) {
                required_label = branch_label(target);
                emit("jmp " + required_label);
            } else {
                emit("callnative " + hex_imm(target - info.image_base));
                if (branch_kind == 5U) {
                    emit("ret r0");
                }
            }
            return true;
        }

        // Conditional B.cond.
        if (top == 0x54U) {
            int condition = static_cast<int>(word & 0x0FU);
            const char* mnemonic = arm_cond_mnemonic(condition);
            if (mnemonic == nullptr) {
                throw Error("unsupported ARM64 conditional branch cond=" +
                            std::to_string(condition) + " at 0x" + hex_u64(pc));
            }
            uint64_t target =
                pc + static_cast<uint64_t>(sign_extend((word >> 5) & 0x7FFFFU, 19) * 4LL);
            if (target_in_vm(target)) {
                required_label = branch_label(target);
                emit(std::string(mnemonic) + " " + required_label);
            } else {
                std::string tag = "BCOND_" + hex_u64(pc);
                emit(std::string(mnemonic) + " " + tag + "_taken");
                emit("jmp " + tag + "_fall");
                emit(tag + "_taken:");
                emit("callnative " + hex_imm(target - info.image_base));
                emit("ret r0");
                emit(tag + "_fall:");
            }
            return true;
        }

        // CBZ / CBNZ W/X.
        if (top == 0xB4U || top == 0xB5U || top == 0x34U || top == 0x35U) {
            bool is_w = top == 0x34U || top == 0x35U;
            bool is_zero = top == 0xB4U || top == 0x34U;
            uint64_t target =
                pc + static_cast<uint64_t>(sign_extend((word >> 5) & 0x7FFFFU, 19) * 4LL);
            emit(std::string(is_w ? "cmp32 " : "cmp ") + arm_data_reg(rd()) +
                 ", 0");
            if (target_in_vm(target)) {
                required_label = branch_label(target);
                emit(std::string(is_zero ? "je " : "jne ") + required_label);
            } else {
                std::string tag = "CBZ_" + hex_u64(pc);
                emit(std::string(is_zero ? "je " : "jne ") + tag + "_taken");
                emit("jmp " + tag + "_fall");
                emit(tag + "_taken:");
                emit("callnative " + hex_imm(target - info.image_base));
                emit("ret r0");
                emit(tag + "_fall:");
            }
            return true;
        }

        // TBZ / TBNZ W/X (preserves architectural flags).
        if (top == 0x36U || top == 0x37U || top == 0xB6U || top == 0xB7U) {
            bool is_x = top == 0xB6U || top == 0xB7U;
            uint32_t bit = ((word >> 19) & 31U) | (is_x ? 32U : 0U);
            uint64_t target =
                pc + static_cast<uint64_t>(sign_extend((word >> 5) & 0x3FFFU, 14) * 4LL);
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string suffix = hex_u64(pc);
            std::string taken_label = "TBZ_" + suffix + "_taken";
            std::string end_label = "TBZ_" + suffix + "_end";
            emit("pushflags");
            mov(temp, arm_data_reg(rd()));
            emit("shr " + temp + ", " + std::to_string(bit));
            emit("and " + temp + ", 1");
            emit("cmp32 " + temp + ", 0");
            emit(std::string((top & 0x7FU) == 0x36U ? "je " : "jne ") +
                 taken_label);
            emit("popflags");
            emit("jmp " + end_label);
            emit(taken_label + ":");
            emit("popflags");
            if (target_in_vm(target)) {
                required_label = branch_label(target);
                emit("jmp " + required_label);
            } else {
                emit("callnative " + hex_imm(target - info.image_base));
                emit("ret r0");
            }
            emit(end_label + ":");
            return true;
        }

        // BRK #imm.
        if ((word & 0xFFE0001FU) == 0xD4200000U) {
            emit("trap");
            return true;
        }

        return false;
    }

    // -----------------------------------------------------------------------
    // 3. Integer data-processing instructions
    // -----------------------------------------------------------------------
    bool try_data_processing() {
        // ADD/SUB immediate (modes 68,196,324,452,580,708,836,964).
        if ((mode & 0x7FU) == 68U) {
            uint32_t imm12 = (word >> 10) & 0xFFFU;
            bool is_w = (word >> 31) == 0U;
            bool is_sub = ((word >> 30) & 1U) != 0U;
            bool sets_flags = ((word >> 29) & 1U) != 0U;
            std::string src = arm_base_reg(rn());
            uint8_t dst_reg = rd();
            if (sets_flags) {
                std::string flag_op = std::string(is_sub ? "subf" : "addf") +
                                      (is_w ? "32" : "64");
                if (dst_reg == 31U) {
                    if (is_sub) {
                        emit(std::string(is_w ? "cmp32 " : "cmp ") + src +
                             ", " + hex_imm(imm12));
                    } else {
                        std::string temp = vm_reg(ARM_TEMP_REG);
                        mov(temp, src);
                        emit(flag_op + " " + temp + ", " + hex_imm(imm12));
                    }
                    return true;
                }
                std::string dst = vm_reg(dst_reg);
                if (dst != src) {
                    mov(dst, src);
                }
                emit(flag_op + " " + dst + ", " + hex_imm(imm12));
                return true;
            }
            std::string dst = dst_reg == 31U
                ? vm_reg(is_w ? ARM_DISCARD_REG : ARM_SP_REG)
                : vm_reg(dst_reg);
            if (dst != src) {
                mov(dst, src);
            }
            alu(is_sub ? "sub" : "add", dst, hex_imm(imm12));
            if (is_w) {
                mask32(dst);
            }
            return true;
        }

        // MOVZ / MOVK / MOVN.
        if (((word >> 23) & 1U) != 0 &&
            (top == 0xD2U || top == 0x52U || top == 0xF2U || top == 0x72U ||
             top == 0x92U || top == 0x12U)) {
            bool is_movz = top == 0xD2U || top == 0x52U;
            bool is_movn = top == 0x92U || top == 0x12U;
            bool is_w = top == 0x52U || top == 0x72U || top == 0x12U;
            uint64_t imm16 = (word >> 5) & 0xFFFFU;
            uint32_t shift = ((word >> 21) & 3U) * 16U;
            uint64_t width_mask = is_w ? 0xFFFFFFFFULL : ~0ULL;
            uint64_t shifted = (imm16 << shift) & width_mask;
            std::string dst = arm_write_reg(rd());
            if (is_movz) {
                mov(dst, hex_imm(shifted));
            } else if (is_movn) {
                mov(dst, hex_imm((~shifted) & width_mask));
            } else {
                uint64_t clear_mask =
                    width_mask & ~((0xFFFFULL << shift) & width_mask);
                emit("and " + dst + ", " + hex_imm(clear_mask));
                mov(vm_reg(ARM_TEMP_REG), hex_imm(shifted));
                emit("or " + dst + ", " + vm_reg(ARM_TEMP_REG));
            }
            return true;
        }

        // Shared epilogue for ADD/SUB extended & shifted register forms.
        auto emit_add_sub_reg_tail = [&](const std::string& src_n,
                                         uint8_t src_n_idx,
                                         const std::string& rhs, uint8_t dst_reg,
                                         bool dst_uses_sp, bool is_sub,
                                         bool sets_flags, bool is_w) {
            if (sets_flags) {
                std::string flag_op = std::string(is_sub ? "subf" : "addf") +
                                      (is_w ? "32" : "64");
                std::string result = vm_reg(ARM_TEMP2_REG);
                mov(result, src_n);
                emit(flag_op + " " + result + ", " + rhs);
                if (dst_reg != 31U) {
                    mov(vm_reg(dst_reg), result);
                }
                return;
            }
            uint8_t dst_idx = dst_reg == 31U
                ? (dst_uses_sp ? ARM_SP_REG : ARM_DISCARD_REG)
                : dst_reg;
            std::string dst = vm_reg(dst_idx);
            if (dst_idx != src_n_idx) {
                mov(dst, src_n);
            }
            alu(is_sub ? "sub" : "add", dst, rhs);
            if (is_w) {
                mask32(dst);
            }
        };

        // ADD/SUB extended register forms (bit21=1, bits[23:22]=00).
        if ((mode & 0x7FU) == 44U && ((word >> 21) & 1U) != 0) {
            bool is_w = (word >> 31) == 0U;
            bool is_sub = ((word >> 30) & 1U) != 0U;
            bool sets_flags = ((word >> 29) & 1U) != 0U;
            std::string temp = vm_reg(ARM_TEMP_REG);
            emit_extend_reg(temp, rm(), (word >> 13) & 7U, (word >> 10) & 7U);
            emit_add_sub_reg_tail(arm_base_reg(rn()), rn(), temp, rd(),
                                  true, is_sub, sets_flags, is_w);
            return true;
        }

        // ADD/SUB shifted register forms (bit21=0).
        if (((word >> 24) & 0x1FU) == 0x0BU && ((word >> 21) & 1U) == 0U) {
            bool is_w = (word >> 31) == 0U;
            bool is_sub = ((word >> 30) & 1U) != 0U;
            bool sets_flags = ((word >> 29) & 1U) != 0U;
            uint32_t imm6 = (word >> 10) & 0x3FU;
            if (imm6 >= (is_w ? 32U : 64U)) {
                throw Error("invalid ARM64 add/sub shift amount at 0x" +
                            hex_u64(pc));
            }
            std::string temp = vm_reg(ARM_TEMP_REG);
            emit_shifted_reg(temp, rm(), (word >> 22) & 3U, imm6, is_w);
            uint8_t src_n = arm_data_index(rn());
            emit_add_sub_reg_tail(vm_reg(src_n), src_n, temp, rd(),
                                  false, is_sub, sets_flags, is_w);
            return true;
        }

        // Logical shifted register forms: AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS.
        if ((word & 0x1F000000U) == 0x0A000000U) {
            bool is_w = (word >> 31) == 0U;
            uint32_t opc = (word >> 29) & 3U;
            bool invert = ((word >> 21) & 1U) != 0U;
            uint32_t imm6 = (word >> 10) & 0x3FU;
            if (imm6 >= (is_w ? 32U : 64U)) {
                throw Error("invalid ARM64 logical shift amount at 0x" +
                            hex_u64(pc));
            }
            std::string temp = vm_reg(ARM_TEMP_REG);
            emit_shifted_reg(temp, rm(), (word >> 22) & 3U, imm6, is_w);
            if (invert) {
                emit("nor " + temp + ", 0");
            }
            uint8_t dst_idx = arm_write_index(rd());
            uint8_t src_idx = arm_data_index(rn());
            std::string dst = vm_reg(dst_idx);
            const char* op = opc == 1U ? "or" : (opc == 2U ? "xor" : "and");
            if (dst_idx != src_idx) {
                mov(dst, vm_reg(src_idx));
            }
            alu(op, dst, temp);
            if (is_w) {
                mask32(dst);
            }
            if (opc == 3U) {
                mov(temp, dst);
                emit(std::string(is_w ? "andf32 " : "andf64 ") + temp + ", " +
                     hex_imm(~0ULL));
            }
            return true;
        }

        // Logical immediate forms (AND/ORR/EOR/ANDS, W/X).
        if (((word >> 23) & 0x3FU) == 0x24U) {
            bool is_w = (word >> 31) == 0U;
            uint32_t opc = (word >> 29) & 3U;
            uint64_t mask = decode_arm_logical_mask(
                (word >> 22) & 1U, (word >> 16) & 0x3FU, (word >> 10) & 0x3FU,
                is_w, pc);
            uint8_t dst_idx = arm_write_index(rd());
            uint8_t src_idx = arm_data_index(rn());
            std::string dst = vm_reg(dst_idx);
            const char* op = opc == 1U ? "or" : (opc == 2U ? "xor" : "and");
            if (dst_idx != src_idx) {
                mov(dst, vm_reg(src_idx));
            }
            alu(op, dst, hex_imm(mask));
            if (is_w) {
                mask32(dst);
            }
            if (opc == 3U) {
                std::string temp = vm_reg(ARM_TEMP_REG);
                mov(temp, dst);
                emit(std::string(is_w ? "andf32 " : "andf64 ") + temp + ", " +
                     hex_imm(~0ULL));
            }
            return true;
        }

        // CCMP / CCMN (conditional compare, immediate and register).
        if ((word & 0x3FE00410U) == 0x3A400000U) {
            bool is_w = (word >> 31) == 0U;
            bool is_sub = ((word >> 30) & 1U) != 0U;
            bool is_imm = ((word >> 11) & 1U) != 0U;
            int condition = static_cast<int>((word >> 12) & 0x0FU);
            const char* mnemonic = arm_cond_mnemonic(condition);
            if (mnemonic == nullptr) {
                throw Error("unsupported CCMP condition cond=" +
                            std::to_string(condition) + " at 0x" + hex_u64(pc));
            }
            uint32_t nzcv = word & 0x0FU;
            uint64_t packed_nzcv =
                (((nzcv >> 3) & 1U) << 3) |  // N -> sign
                (((nzcv >> 2) & 1U) << 2) |  // Z -> zero
                (((nzcv >> 1) & 1U) << 0) |  // C -> x86 carry
                (((nzcv >> 1) & 1U) << 4) |  // C -> ARM carry
                (((nzcv >> 0) & 1U) << 1);   // V -> overflow
            std::string exec_label = "CCMP_" + hex_u64(pc) + "_exec";
            std::string end_label = "CCMP_" + hex_u64(pc) + "_end";
            bool conditional = condition != 14;
            if (conditional) {
                emit(std::string(mnemonic) + " " + exec_label);
                emit("push " + std::to_string(packed_nzcv));
                emit("popflags");
                emit("jmp " + end_label);
                emit(exec_label + ":");
            }
            std::string temp = vm_reg(ARM_TEMP_REG);
            mov(temp, arm_data_reg(rn()));
            std::string flag_op =
                std::string(is_sub ? "subf" : "addf") + (is_w ? "32" : "64");
            std::string rhs = is_imm ? hex_imm(rm()) : arm_data_reg(rm());
            emit(flag_op + " " + temp + ", " + rhs);
            if (conditional) {
                emit(end_label + ":");
            }
            return true;
        }

        // MADD / MSUB (including MUL alias with Ra=31).
        if ((word & 0xFFE00000U) == 0x1B000000U ||
            (word & 0xFFE00000U) == 0x9B000000U) {
            bool is_w = (word >> 31) == 0U;
            bool is_sub = ((word >> 15) & 1U) != 0U;
            uint8_t dst_idx = arm_write_index(rd());
            uint8_t ra_idx = arm_data_index(ra());
            std::string dst = vm_reg(dst_idx);
            std::string temp = vm_reg(ARM_TEMP_REG);
            mov(temp, arm_data_reg(rn()));
            emit("mul " + temp + ", " + arm_data_reg(rm()));
            if (!is_sub) {
                if (dst_idx == ra_idx) {
                    emit("add " + dst + ", " + temp);
                } else {
                    mov(dst, temp);
                    emit("add " + dst + ", " + vm_reg(ra_idx));
                }
            } else {
                if (dst_idx != ra_idx) {
                    mov(dst, vm_reg(ra_idx));
                }
                emit("sub " + dst + ", " + temp);
            }
            if (is_w) {
                mask32(dst);
            }
            return true;
        }

        // SMADDL / SMSUBL / UMADDL / UMSUBL.
        if ((word & 0xFFE00000U) == 0x9B200000U ||
            (word & 0xFFE00000U) == 0x9BA00000U) {
            bool is_unsigned = (word & 0xFFE00000U) == 0x9BA00000U;
            bool is_sub = ((word >> 15) & 1U) != 0U;
            std::string dst = arm_write_reg(rd());
            std::string high = vm_reg(ARM_TEMP_REG);
            std::string low = vm_reg(ARM_TEMP2_REG);
            emit("pushflags");
            emit("push " + arm_data_reg(rm()));
            emit("push " + arm_data_reg(rn()));
            emit(is_unsigned ? "mulextu32" : "mulexts32");
            emit("pop " + high);
            emit("pop " + low);
            emit("popflags");
            emit("shl " + high + ", 32");
            emit("or " + high + ", " + low);
            if (ra() != 31U) {
                std::string acc = arm_data_reg(ra());
                if (is_sub) {
                    mov(dst, acc);
                    emit("sub " + dst + ", " + high);
                } else {
                    mov(dst, high);
                    emit("add " + dst + ", " + acc);
                }
            } else {
                mov(dst, high);
            }
            return true;
        }

        // SMULH / UMULH.
        if ((word & 0xFFE0FC00U) == 0x9B407C00U ||
            (word & 0xFFE0FC00U) == 0x9BC07C00U) {
            bool is_unsigned = (word & 0xFFE0FC00U) == 0x9BC07C00U;
            emit("pushflags");
            emit("push " + arm_data_reg(rm()));
            emit("push " + arm_data_reg(rn()));
            emit(is_unsigned ? "mulextu64" : "mulexts64");
            emit("pop " + vm_reg(ARM_TEMP_REG));
            emit("pop " + vm_reg(ARM_TEMP2_REG));
            emit("popflags");
            mov(arm_write_reg(rd()), vm_reg(ARM_TEMP_REG));
            return true;
        }

        // CSEL / CSINC / CSINV / CSNEG X and W.
        if (mode == 618U || mode == 106U || mode == 874U || mode == 362U) {
            bool is_w = mode == 106U || mode == 362U;
            bool is_invert = mode == 874U || mode == 362U;
            bool is_increment = ((word >> 10) & 1U) != 0U;
            int condition = static_cast<int>((word >> 12) & 0x0FU);
            const char* mnemonic = arm_cond_mnemonic(condition);
            if (mnemonic == nullptr) {
                throw Error("unsupported CSEL condition cond=" +
                            std::to_string(condition) + " at 0x" + hex_u64(pc));
            }
            uint8_t dst_idx = arm_write_index(rd());
            uint8_t rm_idx = arm_data_index(rm());
            std::string dst = vm_reg(dst_idx);
            std::string rm_name = vm_reg(rm_idx);
            std::string end_label = "CS_" + hex_u64(pc) + "_end";
            if (dst_idx == rm_idx) {
                mov(vm_reg(ARM_TEMP_REG), rm_name);
                rm_name = vm_reg(ARM_TEMP_REG);
            }
            mov(dst, arm_data_reg(rn()));
            emit(std::string(mnemonic) + " " + end_label);
            mov(dst, rm_name);
            if (is_invert && is_increment) {
                std::string neg = vm_reg(ARM_TEMP2_REG);
                mov(neg, "0");
                emit("sub " + neg + ", " + dst);
                mov(dst, neg);
            } else if (is_invert) {
                emit("nor " + dst + ", 0");
            } else if (is_increment) {
                emit("add " + dst + ", 1");
            }
            emit(end_label + ":");
            if (is_w) {
                mask32(dst);
            }
            return true;
        }

        // UBFM / SBFM / BFM.
        if (((word >> 23) & 0x3FU) == 0x26U) {
            uint32_t sf = word >> 31;
            uint32_t opc = (word >> 29) & 3U;
            uint32_t n = (word >> 22) & 1U;
            if (opc <= 2U && n == sf) {
                bool is_w = sf == 0U;
                uint32_t width = is_w ? 32U : 64U;
                uint32_t immr = (word >> 16) & 0x3FU;
                uint32_t imms = (word >> 10) & 0x3FU;
                if (immr >= width || imms >= width) {
                    throw Error("invalid ARM64 bitfield immediate at 0x" +
                                hex_u64(pc));
                }
                std::string temp = vm_reg(ARM_TEMP_REG);
                mov(temp, arm_data_reg(rn()));
                if (is_w) {
                    mask32(temp);
                }
                if (opc == 1U) {
                    // BFM (aliases BFI, BFXIL, BFC).
                    if (immr != 0) {
                        if (sf != 0U) {
                            emit("ror " + temp + ", " + std::to_string(immr));
                        } else {
                            emit_ror32(temp, vm_reg(ARM_TEMP2_REG), immr);
                        }
                    }
                    uint64_t mask = imms >= immr
                        ? bit_mask(imms - immr + 1U)
                        : (bit_mask(imms + 1U) << (width - immr));
                    if (is_w) {
                        mask &= 0xFFFFFFFFULL;
                    }
                    emit("and " + temp + ", " + hex_imm(mask));
                    if (rd() != 31U) {
                        std::string dst = vm_reg(rd());
                        uint64_t keep = (~mask) & bit_mask(width);
                        emit("and " + dst + ", " + hex_imm(keep));
                        emit("or " + dst + ", " + temp);
                        if (is_w) {
                            mask32(dst);
                        }
                    }
                    return true;
                }
                // UBFM (opc=2) / SBFM (opc=0).
                bool is_signed = opc == 0U;
                uint32_t sign_bit = 0;
                if (imms >= immr) {
                    uint32_t field_bits = imms - immr + 1U;
                    if (immr != 0) {
                        emit("shr " + temp + ", " + std::to_string(immr));
                    }
                    if (field_bits < width) {
                        emit("and " + temp + ", " + hex_imm(bit_mask(field_bits)));
                    }
                    sign_bit = field_bits - 1U;
                } else {
                    uint32_t shift_left = width - immr;
                    uint32_t source_bits = imms + 1U;
                    if (source_bits < width) {
                        emit("and " + temp + ", " + hex_imm(bit_mask(source_bits)));
                    }
                    emit("shl " + temp + ", " + std::to_string(shift_left));
                    sign_bit = imms + shift_left;
                }
                if (is_w) {
                    mask32(temp);
                }
                if (is_signed && sign_bit < width - 1U) {
                    sign_extend_reg(temp, sign_bit + 1U, is_w);
                }
                mov(arm_write_reg(rd()), temp);
                return true;
            }
        }

        // UDIV / SDIV.
        if ((word & 0x7FE00000U) == 0x1AC00000U &&
            (((word >> 10) & 0x3FU) == 2U || ((word >> 10) & 0x3FU) == 3U)) {
            bool is_w = (word >> 31) == 0U;
            bool is_signed = ((word >> 10) & 0x3FU) == 3U;
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string divisor = vm_reg(ARM_TEMP2_REG);
            mov(temp, arm_data_reg(rn()));
            mov(divisor, arm_data_reg(rm()));
            emit(std::string(is_signed ? "sdiv" : "udiv") +
                 (is_w ? "32 " : "64 ") + temp + ", " + divisor);
            mov(arm_write_reg(rd()), temp);
            return true;
        }

        // ADRP / ADR.
        if ((word & 0x9F000000U) == 0x90000000U ||
            (word & 0x9F000000U) == 0x10000000U) {
            bool is_adrp = (word & 0x80000000U) != 0U;
            uint64_t imm_raw =
                (((word >> 5) & 0x7FFFFULL) << 2) | ((word >> 29) & 3ULL);
            int64_t imm = sign_extend(imm_raw, 21);
            uint64_t target = is_adrp
                ? ((pc & ~0xFFFULL) + static_cast<uint64_t>(imm * 4096LL))
                : (pc + static_cast<uint64_t>(imm));
            uint64_t offset = target - info.image_base;
            std::string dst = arm_write_reg(rd());
            mov(dst, vm_reg(ARM_BASE_REG));
            if (offset != 0) {
                emit("add " + dst + ", " + hex_imm(offset));
            }
            return true;
        }

        // EXTR (aliases ROR immediate).
        if (((word >> 23) & 0x3FU) == 0x27U &&
            ((word >> 29) & 3U) == 0U && ((word >> 21) & 1U) == 0U) {
            uint32_t sf = word >> 31;
            if (((word >> 22) & 1U) == sf) {
                bool is_w = sf == 0U;
                uint32_t width = is_w ? 32U : 64U;
                uint32_t lsb = (word >> 10) & 0x3FU;
                if (lsb >= width) {
                    throw Error("invalid ARM64 EXTR immediate at 0x" +
                                hex_u64(pc));
                }
                std::string dst = arm_write_reg(rd());
                if (lsb == 0U) {
                    mov(dst, arm_data_reg(rn()));
                } else {
                    std::string temp = vm_reg(ARM_TEMP_REG);
                    std::string temp2 = vm_reg(ARM_TEMP2_REG);
                    mov(temp, arm_data_reg(rn()));
                    if (is_w) {
                        mask32(temp);
                    }
                    emit("shr " + temp + ", " + std::to_string(lsb));
                    mov(temp2, arm_data_reg(rm()));
                    emit("shl " + temp2 + ", " + std::to_string(width - lsb));
                    emit("or " + temp + ", " + temp2);
                    mov(dst, temp);
                }
                if (is_w) {
                    mask32(dst);
                }
                return true;
            }
        }

        // CLZ X/W.
        uint32_t unary_key = word & 0xFFFFFC00U;
        if (unary_key == 0xDAC01000U || unary_key == 0x5AC01000U) {
            bool is_x = unary_key == 0xDAC01000U;
            uint32_t width = is_x ? 64U : 32U;
            uint64_t mask = bit_mask(width);
            std::string dst = arm_write_reg(rd());
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string top_bit = vm_reg(ARM_TEMP2_REG);
            std::string result = vm_reg(ARM_SCRATCH0);
            std::string tag = "CLZ_" + hex_u64(pc);
            emit("pushflags");
            mov(temp, arm_data_reg(rn()));
            emit("and " + temp + ", " + hex_imm(mask));
            mov(result, "0");
            emit("cmp " + temp + ", 0");
            emit("jne " + tag + "_loop");
            mov(result, std::to_string(width));
            emit("jmp " + tag + "_done");
            emit(tag + "_loop:");
            mov(top_bit, temp);
            emit("shr " + top_bit + ", " + std::to_string(width - 1U));
            emit("cmp " + top_bit + ", 0");
            emit("jne " + tag + "_done");
            emit("shl " + temp + ", 1");
            emit("and " + temp + ", " + hex_imm(mask));
            emit("add " + result + ", 1");
            emit("jmp " + tag + "_loop");
            emit(tag + "_done:");
            emit("popflags");
            mov(dst, result);
            if (!is_x) {
                mask32(dst);
            }
            return true;
        }

        // RBIT X/W.
        if (unary_key == 0xDAC00000U || unary_key == 0x5AC00000U) {
            bool is_x = unary_key == 0xDAC00000U;
            std::string temp = vm_reg(ARM_TEMP_REG);
            std::string other = vm_reg(ARM_TEMP2_REG);
            std::string dst = arm_write_reg(rd());
            mov(temp, arm_data_reg(rn()));
            if (!is_x) {
                mask32(temp);
            }
            static constexpr uint64_t kSwapMasks[6] = {
                0x5555555555555555ULL, 0x3333333333333333ULL,
                0x0F0F0F0F0F0F0F0FULL, 0x00FF00FF00FF00FFULL,
                0x0000FFFF0000FFFFULL, 0x00000000FFFFFFFFULL,
            };
            static constexpr unsigned kSwapShifts[6] = {1, 2, 4, 8, 16, 32};
            for (unsigned s = 0; s < (is_x ? 6U : 5U); ++s) {
                std::string shift_str = std::to_string(kSwapShifts[s]);
                std::string mask_str = hex_imm(kSwapMasks[s]);
                mov(other, temp);
                emit("shr " + other + ", " + shift_str);
                emit("and " + other + ", " + mask_str);
                mov(dst, temp);
                emit("and " + dst + ", " + mask_str);
                emit("shl " + dst + ", " + shift_str);
                emit("or " + dst + ", " + other);
                mov(temp, dst);
            }
            if (!is_x) {
                mask32(dst);
            }
            return true;
        }

        // REV / REV16 / REV32.
        if (unary_key == 0x5AC00400U || unary_key == 0xDAC00400U ||
            unary_key == 0x5AC00800U || unary_key == 0xDAC00800U ||
            unary_key == 0xDAC00C00U) {
            bool is_x = (unary_key & 0x80000000U) != 0U;
            uint32_t width_bytes = is_x ? 8U : 4U;
            bool rev16 = (unary_key == 0x5AC00400U || unary_key == 0xDAC00400U);
            bool rev32_split = unary_key == 0xDAC00800U;
            std::string dst = arm_write_reg(rd());
            std::string src_val = vm_reg(ARM_SCRATCH0);
            std::string byte_val = vm_reg(ARM_TEMP_REG);
            std::string acc = vm_reg(ARM_SCRATCH1);
            mov(src_val, arm_data_reg(rn()));
            if (!is_x) {
                mask32(src_val);
            }
            mov(acc, "0");
            for (uint32_t b = 0; b < width_bytes; ++b) {
                uint32_t dst_b = rev16
                    ? (b ^ 1U)
                    : (rev32_split ? ((b & ~3U) | ((b & 3U) ^ 3U))
                                   : (width_bytes - 1U - b));
                emit_extract_lane(byte_val, src_val, b * 8U, 0xFFULL);
                emit_insert_lane(acc, byte_val, dst_b * 8U);
            }
            mov(dst, acc);
            if (!is_x) {
                mask32(dst);
            }
            return true;
        }

        // LSLV / LSRV / ASRV / RORV X/W.
        uint32_t shift_base = word & 0x7FE0FC00U;
        if (shift_base == 0x1AC02000U || shift_base == 0x1AC02400U ||
            shift_base == 0x1AC02800U || shift_base == 0x1AC02C00U) {
            bool is_w = (word >> 31) == 0U;
            std::string dst = arm_write_reg(rd());
            std::string count = vm_reg(ARM_SCRATCH0);
            mov(count, arm_data_reg(rm()));
            if (is_w) {
                emit("and " + count + ", 31");
            }
            mov(dst, arm_data_reg(rn()));
            if (is_w) {
                mask32(dst);
            }
            if (shift_base == 0x1AC02000U) {
                emit("shl " + dst + ", " + count);
            } else if (shift_base == 0x1AC02400U) {
                emit("shr " + dst + ", " + count);
            } else if (shift_base == 0x1AC02800U) {
                if (is_w) {
                    sign_extend_reg(dst, 32);
                }
                emit("sar " + dst + ", " + count);
            } else {
                if (is_w) {
                    std::string temp = vm_reg(ARM_TEMP_REG);
                    mov(temp, dst);
                    emit("shl " + temp + ", 32");
                    emit("or " + dst + ", " + temp);
                }
                emit("ror " + dst + ", " + count);
            }
            if (is_w) {
                mask32(dst);
            }
            return true;
        }

        return false;
    }

    // -----------------------------------------------------------------------
    // 4. Integer & SIMD/FP Load/Store, LDP/STP, and LD1/ST1
    // -----------------------------------------------------------------------
    bool try_load_store() {
        // Integer LDR/STR (unsigned immediate, register-offset, and imm9).
        for (const ArmLoadStoreSpec& spec : kArmLoadStoreSpecs) {
            bool is_unsigned = (mode == spec.mode_unsigned);
            if (!is_unsigned && mode != spec.mode_other) {
                continue;
            }
            std::string base = arm_base_reg(rn());
            std::string temp = vm_reg(ARM_TEMP_REG);
            auto finish_mem = [&](const std::string& addr,
                                  const std::string& off) {
                if (spec.is_load) {
                    std::string dst = arm_write_reg(rd());
                    emit(std::string(load_op_for_width(spec.width)) + " " +
                         dst + ", " + addr + ", " + off);
                    if (spec.sign_extend_bits != 0) {
                        sign_extend_reg(dst, spec.sign_extend_bits,
                                        spec.result_is_w);
                    }
                } else {
                    emit(std::string(store_op_for_width(spec.width)) + " " +
                         addr + ", " + arm_data_reg(rd()) + ", " + off);
                }
            };
            if (is_unsigned) {
                uint64_t offset = ((word >> 10) & 0xFFFULL) << spec.scale_shift;
                mov(temp, hex_imm(offset));
                finish_mem(base, temp);
            } else if (((word >> 10) & 3U) == 2U) {
                uint32_t scale = ((word >> 12) & 1U) ? spec.scale_shift : 0U;
                emit_extend_reg(temp, rm(), (word >> 13) & 7U, scale);
                finish_mem(base, temp);
            } else {
                uint32_t addressing = (word >> 10) & 3U;
                auto [addr_base, offset] =
                    emit_imm9_address(base, addressing, (word >> 12) & 0x1FFU);
                finish_mem(addr_base, vm_reg(ARM_ZERO_REG));
                if (addressing == 1U && offset != 0) {
                    emit("add " + base + ", " + hex_imm(offset));
                }
            }
            return true;
        }

        // Integer LDP/STP immediate forms (64-bit 674..679, 32-bit 162..167).
        if ((mode >= 674U && mode <= 679U) || (mode >= 162U && mode <= 167U)) {
            bool is_w = mode <= 167U;
            uint32_t local = is_w ? (mode - 162U) : (mode - 674U);
            bool is_load = (local & 1U) != 0U;
            bool is_post = local <= 1U;
            bool is_pre = local >= 4U;
            std::string base = arm_base_reg(rn());
            auto [addr_base, offset] = emit_pair_address(
                base, is_pre, is_post, (word >> 15) & 0x7FU, is_w ? 4U : 8U);
            std::string zero = vm_reg(ARM_ZERO_REG);
            std::string second_off = is_w ? vm_reg(ARM_TEMP2_REG)
                                          : vm_reg(ARM_OFF8_REG);
            if (is_w) {
                mov(second_off, "4");
            }
            const char* op = is_load ? (is_w ? "load32" : "load64")
                                     : (is_w ? "store32" : "store64");
            if (is_load) {
                if (rd() != 31U) {
                    emit(std::string(op) + " " + vm_reg(rd()) + ", " +
                         addr_base + ", " + zero);
                }
                if (ra() != 31U) {
                    emit(std::string(op) + " " + vm_reg(ra()) + ", " +
                         addr_base + ", " + second_off);
                }
            } else {
                emit(std::string(op) + " " + addr_base + ", " +
                     arm_data_reg(rd()) + ", " + zero);
                emit(std::string(op) + " " + addr_base + ", " +
                     arm_data_reg(ra()) + ", " + second_off);
            }
            if (is_post && offset != 0) {
                emit("add " + base + ", " +
                     hex_imm(static_cast<uint64_t>(offset)));
            }
            return true;
        }

        // FP/SIMD scalar loads/stores (LDR/STR S/D/Q).
        {
            struct FpLsSpec {
                uint32_t mode_val;
                uint32_t size_bytes;
                uint32_t scale_shift;
                bool is_load;
                bool is_unsigned;
            };
            static constexpr FpLsSpec kFpLsSpecs[] = {
                {1012, 8,  3, false, true},  {1013, 8,  3, true,  true},
                {756,  4,  2, false, true},  {757,  4,  2, true,  true},
                {246,  16, 4, false, true},  {247,  16, 4, true,  true},
                {1008, 8,  3, false, false}, {1009, 8,  3, true,  false},
                {752,  4,  2, false, false}, {753,  4,  2, true,  false},
                {242,  16, 4, false, false}, {243,  16, 4, true,  false},
            };
            for (const FpLsSpec& spec : kFpLsSpecs) {
                if (mode != spec.mode_val) {
                    continue;
                }
                std::string base = arm_base_reg(rn());
                std::string temp = vm_reg(ARM_TEMP_REG);
                if (spec.is_unsigned) {
                    uint64_t offset =
                        ((word >> 10) & 0xFFFULL) * spec.size_bytes;
                    mov(temp, hex_imm(offset));
                    emit_fp_mem_op(rd(), base, temp, spec.size_bytes,
                                   spec.is_load);
                } else if (((word >> 10) & 3U) == 2U) {
                    uint32_t scale = ((word >> 12) & 1U) ? spec.scale_shift : 0U;
                    emit_extend_reg(temp, rm(), (word >> 13) & 7U, scale);
                    emit_fp_mem_op(rd(), base, temp, spec.size_bytes,
                                   spec.is_load);
                } else {
                    uint32_t addressing = (word >> 10) & 3U;
                    auto [addr_base, offset] = emit_imm9_address(
                        base, addressing, (word >> 12) & 0x1FFU);
                    emit_fp_mem_op(rd(), addr_base, vm_reg(ARM_ZERO_REG),
                                   spec.size_bytes, spec.is_load);
                    if (addressing == 1U && offset != 0) {
                        emit("add " + base + ", " + hex_imm(offset));
                    }
                }
                return true;
            }
        }

        // SIMD&FP LDP/STP immediate forms (S/D/Q).
        {
            uint32_t opc = (word >> 30) & 3U;
            uint32_t pair_group = (word >> 27) & 7U;
            bool is_vector = ((word >> 26) & 1U) != 0U;
            uint32_t op = (word >> 23) & 3U;
            if (opc <= 2U && pair_group == 5U && is_vector &&
                ((word >> 25) & 1U) == 0U && op >= 1U && op <= 3U) {
                bool is_load = ((word >> 22) & 1U) != 0U;
                uint32_t elem_size = 4U << opc;
                std::string base = arm_base_reg(rn());
                auto [addr_base, offset] = emit_pair_address(
                    base, op == 3U, op == 1U, (word >> 15) & 0x7FU, elem_size);
                std::string off_reg = vm_reg(ARM_SCRATCH0);
                emit_fp_mem_op(rd(), addr_base, vm_reg(ARM_ZERO_REG), elem_size,
                               is_load);
                mov(off_reg, hex_imm(elem_size));
                emit_fp_mem_op(ra(), addr_base, off_reg, elem_size, is_load);
                if (op == 1U && offset != 0) {
                    emit("add " + base + ", " +
                         hex_imm(static_cast<uint64_t>(offset)));
                }
                return true;
            }
        }

        // LD1 / ST1 (multiple structures, 1..4 consecutive vectors).
        if ((word & 0xBFBF0000U) == 0x0C000000U ||
            (word & 0xBFA00000U) == 0x0C800000U) {
            bool post_index = ((word >> 23) & 1U) != 0U;
            bool q = ((word >> 30) & 1U) != 0U;
            bool is_load = ((word >> 22) & 1U) != 0U;
            uint32_t count_code = (word >> 12) & 0xFU;
            uint32_t reg_count = count_code == 7U ? 1U
                : (count_code == 0xAU ? 2U
                : (count_code == 6U ? 3U : (count_code == 2U ? 4U : 0U)));
            if (reg_count != 0U) {
                uint32_t reg_bytes = q ? 16U : 8U;
                std::string address = vm_reg(ARM_SCRATCH0);
                mov(address, arm_base_reg(rn()));
                for (uint32_t i = 0; i < reg_count; ++i) {
                    if (i != 0) {
                        emit("add " + address + ", " +
                             std::to_string(reg_bytes));
                    }
                    uint8_t vreg = static_cast<uint8_t>((rd() + i) & 31U);
                    if (is_load) {
                        emit("load64 " + arm_vec_low(vreg) + ", " + address +
                             ", " + vm_reg(ARM_ZERO_REG));
                        if (q) {
                            emit("load64 " + arm_vec_high(vreg) + ", " +
                                 address + ", " + vm_reg(ARM_OFF8_REG));
                        } else {
                            mov(arm_vec_high(vreg), "0");
                        }
                    } else {
                        emit("store64 " + address + ", " + arm_vec_low(vreg) +
                             ", " + vm_reg(ARM_ZERO_REG));
                        if (q) {
                            emit("store64 " + address + ", " +
                                 arm_vec_high(vreg) + ", " +
                                 vm_reg(ARM_OFF8_REG));
                        }
                    }
                }
                if (post_index) {
                    std::string base = arm_base_reg(rn());
                    if (rm() == 31U) {
                        emit("add " + base + ", " +
                             std::to_string(reg_count * reg_bytes));
                    } else {
                        emit("add " + base + ", " + arm_data_reg(rm()));
                    }
                }
                return true;
            }
        }

        return false;
    }

    // -----------------------------------------------------------------------
    // 5. Scalar floating-point data processing & conversions
    // -----------------------------------------------------------------------
    bool try_scalar_fp() {
        // 3-source FP: FMADD/FMSUB/FNMADD/FNMSUB S/D.
        if ((word & 0xFF800000U) == 0x1F000000U) {
            bool is_double = ((word >> 22) & 1U) != 0U;
            bool negate = ((word >> 21) & 1U) != 0U;
            bool subtract = ((word >> 15) & 1U) != 0U;
            static constexpr uint64_t kFmaSel[4][2] = {
                {vm::ext::FmaSS,    vm::ext::FmaSD},
                {vm::ext::FmsSS,    vm::ext::FmsSD},
                {vm::ext::FnmaddSS, vm::ext::FnmaddSD},
                {vm::ext::FnmsubSS, vm::ext::FnmsubSD},
            };
            uint32_t kind = (negate ? 2U : 0U) | (subtract ? 1U : 0U);
            emit("push " + arm_vec_low(ra()));
            emit("push " + arm_vec_low(rn()));
            emit("push " + arm_vec_low(rm()));
            emit_extop(kFmaSel[kind][is_double ? 1 : 0]);
            emit("pop " + arm_vec_low(rd()));
            mov(arm_vec_high(rd()), "0");
            return true;
        }

        if (top == 0x1EU || top == 0x9EU) {
            // 2-source FP: FMUL/FDIV/FADD/FSUB/FMAX/FMIN/FMAXNM/FMINNM/FNMUL.
            if (top == 0x1EU && (word & 0x00A00C00U) == 0x00200800U) {
                uint32_t opcode = (word >> 12) & 0xFU;
                if (opcode <= 8U) {
                    bool is_double = ((word >> 22) & 1U) != 0U;
                    static constexpr uint64_t kBinSel[9][2] = {
                        {vm::ext::MulSS, vm::ext::MulSD},
                        {vm::ext::DivSS, vm::ext::DivSD},
                        {vm::ext::AddSS, vm::ext::AddSD},
                        {vm::ext::SubSS, vm::ext::SubSD},
                        {vm::ext::MaxSS, vm::ext::MaxSD},
                        {vm::ext::MinSS, vm::ext::MinSD},
                        {vm::ext::MaxSS, vm::ext::MaxSD},
                        {vm::ext::MinSS, vm::ext::MinSD},
                        {vm::ext::MulSS, vm::ext::MulSD},
                    };
                    emit("push " + arm_vec_low(rn()));
                    emit("push " + arm_vec_low(rm()));
                    emit_extop(kBinSel[opcode][is_double ? 1 : 0]);
                    emit("pop " + arm_vec_low(rd()));
                    if (opcode == 8U) {
                        emit("xor " + arm_vec_low(rd()) + ", " +
                             hex_imm(is_double ? 0x8000000000000000ULL
                                               : 0x80000000ULL));
                    }
                    mov(arm_vec_high(rd()), "0");
                    return true;
                }
            }

            // FCMP / FCMPE scalar.
            if ((word & 0xFFE0FC00U) == 0x1E602000U ||
                (word & 0xFFE0FC00U) == 0x1E202000U) {
                bool is_double = (word & 0xFFE0FC00U) == 0x1E602000U;
                bool compare_zero = (word & 8U) != 0U;
                emit("push " + arm_vec_low(rn()));
                emit(compare_zero ? "push 0" : ("push " + arm_vec_low(rm())));
                emit_extop(is_double ? vm::ext::ArmCmpSD : vm::ext::ArmCmpSS);
                return true;
            }

            // FMOV Sd/Dd, #imm8.
            if ((word & 0xFFA01FE0U) == 0x1E201000U) {
                bool is_double = (word & 0x00400000U) != 0U;
                uint8_t imm8 = static_cast<uint8_t>((word >> 13) & 0xFFU);
                mov(arm_vec_low(rd()), hex_imm(decode_arm_fp8(imm8, is_double)));
                mov(arm_vec_high(rd()), "0");
                return true;
            }

            // FCSEL S/D.
            if ((word & 0xFFA00C00U) == 0x1E200C00U) {
                bool is_double = ((word >> 22) & 1U) != 0U;
                int condition = static_cast<int>((word >> 12) & 0xFU);
                const char* mnemonic = arm_cond_mnemonic(condition);
                if (mnemonic == nullptr) {
                    throw Error("unsupported ARM64 FCSEL condition at 0x" +
                                hex_u64(pc));
                }
                std::string dst = arm_vec_low(rd());
                std::string rm_val = arm_vec_low(rm());
                std::string end_label = "FCSEL_" + hex_u64(pc) + "_end";
                if (rd() == rm()) {
                    mov(vm_reg(ARM_TEMP_REG), rm_val);
                    rm_val = vm_reg(ARM_TEMP_REG);
                }
                mov(dst, arm_vec_low(rn()));
                emit(std::string(mnemonic) + " " + end_label);
                mov(dst, rm_val);
                emit(end_label + ":");
                if (!is_double) {
                    mask32(dst);
                }
                mov(arm_vec_high(rd()), "0");
                return true;
            }

            // 1-source FP operations and FP <-> integer conversions.
            uint32_t key = word & 0xFFFFFC00U;

            // Table 1: FP -> FP extop (FSQRT, FRINT*, FCVT S<->D).
            struct KeySel { uint32_t key; uint64_t sel; };
            static constexpr KeySel kFpUnary[] = {
                {0x1E61C000U, vm::ext::SqrtSD},
                {0x1E21C000U, vm::ext::SqrtSS},
                {0x1E644000U, vm::ext::RoundSDNearest},
                {0x1E244000U, vm::ext::RoundSSNearest},
                {0x1E64C000U, vm::ext::RoundSDCeil},
                {0x1E24C000U, vm::ext::RoundSSCeil},
                {0x1E654000U, vm::ext::RoundSDFloor},
                {0x1E254000U, vm::ext::RoundSSFloor},
                {0x1E65C000U, vm::ext::RoundSDTrunc},
                {0x1E25C000U, vm::ext::RoundSSTrunc},
                {0x1E664000U, vm::ext::RoundSDAway},
                {0x1E264000U, vm::ext::RoundSSAway},
                {0x1E674000U, vm::ext::RoundSDNearest},
                {0x1E274000U, vm::ext::RoundSSNearest},
                {0x1E67C000U, vm::ext::RoundSDNearest},
                {0x1E27C000U, vm::ext::RoundSSNearest},
                {0x1E22C000U, vm::ext::CvtSS2SD},
                {0x1E624000U, vm::ext::CvtSD2SS},
            };
            for (const KeySel& e : kFpUnary) {
                if (key == e.key) {
                    emit("push " + arm_vec_low(rn()));
                    emit_extop(e.sel);
                    emit("pop " + arm_vec_low(rd()));
                    mov(arm_vec_high(rd()), "0");
                    return true;
                }
            }

            // Table 2: GPR -> FP extop (SCVTF / UCVTF).
            static constexpr KeySel kIntToFp[] = {
                {0x9E220000U, vm::ext::Cvtsi2SS64},
                {0x9E230000U, vm::ext::Cvtsi2SS64U},
                {0x1E620000U, vm::ext::Cvtsi2SD32},
                {0x1E630000U, vm::ext::Cvtsi2SD32U},
                {0x9E620000U, vm::ext::Cvtsi2SD64},
                {0x1E220000U, vm::ext::Cvtsi2SS32},
                {0x9E630000U, vm::ext::Cvtsi2SD64U},
                {0x1E230000U, vm::ext::Cvtsi2SS32U},
            };
            for (const KeySel& e : kIntToFp) {
                if (key == e.key) {
                    emit("push " + arm_data_reg(rn()));
                    emit_extop(e.sel);
                    emit("pop " + arm_vec_low(rd()));
                    mov(arm_vec_high(rd()), "0");
                    return true;
                }
            }

            // Table 3: FP -> GPR extop (FCVTZS/ZU/PS/PU/MS/MU).
            struct FpToIntSpec { uint32_t key; uint64_t sel; bool mask_w; };
            static constexpr FpToIntSpec kFpToInt[] = {
                {0x9E780000U, vm::ext::CvttSD2SI64,     false},
                {0x9E380000U, vm::ext::CvttSS2SI64,     false},
                {0x1E380000U, vm::ext::CvttSS2SI32,     false},
                {0x1E780000U, vm::ext::CvttSD2SI32,     false},
                {0x9E790000U, vm::ext::CvttSD2UI64,     false},
                {0x9E390000U, vm::ext::CvttSS2UI64,     false},
                {0x1E390000U, vm::ext::CvttSS2UI32,     false},
                {0x1E790000U, vm::ext::CvttSD2UI32,     false},
                {0x9E290000U, vm::ext::CvtPlusSS2UI64,  false},
                {0x9E280000U, vm::ext::CvtPlusSS2SI64,  false},
                {0x9E310000U, vm::ext::CvtMinusSS2UI64, false},
                {0x9E300000U, vm::ext::CvtMinusSS2SI64, false},
                {0x9E690000U, vm::ext::CvtPlusSD2UI64,  false},
                {0x9E680000U, vm::ext::CvtPlusSD2SI64,  false},
                {0x9E710000U, vm::ext::CvtMinusSD2UI64, false},
                {0x9E700000U, vm::ext::CvtMinusSD2SI64, false},
                {0x1E290000U, vm::ext::CvtPlusSS2UI32,  true},
                {0x1E280000U, vm::ext::CvtPlusSS2SI32,  true},
                {0x1E310000U, vm::ext::CvtMinusSS2UI32, true},
                {0x1E300000U, vm::ext::CvtMinusSS2SI32, true},
                {0x1E690000U, vm::ext::CvtPlusSD2UI32,  true},
                {0x1E680000U, vm::ext::CvtPlusSD2SI32,  true},
                {0x1E710000U, vm::ext::CvtMinusSD2UI32, true},
                {0x1E700000U, vm::ext::CvtMinusSD2SI32, true},
            };
            for (const FpToIntSpec& e : kFpToInt) {
                if (key == e.key) {
                    std::string dst = arm_write_reg(rd());
                    emit("push " + arm_vec_low(rn()));
                    emit_extop(e.sel);
                    emit("pop " + dst);
                    if (e.mask_w) {
                        mask32(dst);
                    }
                    return true;
                }
            }

            // Bitwise FP unary & GPR<->FP FMOV.
            switch (key) {
                case 0x1E60C000U:  // fabs d
                case 0x1E20C000U:  // fabs s
                    mov(arm_vec_low(rd()), arm_vec_low(rn()));
                    emit("and " + arm_vec_low(rd()) + ", " +
                         (key == 0x1E60C000U ? "0x7fffffffffffffff"
                                             : "0x7fffffff"));
                    mov(arm_vec_high(rd()), "0");
                    return true;
                case 0x1E614000U:  // fneg d
                case 0x1E214000U:  // fneg s
                    mov(arm_vec_low(rd()), arm_vec_low(rn()));
                    emit("xor " + arm_vec_low(rd()) + ", " +
                         (key == 0x1E614000U ? "0x8000000000000000"
                                             : "0x80000000"));
                    if (key == 0x1E214000U) {
                        mask32(arm_vec_low(rd()));
                    }
                    mov(arm_vec_high(rd()), "0");
                    return true;
                case 0x1E604000U:  // fmov d, d
                case 0x1E204000U:  // fmov s, s
                    mov(arm_vec_low(rd()), arm_vec_low(rn()));
                    if (key == 0x1E204000U) {
                        mask32(arm_vec_low(rd()));
                    }
                    mov(arm_vec_high(rd()), "0");
                    return true;
                case 0x9E660000U:  // fmov x, d
                case 0x1E260000U: {  // fmov w, s
                    std::string dst = arm_write_reg(rd());
                    mov(dst, arm_vec_low(rn()));
                    if (key == 0x1E260000U) {
                        mask32(dst);
                    }
                    return true;
                }
                case 0x9E670000U:  // fmov d, x
                case 0x1E270000U:  // fmov s, w
                    mov(arm_vec_low(rd()), arm_data_reg(rn()));
                    if (key == 0x1E270000U) {
                        mask32(arm_vec_low(rd()));
                    }
                    mov(arm_vec_high(rd()), "0");
                    return true;
                default:
                    break;
            }
        }

        // Scalar FP <-> fixed-point conversions (FCVTZS/ZU & SCVTF/UCVTF #fbits).
        if ((word & 0x7F200000U) == 0x1E000000U) {
            bool sf = ((word >> 31) & 1U) != 0U;
            uint32_t ftype = (word >> 22) & 3U;
            uint32_t rmode = (word >> 19) & 3U;
            uint32_t opcode = (word >> 16) & 7U;
            uint32_t fbits = 64U - ((word >> 10) & 0x3FU);
            bool valid_fbits = fbits >= 1U && fbits <= (sf ? 64U : 32U);
            if ((ftype == 0U || ftype == 1U) && valid_fbits) {
                bool is_double = ftype == 1U;
                uint64_t mul_sel = is_double ? vm::ext::MulSD : vm::ext::MulSS;
                if (rmode == 3U && (opcode == 0U || opcode == 1U)) {
                    static constexpr uint64_t kFp2Int[2][2][2] = {
                        {{vm::ext::CvttSS2SI32, vm::ext::CvttSS2SI64},
                         {vm::ext::CvttSS2UI32, vm::ext::CvttSS2UI64}},
                        {{vm::ext::CvttSD2SI32, vm::ext::CvttSD2SI64},
                         {vm::ext::CvttSD2UI32, vm::ext::CvttSD2UI64}},
                    };
                    uint64_t pow2 = is_double
                        ? (static_cast<uint64_t>(1023U + fbits) << 52)
                        : (static_cast<uint64_t>(127U + fbits) << 23);
                    emit("push " + arm_vec_low(rn()));
                    emit("push " + hex_imm(pow2));
                    emit_extop(mul_sel);
                    emit_extop(kFp2Int[is_double][opcode][sf]);
                    emit("pop " + arm_write_reg(rd()));
                    return true;
                }
                if (rmode == 0U && (opcode == 2U || opcode == 3U)) {
                    static constexpr uint64_t kInt2Fp[2][2][2] = {
                        {{vm::ext::Cvtsi2SS32,  vm::ext::Cvtsi2SS64},
                         {vm::ext::Cvtsi2SS32U, vm::ext::Cvtsi2SS64U}},
                        {{vm::ext::Cvtsi2SD32,  vm::ext::Cvtsi2SD64},
                         {vm::ext::Cvtsi2SD32U, vm::ext::Cvtsi2SD64U}},
                    };
                    uint64_t pow2 = is_double
                        ? (static_cast<uint64_t>(1023U - fbits) << 52)
                        : (static_cast<uint64_t>(127U - fbits) << 23);
                    emit("push " + arm_data_reg(rn()));
                    emit_extop(kInt2Fp[is_double][opcode - 2U][sf]);
                    emit("push " + hex_imm(pow2));
                    emit_extop(mul_sel);
                    emit("pop " + arm_vec_low(rd()));
                    mov(arm_vec_high(rd()), "0");
                    return true;
                }
            }
        }

        return false;
    }

    // -----------------------------------------------------------------------
    // 6. Advanced SIMD (NEON) vector & scalar-SIMD instructions
    // -----------------------------------------------------------------------
    bool try_simd() {
        // Modified immediate (MOVI/MVNI/FMOV vector forms, immh=0).
        if ((word & 0x9FF80400U) == 0x0F000400U) {
            bool q = ((word >> 30) & 1U) != 0U;
            bool op_bit = ((word >> 29) & 1U) != 0U;
            uint32_t cmode = (word >> 12) & 0xFU;
            uint64_t imm8 = (((word >> 16) & 7U) << 5) | ((word >> 5) & 31U);
            uint64_t low = 0;
            bool supported = true;
            if (cmode == 0xEU) {
                if (!op_bit) {
                    low = imm8 * 0x0101010101010101ULL;
                } else {
                    for (unsigned i = 0; i < 8U; ++i) {
                        if (((imm8 >> i) & 1U) != 0) {
                            low |= 0xFFULL << (i * 8U);
                        }
                    }
                }
            } else if (cmode == 0xFU) {
                if (!op_bit) {
                    uint64_t bits = decode_arm_fp8(static_cast<uint8_t>(imm8), false);
                    low = bits | (bits << 32);
                } else if (q) {
                    low = decode_arm_fp8(static_cast<uint8_t>(imm8), true);
                } else {
                    supported = false;
                }
            } else if (cmode == 0U || cmode == 2U || cmode == 4U ||
                       cmode == 6U || cmode == 12U || cmode == 13U) {
                uint32_t lane = cmode == 12U
                    ? static_cast<uint32_t>((imm8 << 8) | 0xFFULL)
                    : (cmode == 13U
                           ? static_cast<uint32_t>((imm8 << 16) | 0xFFFFULL)
                           : static_cast<uint32_t>(imm8 << ((cmode / 2U) * 8U)));
                if (op_bit) {
                    lane = ~lane;
                }
                low = static_cast<uint64_t>(lane) |
                      (static_cast<uint64_t>(lane) << 32);
            } else if (cmode == 8U || cmode == 10U) {
                uint64_t lane = (imm8 << (cmode == 10U ? 8U : 0U)) & 0xFFFFULL;
                if (op_bit) {
                    lane = (~lane) & 0xFFFFULL;
                }
                low = lane * 0x0001000100010001ULL;
            } else {
                supported = false;
            }
            if (supported) {
                mov(arm_vec_low(rd()), hex_imm(low));
                mov(arm_vec_high(rd()), hex_imm(q ? low : 0ULL));
                return true;
            }
        }

        // Shift by immediate (SSHR/USHR/SHL/SHRN/SHRN2/SSHLL/USHLL).
        if ((word & 0x9F800400U) == 0x0F000400U &&
            ((word >> 19) & 0xFU) != 0U) {
            bool q = ((word >> 30) & 1U) != 0U;
            bool u = ((word >> 29) & 1U) != 0U;
            uint32_t immh = (word >> 19) & 0xFU;
            uint32_t imm7 = (immh << 3) | ((word >> 16) & 7U);
            uint32_t opcode5 = (word >> 11) & 0x1FU;
            uint32_t size_idx = (immh & 8U) ? 3U
                : ((immh & 4U) ? 2U : ((immh & 2U) ? 1U : 0U));
            uint32_t lane_bits = 8U << size_idx;
            uint64_t lane_mask = bit_mask(lane_bits);
            std::string lane = vm_reg(ARM_SCRATCH0);
            std::string acc = vm_reg(ARM_TEMP2_REG);

            if ((opcode5 == 0x00U || (opcode5 == 0x0AU && !u)) &&
                !(size_idx == 3U && !q)) {
                bool is_left = opcode5 == 0x0AU;
                uint32_t shift_amt =
                    is_left ? (imm7 - lane_bits) : (2U * lane_bits - imm7);
                uint32_t lanes_per_q = 64U / lane_bits;
                emit_vec_halves(rd(), q, [&](const std::string& dst_q, uint32_t h) {
                    const std::string src_q =
                        h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                    mov(acc, "0");
                    for (uint32_t i = 0; i < lanes_per_q; ++i) {
                        uint32_t pos = i * lane_bits;
                        emit_extract_lane(lane, src_q, pos, lane_mask);
                        if (is_left) {
                            if (shift_amt != 0) {
                                emit("shl " + lane + ", " +
                                     std::to_string(shift_amt));
                            }
                        } else if (!u) {
                            sign_extend_reg(lane, lane_bits);
                            if (shift_amt >= 64U) {
                                emit("sar " + lane + ", 63");
                            } else if (shift_amt != 0) {
                                emit("sar " + lane + ", " +
                                     std::to_string(shift_amt));
                            }
                        } else if (shift_amt >= lane_bits) {
                            mov(lane, "0");
                        } else if (shift_amt != 0) {
                            emit("shr " + lane + ", " +
                                 std::to_string(shift_amt));
                        }
                        emit("and " + lane + ", " + hex_imm(lane_mask));
                        emit_insert_lane(acc, lane, pos);
                    }
                    mov(dst_q, acc);
                });
                return true;
            }
            if (opcode5 == 0x10U && !u && size_idx <= 2U) {
                // SHRN / SHRN2.
                uint32_t src_bits = lane_bits * 2U;
                uint64_t src_mask = bit_mask(src_bits);
                uint32_t shift_amt = src_bits - imm7;
                uint32_t lanes_per_q = 64U / src_bits;
                mov(acc, "0");
                for (uint32_t i = 0; i < lanes_per_q * 2U; ++i) {
                    std::string src_q =
                        i < lanes_per_q ? arm_vec_low(rn()) : arm_vec_high(rn());
                    emit_extract_lane(lane, src_q,
                                      (i % lanes_per_q) * src_bits, src_mask);
                    if (shift_amt != 0) {
                        emit("shr " + lane + ", " + std::to_string(shift_amt));
                    }
                    emit("and " + lane + ", " + hex_imm(lane_mask));
                    emit_insert_lane(acc, lane, i * lane_bits);
                }
                if (q) {
                    mov(arm_vec_high(rd()), acc);
                } else {
                    mov(arm_vec_low(rd()), acc);
                    mov(arm_vec_high(rd()), "0");
                }
                return true;
            }
            if (opcode5 == 0x14U && size_idx <= 2U) {
                // SSHLL / USHLL.
                uint32_t dst_bits = lane_bits * 2U;
                uint64_t dst_mask = bit_mask(dst_bits);
                uint32_t shift_amt = imm7 - lane_bits;
                uint32_t lanes_per_q = 64U / dst_bits;
                std::string src_copy = vm_reg(ARM_SCRATCH1);
                mov(src_copy, q ? arm_vec_high(rn()) : arm_vec_low(rn()));
                for (uint32_t h = 0; h < 2U; ++h) {
                    mov(acc, "0");
                    for (uint32_t i = 0; i < lanes_per_q; ++i) {
                        emit_extract_lane(lane, src_copy,
                                          (h * lanes_per_q + i) * lane_bits,
                                          lane_mask);
                        if (!u) {
                            sign_extend_reg(lane, lane_bits);
                        }
                        if (shift_amt != 0) {
                            emit("shl " + lane + ", " +
                                 std::to_string(shift_amt));
                        }
                        emit("and " + lane + ", " + hex_imm(dst_mask));
                        emit_insert_lane(acc, lane, i * dst_bits);
                    }
                    mov(h == 0U ? arm_vec_low(rd()) : arm_vec_high(rd()), acc);
                }
                return true;
            }
        }

        // Three-same vector operations (integer, vector ADDP, and FP).
        if ((word & 0x9F200400U) == 0x0E200400U) {
            if (try_simd_three_same()) {
                return true;
            }
        }

        // Scalar SIMD two-register FP/integer conversions.
        {
            uint32_t key = word & 0xFFFFFC00U;
            struct ScalarCvt { uint32_t key; uint64_t sel; bool is_double; };
            static constexpr ScalarCvt kScalarCvt[] = {
                {0x5E21D800U, vm::ext::Cvtsi2SS32,  false},
                {0x5E61D800U, vm::ext::Cvtsi2SD64,  true},
                {0x7E21D800U, vm::ext::Cvtsi2SS32U, false},
                {0x7E61D800U, vm::ext::Cvtsi2SD64U, true},
                {0x5EA1B800U, vm::ext::CvttSS2SI32, false},
                {0x5EE1B800U, vm::ext::CvttSD2SI64, true},
                {0x7EA1B800U, vm::ext::CvttSS2UI32, false},
                {0x7EE1B800U, vm::ext::CvttSD2UI64, true},
            };
            for (const ScalarCvt& e : kScalarCvt) {
                if (key == e.key) {
                    emit("push " + arm_vec_low(rn()));
                    emit_extop(e.sel);
                    emit("pop " + arm_vec_low(rd()));
                    if (!e.is_double) {
                        mask32(arm_vec_low(rd()));
                    }
                    mov(arm_vec_high(rd()), "0");
                    return true;
                }
            }
        }

        // Scalar ADDP Dd, Vn.2D.
        if ((word & 0xFFFFFC00U) == 0x5EF1B800U) {
            std::string sum = vm_reg(ARM_SCRATCH0);
            mov(sum, arm_vec_low(rn()));
            emit("add " + sum + ", " + arm_vec_high(rn()));
            mov(arm_vec_low(rd()), sum);
            mov(arm_vec_high(rd()), "0");
            return true;
        }

        // Scalar FADDP Sd, Vn.2S / Dd, Vn.2D.
        if ((word & 0xFFBFFC00U) == 0x7E30D800U) {
            bool is_double = ((word >> 22) & 1U) != 0U;
            if (is_double) {
                emit("push " + arm_vec_low(rn()));
                emit("push " + arm_vec_high(rn()));
                emit_extop(vm::ext::AddSD);
                emit("pop " + arm_vec_low(rd()));
            } else {
                std::string lo = vm_reg(ARM_SCRATCH0);
                std::string hi = vm_reg(ARM_SCRATCH1);
                emit_extract_lane(lo, arm_vec_low(rn()), 0, 0xFFFFFFFFULL);
                emit_extract_lane(hi, arm_vec_low(rn()), 32, 0xFFFFFFFFULL);
                emit("push " + lo);
                emit("push " + hi);
                emit_extop(vm::ext::AddSS);
                emit("pop " + arm_vec_low(rd()));
                mask32(arm_vec_low(rd()));
            }
            mov(arm_vec_high(rd()), "0");
            return true;
        }

        // Across-lanes sums: SADDLV / UADDLV (0E303800) and ADDV (0E31B800).
        if ((word & 0x9F3FFC00U) == 0x0E303800U ||
            (word & 0x9F3FFC00U) == 0x0E31B800U) {
            bool widening = (word & 0x9F3FFC00U) == 0x0E303800U;
            uint32_t size = (word >> 22) & 3U;
            bool q = ((word >> 30) & 1U) != 0U;
            bool u = ((word >> 29) & 1U) != 0U;
            if (size <= 2U && (!widening || !(size == 2U && !q))) {
                uint32_t lane_bits = 8U << size;
                uint64_t lane_mask = bit_mask(lane_bits);
                uint64_t dst_mask =
                    widening ? bit_mask(lane_bits * 2U) : lane_mask;
                uint32_t lanes_per_q = 64U / lane_bits;
                std::string sum = vm_reg(ARM_SCRATCH0);
                std::string temp = vm_reg(ARM_SCRATCH1);
                mov(sum, "0");
                auto add_q = [&](const std::string& src) {
                    for (uint32_t i = 0; i < lanes_per_q; ++i) {
                        emit_extract_lane(temp, src, i * lane_bits, lane_mask);
                        if (widening && !u) {
                            sign_extend_reg(temp, lane_bits);
                        }
                        emit("add " + sum + ", " + temp);
                    }
                };
                add_q(arm_vec_low(rn()));
                if (q) {
                    add_q(arm_vec_high(rn()));
                }
                emit("and " + sum + ", " + hex_imm(dst_mask));
                mov(arm_vec_low(rd()), sum);
                mov(arm_vec_high(rd()), "0");
                return true;
            }
        }

        // INS (general): MOV Vd.<T>[index], Rn.
        if ((word & 0xFFE0FC00U) == 0x4E001C00U) {
            Imm5Lane info5 = decode_imm5_lane((word >> 16) & 0x1FU);
            if (info5.valid) {
                uint64_t lane_mask = bit_mask(info5.lane_bits);
                uint32_t lanes_per_q = 64U / info5.lane_bits;
                bool high_half = info5.lane >= lanes_per_q;
                uint32_t bit_shift = (info5.lane % lanes_per_q) * info5.lane_bits;
                std::string val = vm_reg(ARM_SCRATCH0);
                std::string dst_tmp = vm_reg(ARM_SCRATCH1);
                mov(val, arm_data_reg(rn(), info5.lane_bits == 64U));
                emit("and " + val + ", " + hex_imm(lane_mask));
                if (bit_shift != 0) {
                    emit("shl " + val + ", " + std::to_string(bit_shift));
                }
                std::string dst_q =
                    high_half ? arm_vec_high(rd()) : arm_vec_low(rd());
                mov(dst_tmp, dst_q);
                emit("and " + dst_tmp + ", " +
                     hex_imm(~(lane_mask << bit_shift)));
                emit("or " + dst_tmp + ", " + val);
                mov(dst_q, dst_tmp);
                return true;
            }
        }

        // DUP (general 0E000C00 / element 0E000400).
        if ((word & 0xBFE0FC00U) == 0x0E000C00U ||
            (word & 0xBFE0FC00U) == 0x0E000400U) {
            bool is_elem = (word & 0xBFE0FC00U) == 0x0E000400U;
            bool q = ((word >> 30) & 1U) != 0U;
            Imm5Lane info5 = decode_imm5_lane((word >> 16) & 0x1FU);
            if (info5.valid && !(info5.size_code == 8U && !q)) {
                uint64_t lane_mask = bit_mask(info5.lane_bits);
                std::string val = vm_reg(ARM_SCRATCH0);
                std::string acc = vm_reg(ARM_TEMP2_REG);
                if (is_elem) {
                    uint32_t lanes_per_q = 64U / info5.lane_bits;
                    std::string src_q = info5.lane >= lanes_per_q
                        ? arm_vec_high(rn()) : arm_vec_low(rn());
                    emit_extract_lane(val, src_q,
                                      (info5.lane % lanes_per_q) * info5.lane_bits,
                                      lane_mask);
                } else {
                    mov(val, arm_data_reg(rn()));
                    emit("and " + val + ", " + hex_imm(lane_mask));
                }
                if (info5.lane_bits == 64U) {
                    mov(acc, val);
                } else {
                    std::string shifted = vm_reg(ARM_SCRATCH1);
                    mov(acc, "0");
                    for (uint32_t i = 0; i < 64U / info5.lane_bits; ++i) {
                        mov(shifted, val);
                        emit_insert_lane(acc, shifted, i * info5.lane_bits);
                    }
                }
                mov(arm_vec_low(rd()), acc);
                mov(arm_vec_high(rd()), q ? acc : "0");
                return true;
            }
        }

        // UMOV / SMOV (vector element -> GPR) and MOV scalar FP from lane.
        if ((word & 0xBFE0FC00U) == 0x0E003C00U ||
            (word & 0xBFE0FC00U) == 0x0E002C00U ||
            (word & 0xFFE0FC00U) == 0x5E000400U) {
            bool to_fp = (word & 0xFFE0FC00U) == 0x5E000400U;
            bool is_signed = !to_fp && (word & 0xBFE0FC00U) == 0x0E002C00U;
            Imm5Lane info5 = decode_imm5_lane((word >> 16) & 0x1FU);
            if (info5.valid) {
                uint32_t lanes_per_q = 64U / info5.lane_bits;
                std::string src_q = info5.lane >= lanes_per_q
                    ? arm_vec_high(rn()) : arm_vec_low(rn());
                std::string val = vm_reg(ARM_SCRATCH0);
                emit_extract_lane(val, src_q,
                                  (info5.lane % lanes_per_q) * info5.lane_bits,
                                  bit_mask(info5.lane_bits));
                if (to_fp) {
                    mov(arm_vec_low(rd()), val);
                    mov(arm_vec_high(rd()), "0");
                } else {
                    if (is_signed && info5.lane_bits < 64U) {
                        sign_extend_reg(val, info5.lane_bits);
                    }
                    std::string dst = arm_write_reg(rd());
                    mov(dst, val);
                    if (((word >> 30) & 1U) == 0U) {
                        mask32(dst);
                    }
                }
                return true;
            }
        }

        // EXT (byte extract from Vn:Vm at byte offset imm4).
        if ((word & 0xBFE08400U) == 0x2E000000U) {
            bool q = ((word >> 30) & 1U) != 0U;
            uint32_t bytes = q ? 16U : 8U;
            uint32_t imm4 = (word >> 11) & 0xFU;
            std::string byte_v = vm_reg(ARM_SCRATCH0);
            std::string acc_lo = vm_reg(ARM_SCRATCH1);
            std::string acc_hi = vm_reg(ARM_TEMP_REG);
            mov(acc_lo, "0");
            mov(acc_hi, "0");
            for (uint32_t out_b = 0; out_b < bytes; ++out_b) {
                uint32_t off = imm4 + out_b;
                uint8_t src_v = off < bytes ? rn() : rm();
                uint32_t local_off = off < bytes ? off : (off - bytes);
                std::string src_q =
                    local_off < 8U ? arm_vec_low(src_v) : arm_vec_high(src_v);
                emit_extract_lane(byte_v, src_q, (local_off % 8U) * 8U, 0xFFULL);
                emit_insert_lane(out_b < 8U ? acc_lo : acc_hi, byte_v,
                                 (out_b % 8U) * 8U);
            }
            mov(arm_vec_low(rd()), acc_lo);
            mov(arm_vec_high(rd()), q ? acc_hi : "0");
            return true;
        }

        // Three-different widening integer ops (S/U ADDL/ADDW/SUBL/SUBW/ABAL/ABDL/MLAL/MLSL/MULL).
        if ((word & 0x9F200C00U) == 0x0E200000U) {
            uint32_t size = (word >> 22) & 3U;
            uint32_t opc = (word >> 12) & 0xFU;
            if (size <= 2U &&
                (opc == 0U || opc == 1U || opc == 2U || opc == 3U ||
                 opc == 5U || opc == 7U || opc == 8U || opc == 10U ||
                 opc == 12U)) {
                bool q = ((word >> 30) & 1U) != 0U;
                bool u = ((word >> 29) & 1U) != 0U;
                bool wide_lhs = opc == 1U || opc == 3U;
                bool uses_flags = opc == 5U || opc == 7U;
                uint32_t narrow_bits = 8U << size;
                uint32_t wide_bits = narrow_bits * 2U;
                uint64_t narrow_mask = bit_mask(narrow_bits);
                uint64_t wide_mask = bit_mask(wide_bits);
                uint32_t lanes_per_q = 64U / wide_bits;
                std::string lhs = vm_reg(ARM_SCRATCH0);
                std::string rhs = vm_reg(ARM_SCRATCH1);
                std::string res = vm_reg(ARM_TEMP_REG);
                std::string acc = vm_reg(ARM_TEMP2_REG);
                if (uses_flags) {
                    emit("pushflags");
                }
                std::string narrow_n = q ? arm_vec_high(rn()) : arm_vec_low(rn());
                std::string narrow_m = q ? arm_vec_high(rm()) : arm_vec_low(rm());
                auto extract_narrow = [&](const std::string& dst,
                                          const std::string& src_q,
                                          uint32_t idx) {
                    emit_extract_lane(dst, src_q, idx * narrow_bits, narrow_mask);
                    if (!u) {
                        sign_extend_reg(dst, narrow_bits);
                    }
                };
                for (uint32_t h = 0; h < 2U; ++h) {
                    std::string wide_n = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                    std::string wide_d = h == 0U ? arm_vec_low(rd()) : arm_vec_high(rd());
                    mov(acc, "0");
                    for (uint32_t i = 0; i < lanes_per_q; ++i) {
                        uint32_t n_idx = h * lanes_per_q + i;
                        if (wide_lhs) {
                            emit_extract_lane(lhs, wide_n, i * wide_bits, wide_mask);
                        } else {
                            extract_narrow(lhs, narrow_n, n_idx);
                        }
                        extract_narrow(rhs, narrow_m, n_idx);
                        if (opc == 0U || opc == 1U) {
                            mov(res, lhs);
                            emit("add " + res + ", " + rhs);
                        } else if (opc == 2U || opc == 3U) {
                            mov(res, lhs);
                            emit("sub " + res + ", " + rhs);
                        } else if (opc == 12U) {
                            mov(res, lhs);
                            emit("mul " + res + ", " + rhs);
                        } else if (opc == 8U || opc == 10U) {
                            emit("mul " + lhs + ", " + rhs);
                            emit_extract_lane(res, wide_d, i * wide_bits, wide_mask);
                            alu(opc == 8U ? "add" : "sub", res, lhs);
                        } else {
                            std::string tag = "NEON3D_" + hex_u64(pc) + "_" +
                                              std::to_string(h) + "_" +
                                              std::to_string(i);
                            emit("cmp " + lhs + ", " + rhs);
                            mov(res, lhs);
                            emit("sub " + res + ", " + rhs);
                            emit(std::string(u ? "jge " : "jsge ") + tag + "_done");
                            mov(res, rhs);
                            emit("sub " + res + ", " + lhs);
                            emit(tag + "_done:");
                            if (opc == 5U) {
                                emit_extract_lane(lhs, wide_d, i * wide_bits,
                                                  wide_mask);
                                emit("add " + res + ", " + lhs);
                            }
                        }
                        emit("and " + res + ", " + hex_imm(wide_mask));
                        emit_insert_lane(acc, res, i * wide_bits);
                    }
                    emit("push " + acc);
                }
                emit("pop " + arm_vec_high(rd()));
                emit("pop " + arm_vec_low(rd()));
                if (uses_flags) {
                    emit("popflags");
                }
                return true;
            }
        }

        // Two-register miscellaneous operations (integer & FP).
        if ((word & 0x9F3E0C00U) == 0x0E200800U) {
            return try_simd_two_reg_misc();
        }

        return false;
    }

    bool try_simd_three_same() {
        bool q = ((word >> 30) & 1U) != 0U;
        bool u = ((word >> 29) & 1U) != 0U;
        uint32_t size = (word >> 22) & 3U;
        uint32_t opcode = (word >> 11) & 0x1FU;
        std::string t0 = vm_reg(ARM_SCRATCH0);
        std::string t1 = vm_reg(ARM_SCRATCH1);
        std::string res = vm_reg(ARM_TEMP_REG);
        std::string acc = vm_reg(ARM_TEMP2_REG);

        // Vector integer comparisons: CMGT(6), CMGE(7), CMHI(6,U), CMHS(7,U),
        // CMTST(17,!U), CMEQ(17,U).
        if (opcode == 6U || opcode == 7U || opcode == 17U) {
            bool test_nz = opcode == 17U && !u;
            bool equality = opcode == 17U && u;
            bool ge = opcode == 7U;
            uint32_t lane_bits = 8U << size;
            uint64_t lane_mask = bit_mask(lane_bits);
            uint32_t lanes = 64U / lane_bits;
            emit("pushflags");
            emit_vec_halves(rd(), q, [&](const std::string& dst_q, uint32_t h) {
                std::string n_q = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                std::string m_q = h == 0U ? arm_vec_low(rm()) : arm_vec_high(rm());
                mov(acc, "0");
                for (uint32_t i = 0; i < lanes; ++i) {
                    uint32_t shift = i * lane_bits;
                    emit_extract_lane(t0, n_q, shift, lane_mask);
                    emit_extract_lane(t1, m_q, shift, lane_mask);
                    std::string tag = "NEONCMP_" + hex_u64(pc) + "_" +
                                      std::to_string(h) + "_" + std::to_string(i);
                    const char* br = "jne";
                    if (test_nz) {
                        emit("and " + t0 + ", " + t1);
                        emit("cmp " + t0 + ", 0");
                    } else {
                        if (!equality && !u && lane_bits < 64U) {
                            sign_extend_reg(t0, lane_bits);
                            sign_extend_reg(t1, lane_bits);
                        }
                        emit("cmp " + t0 + ", " + t1);
                        br = equality ? "je"
                                      : (u ? (ge ? "jge" : "jgt")
                                           : (ge ? "jsge" : "jsgt"));
                    }
                    mov(res, "0");
                    emit(std::string(br) + " " + tag + "_true");
                    emit("jmp " + tag + "_end");
                    emit(tag + "_true:");
                    mov(res, hex_imm(lane_mask));
                    emit(tag + "_end:");
                    emit_insert_lane(acc, res, shift);
                }
                mov(dst_q, acc);
            });
            emit("popflags");
            return true;
        }

        // Bitwise three-same: AND/BIC/ORR/ORN (U=0) and EOR/BSL/BIT/BIF (U=1).
        if (opcode == 3U) {
            emit_vec_halves(rd(), q, [&](const std::string& dst, uint32_t h) {
                std::string vn = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                std::string vm = h == 0U ? arm_vec_low(rm()) : arm_vec_high(rm());
                auto emit_select = [&](const std::string& mask_v,
                                       const std::string& when_one,
                                       const std::string& when_zero) {
                    mov(t0, mask_v);
                    mov(t1, t0);
                    emit("and " + t1 + ", " + when_one);
                    emit("nor " + t0 + ", 0");
                    emit("and " + t0 + ", " + when_zero);
                    emit("or " + t0 + ", " + t1);
                    mov(dst, t0);
                };
                if (!u && (size == 0U || size == 2U)) {
                    mov(t0, vn);
                    alu(size == 0U ? "and" : "or", t0, vm);
                    mov(dst, t0);
                } else if (!u) {  // BIC (1) / ORN (3)
                    mov(t0, vm);
                    emit("nor " + t0 + ", 0");
                    alu(size == 1U ? "and" : "or", t0, vn);
                    mov(dst, t0);
                } else if (size == 0U) {  // EOR
                    mov(t0, vn);
                    emit("xor " + t0 + ", " + vm);
                    mov(dst, t0);
                } else if (size == 1U) {  // BSL
                    emit_select(dst, vn, vm);
                } else if (size == 2U) {  // BIT
                    emit_select(vm, vn, dst);
                } else {  // BIF
                    emit_select(vm, dst, vn);
                }
            });
            return true;
        }

        // SMAX/UMAX(12), SMIN/UMIN(13), SABD/UABD(14), SABA/UABA(15), MLA/MLS(18).
        if ((opcode == 12U || opcode == 13U || opcode == 14U ||
             opcode == 15U || opcode == 18U) && size <= 2U) {
            uint32_t lane_bits = 8U << size;
            uint64_t lane_mask = bit_mask(lane_bits);
            uint32_t lanes = 64U / lane_bits;
            bool uses_flags = opcode != 18U;
            if (uses_flags) {
                emit("pushflags");
            }
            emit_vec_halves(rd(), q, [&](const std::string& dst, uint32_t h) {
                std::string n_q = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                std::string m_q = h == 0U ? arm_vec_low(rm()) : arm_vec_high(rm());
                mov(acc, "0");
                for (uint32_t i = 0; i < lanes; ++i) {
                    uint32_t shift = i * lane_bits;
                    emit_extract_lane(t0, n_q, shift, lane_mask);
                    emit_extract_lane(t1, m_q, shift, lane_mask);
                    if (opcode == 18U) {
                        emit("mul " + t0 + ", " + t1);
                        emit_extract_lane(res, dst, shift, lane_mask);
                        alu(u ? "sub" : "add", res, t0);
                    } else {
                        if (!u) {
                            sign_extend_reg(t0, lane_bits);
                            sign_extend_reg(t1, lane_bits);
                        }
                        std::string tag = "NEON3S_" + hex_u64(pc) + "_" +
                                          std::to_string(h) + "_" +
                                          std::to_string(i);
                        emit("cmp " + t0 + ", " + t1);
                        const char* br = u ? "jge" : "jsge";
                        if (opcode == 12U || opcode == 13U) {
                            bool pick_max = opcode == 12U;
                            mov(res, pick_max ? t0 : t1);
                            emit(std::string(br) + " " + tag + "_done");
                            mov(res, pick_max ? t1 : t0);
                            emit(tag + "_done:");
                        } else {
                            mov(res, t0);
                            emit("sub " + res + ", " + t1);
                            emit(std::string(br) + " " + tag + "_done");
                            mov(res, t1);
                            emit("sub " + res + ", " + t0);
                            emit(tag + "_done:");
                            if (opcode == 15U) {
                                emit_extract_lane(t0, dst, shift, lane_mask);
                                emit("add " + res + ", " + t0);
                            }
                        }
                    }
                    emit("and " + res + ", " + hex_imm(lane_mask));
                    emit_insert_lane(acc, res, shift);
                }
                mov(dst, acc);
            });
            if (uses_flags) {
                emit("popflags");
            }
            return true;
        }

        // Integer ADD(16,!U), SUB(16,U), MUL(19,!U,size<=2).
        if (opcode == 16U || (opcode == 19U && !u && size <= 2U)) {
            const char* op = opcode == 19U ? "mul" : (u ? "sub" : "add");
            uint32_t lane_bits = 8U << size;
            uint64_t lane_mask = bit_mask(lane_bits);
            uint32_t lanes = 64U / lane_bits;
            emit_vec_halves(rd(), q, [&](const std::string& dst, uint32_t h) {
                std::string n_q = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                std::string m_q = h == 0U ? arm_vec_low(rm()) : arm_vec_high(rm());
                if (lane_bits == 64U) {
                    mov(t0, n_q);
                    alu(op, t0, m_q);
                    mov(dst, t0);
                    return;
                }
                for (uint32_t i = 0; i < lanes; ++i) {
                    uint32_t shift = i * lane_bits;
                    emit_extract_lane(t1, n_q, shift, lane_mask);
                    emit_extract_lane(res, m_q, shift, lane_mask);
                    alu(op, t1, res);
                    emit("and " + t1 + ", " + hex_imm(lane_mask));
                    emit_insert_lane(t0, t1, shift, i == 0U);
                }
                mov(dst, t0);
            });
            return true;
        }

        // Vector ADDP (opcode 23, U=0).
        if (opcode == 23U && !u && !(size == 3U && !q)) {
            uint32_t lane_bits = 8U << size;
            uint32_t lanes_per_q = 64U / lane_bits;
            uint64_t lane_mask = bit_mask(lane_bits);
            auto extract_vec = [&](const std::string& dst, uint8_t reg,
                                   uint32_t idx) {
                std::string src =
                    idx >= lanes_per_q ? arm_vec_high(reg) : arm_vec_low(reg);
                emit_extract_lane(dst, src, (idx % lanes_per_q) * lane_bits,
                                  lane_mask);
            };
            auto add_pair = [&](uint8_t reg, uint32_t p) {
                extract_vec(t0, reg, p * 2U);
                extract_vec(t1, reg, p * 2U + 1U);
                emit("add " + t0 + ", " + t1);
                emit("and " + t0 + ", " + hex_imm(lane_mask));
            };
            if (q) {
                auto emit_src = [&](uint8_t reg) {
                    mov(acc, "0");
                    for (uint32_t p = 0; p < lanes_per_q; ++p) {
                        add_pair(reg, p);
                        emit_insert_lane(acc, t0, p * lane_bits);
                    }
                    emit("push " + acc);
                };
                emit_src(rn());
                emit_src(rm());
                emit("pop " + arm_vec_high(rd()));
                emit("pop " + arm_vec_low(rd()));
            } else {
                mov(acc, "0");
                uint32_t half = lanes_per_q / 2U;
                for (uint32_t p = 0; p < half; ++p) {
                    add_pair(rn(), p);
                    emit_insert_lane(acc, t0, p * lane_bits);
                }
                for (uint32_t p = 0; p < half; ++p) {
                    add_pair(rm(), p);
                    emit_insert_lane(acc, t0, (half + p) * lane_bits);
                }
                mov(arm_vec_low(rd()), acc);
                mov(arm_vec_high(rd()), "0");
            }
            return true;
        }

        // Vector FP binary operations (opcodes 24..28, 30, 31).
        bool double_prec = ((word >> 22) & 1U) != 0U;
        bool variant = ((word >> 23) & 1U) != 0U;
        if (double_prec && !q) {
            return false;
        }
        uint32_t lane_bits = double_prec ? 64U : 32U;
        uint64_t lane_mask = bit_mask(lane_bits);
        uint32_t lanes_per_q = 64U / lane_bits;

        // Vector FP comparisons: FCMEQ (U=0,v=0), FCMGE (U=1,v=0), FCMGT (U=1,v=1).
        if (opcode == 28U && !(!u && variant)) {
            uint64_t cmp_sel = double_prec ? vm::ext::ArmCmpSD : vm::ext::ArmCmpSS;
            const char* br = !u ? "je" : (variant ? "jsgt" : "jsge");
            emit("pushflags");
            emit_vec_halves(rd(), q, [&](const std::string& dst_q, uint32_t h) {
                std::string n_q = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                std::string m_q = h == 0U ? arm_vec_low(rm()) : arm_vec_high(rm());
                mov(acc, "0");
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    uint32_t shift = i * lane_bits;
                    emit_extract_lane(t0, n_q, shift, lane_mask);
                    emit_extract_lane(t1, m_q, shift, lane_mask);
                    emit("push " + t0);
                    emit("push " + t1);
                    emit_extop(cmp_sel);
                    std::string tag = "FPCMP_" + hex_u64(pc) + "_" +
                                      std::to_string(h) + "_" + std::to_string(i);
                    mov(res, "0");
                    emit(std::string(br) + " " + tag + "_true");
                    emit("jmp " + tag + "_end");
                    emit(tag + "_true:");
                    mov(res, hex_imm(lane_mask));
                    emit(tag + "_end:");
                    emit_insert_lane(acc, res, shift);
                }
                mov(dst_q, acc);
            });
            emit("popflags");
            return true;
        }

        uint64_t selector = 0;
        bool fused = false;
        bool pairwise = false;
        bool matched = true;
        if ((opcode == 24U || opcode == 30U) && !u) {
            selector = double_prec
                ? (variant ? vm::ext::MinSD : vm::ext::MaxSD)
                : (variant ? vm::ext::MinSS : vm::ext::MaxSS);
        } else if (opcode == 25U && !u) {
            fused = true;
            selector = double_prec
                ? (variant ? vm::ext::FmsSD : vm::ext::FmaSD)
                : (variant ? vm::ext::FmsSS : vm::ext::FmaSS);
        } else if (opcode == 26U && !u) {
            selector = double_prec
                ? (variant ? vm::ext::SubSD : vm::ext::AddSD)
                : (variant ? vm::ext::SubSS : vm::ext::AddSS);
        } else if (opcode == 26U && u && !variant) {
            pairwise = true;
            selector = double_prec ? vm::ext::AddSD : vm::ext::AddSS;
        } else if (opcode == 27U && u && !variant) {
            selector = double_prec ? vm::ext::MulSD : vm::ext::MulSS;
        } else if (opcode == 31U && u && !variant) {
            selector = double_prec ? vm::ext::DivSD : vm::ext::DivSS;
        } else {
            matched = false;
        }
        if (!matched) {
            return false;
        }

        if (pairwise) {
            auto emit_pair = [&](uint8_t reg, uint32_t a_idx, uint32_t b_idx) {
                auto ext_v = [&](const std::string& dst, uint32_t idx) {
                    std::string src = idx >= lanes_per_q
                        ? arm_vec_high(reg) : arm_vec_low(reg);
                    emit_extract_lane(dst, src, (idx % lanes_per_q) * lane_bits,
                                      lane_mask);
                };
                ext_v(t0, a_idx);
                ext_v(t1, b_idx);
                emit("push " + t0);
                emit("push " + t1);
                emit_extop(selector);
                emit("pop " + res);
                if (!double_prec) {
                    mask32(res);
                }
            };
            if (q) {
                for (uint32_t h = 0; h < 2U; ++h) {
                    mov(acc, "0");
                    uint8_t src_v = h == 0U ? rn() : rm();
                    for (uint32_t p = 0; p < lanes_per_q; ++p) {
                        emit_pair(src_v, p * 2U, p * 2U + 1U);
                        emit_insert_lane(acc, res, p * lane_bits);
                    }
                    emit("push " + acc);
                }
                emit("pop " + arm_vec_high(rd()));
                emit("pop " + arm_vec_low(rd()));
            } else {
                mov(acc, "0");
                emit_pair(rn(), 0, 1);
                emit("or " + acc + ", " + res);
                emit_pair(rm(), 0, 1);
                emit_insert_lane(acc, res, 32);
                mov(arm_vec_low(rd()), acc);
                mov(arm_vec_high(rd()), "0");
            }
            return true;
        }

        emit_vec_halves(rd(), q, [&](const std::string& dst_q, uint32_t h) {
            std::string n_q = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
            std::string m_q = h == 0U ? arm_vec_low(rm()) : arm_vec_high(rm());
            mov(acc, "0");
            for (uint32_t i = 0; i < lanes_per_q; ++i) {
                uint32_t shift = i * lane_bits;
                emit_extract_lane(t0, n_q, shift, lane_mask);
                emit_extract_lane(t1, m_q, shift, lane_mask);
                if (fused) {
                    emit_extract_lane(res, dst_q, shift, lane_mask);
                    emit("push " + res);
                }
                emit("push " + t0);
                emit("push " + t1);
                emit_extop(selector);
                emit("pop " + res);
                if (!double_prec) {
                    mask32(res);
                }
                emit_insert_lane(acc, res, shift);
            }
            mov(dst_q, acc);
        });
        return true;
    }

    bool try_simd_two_reg_misc() {
        bool q = ((word >> 30) & 1U) != 0U;
        bool u = ((word >> 29) & 1U) != 0U;
        uint32_t size = (word >> 22) & 3U;
        uint32_t opcode5 = (word >> 12) & 0x1FU;
        std::string lane = vm_reg(ARM_SCRATCH0);
        std::string tmp = vm_reg(ARM_SCRATCH1);
        std::string res = vm_reg(ARM_TEMP_REG);
        std::string acc = vm_reg(ARM_TEMP2_REG);

        // NOT / MVN.
        if (opcode5 == 0x05U && u && size == 0U) {
            emit_vec_halves(rd(), q, [&](const std::string& dst, uint32_t h) {
                mov(lane, h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn()));
                emit("nor " + lane + ", 0");
                mov(dst, lane);
            });
            return true;
        }

        // CNT (per-byte popcount).
        if (opcode5 == 0x05U && !u && size == 0U) {
            emit_vec_halves(rd(), q, [&](const std::string& dst, uint32_t h) {
                std::string src = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                mov(acc, "0");
                for (uint32_t b = 0; b < 8U; ++b) {
                    emit_extract_lane(lane, src, b * 8U, 0xFFULL);
                    mov(tmp, lane);
                    emit("shr " + tmp + ", 1");
                    emit("and " + tmp + ", 0x55");
                    emit("sub " + lane + ", " + tmp);
                    mov(tmp, lane);
                    emit("shr " + tmp + ", 2");
                    emit("and " + tmp + ", 0x33");
                    emit("and " + lane + ", 0x33");
                    emit("add " + lane + ", " + tmp);
                    mov(tmp, lane);
                    emit("shr " + tmp + ", 4");
                    emit("add " + lane + ", " + tmp);
                    emit("and " + lane + ", 0x0f");
                    emit_insert_lane(acc, lane, b * 8U);
                }
                mov(dst, acc);
            });
            return true;
        }

        // Integer vector ABS (u=0) / NEG (u=1).
        if (opcode5 == 0x0BU && !(size == 3U && !q)) {
            uint32_t lane_bits = 8U << size;
            uint64_t lane_mask = bit_mask(lane_bits);
            uint32_t lanes = 64U / lane_bits;
            emit_vec_halves(rd(), q, [&](const std::string& dst, uint32_t h) {
                std::string src = h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                mov(acc, "0");
                for (uint32_t i = 0; i < lanes; ++i) {
                    uint32_t shift = i * lane_bits;
                    emit_extract_lane(lane, src, shift, lane_mask);
                    if (u) {
                        mov(tmp, "0");
                        emit("sub " + tmp + ", " + lane);
                        emit("and " + tmp + ", " + hex_imm(lane_mask));
                        mov(lane, tmp);
                    } else {
                        mov(tmp, lane);
                        sign_extend_reg(tmp, lane_bits);
                        emit("sar " + tmp + ", 63");
                        emit("xor " + lane + ", " + tmp);
                        emit("sub " + lane + ", " + tmp);
                        emit("and " + lane + ", " + hex_imm(lane_mask));
                    }
                    emit_insert_lane(acc, lane, shift);
                }
                mov(dst, acc);
            });
            return true;
        }

        // XTN / XTN2.
        if (opcode5 == 0x12U && !u && size <= 2U) {
            uint32_t dst_bits = 8U << size;
            uint32_t src_bits = dst_bits * 2U;
            uint64_t dst_mask = bit_mask(dst_bits);
            uint32_t lanes_per_q = 64U / src_bits;
            mov(acc, "0");
            for (uint32_t i = 0; i < lanes_per_q * 2U; ++i) {
                std::string src_q =
                    i < lanes_per_q ? arm_vec_low(rn()) : arm_vec_high(rn());
                emit_extract_lane(lane, src_q, (i % lanes_per_q) * src_bits,
                                  dst_mask);
                emit_insert_lane(acc, lane, i * dst_bits);
            }
            if (q) {
                mov(arm_vec_high(rd()), acc);
            } else {
                mov(arm_vec_low(rd()), acc);
                mov(arm_vec_high(rd()), "0");
            }
            return true;
        }

        // FCVTN / FCVTN2 (2D -> 2S).
        if (opcode5 == 0x16U && !u && size == 1U) {
            emit("push " + arm_vec_low(rn()));
            emit_extop(vm::ext::CvtSD2SS);
            emit("pop " + lane);
            mask32(lane);
            emit("push " + arm_vec_high(rn()));
            emit_extop(vm::ext::CvtSD2SS);
            emit("pop " + tmp);
            mask32(tmp);
            emit("shl " + tmp + ", 32");
            emit("or " + lane + ", " + tmp);
            if (q) {
                mov(arm_vec_high(rd()), lane);
            } else {
                mov(arm_vec_low(rd()), lane);
                mov(arm_vec_high(rd()), "0");
            }
            return true;
        }

        // FCVTL / FCVTL2 (2S -> 2D).
        if (opcode5 == 0x17U && !u && size == 1U) {
            mov(lane, q ? arm_vec_high(rn()) : arm_vec_low(rn()));
            mov(tmp, lane);
            emit("shr " + tmp + ", 32");
            mask32(lane);
            mask32(tmp);
            emit("push " + lane);
            emit_extop(vm::ext::CvtSS2SD);
            emit("pop " + arm_vec_low(rd()));
            emit("push " + tmp);
            emit_extop(vm::ext::CvtSS2SD);
            emit("pop " + arm_vec_high(rd()));
            return true;
        }

        // FP per-lane unary operations: FABS/FNEG/FSQRT/FRINT*/FCVT*/SCVTF/UCVTF.
        bool double_prec = ((word >> 22) & 1U) != 0U;
        bool variant = ((word >> 23) & 1U) != 0U;
        if (double_prec && !q) {
            return false;
        }
        uint32_t lane_bits = double_prec ? 64U : 32U;
        uint64_t lane_mask = bit_mask(lane_bits);
        uint32_t lanes_per_q = 64U / lane_bits;
        auto emit_fp_lanes = [&](auto&& body) {
            emit_vec_halves(rd(), q, [&](const std::string& dst_q, uint32_t h) {
                std::string src_q =
                    h == 0U ? arm_vec_low(rn()) : arm_vec_high(rn());
                mov(acc, "0");
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    emit_extract_lane(lane, src_q, i * lane_bits, lane_mask);
                    body();
                    emit_insert_lane(acc, res, i * lane_bits);
                }
                mov(dst_q, acc);
            });
        };
        auto emit_fp_extop_lanes = [&](uint64_t sel1,
                                       uint64_t sel2 = ~0ULL) {
            emit_fp_lanes([&]() {
                emit("push " + lane);
                emit_extop(sel1);
                if (sel2 != ~0ULL) {
                    emit_extop(sel2);
                }
                emit("pop " + res);
                if (!double_prec) {
                    mask32(res);
                }
            });
        };

        if (opcode5 == 0x0FU && variant) {
            uint64_t sign_mask =
                double_prec ? 0x8000000000000000ULL : 0x80000000ULL;
            emit_fp_lanes([&]() {
                if (u) {
                    emit("xor " + lane + ", " + hex_imm(sign_mask));
                } else {
                    emit("and " + lane + ", " +
                         hex_imm(lane_mask & ~sign_mask));
                }
                mov(res, lane);
            });
            return true;
        }
        if (opcode5 == 0x1FU && u && variant) {
            emit_fp_extop_lanes(double_prec ? vm::ext::SqrtSD
                                            : vm::ext::SqrtSS);
            return true;
        }
        if ((opcode5 == 0x18U || opcode5 == 0x19U) &&
            !(opcode5 == 0x18U && u && variant)) {
            uint64_t sel = 0;
            if (opcode5 == 0x18U) {
                sel = u ? (double_prec ? vm::ext::RoundSDAway
                                       : vm::ext::RoundSSAway)
                        : (variant
                               ? (double_prec ? vm::ext::RoundSDCeil
                                              : vm::ext::RoundSSCeil)
                               : (double_prec ? vm::ext::RoundSDNearest
                                              : vm::ext::RoundSSNearest));
            } else {
                sel = u ? (double_prec ? vm::ext::RoundSDNearest
                                       : vm::ext::RoundSSNearest)
                        : (variant
                               ? (double_prec ? vm::ext::RoundSDTrunc
                                              : vm::ext::RoundSSTrunc)
                               : (double_prec ? vm::ext::RoundSDFloor
                                              : vm::ext::RoundSSFloor));
            }
            emit_fp_extop_lanes(sel);
            return true;
        }
        if (opcode5 == 0x1AU || opcode5 == 0x1BU ||
            (opcode5 == 0x1CU && !variant)) {
            uint64_t cvt_sel = double_prec
                ? (u ? vm::ext::CvttSD2UI64 : vm::ext::CvttSD2SI64)
                : (u ? vm::ext::CvttSS2UI32 : vm::ext::CvttSS2SI32);
            if (opcode5 == 0x1BU && variant) {
                emit_fp_extop_lanes(cvt_sel);
            } else {
                uint64_t rnd_sel = opcode5 == 0x1AU
                    ? (variant
                           ? (double_prec ? vm::ext::RoundSDCeil
                                          : vm::ext::RoundSSCeil)
                           : (double_prec ? vm::ext::RoundSDNearest
                                          : vm::ext::RoundSSNearest))
                    : (opcode5 == 0x1BU
                           ? (double_prec ? vm::ext::RoundSDFloor
                                          : vm::ext::RoundSSFloor)
                           : (double_prec ? vm::ext::RoundSDAway
                                          : vm::ext::RoundSSAway));
                emit_fp_extop_lanes(rnd_sel, cvt_sel);
            }
            return true;
        }
        if (opcode5 == 0x1DU && !variant) {
            emit_fp_extop_lanes(double_prec
                ? (u ? vm::ext::Cvtsi2SD64U : vm::ext::Cvtsi2SD64)
                : (u ? vm::ext::Cvtsi2SS32U : vm::ext::Cvtsi2SS32));
            return true;
        }
        return false;
    }

    uint64_t decode() {
        if (try_system_and_atomic() || try_branch() || try_data_processing() ||
            try_load_store() || try_scalar_fp() || try_simd()) {
            return pc + 4;
        }
        throw Error("unsupported ARM64 instruction 0x" + hex_u64(word) +
                    " at 0x" + hex_u64(pc));
    }
};

uint64_t decode_arm64_block(
    uint32_t word, uint64_t pc, const binary::BinaryInfo& info,
    std::vector<std::string>& lines, std::string& required_label,
    const std::vector<std::pair<uint64_t, uint64_t>>* active_ranges = nullptr) {
    Arm64Decoder decoder(word, pc, info, lines, required_label, active_ranges);
    return decoder.decode();
}

}  // namespace

// ---------------------------------------------------------------------------
// Target VM bundle serialization and all-user-function discovery
// ---------------------------------------------------------------------------

constexpr uint32_t BUNDLE_MAGIC = 0x424D4A54U;  // little-endian bytes "TJMB"
constexpr uint16_t BUNDLE_VERSION_V2 = 2;
constexpr uint16_t BUNDLE_VERSION_V3 = 3;
constexpr uint16_t BUNDLE_VERSION_V4 = 4;
constexpr uint16_t BUNDLE_FLAG_SELECTIVE = 1U << 0;
constexpr size_t BUNDLE_HEADER_SIZE_V2 = 18;  // magic(4)+ver(2)+prog(4)+entries(4)+insns(4)
constexpr size_t BUNDLE_HEADER_SIZE_V3 = 20;  // + flags(2)
constexpr size_t BUNDLE_ENTRY_SIZE_V2 = 12;   // image_offset(8)+vm_entry(4)
constexpr size_t BUNDLE_ENTRY_SIZE_V3 = 16;   // image_offset(8)+vm_entry(4)+byte_size(4)
constexpr size_t MAX_FUNCTION_ENTRIES = 100000;
constexpr size_t MAX_INSTRUCTION_ENTRIES = 500000;

namespace {

void append_bundle_entries(std::vector<uint8_t>& blob,
                           const std::vector<BundleEntry>& entries,
                           bool with_size) {
    for (const BundleEntry& entry : entries) {
        append_u64(blob, entry.image_offset);
        append_u32(blob, entry.vm_entry);
        if (with_size) {
            append_u32(blob, entry.byte_size);
        }
    }
}

bool is_fat_macho(std::span<const uint8_t> payload) {
    return payload.size() >= 4 && payload[0] == 0xCA && payload[1] == 0xFE &&
           payload[2] == 0xBA && payload[3] == 0xBE;
}

bool is_pe_init_section(const std::string& name) {
    return name.rfind(".CRT$XC", 0) == 0 || name.rfind(".CRT$XI", 0) == 0 ||
           name == ".ctors" || name == ".init_array";
}

void write_le_bytes(std::span<uint8_t> buf, size_t offset, uint64_t value,
                    size_t byte_count) {
    for (size_t b = 0; b < byte_count; ++b) {
        buf[offset + b] = static_cast<uint8_t>((value >> (b * 8)) & 0xFFU);
    }
}

std::vector<std::pair<uint64_t, uint64_t>> user_code_ranges(
    const binary::BinaryInfo& info) {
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
        uint64_t size =
            section.file_size != 0 ? section.file_size : section.size;
        if (info.format == binary::Format::PE && section.size != 0 &&
            section.file_size != 0) {
            size = std::min(section.size, section.file_size);
        }
        if (size == 0) {
            continue;
        }
        ranges.emplace_back(section.address, section.address + size);
    }
    return ranges;
}

bool address_in_user_code(
    uint64_t address,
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
    const binary::BinaryInfo& info, const std::vector<Block>& blocks,
    const std::unordered_set<uint64_t>& decoded_addresses,
    const std::vector<std::pair<uint64_t, uint64_t>>& ranges,
    const std::unordered_set<uint64_t>* extra_addresses = nullptr) {
    std::unordered_set<uint64_t> offsets;
    auto add_function_address = [&](uint64_t virtual_address) {
        if (address_in_user_code(virtual_address, ranges) &&
            decoded_addresses.find(virtual_address) != decoded_addresses.end()) {
            offsets.insert(virtual_address - info.image_base);
        }
    };

    if (info.main_entry_point != 0) {
        add_function_address(info.main_entry_point);
    }
    add_function_address(info.entry_point);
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
    for (const binary::Export& exported : info.exports) {
        add_function_address(exported.address);
    }
    for (const binary::FunctionSymbol& sym : info.functions) {
        if (!is_compiler_local_label(sym.name)) {
            add_function_address(sym.address);
        }
    }
    for (uint64_t addr : info.function_addresses) {
        add_function_address(addr);
    }
    if (extra_addresses != nullptr) {
        for (uint64_t addr : *extra_addresses) {
            add_function_address(addr);
        }
    }

    std::vector<uint64_t> result(offsets.begin(), offsets.end());
    std::sort(result.begin(), result.end());
    return result;
}

std::vector<BundleEntry> make_bundle_entries(
    const binary::BinaryInfo& info, const std::vector<uint64_t>& offsets,
    const vm::AssembledVm& assembled) {
    std::vector<BundleEntry> entries;
    entries.reserve(offsets.size());
    for (uint64_t offset : offsets) {
        uint64_t virtual_address = info.image_base + offset;
        auto it = assembled.labels.find(branch_label(virtual_address));
        if (it == assembled.labels.end()) {
            throw Error("no VM label found for target function at 0x" +
                        hex_u64(virtual_address));
        }
        entries.push_back({offset, it->second});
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
        map.push_back({block.address - info.image_base, it->second});
    }
    return map;
}

std::vector<FunctionInfo> select_function_infos(
    std::span<const uint8_t> target, const binary::BinaryInfo& info,
    std::span<const uint64_t> selected_functions) {
    const std::vector<FunctionInfo> all = discover_functions(target, info);
    std::unordered_map<uint64_t, const FunctionInfo*> by_addr;
    by_addr.reserve(all.size());
    for (const FunctionInfo& fn : all) {
        by_addr.emplace(fn.address, &fn);
    }
    std::unordered_set<uint64_t> seen;
    std::vector<FunctionInfo> selected;
    selected.reserve(selected_functions.size());
    for (uint64_t addr : selected_functions) {
        auto it = by_addr.find(addr);
        if (it == by_addr.end()) {
            throw Error("selected function at 0x" + hex_u64(addr) +
                        " was not found in target user code sections");
        }
        if (seen.insert(addr).second) {
            selected.push_back(*it->second);
        }
    }
    std::sort(selected.begin(), selected.end(),
              [](const FunctionInfo& a, const FunctionInfo& b) {
                  return a.address < b.address;
              });
    if (selected.empty()) {
        throw Error("no valid functions selected for virtualization");
    }
    return selected;
}

// Assemble decoded target blocks into a serialized Translation, validating all
// internal branch label references and populating function/instruction maps.
template <typename Block>
Translation finalize_translation(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info, const std::vector<Block>& blocks,
    const std::unordered_set<uint64_t>& decoded_addresses,
    const std::vector<std::pair<uint64_t, uint64_t>>& ranges,
    std::vector<std::pair<uint64_t, uint64_t>> preserved_ranges,
    const char* arch_name, const char* arch_label,
    const std::string& block_prologue, uint64_t seed,
    const std::vector<FunctionInfo>* selected_infos = nullptr,
    const std::vector<std::pair<uint64_t, uint64_t>>* ultra_ranges = nullptr,
    bool all_ultra = false,
    const std::unordered_set<uint64_t>* extra_entry_addrs = nullptr,
    bool allow_missing_primary = false) {
    const bool selective = selected_infos != nullptr && !selected_infos->empty();
    std::vector<uint64_t> offsets;
    if (!selective) {
        offsets = discover_function_offsets(info, blocks, decoded_addresses,
                                            ranges, extra_entry_addrs);
    }

    auto is_ultra_addr = [&](uint64_t addr) -> bool {
        if (all_ultra) return true;
        if (ultra_ranges == nullptr) return false;
        return address_in_code_ranges(addr, *ultra_ranges);
    };

    const uint64_t ultra_seed_base = seed != 0 ? seed : 0x517CC1B727220A95ULL;
    std::string script;
    script.reserve(blocks.size() * 16);
    for (const Block& block : blocks) {
        script += branch_label(block.address) + ":\n";
        script += block_prologue;
        const bool block_ultra = is_ultra_addr(block.address);
        std::string block_body;
        for (const std::string& line : block.lines) {
            size_t space = line.find(' ');
            if (space != std::string::npos) {
                std::string operand = line.substr(space + 1);
                if (operand.rfind("L_", 0) == 0) {
                    uint64_t target_address = 0;
                    try {
                        target_address = std::stoull(operand.substr(2), nullptr, 16);
                    } catch (const std::exception&) {
                        throw Error(std::string("invalid generated ") + arch_label +
                                    " branch label: " + operand);
                    }
                    if (decoded_addresses.find(target_address) ==
                        decoded_addresses.end()) {
                        throw Error(std::string(arch_label) + " branch target 0x" +
                                    hex_u64(target_address) + " from 0x" +
                                    hex_u64(block.address) + " (" + line +
                                    ") lies outside the decoded entry function");
                    }
                }
            }
            if (block_ultra) {
                block_body += line + "\n";
            } else {
                script += line + "\n";
            }
        }
        if (block_ultra && !block_body.empty()) {
            uint64_t st = ultra_seed_base ^ (block.address * 0x9E3779B97F4A7C15ULL);
            script += mutator::mutate_vm_script(block_body, splitmix64(st));
        }
    }

    // Reference the auxiliary VM register so the assembler grants every
    // translated program enough registers for atomic reservations, x87 stack
    // slots, and other internal ExtOp state.
    script += "mov r" + std::to_string(vm::aux::AUX_REF_REG) + ", r" +
              std::to_string(vm::aux::AUX_REF_REG) + "\n";
    vm::AssembledVm assembled = vm::assemble_script_labeled(script, seed);

    std::vector<BundleEntry> entries;
    std::vector<std::pair<uint64_t, uint64_t>> scrub_ranges;
    if (selective) {
        entries.reserve(selected_infos->size());
        scrub_ranges.reserve(selected_infos->size());
        for (const FunctionInfo& fn : *selected_infos) {
            auto it = assembled.labels.find(branch_label(fn.address));
            if (it == assembled.labels.end()) {
                throw Error("no VM label found for selected function " +
                            fn.name + " at 0x" + hex_u64(fn.address));
            }
            const uint32_t clamped_size = static_cast<uint32_t>(
                std::min<uint64_t>(fn.size, std::numeric_limits<uint32_t>::max()));
            BundleEntry entry;
            entry.image_offset = fn.image_offset;
            entry.vm_entry = it->second;
            entry.byte_size = clamped_size;
            if (is_ultra_addr(fn.address)) {
                entry.flags |= ENTRY_FLAG_ULTRA;
            }
            entries.push_back(entry);
            const size_t file_off =
                address_to_file_offset(target, info, fn.address, fn.size);
            scrub_ranges.emplace_back(static_cast<uint64_t>(file_off), fn.size);
        }
    } else {
        entries = make_bundle_entries(info, offsets, assembled);
        if (all_ultra || (ultra_ranges != nullptr && !ultra_ranges->empty())) {
            for (BundleEntry& entry : entries) {
                if (is_ultra_addr(info.image_base + entry.image_offset)) {
                    entry.flags |= ENTRY_FLAG_ULTRA;
                }
            }
        }
    }
    std::vector<BundleEntry> instruction_map =
        make_instruction_map(info, blocks, assembled);

    const uint64_t primary_entry =
        (info.format == binary::Format::PE && !selective && info.entry_point != 0)
            ? info.entry_point
            : (info.main_entry_point != 0 ? info.main_entry_point
                                          : info.entry_point);
    uint64_t entry_address = primary_entry;
    uint32_t entry_instruction = 0;
    auto entry_it = assembled.labels.find(branch_label(primary_entry));
    if (entry_it != assembled.labels.end()) {
        entry_instruction = entry_it->second;
    } else if ((selective || allow_missing_primary) && !entries.empty()) {
        entry_address = info.image_base + entries[0].image_offset;
        entry_instruction = entries[0].vm_entry;
    } else if (allow_missing_primary && !instruction_map.empty()) {
        entry_address = info.image_base + instruction_map[0].image_offset;
        entry_instruction = instruction_map[0].vm_entry;
    } else {
        throw Error(std::string(arch_label) +
                    " entry point is not represented in the VM program");
    }

    Translation translation;
    translation.program = std::move(assembled.program);
    translation.program.entry = entry_instruction;
    translation.blob =
        serialize_bundle(translation.program, entries, instruction_map, selective);
    translation.entry_address = entry_address;
    translation.entry_instruction = entry_instruction;
    translation.architecture = arch_name;
    translation.functions = std::move(entries);
    translation.instruction_map = std::move(instruction_map);
    translation.preserved_ranges = std::move(preserved_ranges);
    translation.selective = selective;
    translation.scrub_ranges = std::move(scrub_ranges);
    return translation;
}

uint64_t pe64_leaf_function_size(std::span<const uint8_t> target,
                                 const binary::BinaryInfo& info,
                                 uint64_t start_va, uint64_t max_size);

}  // namespace

size_t min_native_hook_size(binary::Architecture arch) {
    if (arch == binary::Architecture::ARM_64) return 16;
    if (arch == binary::Architecture::X86_64) return 13;
    return 0;
}

std::string demangle_symbol(const std::string& name) {
    if (name.empty()) return name;
#if !defined(_WIN32)
    std::string candidate = name;
    if (candidate.starts_with("__Z")) {
        candidate.erase(0, 1);  // strip Mach-O leading '_'
    }
    if (candidate.starts_with("_Z")) {
        int status = 0;
        char* demangled = abi::__cxa_demangle(candidate.c_str(), nullptr, nullptr, &status);
        if (status == 0 && demangled != nullptr) {
            std::string out(demangled);
            std::free(demangled);
            return out;
        }
        std::free(demangled);
    }
#else
    if (name.starts_with("?")) {
        using UnDecorateFn = DWORD(WINAPI*)(const char*, char*, DWORD, DWORD);
        static const UnDecorateFn undecorate = []() -> UnDecorateFn {
            HMODULE mod = LoadLibraryA("dbghelp.dll");
            if (mod == nullptr) return nullptr;
            return reinterpret_cast<UnDecorateFn>(
                GetProcAddress(mod, "UnDecorateSymbolName"));
        }();
        if (undecorate != nullptr) {
            static std::mutex dbghelp_mutex;
            std::lock_guard<std::mutex> lock(dbghelp_mutex);
            // Strip return type, calling convention, access specifiers, and MS
            // qualifiers so output matches Itanium style `ns::func(args)`.
            constexpr DWORD kFlags =
                0x0002U |  // UNDNAME_NO_MS_KEYWORDS
                0x0004U |  // UNDNAME_NO_FUNCTION_RETURNS
                0x0008U |  // UNDNAME_NO_ALLOCATION_MODEL
                0x0010U |  // UNDNAME_NO_ALLOCATION_LANGUAGE
                0x0060U |  // UNDNAME_NO_THISTYPE
                0x0080U |  // UNDNAME_NO_ACCESS_SPECIFIERS
                0x0100U |  // UNDNAME_NO_THROW_SIGNATURES
                0x0200U |  // UNDNAME_NO_MEMBER_TYPE
                0x0400U;   // UNDNAME_NO_RETURN_UDT_MODEL
            char buf[2048] = {};
            const DWORD written = undecorate(
                name.c_str(), buf, static_cast<DWORD>(sizeof(buf)), kFlags);
            if (written > 0 && written < sizeof(buf)) {
                std::string out(buf, written);
                while (!out.empty() && out.front() == ' ') out.erase(out.begin());
                while (!out.empty() && out.back() == ' ') out.pop_back();
                if (!out.empty()) return out;
            }
        }
    }
#endif
    return name;
}

std::vector<FunctionInfo> discover_functions(std::span<const uint8_t> target,
                                             const binary::BinaryInfo& info) {
    std::vector<const binary::Section*> text_sections;
    for (const binary::Section& sec : info.sections) {
        if (sec.executable && (sec.name == ".text" || sec.name == "__text") &&
            sec.file_size > 0) {
            text_sections.push_back(&sec);
        }
    }
    if (text_sections.empty()) {
        return {};
    }

    auto find_section = [&](uint64_t addr) -> const binary::Section* {
        for (const binary::Section* sec : text_sections) {
            if (addr >= sec->address && addr < sec->address + sec->file_size) {
                return sec;
            }
        }
        return nullptr;
    };

    struct Candidate {
        std::string name;
        std::string section;
        uint64_t address = 0;
        uint64_t known_size = 0;
        bool is_entry = false;
        bool is_initializer = false;
        bool is_exported = false;
    };

    std::unordered_map<uint64_t, Candidate> map;
    auto add_candidate = [&](uint64_t addr, const std::string& name,
                             uint64_t sym_size, bool is_entry,
                             bool is_init, bool is_exp) {
        const binary::Section* sec = find_section(addr);
        if (sec == nullptr) return;
        if (info.architecture == binary::Architecture::ARM_64 &&
            (addr & 3ULL) != 0) {
            return;
        }
        auto& c = map[addr];
        if (c.address == 0) {
            c.address = addr;
            c.section = sec->name;
        }
        if (!name.empty() && !is_compiler_local_label(name)) {
            if (c.name.empty() ||
                (is_exp && !c.is_exported) ||
                (name == "main" || name == "_main")) {
                c.name = name;
            }
        }
        if (sym_size > 0 && (c.known_size == 0 || sym_size < c.known_size)) {
            c.known_size = sym_size;
        }
        c.is_entry = c.is_entry || is_entry;
        c.is_initializer = c.is_initializer || is_init;
        c.is_exported = c.is_exported || is_exp;
    };

    const uint64_t primary_entry =
        info.main_entry_point != 0 ? info.main_entry_point : info.entry_point;
    const bool has_separate_elf_start =
        info.format == binary::Format::ELF &&
        info.entry_point != 0 && info.entry_point != primary_entry;
    const bool has_separate_pe_entry =
        info.format == binary::Format::PE &&
        info.entry_point != 0 && info.entry_point != primary_entry;
    if (primary_entry != 0) {
        add_candidate(primary_entry, "", 0, true, false, false);
    }
    if (info.entry_point != 0 && info.entry_point != primary_entry) {
        const char* entry_fallback =
            has_separate_elf_start
                ? "_start"
                : (has_separate_pe_entry
                       ? (info.is_executable ? "mainCRTStartup"
                                             : "_DllMainCRTStartup")
                       : "");
        add_candidate(info.entry_point, entry_fallback,
                      0, false, false, false);
    }

    for (const binary::FunctionSymbol& sym : info.functions) {
        if (!is_compiler_local_label(sym.name)) {
            add_candidate(sym.address, sym.name, sym.size,
                          sym.address == primary_entry, false, sym.is_exported);
        }
    }
    for (const binary::Export& exp : info.exports) {
        if (!is_compiler_local_label(exp.name)) {
            add_candidate(exp.address, exp.name, 0,
                          exp.address == primary_entry, false, true);
        }
    }
    for (uint64_t addr : info.function_addresses) {
        add_candidate(addr, "", 0, addr == primary_entry, false, false);
    }

    std::vector<uint64_t> crt_entry_addrs;
    if (has_separate_elf_start) {
        crt_entry_addrs.push_back(info.entry_point);
    }
    for (uint64_t init_off : init_function_offsets(target, info)) {
        const uint64_t va = info.image_base + init_off;
        add_candidate(va, "", 0, false, true, false);
        crt_entry_addrs.push_back(va);
    }
    if (info.format == binary::Format::ELF) {
        const uint64_t stride = info.is_64 ? 8U : 4U;
        for (const binary::Section& sec : info.sections) {
            if (sec.name != ".fini_array" && sec.name != ".dtors") continue;
            if (sec.file_size < stride || sec.file_offset > target.size() ||
                sec.file_size > target.size() - sec.file_offset) {
                continue;
            }
            for (uint64_t pos = 0; pos + stride <= sec.file_size; pos += stride) {
                const size_t at = static_cast<size_t>(sec.file_offset + pos);
                const uint64_t val =
                    info.is_64 ? read_u64(target, at, "ELF fini_array")
                               : static_cast<uint64_t>(
                                     read_u32(target, at, "ELF fini_array"));
                if (val == 0 || val == ~uint64_t{0} ||
                    (!info.is_64 && val == 0xFFFFFFFFULL)) {
                    continue;
                }
                const uint64_t va =
                    val >= info.image_base ? val : (info.image_base + val);
                add_candidate(va, "", 0, false, true, false);
                crt_entry_addrs.push_back(va);
            }
        }
    }

    // On ARM64, fixed 4-byte instruction alignment lets us also discover
    // stripped internal helper functions targeted by direct BL calls.
    if (info.architecture == binary::Architecture::ARM_64 && info.is_64) {
        for (const binary::Section* sec : text_sections) {
            if (sec->file_offset > target.size() ||
                sec->file_size > target.size() - sec->file_offset) {
                continue;
            }
            for (uint64_t off = 0; off + 4 <= sec->file_size; off += 4) {
                const uint32_t word = read_u32(
                    target, static_cast<size_t>(sec->file_offset + off),
                    "ARM64 BL scan");
                if ((word >> 26) == 37U) {  // BL
                    const int64_t imm = sign_extend(word & 0x03FFFFFFU, 26);
                    const uint64_t dest =
                        (sec->address + off) + static_cast<uint64_t>(imm * 4LL);
                    if (find_section(dest) != nullptr) {
                        add_candidate(dest, "", 0, dest == primary_entry,
                                      false, false);
                    }
                }
            }
        }
    } else if (info.architecture == binary::Architecture::X86_64 && info.is_64) {
        // Compute approximate [start, end) ranges for CRT stubs (_start,
        // .init_array, .fini_array) so direct CALLs inside CRT glue (such as
        // __do_global_dtors_aux -> deregister_tm_clones) are not surfaced as
        // user helper functions in stripped ELFs.
        std::vector<uint64_t> known_addrs;
        known_addrs.reserve(map.size());
        for (const auto& [addr, _] : map) {
            known_addrs.push_back(addr);
        }
        std::sort(known_addrs.begin(), known_addrs.end());

        std::vector<std::pair<uint64_t, uint64_t>> crt_ranges;
        for (uint64_t crt_va : crt_entry_addrs) {
            const binary::Section* csec = find_section(crt_va);
            if (csec == nullptr || csec->file_offset > target.size() ||
                csec->file_size > target.size() - csec->file_offset) {
                continue;
            }
            const size_t cbase = static_cast<size_t>(csec->file_offset);
            const size_t clen = static_cast<size_t>(csec->file_size);
            const size_t start_off = static_cast<size_t>(crt_va - csec->address);
            uint64_t end_va = std::min<uint64_t>(
                csec->address + clen, crt_va + 128ULL);
            auto next_it = std::upper_bound(known_addrs.begin(),
                                            known_addrs.end(), crt_va);
            if (next_it != known_addrs.end() && *next_it < end_va) {
                end_va = *next_it;
            }
            const size_t limit_off = static_cast<size_t>(end_va - csec->address);
            for (size_t k = (start_off + 16U) & ~size_t{15};
                 k + 4 <= limit_off; k += 16) {
                if (target[cbase + k] == 0xF3U &&
                    target[cbase + k + 1] == 0x0FU &&
                    target[cbase + k + 2] == 0x1EU &&
                    target[cbase + k + 3] == 0xFAU) {
                    end_va = csec->address + k;
                    break;
                }
            }
            crt_ranges.emplace_back(crt_va, end_va);
        }
        auto in_crt_range = [&](uint64_t addr) -> bool {
            for (const auto& [lo, hi] : crt_ranges) {
                if (addr >= lo && addr < hi) return true;
            }
            return false;
        };

        // On stripped ELFs, mark unnamed CRT helpers (deregister_tm_clones /
        // register_tm_clones) that sit between _start and .init_array /
        // .fini_array stubs and are directly targeted by those stubs.
        if (info.format == binary::Format::ELF && has_separate_elf_start) {
            for (const auto& [lo, hi] : crt_ranges) {
                if (lo == info.entry_point || lo <= info.entry_point) continue;
                const binary::Section* csec = find_section(lo);
                if (csec == nullptr || csec->file_offset > target.size() ||
                    csec->file_size > target.size() - csec->file_offset) {
                    continue;
                }
                const size_t cbase = static_cast<size_t>(csec->file_offset);
                const size_t start_off = static_cast<size_t>(lo - csec->address);
                const size_t end_off = static_cast<size_t>(hi - csec->address);
                for (size_t off = start_off; off < end_off; ++off) {
                    const uint8_t b = target[cbase + off];
                    uint64_t dest = 0;
                    if ((b == 0xE8U || b == 0xE9U) && off + 5 <= end_off) {
                        int32_t rel = 0;
                        std::memcpy(&rel, target.data() + cbase + off + 1, 4);
                        dest = static_cast<uint64_t>(
                            static_cast<int64_t>(csec->address + off + 5) + rel);
                    } else if (b == 0xEBU && off + 2 <= end_off) {
                        const int8_t rel = static_cast<int8_t>(target[cbase + off + 1]);
                        dest = static_cast<uint64_t>(
                            static_cast<int64_t>(csec->address + off + 2) + rel);
                    } else {
                        continue;
                    }
                    if (dest > info.entry_point && dest < lo) {
                        if (auto mit = map.find(dest);
                            mit != map.end() && mit->second.name.empty()) {
                            mit->second.is_initializer = true;
                        }
                    }
                }
            }
        }

        // Avoid splitting functions whose exact size is already known (e.g.
        // PE64 .pdata RUNTIME_FUNCTION or PDB PROC32) with heuristic 0xE8 hits.
        std::vector<std::pair<uint64_t, uint64_t>> known_sized_ranges;
        for (const auto& [addr, cand] : map) {
            if (cand.known_size > 0) {
                known_sized_ranges.emplace_back(addr, addr + cand.known_size);
            }
        }
        std::sort(known_sized_ranges.begin(), known_sized_ranges.end());
        auto inside_known_function = [&](uint64_t dest) -> bool {
            auto it = std::upper_bound(
                known_sized_ranges.begin(), known_sized_ranges.end(),
                std::pair<uint64_t, uint64_t>{dest, UINT64_MAX});
            if (it == known_sized_ranges.begin()) return false;
            --it;
            return dest > it->first && dest < it->second;
        };

        // On stripped x86-64 ELF/PE binaries, discover internal helper
        // functions targeted by direct CALL rel32 (0xE8) that land on aligned
        // standard function prologues.
        for (const binary::Section* sec : text_sections) {
            if (sec->file_offset > target.size() ||
                sec->file_size > target.size() - sec->file_offset) {
                continue;
            }
            const size_t base = static_cast<size_t>(sec->file_offset);
            const size_t len = static_cast<size_t>(sec->file_size);
            for (size_t off = 0; off + 5 <= len; ++off) {
                if (target[base + off] != 0xE8U) continue;
                if (in_crt_range(sec->address + off)) continue;
                int32_t rel = 0;
                std::memcpy(&rel, target.data() + base + off + 1, 4);
                const int64_t dest_signed =
                    static_cast<int64_t>(sec->address + off + 5) + rel;
                if (dest_signed < static_cast<int64_t>(sec->address) ||
                    dest_signed >= static_cast<int64_t>(sec->address + len)) {
                    continue;
                }
                const uint64_t dest = static_cast<uint64_t>(dest_signed);
                if ((dest & 15ULL) != 0) continue;
                if (inside_known_function(dest)) continue;
                const size_t dest_off = static_cast<size_t>(dest - sec->address);
                if (dest_off + 2 > len) continue;
                const uint8_t b0 = target[base + dest_off];
                const uint8_t b1 = target[base + dest_off + 1];
                const uint8_t b2 = dest_off + 2 < len ? target[base + dest_off + 2] : 0;
                const uint8_t b3 = dest_off + 3 < len ? target[base + dest_off + 3] : 0;
                const bool is_endbr64 =
                    dest_off + 4 <= len &&
                    (b0 == 0xF3 && b1 == 0x0F && b2 == 0x1E && b3 == 0xFA);
                const bool prev_pad =
                    dest_off == 0 ||
                    target[base + dest_off - 1] == 0x90 ||
                    target[base + dest_off - 1] == 0xCC ||
                    target[base + dest_off - 1] == 0xC3 ||
                    target[base + dest_off - 1] == 0x00 ||
                    target[base + dest_off - 1] == 0x66;
                const bool looks_prologue =
                    is_endbr64 ||
                    (prev_pad && (b0 == 0x55 || b0 == 0x53 ||
                                  (b0 == 0x41 && b1 >= 0x54 && b1 <= 0x57) ||
                                  (b0 == 0x48 && b1 == 0x83 && b2 == 0xEC) ||
                                  (b0 == 0x48 && b1 == 0x81 && b2 == 0xEC) ||
                                  (b0 == 0x48 && b1 == 0x89) ||
                                  (b0 == 0x48 && b1 == 0x8D) ||
                                  (b0 == 0x89 || b0 == 0x31 || b0 == 0x33 ||
                                   b0 == 0xB0 || b0 == 0xB8 || b0 == 0x83 ||
                                   b0 == 0x85 || b0 == 0x39 ||
                                   b0 == 0x40 || b0 == 0x44 || b0 == 0x4C ||
                                   b0 == 0xC2 || b0 == 0xC3)));
                if (looks_prologue) {
                    add_candidate(dest, "", 0, dest == primary_entry,
                                  false, false);
                }
            }
        }
    }

    std::vector<Candidate> sorted;
    sorted.reserve(map.size());
    for (auto& [addr, cand] : map) {
        sorted.push_back(std::move(cand));
    }
    std::sort(sorted.begin(), sorted.end(),
              [](const Candidate& a, const Candidate& b) {
                  return a.address < b.address;
              });

    const size_t min_hook = min_native_hook_size(info.architecture);
    std::vector<FunctionInfo> result;
    result.reserve(sorted.size());
    for (size_t i = 0; i < sorted.size(); ++i) {
        const Candidate& c = sorted[i];
        const binary::Section* sec = find_section(c.address);
        if (sec == nullptr) continue;
        const uint64_t sec_end = sec->address + sec->file_size;
        uint64_t next_bound = sec_end;
        if (i + 1 < sorted.size() && sorted[i + 1].section == c.section &&
            sorted[i + 1].address > c.address) {
            next_bound = std::min(next_bound, sorted[i + 1].address);
        }
        uint64_t size = next_bound - c.address;
        if (c.known_size > 0) {
            size = std::min(size, c.known_size);
        } else if (info.format == binary::Format::PE &&
                   info.architecture == binary::Architecture::X86_64 &&
                   info.is_64) {
            size = pe64_leaf_function_size(target, info, c.address, size);
        }
        if (size == 0) continue;

        const bool is_elf_start =
            has_separate_elf_start && c.address == info.entry_point;
        FunctionInfo fn;
        if (!c.name.empty()) {
            fn.name = c.name;
        } else if (c.is_entry) {
            if (info.format == binary::Format::PE &&
                info.main_entry_point == 0) {
                fn.name = info.is_executable ? "mainCRTStartup"
                                             : "_DllMainCRTStartup";
            } else {
                fn.name = "main";
            }
        } else {
            fn.name = "sub_" + hex_u64(c.address);
        }
        fn.section = c.section;
        fn.address = c.address;
        fn.image_offset = c.address >= info.image_base
                              ? (c.address - info.image_base)
                              : 0;
        fn.size = size;
        fn.is_entry = c.is_entry;
        fn.is_initializer = c.is_initializer;
        fn.is_exported = c.is_exported;
        fn.can_hook_native = (!is_elf_start && min_hook > 0 && size >= min_hook);
        result.push_back(std::move(fn));
    }
    return result;
}

std::vector<uint8_t> serialize_bundle(
    const vm::Program& program, const std::vector<BundleEntry>& entries,
    const std::vector<BundleEntry>& instruction_map, bool selective) {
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

    const size_t header_size =
        selective ? BUNDLE_HEADER_SIZE_V3 : BUNDLE_HEADER_SIZE_V2;
    const size_t fn_entry_size =
        selective ? BUNDLE_ENTRY_SIZE_V3 : BUNDLE_ENTRY_SIZE_V2;

    std::vector<uint8_t> blob;
    blob.reserve(header_size + entries.size() * fn_entry_size +
                 instruction_map.size() * BUNDLE_ENTRY_SIZE_V2 +
                 program_blob.size());
    append_u32(blob, BUNDLE_MAGIC);
    append_u16(blob, selective ? BUNDLE_VERSION_V3 : BUNDLE_VERSION_V2);
    if (selective) {
        append_u16(blob, BUNDLE_FLAG_SELECTIVE);
    }
    append_u32(blob, static_cast<uint32_t>(program_blob.size()));
    append_u32(blob, static_cast<uint32_t>(entries.size()));
    append_u32(blob, static_cast<uint32_t>(instruction_map.size()));
    append_bundle_entries(blob, entries, selective);
    append_bundle_entries(blob, instruction_map, false);
    append_bytes(blob, program_blob);
    return blob;
}

std::vector<uint8_t> serialize_bundle_v4(const ParsedBundle& bundle) {
    const size_t vm_prog_count = bundle.vm_count();
    if (vm_prog_count > 16) {
        throw Error("target VM bundle v4 supports at most 16 VM instances");
    }
    if (bundle.entries.size() > MAX_FUNCTION_ENTRIES ||
        bundle.instruction_map.size() > MAX_INSTRUCTION_ENTRIES) {
        throw Error("target VM bundle v4 entry count exceeds limit");
    }

    std::vector<std::vector<uint8_t>> serialized_vms;
    serialized_vms.reserve(vm_prog_count);
    for (size_t v = 0; v < vm_prog_count; ++v) {
        std::vector<uint8_t> prog_blob =
            vm::serialize_program(bundle.vm_for(static_cast<uint16_t>(v)));
        if (prog_blob.size() > std::numeric_limits<uint32_t>::max()) {
            throw Error("serialized VM program exceeds 4 GiB");
        }
        serialized_vms.push_back(std::move(prog_blob));
    }

    std::vector<uint8_t> blob;
    blob.reserve(256 + bundle.entries.size() * 20 +
                 bundle.instruction_map.size() * 16);

    // 28-byte v4 header
    append_u32(blob, BUNDLE_MAGIC);
    append_u16(blob, BUNDLE_VERSION_V4);
    append_u16(blob, bundle.selective ? BUNDLE_FLAG_SELECTIVE : 0U);
    append_u32(blob, static_cast<uint32_t>(vm_prog_count));
    append_u32(blob, static_cast<uint32_t>(bundle.entries.size()));
    append_u32(blob, static_cast<uint32_t>(bundle.instruction_map.size()));
    append_u32(blob, static_cast<uint32_t>(bundle.mutated_functions.size()));
    append_u32(blob, static_cast<uint32_t>(bundle.locked_functions.size()));

    // 1. Entries (20 bytes each)
    for (const BundleEntry& e : bundle.entries) {
        append_u64(blob, e.image_offset);
        append_u32(blob, e.vm_entry);
        append_u32(blob, e.byte_size);
        append_u16(blob, e.vm_index);
        append_u16(blob, e.flags);
    }

    // 2. Instruction map (16 bytes each)
    for (const BundleEntry& e : bundle.instruction_map) {
        append_u64(blob, e.image_offset);
        append_u32(blob, e.vm_entry);
        append_u16(blob, e.vm_index);
        append_u16(blob, e.flags);
    }

    // 3. Mutated native functions
    for (const mutator::MutatedFunction& mf : bundle.mutated_functions) {
        append_u64(blob, mf.image_offset);
        append_u32(blob, mf.original_size);
        append_u32(blob, static_cast<uint32_t>(mf.code.size()));
        append_u32(blob, static_cast<uint32_t>(mf.relocs.size()));
        append_bytes(blob, mf.code);
        for (const mutator::MutatedReloc& r : mf.relocs) {
            append_u32(blob, r.code_offset);
            blob.push_back(static_cast<uint8_t>(r.kind));
            blob.push_back(0);
            blob.push_back(0);
            blob.push_back(0);
            append_u64(blob, r.target_image_offset);
        }
    }

    // 4. Lock-to-Key encrypted sub-bundles
    for (const LockedFunction& lf : bundle.locked_functions) {
        append_u64(blob, lf.image_offset);
        append_u32(blob, lf.original_size);
        append_bytes(blob, lf.nonce);
        append_u32(blob, static_cast<uint32_t>(lf.encrypted_bundle.size()));
        append_bytes(blob, lf.encrypted_bundle);
    }

    // 5. Serialized VM programs
    for (const std::vector<uint8_t>& prog_blob : serialized_vms) {
        append_u32(blob, static_cast<uint32_t>(prog_blob.size()));
        append_bytes(blob, prog_blob);
    }

    return blob;
}

void scrub_code_ranges(
    std::span<uint8_t> target,
    std::span<const std::pair<uint64_t, uint64_t>> ranges, uint64_t seed,
    std::span<const std::pair<uint64_t, uint64_t>> preserved_ranges) {
    uint64_t state = seed != 0 ? seed : 0x9E3779B97F4A7C15ULL;
    auto is_preserved = [&](uint64_t offset) -> bool {
        for (const auto& range : preserved_ranges) {
            if (offset >= range.first && offset < range.first + range.second) {
                return true;
            }
        }
        return false;
    };
    bool scrubbed = false;
    for (const auto& [file_offset, length] : ranges) {
        if (length == 0) continue;
        if (file_offset > target.size() || length > target.size() - file_offset) {
            throw Error("target code range extends past file data");
        }
        state = splitmix64(state) ^ (file_offset * 0x9E3779B97F4A7C15ULL);
        for (uint64_t i = 0; i < length; ++i) {
            uint8_t byte = static_cast<uint8_t>(splitmix64(state) & 0xFFU);
            uint64_t at = file_offset + i;
            if (!is_preserved(at)) {
                target[static_cast<size_t>(at)] = byte;
            }
        }
        scrubbed = true;
    }
    if (!scrubbed) {
        throw Error("no target code ranges were scrubbed");
    }
}

void scrub_user_code(
    std::span<uint8_t> target, const binary::BinaryInfo& info, uint64_t seed,
    std::span<const std::pair<uint64_t, uint64_t>> preserved_ranges) {
    uint64_t state = seed != 0 ? seed : 0x9E3779B97F4A7C15ULL;
    bool scrubbed = false;
    auto is_preserved = [&](uint64_t offset) -> bool {
        for (const auto& range : preserved_ranges) {
            if (offset >= range.first && offset < range.first + range.second) {
                return true;
            }
        }
        return false;
    };
    for (const binary::Section& section : info.sections) {
        if (!section.executable ||
            (section.name != ".text" && section.name != "__text") ||
            section.file_size == 0) {
            continue;
        }
        if (section.file_offset > target.size() ||
            section.file_size > target.size() - section.file_offset) {
            throw Error("target code section extends past file data");
        }
        state = splitmix64(state) ^
                (section.address * 0x9E3779B97F4A7C15ULL);
        for (uint64_t i = 0; i < section.file_size; ++i) {
            uint8_t byte = static_cast<uint8_t>(splitmix64(state) & 0xFFU);
            uint64_t file_offset = section.file_offset + i;
            if (!is_preserved(file_offset)) {
                target[static_cast<size_t>(file_offset)] = byte;
            }
        }
        scrubbed = true;
    }
    if (!scrubbed) {
        throw Error("target has no file-backed executable user code section");
    }
}

void neutralize_init_arrays(std::span<uint8_t> payload,
                            const binary::BinaryInfo& info) {
    if (info.format == binary::Format::ELF) {
        if (payload.size() < 52 || payload[0] != 0x7F || payload[1] != 'E' ||
            payload[2] != 'L' || payload[3] != 'F' || payload[5] != 1) {
            return;
        }
        bool is64 = payload[4] == 2;
        if (is64 && payload.size() < 64) {
            return;
        }
        uint64_t phoff = is64
            ? read_u64(payload, 32, "ELF program header offset")
            : read_u32(payload, 28, "ELF program header offset");
        uint32_t phentsize =
            read_u16(payload, is64 ? 54 : 42, "ELF program header size");
        uint32_t phnum =
            read_u16(payload, is64 ? 56 : 44, "ELF program header count");
        if (phentsize < (is64 ? 56U : 32U) || phoff > payload.size() ||
            static_cast<uint64_t>(phentsize) * phnum > payload.size() - phoff) {
            return;
        }
        for (uint32_t i = 0; i < phnum; ++i) {
            uint64_t ph = phoff + static_cast<uint64_t>(i) * phentsize;
            if (read_u32(payload, static_cast<size_t>(ph),
                         "ELF segment type") != 2U) {
                continue;  // PT_DYNAMIC
            }
            uint64_t dyn_off = is64
                ? read_u64(payload, static_cast<size_t>(ph + 8),
                           "ELF dynamic offset")
                : read_u32(payload, static_cast<size_t>(ph + 4),
                           "ELF dynamic offset");
            uint64_t dyn_size = is64
                ? read_u64(payload, static_cast<size_t>(ph + 32),
                           "ELF dynamic size")
                : read_u32(payload, static_cast<size_t>(ph + 16),
                           "ELF dynamic size");
            if (dyn_off > payload.size() || dyn_size > payload.size() - dyn_off) {
                return;
            }
            size_t word_size = is64 ? 8U : 4U;
            uint64_t entry_size = word_size * 2U;
            for (uint64_t pos = 0; pos + entry_size <= dyn_size;
                 pos += entry_size) {
                size_t at = static_cast<size_t>(dyn_off + pos);
                int64_t tag = is64
                    ? static_cast<int64_t>(
                          read_u64(payload, at, "ELF dynamic tag"))
                    : static_cast<int64_t>(static_cast<int32_t>(
                          read_u32(payload, at, "ELF dynamic tag")));
                if (tag == 0) {
                    break;
                }
                size_t val_at = at + word_size;
                if (tag == 0x0c || tag == 0x0d) {  // DT_INIT / DT_FINI
                    if (val_at + word_size > payload.size()) {
                        return;
                    }
                    write_le_bytes(payload, at, 0x6000000FULL, word_size);
                    write_le_bytes(payload, val_at, 0, word_size);
                } else if (tag == 0x1b || tag == 0x1c) {  // INIT/FINI_ARRAYSZ
                    if (val_at + word_size > payload.size()) {
                        return;
                    }
                    write_le_bytes(payload, val_at, 0, word_size);
                }
            }
            return;
        }
        return;
    }
    if (info.format == binary::Format::PE) {
        for (const binary::Section& section : info.sections) {
            if (!is_pe_init_section(section.name) || section.file_size == 0 ||
                section.file_offset > payload.size() ||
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
        if (section.header_offset == 0 || flags_offset + 4 > payload.size()) {
            continue;
        }
        uint32_t flags = read_u32(payload, static_cast<size_t>(flags_offset),
                                  "Mach-O section flags");
        write_le_bytes(payload, static_cast<size_t>(flags_offset),
                       flags & ~0xFFU, 4);
    }
}

namespace {

Translation translate_arm64_entry(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    uint64_t seed,
    std::span<const uint64_t> selected_functions,
    const std::vector<std::pair<uint64_t, uint64_t>>* ultra_ranges = nullptr,
    bool all_ultra = false,
    const std::vector<std::pair<uint64_t, uint64_t>>* explicit_ranges = nullptr) {
    if (info.architecture != binary::Architecture::ARM_64 || !info.is_64) {
        throw Error("target entry machine-code virtualization currently supports "
                    "64-bit ARM64 entry functions");
    }
    if (info.entry_point == 0) {
        throw Error("target has no entry point");
    }

    const bool selective = !selected_functions.empty();
    const bool has_explicit = explicit_ranges != nullptr && !explicit_ranges->empty();
    std::vector<FunctionInfo> selected_infos;
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    if (selective) {
        selected_infos = select_function_infos(target, info, selected_functions);
        ranges.reserve(selected_infos.size());
        for (const FunctionInfo& fn : selected_infos) {
            ranges.emplace_back(fn.address, fn.address + fn.size);
        }
    } else if (has_explicit) {
        ranges = *explicit_ranges;
    } else {
        ranges = user_code_ranges(info);
    }
    if (ranges.empty()) {
        throw Error("ARM64 target has no user executable code section (.text/__text)");
    }

    const auto* active_ranges = (selective || has_explicit) ? &ranges : nullptr;
    std::vector<uint64_t> boundary_candidates =
        collect_boundary_candidates(target, info);

    std::vector<ArmBlock> blocks;
    std::unordered_set<uint64_t> decoded_addresses;
    std::vector<std::pair<uint64_t, uint64_t>> preserved_ranges;
    const size_t max_instructions = 500000;

    for (const auto& range : ranges) {
        std::vector<uint64_t> range_boundaries =
            sorted_boundaries_in_range(boundary_candidates, range);
        size_t boundary_index = 0;
        std::unordered_set<uint64_t> inline_data_targets;
        std::unordered_set<uint64_t> branch_targets;
        std::array<uint64_t, 32> adrp_page{};
        std::array<bool, 32> adrp_valid{};
        bool after_terminal = false;
        uint64_t pc = range.first;
        while (pc + 4 <= range.second) {
            if (blocks.size() >= max_instructions) {
                throw Error("ARM64 user code has too many instructions");
            }
            bool at_boundary = std::binary_search(range_boundaries.begin(),
                                                  range_boundaries.end(), pc);
            while (boundary_index < range_boundaries.size() &&
                   range_boundaries[boundary_index] <= pc) {
                ++boundary_index;
            }
            uint64_t next_boundary = boundary_index < range_boundaries.size()
                ? range_boundaries[boundary_index] : range.second;

            size_t file_offset = address_to_file_offset(target, info, pc, 4);
            uint32_t word = read_u32(target, file_offset,
                                     "ARM64 instruction at 0x" + hex_u64(pc));

            // Inline read-only data / switch jump table embedded inside
            // __text/.text after a terminal control transfer.
            bool looks_like_jump_table_word =
                (word >> 16) == 0U ||
                (inline_data_targets.count(pc) != 0 &&
                 ((word >> 24) == 0xFFU || (word >> 24) == 0x00U));
            if (branch_targets.count(pc) == 0 && after_terminal &&
                looks_like_jump_table_word) {
                uint64_t skip_end = next_boundary;
                uint64_t skip_len = skip_end > pc ? (skip_end - pc) : 4ULL;
                size_t data_off =
                    address_to_file_offset(target, info, pc, skip_len);
                preserved_ranges.emplace_back(
                    static_cast<uint64_t>(data_off), skip_len);
                pc = skip_end;
                after_terminal = false;
                adrp_valid.fill(false);
                continue;
            }
            if (at_boundary || branch_targets.count(pc) != 0) {
                after_terminal = false;
                adrp_valid.fill(false);
            }

            // Track ADRP+ADD targets inside the current code range so inline
            // switch jump tables referenced by this function are preserved.
            if ((word & 0x9F000000U) == 0x90000000U) {  // ADRP
                uint8_t rd = static_cast<uint8_t>(word & 31U);
                int64_t imm = sign_extend(
                    (((word >> 5) & 0x7FFFFULL) << 2) | ((word >> 29) & 3ULL),
                    21);
                if (rd < 31U) {
                    adrp_page[rd] = (pc & ~0xFFFULL) +
                                    static_cast<uint64_t>(imm << 12);
                    adrp_valid[rd] = true;
                }
            } else if ((word & 0xFF800000U) == 0x91000000U) {  // ADD X, imm12
                uint8_t rd = static_cast<uint8_t>(word & 31U);
                uint8_t rn = static_cast<uint8_t>((word >> 5) & 31U);
                uint64_t off = static_cast<uint64_t>((word >> 10) & 0xFFFU)
                               << (((word >> 22) & 1U) ? 12U : 0U);
                if (rn < 31U && adrp_valid[rn]) {
                    uint64_t computed = adrp_page[rn] + off;
                    if (computed > pc && computed < range.second) {
                        inline_data_targets.insert(computed);
                    }
                }
                if (rd < 31U) {
                    adrp_valid[rd] = false;
                }
            } else {
                uint8_t rd = static_cast<uint8_t>(word & 31U);
                if (rd < 31U) {
                    adrp_valid[rd] = false;
                }
            }

            ArmBlock block;
            block.address = pc;
            block.word = word;

            std::string required_label;
            decode_arm64_block(word, pc, info, block.lines, required_label,
                               active_ranges);
            if (required_label.rfind("L_", 0) == 0) {
                try {
                    branch_targets.insert(
                        std::stoull(required_label.substr(2), nullptr, 16));
                } catch (const std::exception&) {
                }
            }
            after_terminal =
                word == 0xD65F03C0U || word == 0xD65F0BFFU ||
                word == 0xD65F0FFFU || (word >> 26) == 5U ||
                (word & 0xFFFFFC00U) == 0xD61F0000U ||
                (word & 0xFFE0001FU) == 0xD4200000U;
            decoded_addresses.insert(pc);
            blocks.push_back(std::move(block));
            pc += 4;
        }
    }

    if (blocks.empty()) {
        throw Error("ARM64 user code section contains no instructions");
    }

    // Every translated instruction is a potential VM entry point, so initialize
    // the constant scratch registers at every block.
    std::string prologue =
        "mov r" + std::to_string(ARM_ZERO_REG) + ", 0\n" +
        "mov r" + std::to_string(ARM_OFF8_REG) + ", 8\n";
    return finalize_translation(target, info, blocks, decoded_addresses, ranges,
                                std::move(preserved_ranges), "arm64", "ARM64",
                                prologue, seed,
                                selective ? &selected_infos : nullptr,
                                ultra_ranges, all_ultra, nullptr, has_explicit);
}

}  // namespace


// ---------------------------------------------------------------------------
// x86-64 register layout and instruction decoder
// ---------------------------------------------------------------------------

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
constexpr uint8_t X86_TLS_REG = 26;      // host FS/GS TLS base for segment-override accesses
constexpr uint8_t X86_XMM_BASE = 32;     // low qword of xmmN = base + 2*N
constexpr uint8_t X86_YMM_HI_BASE = 64;  // upper 128 bits of ymmN = base + 2*N

inline uint8_t xmm_low_index(uint8_t xmm) {
    return static_cast<uint8_t>(X86_XMM_BASE + xmm * 2U);
}

inline uint8_t xmm_high_index(uint8_t xmm) {
    return static_cast<uint8_t>(X86_XMM_BASE + xmm * 2U + 1U);
}

inline uint8_t ymm_hi_low_index(uint8_t ymm) {
    return static_cast<uint8_t>(X86_YMM_HI_BASE + ymm * 2U);
}

inline uint8_t ymm_hi_high_index(uint8_t ymm) {
    return static_cast<uint8_t>(X86_YMM_HI_BASE + ymm * 2U + 1U);
}

inline uint8_t x86_vec_q(uint8_t reg, uint32_t q_idx) {
    return q_idx < 2U
        ? static_cast<uint8_t>(X86_XMM_BASE + reg * 2U + q_idx)
        : static_cast<uint8_t>(X86_YMM_HI_BASE + reg * 2U + (q_idx - 2U));
}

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

struct X86Block {
    uint64_t address = 0;
    std::vector<std::string> lines;
    bool is_ret = false;
};

struct X86DecodedInstruction {
    uint64_t next_pc = 0;
    bool is_ret = false;
    uint64_t branch_target = 0;
    bool has_branch_target = false;
    bool stop_decoding = false;
};

// Shared encoding descriptor unifying legacy SSE (2-operand, 128-bit) and
// VEX/AVX/AVX2 (3-operand, 128/256-bit) SIMD & FP emission.
struct SimdEnc {
    bool is_vex = false;
    bool p66 = false;
    bool pF2 = false;
    bool pF3 = false;
    bool w = false;
    bool l = false;
    uint8_t vvvv = 0;
    uint32_t rex = 0;

    bool none() const { return !p66 && !pF2 && !pF3; }
    uint32_t lanes() const { return l ? 2U : 1U; }
    uint32_t qwords() const { return l ? 4U : 2U; }
    uint8_t src1(uint8_t reg_field) const { return is_vex ? vvvv : reg_field; }
};

uint64_t x86_read_u32(std::span<const uint8_t> target,
                      const binary::BinaryInfo& info, uint64_t address) {
    return read_u32(target, address_to_file_offset(target, info, address, 4),
                    "x86 instruction word");
}

uint64_t x86_read_u64(std::span<const uint8_t> target,
                      const binary::BinaryInfo& info, uint64_t address) {
    return read_u64(target, address_to_file_offset(target, info, address, 8),
                    "x86 instruction qword");
}

const char* x86_cond_mnemonic(int code) {
    if (code < 0x70 || code > 0x8F) {
        return "";
    }
    static constexpr const char* kCond[16] = {
        "jvs", "jvc", "jlt", "jge", "je",  "jne", "jle", "jgt",
        "jmi", "jpl", "",    "",    "jslt", "jsge", "jsle", "jsgt",
    };
    return kCond[code & 0x0F];
}

struct X86Decoder {
    std::span<const uint8_t> target;
    const binary::BinaryInfo& info;
    uint64_t pc;
    std::vector<std::string>& lines;
    std::unordered_set<uint64_t>& rip_data_targets;
    const std::vector<std::pair<uint64_t, uint64_t>>* active_ranges;

    size_t len = 0;
    uint32_t rex = 0;
    bool rex_seen = false;
    bool operand16 = false;
    bool address32 = false;
    bool prefix66 = false;
    bool prefixF2 = false;
    bool prefixF3 = false;
    bool rep = false;
    bool lock_prefix = false;
    uint8_t segment_override = 0;
    uint32_t operand_size = 32;

    X86Decoder(std::span<const uint8_t> tgt, const binary::BinaryInfo& bin,
               uint64_t addr, std::vector<std::string>& out,
               std::unordered_set<uint64_t>& rip_targets,
               const std::vector<std::pair<uint64_t, uint64_t>>* ranges = nullptr)
        : target(tgt),
          info(bin),
          pc(addr),
          lines(out),
          rip_data_targets(rip_targets),
          active_ranges(ranges) {}

    uint8_t byte_at(uint64_t address) const {
        return target[address_to_file_offset(target, info, address, 1)];
    }
    uint8_t fetch_u8() { return byte_at(pc + len++); }
    uint16_t fetch_u16() {
        uint16_t v = static_cast<uint16_t>(byte_at(pc + len)) |
                     (static_cast<uint16_t>(byte_at(pc + len + 1)) << 8);
        len += 2;
        return v;
    }
    uint32_t fetch_u32() {
        uint32_t v = static_cast<uint32_t>(x86_read_u32(target, info, pc + len));
        len += 4;
        return v;
    }
    uint64_t fetch_u64() {
        uint64_t v = x86_read_u64(target, info, pc + len);
        len += 8;
        return v;
    }
    uint64_t fetch_imm_for_width(uint32_t width, bool sign_ext_32 = true) {
        if (width == 8U) {
            return fetch_u8();
        }
        if (width == 16U) {
            return fetch_u16();
        }
        uint32_t raw = fetch_u32();
        if (sign_ext_32) {
            return static_cast<uint64_t>(
                static_cast<int64_t>(static_cast<int32_t>(raw)));
        }
        return width == 64U
            ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(raw)))
            : static_cast<uint64_t>(raw);
    }

    void emit(const std::string& line) { lines.push_back(line); }
    void mov(const std::string& dst, const std::string& src) {
        emit("mov " + dst + ", " + src);
    }
    void mov(uint8_t dst, uint8_t src) { mov(vm_reg(dst), vm_reg(src)); }
    void mov_imm(uint8_t dst, uint64_t val) { mov(vm_reg(dst), hex_imm(val)); }
    void emit_extop(uint64_t sel) { emit("extop " + std::to_string(sel)); }

    void sign_extend_vm(uint8_t reg, uint32_t from_bits) {
        if (from_bits < 64U) {
            std::string shift = std::to_string(64U - from_bits);
            emit("shl " + vm_reg(reg) + ", " + shift);
            emit("sar " + vm_reg(reg) + ", " + shift);
        }
    }

    X86DecodedInstruction finish(bool is_ret = false, bool has_target = false,
                                 uint64_t target_addr = 0,
                                 bool stop = false) const {
        return {pc + len, is_ret, target_addr, has_target, stop};
    }

    // -----------------------------------------------------------------------
    // ModRM / SIB decoding & operand load/store helpers
    // -----------------------------------------------------------------------
    ModRmDecoded parse_modrm(uint32_t rex_prefix) {
        uint8_t modrm = fetch_u8();
        uint8_t mod = static_cast<uint8_t>(modrm >> 6);
        uint8_t selector = static_cast<uint8_t>((modrm >> 3) & 7U);
        uint8_t rm_raw = static_cast<uint8_t>(modrm & 7U);
        uint8_t rex_b = (rex_prefix & 1U) ? 8U : 0U;
        uint8_t rex_x = (rex_prefix & 2U) ? 8U : 0U;

        ModRmDecoded decoded;
        decoded.selector = selector;
        decoded.reg_field =
            static_cast<uint8_t>(selector | ((rex_prefix & 4U) ? 8U : 0U));
        decoded.reg_field_high_byte =
            !rex_seen && selector >= 4U && selector <= 7U;

        if (mod == 3U) {
            decoded.operand.is_register = true;
            decoded.operand.register_index = static_cast<uint8_t>(rm_raw | rex_b);
            decoded.operand.high_byte = !rex_seen && rm_raw >= 4U && rm_raw <= 7U;
            return decoded;
        }

        decoded.operand.is_memory = true;
        if (rm_raw == 4U) {
            uint8_t sib = fetch_u8();
            decoded.operand.scale = static_cast<unsigned>(sib >> 6);
            uint8_t idx_raw = static_cast<uint8_t>((sib >> 3) & 7U);
            uint8_t base_raw = static_cast<uint8_t>(sib & 7U);
            if (!(idx_raw == 4U && rex_x == 0U)) {
                decoded.operand.has_index = true;
                decoded.operand.index_reg = static_cast<uint8_t>(idx_raw | rex_x);
            }
            if (!(base_raw == 5U && mod == 0U)) {
                decoded.operand.has_base = true;
                decoded.operand.base_reg = static_cast<uint8_t>(base_raw | rex_b);
            }
        } else if (rm_raw == 5U && mod == 0U) {
            decoded.operand.rip_relative = true;
        } else {
            decoded.operand.has_base = true;
            decoded.operand.base_reg = static_cast<uint8_t>(rm_raw | rex_b);
        }

        if (mod == 1U) {
            decoded.operand.displacement = static_cast<int8_t>(fetch_u8());
        } else if (mod == 2U ||
                   (mod == 0U &&
                    (rm_raw == 5U || (rm_raw == 4U && !decoded.operand.has_base)))) {
            decoded.operand.displacement = static_cast<int32_t>(fetch_u32());
            if (info.format == binary::Format::PE &&
                decoded.operand.has_base && decoded.operand.has_index &&
                decoded.operand.displacement > 0) {
                uint64_t candidate_va =
                    info.image_base +
                    static_cast<uint64_t>(decoded.operand.displacement);
                if (address_in_text_sections(candidate_va, info)) {
                    rip_data_targets.insert(candidate_va);
                }
            }
        }
        return decoded;
    }

    std::string emit_address(const X86Operand& op, bool apply_segment = true) {
        std::string addr = vm_reg(X86_ADDR_REG);
        if (op.rip_relative) {
            uint64_t target_va = pc + len + static_cast<uint64_t>(op.displacement);
            uint64_t offset = target_va - info.image_base;
            mov(addr, vm_reg(X86_BASE_REG));
            if (offset != 0) {
                emit("add " + addr + ", " + hex_imm(offset));
            }
        } else {
            if (op.has_base) {
                mov(addr, vm_reg(op.base_reg));
                if (op.displacement != 0) {
                    emit("add " + addr + ", " +
                         hex_imm(static_cast<uint64_t>(op.displacement)));
                }
            } else {
                mov(addr, hex_imm(static_cast<uint64_t>(op.displacement)));
            }
            if (op.has_index) {
                std::string extra = vm_reg(X86_EXTRA_REG);
                mov(extra, vm_reg(op.index_reg));
                if (op.scale != 0) {
                    emit("shl " + extra + ", " + std::to_string(op.scale));
                }
                emit("add " + addr + ", " + extra);
            }
        }
        if (address32 && !op.rip_relative) {
            emit("and " + addr + ", 0xffffffff");
        }
        if (apply_segment &&
            (segment_override == 0x64 || segment_override == 0x65)) {
            emit("add " + addr + ", " + vm_reg(X86_TLS_REG));
        }
        return addr;
    }

    void emit_write_reg(uint8_t dst, const std::string& src, uint32_t width) {
        std::string d = vm_reg(dst);
        if (width == 64U) {
            mov(d, src);
        } else if (width == 32U) {
            mov(d, src);
            emit("and " + d + ", 0xffffffff");
        } else {
            uint64_t mask = bit_mask(width);
            std::string temp = vm_reg(X86_VAL_REG);
            mov(temp, src);
            emit("and " + temp + ", " + hex_imm(mask));
            emit("and " + d + ", " + hex_imm(~mask));
            emit("or " + d + ", " + temp);
        }
    }

    void emit_read_byte_reg(uint8_t reg_index, bool high, uint8_t dst_vm) {
        uint8_t base = high ? static_cast<uint8_t>(reg_index - 4U) : reg_index;
        mov(dst_vm, base);
        if (high) {
            emit("shr " + vm_reg(dst_vm) + ", 8");
        }
        emit("and " + vm_reg(dst_vm) + ", 0xff");
    }

    void emit_write_byte_reg(uint8_t reg_index, bool high,
                             const std::string& src) {
        if (!high) {
            emit_write_reg(reg_index, src, 8U);
            return;
        }
        uint8_t base = static_cast<uint8_t>(reg_index - 4U);
        std::string temp = vm_reg(X86_TEMP_E);
        mov(temp, src);
        emit("and " + temp + ", 0xff");
        emit("shl " + temp + ", 8");
        emit("and " + vm_reg(base) + ", 0xffffffffffff00ff");
        emit("or " + vm_reg(base) + ", " + temp);
    }

    void emit_load_mem(uint8_t dst_vm, const X86Operand& op, uint32_t width) {
        std::string addr = emit_address(op);
        emit(std::string(load_op_for_width(width)) + " " + vm_reg(dst_vm) +
             ", " + addr + ", " + vm_reg(X86_ZERO_REG));
    }

    void emit_store_mem(uint8_t src_vm, const X86Operand& op, uint32_t width) {
        std::string addr = emit_address(op);
        emit(std::string(store_op_for_width(width)) + " " + addr + ", " +
             vm_reg(src_vm) + ", " + vm_reg(X86_ZERO_REG));
    }

    void emit_read_operand(const X86Operand& op, uint32_t width, uint8_t dst_vm,
                           bool mask_to_width = false) {
        if (op.is_register) {
            if (width == 8U && op.high_byte) {
                emit_read_byte_reg(op.register_index, true, dst_vm);
                return;
            }
            mov(dst_vm, op.register_index);
            if (mask_to_width && width < 64U) {
                emit("and " + vm_reg(dst_vm) + ", " + hex_imm(bit_mask(width)));
            }
        } else {
            emit_load_mem(dst_vm, op, width);
        }
    }

    void emit_write_operand(const X86Operand& op, uint32_t width,
                            uint8_t src_vm) {
        if (op.is_register) {
            if (width == 8U && op.high_byte) {
                emit_write_byte_reg(op.register_index, true, vm_reg(src_vm));
            } else {
                emit_write_reg(op.register_index, vm_reg(src_vm), width);
            }
        } else {
            emit_store_mem(src_vm, op, width);
        }
    }

    void emit_read_reg_field(const ModRmDecoded& m, uint32_t width,
                             uint8_t dst_vm, bool mask_to_width = false) {
        if (width == 8U && m.reg_field_high_byte) {
            emit_read_byte_reg(m.reg_field, true, dst_vm);
            return;
        }
        mov(dst_vm, m.reg_field);
        if (mask_to_width && width < 64U) {
            emit("and " + vm_reg(dst_vm) + ", " + hex_imm(bit_mask(width)));
        }
    }

    void emit_write_reg_field(const ModRmDecoded& m, uint32_t width,
                              const std::string& src) {
        if (width == 8U && m.reg_field_high_byte) {
            emit_write_byte_reg(m.reg_field, true, src);
        } else {
            emit_write_reg(m.reg_field, src, width);
        }
    }

    // -----------------------------------------------------------------------
    // SIMD/Vector memory & register helpers
    // -----------------------------------------------------------------------
    void emit_zero_ymm_upper(uint8_t ymm) {
        mov(vm_reg(ymm_hi_low_index(ymm)), "0");
        mov(vm_reg(ymm_hi_high_index(ymm)), "0");
    }

    void finish_simd_dst(const SimdEnc& enc, uint8_t dst) {
        if (enc.is_vex && !enc.l) {
            emit_zero_ymm_upper(dst);
        }
    }

    void emit_load_mem128(uint8_t lo_vm, uint8_t hi_vm, const X86Operand& op) {
        std::string addr = emit_address(op);
        std::string eight = vm_reg(X86_TEMP_E);
        mov(eight, "8");
        emit("load64 " + vm_reg(lo_vm) + ", " + addr + ", " +
             vm_reg(X86_ZERO_REG));
        emit("load64 " + vm_reg(hi_vm) + ", " + addr + ", " + eight);
    }

    void emit_store_mem128(uint8_t lo_vm, uint8_t hi_vm, const X86Operand& op) {
        std::string addr = emit_address(op);
        std::string eight = vm_reg(X86_TEMP_E);
        mov(eight, "8");
        emit("store64 " + addr + ", " + vm_reg(lo_vm) + ", " +
             vm_reg(X86_ZERO_REG));
        emit("store64 " + addr + ", " + vm_reg(hi_vm) + ", " + eight);
    }

    void emit_vec_mem256(uint8_t reg, const X86Operand& op, bool is_load) {
        std::string addr = emit_address(op);
        std::string off = vm_reg(X86_TEMP_E);
        for (uint32_t q = 0; q < 4U; ++q) {
            std::string off_reg = vm_reg(X86_ZERO_REG);
            if (q != 0U) {
                mov(off, std::to_string(q * 8U));
                off_reg = off;
            }
            if (is_load) {
                emit("load64 " + vm_reg(x86_vec_q(reg, q)) + ", " + addr +
                     ", " + off_reg);
            } else {
                emit("store64 " + addr + ", " + vm_reg(x86_vec_q(reg, q)) +
                     ", " + off_reg);
            }
        }
    }

    std::pair<uint8_t, uint8_t> load_src2_lane(const X86Operand& op,
                                               uint32_t lane, uint8_t tmp_lo,
                                               uint8_t tmp_hi) {
        if (op.is_register) {
            return {x86_vec_q(op.register_index, lane * 2U),
                    x86_vec_q(op.register_index, lane * 2U + 1U)};
        }
        X86Operand lane_op = op;
        lane_op.displacement += static_cast<int64_t>(lane) * 16LL;
        emit_load_mem128(tmp_lo, tmp_hi, lane_op);
        return {tmp_lo, tmp_hi};
    }

    uint8_t load_scalar_src(const X86Operand& op, uint32_t width_bits,
                            uint8_t tmp_vm) {
        if (op.is_register) {
            return xmm_low_index(op.register_index);
        }
        emit_load_mem(tmp_vm, op, width_bits);
        return tmp_vm;
    }

    void emit_scalar_merge(const SimdEnc& enc, uint8_t dst, uint8_t src1,
                           uint8_t res_lo_vm, bool is_single) {
        std::string res = vm_reg(X86_TEMP_D);
        if (res_lo_vm != X86_TEMP_D) {
            mov(X86_TEMP_D, res_lo_vm);
        }
        if (is_single) {
            std::string keep = vm_reg(X86_TEMP_C);
            mov(keep, vm_reg(xmm_low_index(src1)));
            emit("and " + keep + ", 0xffffffff00000000");
            emit("and " + res + ", 0xffffffff");
            emit("or " + res + ", " + keep);
        }
        if (enc.is_vex) {
            mov(xmm_high_index(dst), xmm_high_index(src1));
        }
        mov(vm_reg(xmm_low_index(dst)), res);
        if (enc.is_vex) {
            emit_zero_ymm_upper(dst);
        }
    }

    // Apply unary extop to each 32-bit lane of `src_q`, writing packed result to `out_r`.
    void emit_pair32_unary_extop(uint8_t src_q, const std::string& out_r,
                                 uint64_t selector) {
        mov(X86_TEMP_A, src_q);
        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
        emit("push " + vm_reg(X86_TEMP_A));
        emit_extop(selector);
        emit("pop " + vm_reg(X86_TEMP_A));
        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
        mov(X86_TEMP_B, src_q);
        emit("shr " + vm_reg(X86_TEMP_B) + ", 32");
        emit("push " + vm_reg(X86_TEMP_B));
        emit_extop(selector);
        emit("pop " + vm_reg(X86_TEMP_B));
        emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
        emit("shl " + vm_reg(X86_TEMP_B) + ", 32");
        emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
        mov(out_r, vm_reg(X86_TEMP_A));
    }

    // -----------------------------------------------------------------------
    // Integer ALU / Flags / Shift / Atomic helpers
    // -----------------------------------------------------------------------
    void emit_flag_zero(uint8_t vm_index, uint32_t width) {
        uint8_t tmp = vm_index == X86_TEMP_A ? X86_TEMP_B : X86_TEMP_A;
        mov(tmp, vm_index);
        emit("andf" + std::to_string(width) + " " + vm_reg(tmp) + ", " +
             hex_imm(~0ULL));
    }

    void emit_compare(uint8_t a_vm, const std::string& rhs, uint32_t width) {
        const char* op = width == 64U ? "cmp "
            : (width == 32U ? "cmp32 " : (width == 8U ? "cmp8 " : "cmp16 "));
        emit(std::string(op) + vm_reg(a_vm) + ", " + rhs);
    }

    static std::string flag_op_name(const std::string& op, uint32_t width) {
        if (op == "add" || op == "sub" || op == "adc" || op == "sbb") {
            return op + "f" + std::to_string(width);
        }
        return {};
    }

    std::string emit_rotate_to_temp(const std::string& op,
                                    const std::string& source,
                                    const std::string& count, uint32_t width) {
        std::string val = vm_reg(X86_TEMP_A);
        std::string comp = vm_reg(X86_TEMP_B);
        std::string masked = vm_reg(X86_TEMP_C);
        std::string tmp = vm_reg(X86_TEMP_D);
        mov(val, source);
        mov(masked, count);
        emit("and " + masked + ", " + hex_imm(width - 1U));
        mov(comp, hex_imm(width));
        emit("sub " + comp + ", " + masked);
        mov(tmp, val);
        if (op == "ror") {
            emit("shr " + tmp + ", " + masked);
            emit("shl " + val + ", " + comp);
        } else {
            emit("shl " + tmp + ", " + masked);
            emit("shr " + val + ", " + comp);
        }
        emit("or " + val + ", " + tmp);
        if (width < 64U) {
            emit("and " + val + ", " + hex_imm(bit_mask(width)));
        }
        return val;
    }

    void emit_write_result(uint8_t dst_vm, const std::string& src,
                           uint32_t width, bool preserve_upper) {
        if (width < 32U && dst_vm < 16U && preserve_upper) {
            emit_write_reg(dst_vm, src, width);
        } else {
            mov(vm_reg(dst_vm), src);
        }
    }

    void emit_binary_core(const std::string& op, uint8_t dst_vm,
                          bool rhs_is_imm, uint8_t rhs_vm, uint64_t rhs_imm,
                          uint32_t width, bool update_flags,
                          bool preserve_upper) {
        std::string dst = vm_reg(dst_vm);
        std::string rhs_str = rhs_is_imm ? hex_imm(rhs_imm) : vm_reg(rhs_vm);
        std::string flag_kind = update_flags ? flag_op_name(op, width) : std::string();
        if (!flag_kind.empty()) {
            if (width < 32U && dst_vm < 16U && preserve_upper) {
                mov(X86_TEMP_A, dst_vm);
                emit(flag_kind + " " + vm_reg(X86_TEMP_A) + ", " + rhs_str);
                emit_write_reg(dst_vm, vm_reg(X86_TEMP_A), width);
            } else {
                emit(flag_kind + " " + dst + ", " + rhs_str);
            }
            return;
        }

        const bool is_shift = op == "shl" || op == "shr" || op == "sar" ||
                              op == "rol" || op == "ror";
        const bool is_rot = op == "rol" || op == "ror";

        if (width == 64U) {
            if (is_rot) {
                std::string cnt = rhs_str;
                if (rhs_is_imm) {
                    mov(vm_reg(X86_TEMP_E), rhs_str);
                    cnt = vm_reg(X86_TEMP_E);
                }
                mov(dst, emit_rotate_to_temp(op, dst, cnt, 64U));
            } else {
                emit(op + " " + dst + ", " + rhs_str);
            }
        } else if (width == 32U) {
            if (is_rot) {
                std::string cnt = rhs_str;
                if (rhs_is_imm) {
                    mov_imm(X86_TEMP_E, rhs_imm & 0x1FULL);
                    cnt = vm_reg(X86_TEMP_E);
                }
                mov(dst, emit_rotate_to_temp(op, dst, cnt, 32U));
            } else if (is_shift) {
                std::string tmp = vm_reg(X86_VAL_REG);
                mov(tmp, dst);
                emit("and " + tmp + ", 0xffffffff");
                if (op == "sar") {
                    sign_extend_vm(X86_VAL_REG, 32U);
                }
                std::string cnt = rhs_is_imm ? hex_imm(rhs_imm & 0x1FULL)
                                             : vm_reg(X86_EXTRA_REG);
                if (!rhs_is_imm) {
                    mov(X86_EXTRA_REG, rhs_vm);
                    emit("and " + cnt + ", 0x1f");
                }
                emit(op + " " + tmp + ", " + cnt);
                if (dst_vm < 16U && preserve_upper) {
                    emit_write_reg(dst_vm, tmp, 32U);
                } else {
                    mov(dst, tmp);
                    emit("and " + dst + ", 0xffffffff");
                }
            } else {
                emit(op + " " + dst + ", " + rhs_str);
                emit("and " + dst + ", 0xffffffff");
            }
        } else {
            uint64_t mask = bit_mask(width);
            std::string val = vm_reg(X86_VAL_REG);
            mov(val, dst);
            emit("and " + val + ", " + hex_imm(mask));
            uint64_t rhs_mask = is_shift ? static_cast<uint64_t>(width - 1U) : mask;
            std::string rhs_eff;
            if (rhs_is_imm) {
                rhs_eff = hex_imm(rhs_imm & rhs_mask);
            } else {
                mov(X86_EXTRA_REG, rhs_vm);
                emit("and " + vm_reg(X86_EXTRA_REG) + ", " + hex_imm(rhs_mask));
                rhs_eff = vm_reg(X86_EXTRA_REG);
            }
            if (is_rot) {
                std::string cnt = rhs_eff;
                if (rhs_is_imm) {
                    mov(vm_reg(X86_TEMP_E), rhs_eff);
                    cnt = vm_reg(X86_TEMP_E);
                }
                std::string res = emit_rotate_to_temp(op, val, cnt, width);
                if (update_flags) {
                    emit_flag_zero(X86_TEMP_A, width);
                }
                emit_write_result(dst_vm, res, width, preserve_upper);
                return;
            }
            if (op == "sar") {
                sign_extend_vm(X86_VAL_REG, width);
            }
            emit(op + " " + val + ", " + rhs_eff);
            emit("and " + val + ", " + hex_imm(mask));
            if (update_flags) {
                emit_flag_zero(X86_VAL_REG, width);
            }
            emit_write_result(dst_vm, val, width, preserve_upper);
            return;
        }
        if (update_flags) {
            emit_flag_zero(dst_vm, width);
        }
    }

    void emit_binary_vm(const std::string& op, uint8_t dst_vm, uint8_t src_vm,
                        uint32_t width, bool update_flags, bool preserve_upper) {
        emit_binary_core(op, dst_vm, false, src_vm, 0, width, update_flags,
                         preserve_upper);
    }

    void emit_binary_imm(const std::string& op, uint8_t dst_vm, uint64_t imm,
                         uint32_t width, bool update_flags, bool preserve_upper) {
        emit_binary_core(op, dst_vm, true, 0, imm, width, update_flags,
                         preserve_upper);
    }

    void emit_shift(const std::string& op, const ModRmDecoded& modrm,
                    uint32_t width, const std::string& count_str) {
        std::string kind = op + "f" + std::to_string(width);
        if (modrm.operand.is_register && width == 8U && modrm.operand.high_byte) {
            emit_read_byte_reg(modrm.operand.register_index, true, X86_VAL_REG);
            emit(kind + " " + vm_reg(X86_VAL_REG) + ", " + count_str);
            emit_write_byte_reg(modrm.operand.register_index, true,
                                vm_reg(X86_VAL_REG));
        } else if (modrm.operand.is_register && width < 32U) {
            mov(X86_TEMP_A, modrm.operand.register_index);
            emit(kind + " " + vm_reg(X86_TEMP_A) + ", " + count_str);
            emit_write_reg(modrm.operand.register_index, vm_reg(X86_TEMP_A),
                           width);
        } else if (modrm.operand.is_register) {
            emit(kind + " " + vm_reg(modrm.operand.register_index) + ", " +
                 count_str);
        } else {
            emit_load_mem(X86_VAL_REG, modrm.operand, width);
            emit(kind + " " + vm_reg(X86_VAL_REG) + ", " + count_str);
            emit_store_mem(X86_VAL_REG, modrm.operand, width);
        }
    }

    void emit_incdec(const std::string& op, const ModRmDecoded& modrm,
                     uint32_t width) {
        std::string kind = op + "f" + std::to_string(width);
        auto apply_stack_incdec = [&](uint8_t reg) {
            emit("push " + vm_reg(reg));
            emit(kind);
            emit("pop " + vm_reg(reg));
        };
        if (modrm.operand.is_register && width == 8U && modrm.operand.high_byte) {
            emit_read_byte_reg(modrm.operand.register_index, true, X86_VAL_REG);
            apply_stack_incdec(X86_VAL_REG);
            emit_write_byte_reg(modrm.operand.register_index, true,
                                vm_reg(X86_VAL_REG));
        } else if (modrm.operand.is_register && width < 32U) {
            mov(X86_TEMP_A, modrm.operand.register_index);
            apply_stack_incdec(X86_TEMP_A);
            emit_write_reg(modrm.operand.register_index, vm_reg(X86_TEMP_A),
                           width);
        } else if (modrm.operand.is_register) {
            apply_stack_incdec(modrm.operand.register_index);
        } else if (lock_prefix) {
            std::string addr = emit_address(modrm.operand);
            uint64_t aop = op == "inc" ? vm::ext::AtomicAdd : vm::ext::AtomicSub;
            emit("push " + addr);
            emit("push 1");
            emit_extop(vm::ext::atomic_selector(aop, width));
            emit("pop " + vm_reg(X86_VAL_REG));
            apply_stack_incdec(X86_VAL_REG);
        } else {
            emit_load_mem(X86_VAL_REG, modrm.operand, width);
            apply_stack_incdec(X86_VAL_REG);
            emit_store_mem(X86_VAL_REG, modrm.operand, width);
        }
    }

    void emit_push_vm(uint8_t src_vm) {
        if (src_vm == 4U) {
            mov(X86_TEMP_A, 4U);
            emit("sub r4, 8");
            emit("store64 r4, " + vm_reg(X86_TEMP_A) + ", " +
                 vm_reg(X86_ZERO_REG));
        } else {
            emit("sub r4, 8");
            emit("store64 r4, " + vm_reg(src_vm) + ", " + vm_reg(X86_ZERO_REG));
        }
    }

    void emit_pop_x86(uint8_t dst) {
        if (dst == 4U) {
            emit("load64 " + vm_reg(X86_TEMP_A) + ", r4, " +
                 vm_reg(X86_ZERO_REG));
            mov(4U, X86_TEMP_A);
        } else {
            emit("load64 " + vm_reg(dst) + ", r4, " + vm_reg(X86_ZERO_REG));
            emit("add r4, 8");
        }
    }

    // Atomic CAS retry loop: loads [operand] into X86_TEMP_C, runs `compute()`
    // producing new value in X86_VAL_REG (and final flags), retries until CAS hits.
    template <typename ComputeFn>
    void emit_locked_cas_loop(const char* tag_prefix, const X86Operand& op,
                              uint32_t width, ComputeFn&& compute) {
        std::string tag = std::string(tag_prefix) + "_" + hex_u64(pc);
        std::string addr = emit_address(op);
        emit(tag + "_retry:");
        emit("push " + addr);
        emit_extop(vm::ext::atomic_selector(vm::ext::AtomicLoad, width));
        emit("pop " + vm_reg(X86_TEMP_C));
        compute();
        emit("pushflags");
        emit("push " + addr);
        emit("push " + vm_reg(X86_TEMP_C));
        emit("push " + vm_reg(X86_VAL_REG));
        emit_extop(vm::ext::atomic_selector(vm::ext::AtomicCas, width));
        emit("pop " + vm_reg(X86_TEMP_A));
        emit_compare(X86_TEMP_A, vm_reg(X86_TEMP_C), width);
        emit("je " + tag + "_done");
        emit("pop " + vm_reg(X86_TEMP_A));
        emit("jmp " + tag + "_retry");
        emit(tag + "_done:");
        emit("popflags");
    }

    void emit_locked_mem_rmw(const std::string& op, const X86Operand& operand,
                             uint8_t src_vm, uint32_t width) {
        if (src_vm != X86_TEMP_D) {
            mov(X86_TEMP_D, src_vm);
        }
        if (op == "adc" || op == "sbb") {
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_E));
            emit("and " + vm_reg(X86_TEMP_E) + ", 1");
            emit_locked_cas_loop("LOCKCF", operand, width, [&]() {
                emit("push " + vm_reg(X86_TEMP_E));
                emit("popflags");
                mov(X86_VAL_REG, X86_TEMP_C);
                emit_binary_vm(op, X86_VAL_REG, X86_TEMP_D, width, true, false);
            });
            return;
        }
        uint64_t aop = op == "sub" ? vm::ext::AtomicSub
            : (op == "and" ? vm::ext::AtomicAnd
            : (op == "or"  ? vm::ext::AtomicOr
            : (op == "xor" ? vm::ext::AtomicXor : vm::ext::AtomicAdd)));
        std::string addr = emit_address(operand);
        emit("push " + addr);
        emit("push " + vm_reg(X86_TEMP_D));
        emit_extop(vm::ext::atomic_selector(aop, width));
        emit("pop " + vm_reg(X86_TEMP_C));
        emit_binary_vm(op, X86_TEMP_C, X86_TEMP_D, width, true, false);
    }

    // Shared branch emission for Jcc rel8/rel32 and JMP rel8/rel32.
    X86DecodedInstruction emit_branch(const char* cond_mnemonic,
                                      uint64_t target_addr,
                                      bool adjust_rsp_on_tail) {
        bool uncond = (cond_mnemonic == nullptr);
        bool in_vm = active_ranges != nullptr
                         ? address_in_code_ranges(target_addr, *active_ranges)
                         : address_in_text_sections(target_addr, info);
        if (in_vm) {
            emit(std::string(uncond ? "jmp " : (std::string(cond_mnemonic) + " ")) +
                 branch_label(target_addr));
            return finish(false, true, target_addr);
        }
        uint64_t offset = target_addr - info.image_base;
        if (uncond) {
            if (adjust_rsp_on_tail) {
                emit("add r4, 8");
            }
            emit("callnative " + hex_imm(offset));
            emit("ret r0");
            return finish(true);
        }
        std::string tag = "JCC_" + hex_u64(pc);
        emit(std::string(cond_mnemonic) + " " + tag + "_taken");
        emit("jmp " + tag + "_end");
        emit(tag + "_taken:");
        if (adjust_rsp_on_tail) {
            emit("add r4, 8");
        }
        emit("callnative " + hex_imm(offset));
        emit("ret r0");
        emit(tag + "_end:");
        return finish();
    }

    // Pack CF/ZF/SF (OF=0) for BMI1/BMI2 instructions.
    void emit_bmi_cf_zf_sf_no_of(const std::string& val_r, uint32_t width,
                                 const std::string& cf_r) {
        std::string v = vm_reg(X86_TEMP_B);
        std::string flags = vm_reg(X86_TEMP_C);
        std::string tag = "BMIF_" + hex_u64(pc);
        mov(v, val_r);
        emit("and " + v + ", " + hex_imm(bit_mask(width)));
        mov(flags, cf_r);
        emit("and " + flags + ", 1");
        emit("cmp " + v + ", 0");
        emit("jne " + tag + "_nz");
        emit("or " + flags + ", 4");
        emit(tag + "_nz:");
        emit("shr " + v + ", " + std::to_string(width - 1U));
        emit("and " + v + ", 1");
        emit("shl " + v + ", 3");
        emit("or " + flags + ", " + v);
        emit("push " + flags);
        emit("popflags");
    }

    // -----------------------------------------------------------------------
    // Unified SSE + VEX/AVX/AVX2 SIMD & FP emitters
    // -----------------------------------------------------------------------
    void emit_simd_mov(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        bool is_store = op == 0x11 || op == 0x29 || op == 0x7F;
        bool scalar = (op == 0x10 || op == 0x11) && (enc.pF2 || enc.pF3);
        if (scalar) {
            uint32_t bits = enc.pF3 ? 32U : 64U;
            if (!is_store) {
                uint8_t dst = modrm.reg_field;
                if (modrm.operand.is_register) {
                    mov(X86_TEMP_D, xmm_low_index(modrm.operand.register_index));
                    emit_scalar_merge(enc, dst, enc.src1(dst), X86_TEMP_D,
                                      enc.pF3);
                } else {
                    emit_load_mem(X86_TEMP_A, modrm.operand, bits);
                    mov(xmm_low_index(dst), X86_TEMP_A);
                    mov(vm_reg(xmm_high_index(dst)), "0");
                    if (enc.is_vex) {
                        emit_zero_ymm_upper(dst);
                    }
                }
            } else if (modrm.operand.is_register) {
                uint8_t dst = modrm.operand.register_index;
                if (enc.is_vex) {
                    mov(X86_TEMP_D, xmm_low_index(modrm.reg_field));
                    emit_scalar_merge(enc, dst, enc.vvvv, X86_TEMP_D, enc.pF3);
                } else {
                    mov(xmm_low_index(dst), xmm_low_index(modrm.reg_field));
                }
            } else {
                emit_store_mem(xmm_low_index(modrm.reg_field), modrm.operand,
                               bits);
            }
            return;
        }

        if (!is_store) {
            uint8_t dst = modrm.reg_field;
            if (modrm.operand.is_register) {
                for (uint32_t q = 0; q < enc.qwords(); ++q) {
                    mov(x86_vec_q(dst, q),
                        x86_vec_q(modrm.operand.register_index, q));
                }
            } else if (enc.l) {
                emit_vec_mem256(dst, modrm.operand, true);
            } else {
                emit_load_mem128(xmm_low_index(dst), xmm_high_index(dst),
                                 modrm.operand);
            }
            finish_simd_dst(enc, dst);
        } else {
            uint8_t src = modrm.reg_field;
            if (modrm.operand.is_register) {
                uint8_t dst = modrm.operand.register_index;
                for (uint32_t q = 0; q < enc.qwords(); ++q) {
                    mov(x86_vec_q(dst, q), x86_vec_q(src, q));
                }
                finish_simd_dst(enc, dst);
            } else if (enc.l) {
                emit_vec_mem256(src, modrm.operand, false);
            } else {
                emit_store_mem128(xmm_low_index(src), xmm_high_index(src),
                                  modrm.operand);
            }
        }
    }

    void emit_simd_mov_hl(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        bool high_half = op == 0x16 || op == 0x17;
        bool is_store = op == 0x13 || op == 0x17;
        if (is_store) {
            uint8_t src_q = high_half ? xmm_high_index(modrm.reg_field)
                                      : xmm_low_index(modrm.reg_field);
            emit_store_mem(src_q, modrm.operand, 64U);
            return;
        }
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        if (modrm.operand.is_register) {
            uint8_t s2 = modrm.operand.register_index;
            mov(X86_TEMP_A, high_half ? xmm_low_index(s1) : xmm_high_index(s2));
            mov(X86_TEMP_B, high_half ? xmm_low_index(s2) : xmm_high_index(s1));
        } else {
            emit_load_mem(X86_TEMP_C, modrm.operand, 64U);
            mov(X86_TEMP_A, high_half ? xmm_low_index(s1) : X86_TEMP_C);
            mov(X86_TEMP_B, high_half ? X86_TEMP_C : xmm_high_index(s1));
        }
        mov(xmm_low_index(dst), X86_TEMP_A);
        mov(xmm_high_index(dst), X86_TEMP_B);
        if (enc.is_vex) {
            emit_zero_ymm_upper(dst);
        }
    }

    void emit_simd_movdup(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        bool odd = op == 0x16;
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            uint8_t d_lo = x86_vec_q(dst, lane * 2U);
            uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
            if (enc.pF2) {
                if (modrm.operand.is_register) {
                    mov(X86_TEMP_A,
                        x86_vec_q(modrm.operand.register_index, lane * 2U));
                } else {
                    X86Operand lane_op = modrm.operand;
                    lane_op.displacement += static_cast<int64_t>(lane) * 16LL;
                    emit_load_mem(X86_TEMP_A, lane_op, 64U);
                }
                mov(d_lo, X86_TEMP_A);
                mov(d_hi, X86_TEMP_A);
            } else {
                auto [s_lo, s_hi] =
                    load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
                for (uint32_t h = 0; h < 2U; ++h) {
                    uint8_t in_q = h == 0U ? s_lo : s_hi;
                    uint8_t out_q = h == 0U ? d_lo : d_hi;
                    mov(X86_TEMP_A, in_q);
                    if (odd) {
                        emit("shr " + vm_reg(X86_TEMP_A) + ", 32");
                    }
                    emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                    mov(X86_TEMP_B, X86_TEMP_A);
                    emit("shl " + vm_reg(X86_TEMP_B) + ", 32");
                    emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                    mov(out_q, X86_TEMP_A);
                }
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_unpck_fp(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        bool high = op == 0x15;
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            uint8_t a_q = x86_vec_q(s1, lane * 2U + (high ? 1U : 0U));
            uint8_t b_q = high ? s2_hi : s2_lo;
            uint8_t d_lo = x86_vec_q(dst, lane * 2U);
            uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
            if (enc.p66) {
                mov(X86_TEMP_A, a_q);
                mov(X86_TEMP_B, b_q);
                mov(d_lo, X86_TEMP_A);
                mov(d_hi, X86_TEMP_B);
            } else {
                mov(X86_TEMP_A, a_q);
                emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                mov(X86_TEMP_B, b_q);
                emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
                emit("shl " + vm_reg(X86_TEMP_B) + ", 32");
                emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                mov(X86_TEMP_E, a_q);
                emit("shr " + vm_reg(X86_TEMP_E) + ", 32");
                mov(X86_TEMP_B, b_q);
                emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff00000000");
                emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_B));
                mov(d_lo, X86_TEMP_A);
                mov(d_hi, X86_TEMP_E);
            }
        }
        finish_simd_dst(enc, dst);
    }

    bool try_simd_int_binop(const SimdEnc& enc, uint8_t op) {
        if (!enc.p66) {
            return false;
        }
        struct VecBinOp { uint32_t width_bytes; const char* mnemonic; bool bitwise; };
        VecBinOp spec{0, nullptr, false};
        switch (op) {
            case 0xFC: spec = {1, "add", false}; break;  // PADDB
            case 0xFD: spec = {2, "add", false}; break;  // PADDW
            case 0xFE: spec = {4, "add", false}; break;  // PADDD
            case 0xD4: spec = {8, "add", false}; break;  // PADDQ
            case 0xF8: spec = {1, "sub", false}; break;  // PSUBB
            case 0xF9: spec = {2, "sub", false}; break;  // PSUBW
            case 0xFA: spec = {4, "sub", false}; break;  // PSUBD
            case 0xFB: spec = {8, "sub", false}; break;  // PSUBQ
            case 0xD5: spec = {2, "mul", false}; break;  // PMULLW
            case 0xDB: spec = {0, "and", true};  break;  // PAND
            case 0xEB: spec = {0, "or",  true};  break;  // POR
            case 0xEF: spec = {0, "xor", true};  break;  // PXOR
            default: return false;
        }
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        uint32_t lane_bits = spec.width_bytes * 8U;
        uint64_t lane_mask = bit_mask(lane_bits);
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_D, X86_TEMP_E);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                if (spec.bitwise || spec.width_bytes == 8U) {
                    mov(X86_TEMP_A, a_q);
                    emit(std::string(spec.mnemonic) + " " + vm_reg(X86_TEMP_A) +
                         ", " + vm_reg(b_q));
                    mov(d_q, X86_TEMP_A);
                } else {
                    emit("push " + vm_reg(b_q));
                    emit("push " + vm_reg(a_q));
                    emit("pop " + vm_reg(X86_VAL_REG));
                    emit("pop " + vm_reg(X86_EXTRA_REG));
                    uint32_t elems = 8U / spec.width_bytes;
                    for (uint32_t i = 0; i < elems; ++i) {
                        uint32_t shift = i * lane_bits;
                        mov(X86_TEMP_B, X86_VAL_REG);
                        mov(X86_TEMP_C, X86_EXTRA_REG);
                        if (shift != 0) {
                            emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                                 std::to_string(shift));
                            emit("shr " + vm_reg(X86_TEMP_C) + ", " +
                                 std::to_string(shift));
                        }
                        emit("and " + vm_reg(X86_TEMP_B) + ", " +
                             hex_imm(lane_mask));
                        emit("and " + vm_reg(X86_TEMP_C) + ", " +
                             hex_imm(lane_mask));
                        emit(std::string(spec.mnemonic) + " " +
                             vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
                        emit("and " + vm_reg(X86_TEMP_B) + ", " +
                             hex_imm(lane_mask));
                        if (shift != 0) {
                            emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                                 std::to_string(shift));
                        }
                        if (i == 0U) {
                            mov(X86_TEMP_A, X86_TEMP_B);
                        } else {
                            emit("or " + vm_reg(X86_TEMP_A) + ", " +
                                 vm_reg(X86_TEMP_B));
                        }
                    }
                    mov(d_q, X86_TEMP_A);
                }
            }
        }
        finish_simd_dst(enc, dst);
        return true;
    }

    void emit_simd_bitwise(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        bool is_andn = op == 0x55 || op == 0xDF;
        const char* mnemonic = (op == 0x54 || op == 0xDB) ? "and"
            : ((op == 0x56 || op == 0xEB) ? "or" : "xor");
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                mov(X86_TEMP_A, a_q);
                if (is_andn) {
                    emit("nor " + vm_reg(X86_TEMP_A) + ", 0");
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + vm_reg(b_q));
                } else {
                    emit(std::string(mnemonic) + " " + vm_reg(X86_TEMP_A) +
                         ", " + vm_reg(b_q));
                }
                mov(d_q, X86_TEMP_A);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pmul_hi_udq(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        bool is_signed = op == 0xE5;
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                if (op == 0xF4) {
                    mov(X86_TEMP_A, a_q);
                    emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                    mov(X86_TEMP_B, b_q);
                    emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
                    emit("mul " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                    mov(d_q, X86_TEMP_A);
                } else {
                    mov(vm_reg(X86_TEMP_E), "0");
                    for (uint32_t w = 0; w < 4U; ++w) {
                        uint32_t shift = w * 16U;
                        mov(X86_TEMP_A, a_q);
                        mov(X86_TEMP_B, b_q);
                        if (shift != 0) {
                            emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                                 std::to_string(shift));
                            emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                                 std::to_string(shift));
                        }
                        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffff");
                        emit("and " + vm_reg(X86_TEMP_B) + ", 0xffff");
                        if (is_signed) {
                            sign_extend_vm(X86_TEMP_A, 16U);
                            sign_extend_vm(X86_TEMP_B, 16U);
                        }
                        emit("mul " + vm_reg(X86_TEMP_A) + ", " +
                             vm_reg(X86_TEMP_B));
                        emit("shr " + vm_reg(X86_TEMP_A) + ", 16");
                        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffff");
                        if (shift != 0) {
                            emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                                 std::to_string(shift));
                        }
                        emit("or " + vm_reg(X86_TEMP_E) + ", " +
                             vm_reg(X86_TEMP_A));
                    }
                    mov(d_q, X86_TEMP_E);
                }
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pmulld(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                mov(X86_TEMP_A, a_q);
                emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                mov(X86_TEMP_B, b_q);
                emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
                emit("mul " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                mov(X86_TEMP_E, a_q);
                emit("shr " + vm_reg(X86_TEMP_E) + ", 32");
                mov(X86_TEMP_B, b_q);
                emit("shr " + vm_reg(X86_TEMP_B) + ", 32");
                emit("mul " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_B));
                emit("shl " + vm_reg(X86_TEMP_E) + ", 32");
                emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_E));
                mov(d_q, X86_TEMP_A);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pcmp_int(const SimdEnc& enc, uint32_t lane_bits,
                            bool is_eq) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        uint32_t lanes_per_q = 64U / lane_bits;
        uint64_t lane_mask = bit_mask(lane_bits);
        emit("pushflags");
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                if (lane_bits == 64U) {
                    std::string tag = "PCMPQ_" + hex_u64(pc) + "_" +
                                      std::to_string(lane * 2U + h);
                    emit("cmp " + vm_reg(a_q) + ", " + vm_reg(b_q));
                    mov(vm_reg(d_q), "0");
                    emit(std::string(is_eq ? "je " : "jsgt ") + tag + "_t");
                    emit("jmp " + tag + "_e");
                    emit(tag + "_t:");
                    mov(vm_reg(d_q), "0xffffffffffffffff");
                    emit(tag + "_e:");
                    continue;
                }
                mov(vm_reg(X86_TEMP_E), "0");
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    uint32_t shift = i * lane_bits;
                    mov(X86_TEMP_A, a_q);
                    mov(X86_TEMP_B, b_q);
                    if (shift != 0) {
                        emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(shift));
                        emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(shift));
                    }
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    emit("and " + vm_reg(X86_TEMP_B) + ", " + hex_imm(lane_mask));
                    if (!is_eq) {
                        sign_extend_vm(X86_TEMP_A, lane_bits);
                        sign_extend_vm(X86_TEMP_B, lane_bits);
                    }
                    std::string tag = "PCMP_" + hex_u64(pc) + "_" +
                                      std::to_string(lane * 2U + h) + "_" +
                                      std::to_string(i);
                    emit("cmp " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                    mov(vm_reg(X86_TEMP_A), "0");
                    emit(std::string(is_eq ? "je " : "jsgt ") + tag + "_t");
                    emit("jmp " + tag + "_e");
                    emit(tag + "_t:");
                    mov_imm(X86_TEMP_A, lane_mask);
                    emit(tag + "_e:");
                    if (shift != 0) {
                        emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(shift));
                    }
                    emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_A));
                }
                mov(d_q, X86_TEMP_E);
            }
        }
        emit("popflags");
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pminmax(const SimdEnc& enc, uint32_t lane_bits, bool is_max,
                           bool is_unsigned) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        uint32_t lanes_per_q = 64U / lane_bits;
        uint64_t lane_mask = bit_mask(lane_bits);
        const char* keep_a = is_max ? (is_unsigned ? "jge" : "jsge")
                                    : (is_unsigned ? "jle" : "jsle");
        emit("pushflags");
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                mov(vm_reg(X86_TEMP_E), "0");
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    uint32_t shift = i * lane_bits;
                    mov(X86_TEMP_A, a_q);
                    mov(X86_TEMP_B, b_q);
                    if (shift != 0) {
                        emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(shift));
                        emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(shift));
                    }
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    emit("and " + vm_reg(X86_TEMP_B) + ", " + hex_imm(lane_mask));
                    if (!is_unsigned) {
                        sign_extend_vm(X86_TEMP_A, lane_bits);
                        sign_extend_vm(X86_TEMP_B, lane_bits);
                    }
                    std::string tag = "PMM_" + hex_u64(pc) + "_" +
                                      std::to_string(lane * 2U + h) + "_" +
                                      std::to_string(i);
                    emit("cmp " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                    emit(std::string(keep_a) + " " + tag + "_k");
                    mov(X86_TEMP_A, X86_TEMP_B);
                    emit(tag + "_k:");
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    if (shift != 0) {
                        emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(shift));
                    }
                    emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_A));
                }
                mov(d_q, X86_TEMP_E);
            }
        }
        emit("popflags");
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pshift_imm(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        if (!modrm.operand.is_register) {
            throw Error("packed shift requires XMM register at 0x" +
                        hex_u64(pc));
        }
        uint8_t src = modrm.operand.register_index;
        uint8_t dst = enc.is_vex ? enc.vvvv : src;
        if (op == 0x73 && (modrm.selector == 3U || modrm.selector == 7U)) {
            uint32_t bytes = imm > 16U ? 16U : imm;
            for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
                uint8_t s_lo = x86_vec_q(src, lane * 2U);
                uint8_t s_hi = x86_vec_q(src, lane * 2U + 1U);
                uint8_t d_lo = x86_vec_q(dst, lane * 2U);
                uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
                if (bytes == 16U) {
                    mov(vm_reg(d_lo), "0");
                    mov(vm_reg(d_hi), "0");
                } else if (bytes == 0U) {
                    if (dst != src) {
                        mov(X86_TEMP_A, s_lo);
                        mov(X86_TEMP_B, s_hi);
                        mov(d_lo, X86_TEMP_A);
                        mov(d_hi, X86_TEMP_B);
                    }
                } else if (modrm.selector == 3U) {  // PSRLDQ
                    if (bytes >= 8U) {
                        mov(X86_TEMP_A, s_hi);
                        if (bytes > 8U) {
                            emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                                 std::to_string((bytes - 8U) * 8U));
                        }
                        mov(d_lo, X86_TEMP_A);
                        mov(vm_reg(d_hi), "0");
                    } else {
                        mov(X86_TEMP_A, s_lo);
                        emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(bytes * 8U));
                        mov(X86_TEMP_B, s_hi);
                        emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string((8U - bytes) * 8U));
                        emit("or " + vm_reg(X86_TEMP_A) + ", " +
                             vm_reg(X86_TEMP_B));
                        mov(X86_TEMP_B, s_hi);
                        emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(bytes * 8U));
                        mov(d_lo, X86_TEMP_A);
                        mov(d_hi, X86_TEMP_B);
                    }
                } else {  // PSLLDQ
                    if (bytes >= 8U) {
                        mov(X86_TEMP_B, s_lo);
                        if (bytes > 8U) {
                            emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                                 std::to_string((bytes - 8U) * 8U));
                        }
                        mov(vm_reg(d_lo), "0");
                        mov(d_hi, X86_TEMP_B);
                    } else {
                        mov(X86_TEMP_B, s_hi);
                        emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(bytes * 8U));
                        mov(X86_TEMP_A, s_lo);
                        emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string((8U - bytes) * 8U));
                        emit("or " + vm_reg(X86_TEMP_B) + ", " +
                             vm_reg(X86_TEMP_A));
                        mov(X86_TEMP_A, s_lo);
                        emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(bytes * 8U));
                        mov(d_lo, X86_TEMP_A);
                        mov(d_hi, X86_TEMP_B);
                    }
                }
            }
            finish_simd_dst(enc, dst);
            return;
        }
        if (modrm.selector != 2U && modrm.selector != 4U &&
            modrm.selector != 6U) {
            throw Error("unsupported packed shift selector at 0x" + hex_u64(pc));
        }
        uint32_t lane_bits = op == 0x71 ? 16U : (op == 0x72 ? 32U : 64U);
        uint32_t lanes_per_q = 64U / lane_bits;
        uint64_t lane_mask = bit_mask(lane_bits);
        for (uint32_t q = 0; q < enc.qwords(); ++q) {
            uint8_t s_q = x86_vec_q(src, q);
            uint8_t d_q = x86_vec_q(dst, q);
            mov(vm_reg(X86_TEMP_E), "0");
            for (uint32_t i = 0; i < lanes_per_q; ++i) {
                uint32_t pos = i * lane_bits;
                mov(X86_TEMP_A, s_q);
                if (pos != 0) {
                    emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(pos));
                }
                emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                if (modrm.selector == 6U || modrm.selector == 2U) {
                    if (imm >= lane_bits) {
                        mov(vm_reg(X86_TEMP_A), "0");
                    } else if (imm != 0) {
                        emit(std::string(modrm.selector == 6U ? "shl " : "shr ") +
                             vm_reg(X86_TEMP_A) + ", " + std::to_string(imm));
                    }
                } else {
                    sign_extend_vm(X86_TEMP_A, lane_bits);
                    uint32_t s = imm >= lane_bits ? lane_bits - 1U : imm;
                    if (s != 0) {
                        emit("sar " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(s));
                    }
                }
                emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                if (pos != 0) {
                    emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(pos));
                }
                emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_A));
            }
            mov(d_q, X86_TEMP_E);
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pshuf(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        uint8_t dst = modrm.reg_field;
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s_lo, s_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_D, X86_TEMP_E);
            uint8_t d_lo = x86_vec_q(dst, lane * 2U);
            uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
            if (enc.pF2 || enc.pF3) {
                uint8_t shuf_src = enc.pF2 ? s_lo : s_hi;
                uint8_t copy_src = enc.pF2 ? s_hi : s_lo;
                mov(vm_reg(X86_TEMP_A), "0");
                for (uint32_t w = 0; w < 4U; ++w) {
                    uint32_t s_lane = (imm >> (w * 2U)) & 3U;
                    mov(X86_TEMP_C, shuf_src);
                    if (s_lane != 0) {
                        emit("shr " + vm_reg(X86_TEMP_C) + ", " +
                             std::to_string(s_lane * 16U));
                    }
                    emit("and " + vm_reg(X86_TEMP_C) + ", 0xffff");
                    if (w != 0) {
                        emit("shl " + vm_reg(X86_TEMP_C) + ", " +
                             std::to_string(w * 16U));
                    }
                    emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_C));
                }
                mov(X86_TEMP_B, copy_src);
                mov(d_lo, enc.pF2 ? X86_TEMP_A : X86_TEMP_B);
                mov(d_hi, enc.pF2 ? X86_TEMP_B : X86_TEMP_A);
            } else {
                for (uint32_t w = 0; w < 4U; ++w) {
                    uint32_t s_lane = (imm >> (w * 2U)) & 3U;
                    mov(X86_TEMP_C, s_lane < 2U ? s_lo : s_hi);
                    if ((s_lane & 1U) != 0) {
                        emit("shr " + vm_reg(X86_TEMP_C) + ", 32");
                    }
                    emit("and " + vm_reg(X86_TEMP_C) + ", 0xffffffff");
                    if ((w & 1U) != 0) {
                        emit("shl " + vm_reg(X86_TEMP_C) + ", 32");
                    }
                    uint8_t acc = w < 2U ? X86_TEMP_A : X86_TEMP_B;
                    if ((w & 1U) == 0) {
                        mov(acc, X86_TEMP_C);
                    } else {
                        emit("or " + vm_reg(acc) + ", " + vm_reg(X86_TEMP_C));
                    }
                }
                mov(d_lo, X86_TEMP_A);
                mov(d_hi, X86_TEMP_B);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_shuf_fp(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            uint8_t s1_lo = x86_vec_q(s1, lane * 2U);
            uint8_t s1_hi = x86_vec_q(s1, lane * 2U + 1U);
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_D, X86_TEMP_E);
            uint8_t d_lo = x86_vec_q(dst, lane * 2U);
            uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
            if (enc.p66) {
                uint8_t lane_imm = static_cast<uint8_t>(imm >> (lane * 2U));
                mov(X86_TEMP_A, (lane_imm & 1U) ? s1_hi : s1_lo);
                mov(X86_TEMP_B, (lane_imm & 2U) ? s2_hi : s2_lo);
                mov(d_lo, X86_TEMP_A);
                mov(d_hi, X86_TEMP_B);
            } else {
                auto pick32 = [&](uint8_t lo_q, uint8_t hi_q, uint32_t idx,
                                  uint8_t out_r) {
                    mov(out_r, idx < 2U ? lo_q : hi_q);
                    if ((idx & 1U) != 0) {
                        emit("shr " + vm_reg(out_r) + ", 32");
                    }
                    emit("and " + vm_reg(out_r) + ", 0xffffffff");
                };
                pick32(s1_lo, s1_hi, imm & 3U, X86_TEMP_A);
                pick32(s1_lo, s1_hi, (imm >> 2) & 3U, X86_TEMP_C);
                emit("shl " + vm_reg(X86_TEMP_C) + ", 32");
                emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_C));
                pick32(s2_lo, s2_hi, (imm >> 4) & 3U, X86_TEMP_B);
                pick32(s2_lo, s2_hi, (imm >> 6) & 3U, X86_TEMP_C);
                emit("shl " + vm_reg(X86_TEMP_C) + ", 32");
                emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
                mov(d_lo, X86_TEMP_A);
                mov(d_hi, X86_TEMP_B);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_cmp_fp(const SimdEnc& enc) {
        static constexpr uint8_t kVcmpMask[16] = {
            // bit0=eq, bit1=lt, bit2=gt, bit3=unord
            0x01, 0x02, 0x03, 0x08, 0x0E, 0x0D, 0x0C, 0x07,
            0x09, 0x0A, 0x0B, 0x00, 0x06, 0x05, 0x04, 0x0F,
        };
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        uint8_t mask = kVcmpMask[imm & (enc.is_vex ? 15U : 7U)];
        bool is_double = enc.pF2 || enc.p66;
        uint64_t cmp_sel = is_double ? vm::ext::ArmCmpSD : vm::ext::ArmCmpSS;
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        emit("pushflags");
        auto emit_pred = [&](const std::string& lhs_r, const std::string& rhs_r,
                             const std::string& out_r, uint64_t true_val,
                             int lane_id) {
            if (mask == 0x00) {
                mov(out_r, "0");
                return;
            }
            if (mask == 0x0F) {
                mov(out_r, hex_imm(true_val));
                return;
            }
            std::string tag = "FPC_" + hex_u64(pc) + "_" + std::to_string(lane_id);
            emit("push " + lhs_r);
            emit("push " + rhs_r);
            emit_extop(cmp_sel);
            mov(out_r, "0");
            emit(std::string("jvs ") + ((mask & 8U) ? tag + "_t" : tag + "_e"));
            emit(std::string("je ") + ((mask & 1U) ? tag + "_t" : tag + "_e"));
            emit(std::string("jmi ") + ((mask & 2U) ? tag + "_t" : tag + "_e"));
            emit(std::string("jmp ") + ((mask & 4U) ? tag + "_t" : tag + "_e"));
            emit(tag + "_t:");
            mov(out_r, hex_imm(true_val));
            emit(tag + "_e:");
        };

        if (enc.pF3 || enc.pF2) {
            uint8_t s2_lo = load_scalar_src(modrm.operand, enc.pF2 ? 64U : 32U,
                                            X86_TEMP_A);
            if (enc.pF2) {
                emit_pred(vm_reg(xmm_low_index(s1)), vm_reg(s2_lo),
                          vm_reg(X86_TEMP_D), ~0ULL, 0);
            } else {
                mov(X86_TEMP_B, xmm_low_index(s1));
                emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
                if (s2_lo != X86_TEMP_A) {
                    mov(X86_TEMP_A, s2_lo);
                }
                emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                emit_pred(vm_reg(X86_TEMP_B), vm_reg(X86_TEMP_A),
                          vm_reg(X86_TEMP_D), 0xFFFFFFFFULL, 0);
            }
            emit("popflags");
            emit_scalar_merge(enc, dst, s1, X86_TEMP_D, enc.pF3);
            return;
        }

        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            uint8_t s1_lo = x86_vec_q(s1, lane * 2U);
            uint8_t s1_hi = x86_vec_q(s1, lane * 2U + 1U);
            uint8_t d_lo = x86_vec_q(dst, lane * 2U);
            uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
            if (is_double) {
                emit_pred(vm_reg(s1_lo), vm_reg(s2_lo), vm_reg(X86_TEMP_E),
                          ~0ULL, static_cast<int>(lane * 2U));
                emit_pred(vm_reg(s1_hi), vm_reg(s2_hi), vm_reg(d_hi), ~0ULL,
                          static_cast<int>(lane * 2U + 1U));
                mov(d_lo, X86_TEMP_E);
            } else {
                auto cmp_pair = [&](uint8_t a_q, uint8_t b_q,
                                    const std::string& out_r, int base_id) {
                    mov(X86_TEMP_A, a_q);
                    emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                    mov(X86_TEMP_B, b_q);
                    emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
                    emit_pred(vm_reg(X86_TEMP_A), vm_reg(X86_TEMP_B),
                              vm_reg(X86_VAL_REG), 0xFFFFFFFFULL, base_id);
                    mov(X86_TEMP_A, a_q);
                    emit("shr " + vm_reg(X86_TEMP_A) + ", 32");
                    mov(X86_TEMP_B, b_q);
                    emit("shr " + vm_reg(X86_TEMP_B) + ", 32");
                    emit_pred(vm_reg(X86_TEMP_A), vm_reg(X86_TEMP_B),
                              vm_reg(X86_EXTRA_REG), 0xFFFFFFFFULL, base_id + 1);
                    emit("shl " + vm_reg(X86_EXTRA_REG) + ", 32");
                    emit("or " + vm_reg(X86_VAL_REG) + ", " +
                         vm_reg(X86_EXTRA_REG));
                    mov(out_r, vm_reg(X86_VAL_REG));
                };
                cmp_pair(s1_lo, s2_lo, vm_reg(X86_TEMP_E),
                         static_cast<int>(lane * 4U));
                cmp_pair(s1_hi, s2_hi, vm_reg(d_hi),
                         static_cast<int>(lane * 4U + 2U));
                mov(d_lo, X86_TEMP_E);
            }
        }
        emit("popflags");
        finish_simd_dst(enc, dst);
    }

    void emit_simd_punpck(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        if (op == 0x6C || op == 0x6D) {
            bool high = op == 0x6D;
            for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
                auto [s2_lo, s2_hi] =
                    load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
                mov(X86_TEMP_A, x86_vec_q(s1, lane * 2U + (high ? 1U : 0U)));
                mov(X86_TEMP_B, high ? s2_hi : s2_lo);
                mov(x86_vec_q(dst, lane * 2U), X86_TEMP_A);
                mov(x86_vec_q(dst, lane * 2U + 1U), X86_TEMP_B);
            }
        } else {
            bool high = op >= 0x68;
            uint32_t lane_bits = 8U << (op & 3U);
            uint64_t lane_mask = bit_mask(lane_bits);
            uint32_t pairs_per_q = (64U / lane_bits) / 2U;
            for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
                auto [s2_lo, s2_hi] =
                    load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
                mov(X86_VAL_REG, x86_vec_q(s1, lane * 2U + (high ? 1U : 0U)));
                mov(X86_EXTRA_REG, high ? s2_hi : s2_lo);
                for (uint32_t half = 0; half < 2U; ++half) {
                    mov(vm_reg(X86_TEMP_E), "0");
                    for (uint32_t p = 0; p < pairs_per_q; ++p) {
                        uint32_t in_shift = (half * pairs_per_q + p) * lane_bits;
                        mov(X86_TEMP_A, X86_VAL_REG);
                        mov(X86_TEMP_B, X86_EXTRA_REG);
                        if (in_shift != 0) {
                            emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                                 std::to_string(in_shift));
                            emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                                 std::to_string(in_shift));
                        }
                        emit("and " + vm_reg(X86_TEMP_A) + ", " +
                             hex_imm(lane_mask));
                        emit("and " + vm_reg(X86_TEMP_B) + ", " +
                             hex_imm(lane_mask));
                        uint32_t out_a = p * 2U * lane_bits;
                        uint32_t out_b = (p * 2U + 1U) * lane_bits;
                        if (out_a != 0) {
                            emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                                 std::to_string(out_a));
                        }
                        emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(out_b));
                        emit("or " + vm_reg(X86_TEMP_E) + ", " +
                             vm_reg(X86_TEMP_A));
                        emit("or " + vm_reg(X86_TEMP_E) + ", " +
                             vm_reg(X86_TEMP_B));
                    }
                    mov(x86_vec_q(dst, lane * 2U + half), X86_TEMP_E);
                }
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_packssdw(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        uint32_t lane_counter = 0;
        auto emit_pack = [&](uint8_t src_q, bool high_dword, uint8_t dest_r,
                             uint32_t out_shift) {
            std::string tag = "PACKSSDW_" + hex_u64(pc) + "_" +
                              std::to_string(lane_counter++);
            mov(X86_TEMP_C, src_q);
            if (!high_dword) {
                emit("shl " + vm_reg(X86_TEMP_C) + ", 32");
            }
            emit("sar " + vm_reg(X86_TEMP_C) + ", 32");
            mov(vm_reg(X86_TEMP_D), "0x7fff");
            emit("cmp " + vm_reg(X86_TEMP_C) + ", " + vm_reg(X86_TEMP_D));
            emit("jsle " + tag + "_lo");
            mov(X86_TEMP_C, X86_TEMP_D);
            emit("jmp " + tag + "_done");
            emit(tag + "_lo:");
            mov(vm_reg(X86_TEMP_D), "0xffffffffffff8000");
            emit("cmp " + vm_reg(X86_TEMP_C) + ", " + vm_reg(X86_TEMP_D));
            emit("jsge " + tag + "_done");
            mov(X86_TEMP_C, X86_TEMP_D);
            emit(tag + "_done:");
            emit("and " + vm_reg(X86_TEMP_C) + ", 0xffff");
            if (out_shift != 0) {
                emit("shl " + vm_reg(X86_TEMP_C) + ", " +
                     std::to_string(out_shift));
            }
            emit("or " + vm_reg(dest_r) + ", " + vm_reg(X86_TEMP_C));
        };
        emit("pushflags");
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            uint8_t s1_lo = x86_vec_q(s1, lane * 2U);
            uint8_t s1_hi = x86_vec_q(s1, lane * 2U + 1U);
            mov(vm_reg(X86_TEMP_A), "0");
            mov(vm_reg(X86_TEMP_B), "0");
            emit_pack(s1_lo, false, X86_TEMP_A, 0);
            emit_pack(s1_lo, true,  X86_TEMP_A, 16);
            emit_pack(s1_hi, false, X86_TEMP_A, 32);
            emit_pack(s1_hi, true,  X86_TEMP_A, 48);
            if (modrm.operand.is_register) {
                uint8_t s2_lo = x86_vec_q(modrm.operand.register_index, lane * 2U);
                uint8_t s2_hi = x86_vec_q(modrm.operand.register_index, lane * 2U + 1U);
                emit_pack(s2_lo, false, X86_TEMP_B, 0);
                emit_pack(s2_lo, true,  X86_TEMP_B, 16);
                emit_pack(s2_hi, false, X86_TEMP_B, 32);
                emit_pack(s2_hi, true,  X86_TEMP_B, 48);
            } else {
                X86Operand op_lo = modrm.operand;
                op_lo.displacement += static_cast<int64_t>(lane) * 16LL;
                emit_load_mem(X86_TEMP_E, op_lo, 64U);
                emit_pack(X86_TEMP_E, false, X86_TEMP_B, 0);
                emit_pack(X86_TEMP_E, true,  X86_TEMP_B, 16);
                X86Operand op_hi = op_lo;
                op_hi.displacement += 8;
                emit_load_mem(X86_TEMP_E, op_hi, 64U);
                emit_pack(X86_TEMP_E, false, X86_TEMP_B, 32);
                emit_pack(X86_TEMP_E, true,  X86_TEMP_B, 48);
            }
            mov(x86_vec_q(dst, lane * 2U), X86_TEMP_A);
            mov(x86_vec_q(dst, lane * 2U + 1U), X86_TEMP_B);
        }
        emit("popflags");
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pmovmskb(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        if (enc.is_vex && !modrm.operand.is_register) {
            throw Error("VPMOVMSKB requires register at 0x" + hex_u64(pc));
        }
        uint32_t total_bytes = enc.l ? 32U : 16U;
        uint8_t src_q[4] = {};
        if (modrm.operand.is_register) {
            for (uint32_t q = 0; q < enc.qwords(); ++q) {
                src_q[q] = x86_vec_q(modrm.operand.register_index, q);
            }
        } else {
            emit_load_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
            src_q[0] = X86_TEMP_C;
            src_q[1] = X86_TEMP_D;
        }
        mov(vm_reg(X86_TEMP_A), "0");
        for (uint32_t bi = 0; bi < total_bytes; ++bi) {
            mov(X86_TEMP_B, src_q[bi / 8U]);
            emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                 std::to_string((bi & 7U) * 8U + 7U));
            emit("and " + vm_reg(X86_TEMP_B) + ", 1");
            if (bi != 0U) {
                emit("shl " + vm_reg(X86_TEMP_B) + ", " + std::to_string(bi));
            }
            emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
        }
        emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), 32U);
    }

    void emit_simd_movd_movq(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint32_t width = enc.w ? 64U : 32U;
        if (op == 0x6E) {
            emit_read_operand(modrm.operand, width, X86_VAL_REG, true);
            uint8_t dst = modrm.reg_field;
            mov(xmm_low_index(dst), X86_VAL_REG);
            mov(vm_reg(xmm_high_index(dst)), "0");
            if (enc.is_vex) {
                emit_zero_ymm_upper(dst);
            }
        } else if (op == 0x7E) {
            if (enc.pF3) {
                uint8_t dst = modrm.reg_field;
                if (modrm.operand.is_register) {
                    mov(xmm_low_index(dst),
                        xmm_low_index(modrm.operand.register_index));
                } else {
                    emit_load_mem(xmm_low_index(dst), modrm.operand, 64U);
                }
                mov(vm_reg(xmm_high_index(dst)), "0");
                if (enc.is_vex) {
                    emit_zero_ymm_upper(dst);
                }
            } else if (enc.p66) {
                uint8_t src_lo = xmm_low_index(modrm.reg_field);
                if (modrm.operand.is_register) {
                    emit_write_reg(modrm.operand.register_index, vm_reg(src_lo),
                                   width);
                } else {
                    emit_store_mem(src_lo, modrm.operand, width);
                }
            } else {
                throw Error("unsupported x86-64 0F 7E form at 0x" + hex_u64(pc));
            }
        } else {  // 0xD6 MOVQ/VMOVQ xmm/m64, xmm
            uint8_t src_lo = xmm_low_index(modrm.reg_field);
            if (modrm.operand.is_register) {
                uint8_t dst = modrm.operand.register_index;
                mov(xmm_low_index(dst), src_lo);
                mov(vm_reg(xmm_high_index(dst)), "0");
                if (enc.is_vex) {
                    emit_zero_ymm_upper(dst);
                }
            } else {
                emit_store_mem(src_lo, modrm.operand, 64U);
            }
        }
    }

    void emit_simd_fp_arith(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        struct FpSel { uint8_t op; uint64_t ss; uint64_t sd; uint64_t p2f; };
        static constexpr FpSel kFpOps[] = {
            {0x58, vm::ext::AddSS,  vm::ext::AddSD,  vm::ext::Add2F},
            {0x59, vm::ext::MulSS,  vm::ext::MulSD,  vm::ext::Mul2F},
            {0x5C, vm::ext::SubSS,  vm::ext::SubSD,  vm::ext::Sub2F},
            {0x5E, vm::ext::DivSS,  vm::ext::DivSD,  vm::ext::Div2F},
            {0x5D, vm::ext::MinSS,  vm::ext::MinSD,  vm::ext::Min2F},
            {0x5F, vm::ext::MaxSS,  vm::ext::MaxSD,  vm::ext::Max2F},
            {0x51, vm::ext::SqrtSS, vm::ext::SqrtSD, vm::ext::Sqrt2F},
        };
        FpSel sel = kFpOps[6];
        for (const FpSel& e : kFpOps) {
            if (e.op == op) {
                sel = e;
                break;
            }
        }
        bool is_unary = op == 0x51;
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        if (enc.pF3 || enc.pF2) {
            uint8_t s2_lo = load_scalar_src(modrm.operand, enc.pF3 ? 32U : 64U,
                                            X86_TEMP_A);
            if (!is_unary) {
                emit("push " + vm_reg(xmm_low_index(s1)));
            }
            emit("push " + vm_reg(s2_lo));
            emit_extop(enc.pF3 ? sel.ss : sel.sd);
            emit("pop " + vm_reg(X86_TEMP_D));
            emit_scalar_merge(enc, dst, s1, X86_TEMP_D, enc.pF3);
            return;
        }
        if (!enc.none() && !enc.p66) {
            throw Error("unsupported SSE prefix combination at 0x" +
                        hex_u64(pc));
        }
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_A, X86_TEMP_B);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t s1_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t s2_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                if (enc.none()) {  // Packed single (2x f32 per qword)
                    emit("push " + vm_reg(is_unary ? s2_q : s1_q));
                    emit("push " + vm_reg(s2_q));
                    emit_extop(sel.p2f);
                    emit("pop " + vm_reg(d_q));
                } else {  // Packed double
                    if (!is_unary) {
                        emit("push " + vm_reg(s1_q));
                    }
                    emit("push " + vm_reg(s2_q));
                    emit_extop(sel.sd);
                    emit("pop " + vm_reg(d_q));
                }
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_comi(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        bool is_double = enc.p66 || enc.pF2;
        uint8_t s2_lo = load_scalar_src(modrm.operand, is_double ? 64U : 32U,
                                        X86_TEMP_A);
        emit("push " + vm_reg(xmm_low_index(modrm.reg_field)));
        emit("push " + vm_reg(s2_lo));
        emit_extop(is_double ? vm::ext::CmpSD : vm::ext::CmpSS);
    }

    void emit_narrow_2d_to_2s(const SimdEnc& enc, const ModRmDecoded& modrm,
                              uint64_t selector) {
        uint8_t dst = modrm.reg_field;
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s_lo, s_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            emit("push " + vm_reg(s_lo));
            emit_extop(selector);
            emit("pop " + vm_reg(X86_TEMP_A));
            emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
            emit("push " + vm_reg(s_hi));
            emit_extop(selector);
            emit("pop " + vm_reg(X86_TEMP_B));
            emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
            emit("shl " + vm_reg(X86_TEMP_B) + ", 32");
            emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
            emit("push " + vm_reg(X86_TEMP_A));
        }
        if (enc.l) {
            emit("pop " + vm_reg(xmm_high_index(dst)));
            emit("pop " + vm_reg(xmm_low_index(dst)));
        } else {
            emit("pop " + vm_reg(xmm_low_index(dst)));
            mov(vm_reg(xmm_high_index(dst)), "0");
        }
        if (enc.is_vex) {
            emit_zero_ymm_upper(dst);
        }
    }

    void emit_widen_2s_to_2d(const SimdEnc& enc, const ModRmDecoded& modrm,
                             uint64_t selector) {
        uint8_t dst = modrm.reg_field;
        if (modrm.operand.is_register) {
            for (uint32_t i = 0; i < enc.lanes(); ++i) {
                emit("push " + vm_reg(x86_vec_q(modrm.operand.register_index, i)));
            }
        } else if (enc.l) {
            emit_load_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
            emit("push " + vm_reg(X86_TEMP_C));
            emit("push " + vm_reg(X86_TEMP_D));
        } else {
            emit_load_mem(X86_TEMP_C, modrm.operand, 64U);
            emit("push " + vm_reg(X86_TEMP_C));
        }
        for (int i = static_cast<int>(enc.lanes()) - 1; i >= 0; --i) {
            emit("pop " + vm_reg(X86_TEMP_C));
            mov(X86_TEMP_A, X86_TEMP_C);
            emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
            mov(X86_TEMP_B, X86_TEMP_C);
            emit("shr " + vm_reg(X86_TEMP_B) + ", 32");
            emit("push " + vm_reg(X86_TEMP_A));
            emit_extop(selector);
            emit("pop " + vm_reg(x86_vec_q(dst, static_cast<uint32_t>(i) * 2U)));
            emit("push " + vm_reg(X86_TEMP_B));
            emit_extop(selector);
            emit("pop " +
                 vm_reg(x86_vec_q(dst, static_cast<uint32_t>(i) * 2U + 1U)));
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_cvt(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        if (op == 0x5A) {
            if (enc.pF3 || enc.pF2) {
                bool to_double = enc.pF3;
                uint8_t s2_lo = load_scalar_src(
                    modrm.operand, to_double ? 32U : 64U, X86_TEMP_A);
                emit("push " + vm_reg(s2_lo));
                emit_extop(to_double ? vm::ext::CvtSS2SD : vm::ext::CvtSD2SS);
                emit("pop " + vm_reg(X86_TEMP_D));
                emit_scalar_merge(enc, dst, enc.src1(dst), X86_TEMP_D,
                                  !to_double);
            } else if (enc.p66) {
                emit_narrow_2d_to_2s(enc, modrm, vm::ext::CvtSD2SS);
            } else {
                emit_widen_2s_to_2d(enc, modrm, vm::ext::CvtSS2SD);
            }
        } else if (op == 0xE6) {
            if (enc.pF3) {
                emit_widen_2s_to_2d(enc, modrm, vm::ext::Cvtsi2SD32);
            } else {
                emit_narrow_2d_to_2s(
                    enc, modrm,
                    enc.p66 ? vm::ext::CvttSD2SI32 : vm::ext::CvtSD2SI32);
            }
        } else if (op == 0x5B) {
            uint64_t sel = enc.pF3 ? vm::ext::CvttSS2SI32
                : (enc.p66 ? vm::ext::CvtSS2SI32 : vm::ext::Cvtsi2SS32);
            for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
                auto [s_lo, s_hi] =
                    load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
                emit_pair32_unary_extop(s_lo, vm_reg(X86_TEMP_E), sel);
                emit_pair32_unary_extop(
                    s_hi, vm_reg(x86_vec_q(dst, lane * 2U + 1U)), sel);
                mov(x86_vec_q(dst, lane * 2U), X86_TEMP_E);
            }
            finish_simd_dst(enc, dst);
        } else if (op == 0x2A) {
            if (!enc.pF3 && !enc.pF2) {
                throw Error("unsupported CVTSI2 form at 0x" + hex_u64(pc));
            }
            uint32_t width = enc.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            uint64_t sel = enc.pF3
                ? (enc.w ? vm::ext::Cvtsi2SS64 : vm::ext::Cvtsi2SS32)
                : (enc.w ? vm::ext::Cvtsi2SD64 : vm::ext::Cvtsi2SD32);
            emit("push " + vm_reg(X86_TEMP_A));
            emit_extop(sel);
            emit("pop " + vm_reg(X86_TEMP_D));
            emit_scalar_merge(enc, dst, enc.src1(dst), X86_TEMP_D, enc.pF3);
        } else {  // 0x2C / 0x2D
            if (!enc.pF3 && !enc.pF2) {
                throw Error("unsupported CVT round form at 0x" + hex_u64(pc));
            }
            uint8_t s_lo = load_scalar_src(modrm.operand, enc.pF3 ? 32U : 64U,
                                           X86_TEMP_A);
            static constexpr uint64_t kCvt2Si[2][2][2] = {
                {{vm::ext::CvttSS2SI32, vm::ext::CvttSS2SI64},
                 {vm::ext::CvttSD2SI32, vm::ext::CvttSD2SI64}},
                {{vm::ext::CvtSS2SI32,  vm::ext::CvtSS2SI64},
                 {vm::ext::CvtSD2SI32,  vm::ext::CvtSD2SI64}},
            };
            emit("push " + vm_reg(s_lo));
            emit_extop(kCvt2Si[op == 0x2D][enc.pF2][enc.w]);
            emit("pop " + vm_reg(X86_TEMP_D));
            emit_write_reg(dst, vm_reg(X86_TEMP_D), enc.w ? 64U : 32U);
        }
    }

    void emit_simd_pabs(const SimdEnc& enc, uint32_t lane_bits) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint32_t lanes_per_q = 64U / lane_bits;
        uint64_t lane_mask = bit_mask(lane_bits);
        uint32_t ext = 64U - lane_bits;
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s_lo, s_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t s_q = h == 0U ? s_lo : s_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                mov(vm_reg(X86_TEMP_E), "0");
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    uint32_t shift = i * lane_bits;
                    mov(X86_TEMP_A, s_q);
                    if (shift != 0) {
                        emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(shift));
                    }
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    mov(X86_TEMP_B, X86_TEMP_A);
                    emit("shl " + vm_reg(X86_TEMP_B) + ", " + std::to_string(ext));
                    emit("sar " + vm_reg(X86_TEMP_B) + ", 63");
                    emit("xor " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                    emit("sub " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    if (shift != 0) {
                        emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(shift));
                    }
                    emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_A));
                }
                mov(d_q, X86_TEMP_E);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_pmov_ext(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        bool is_signed = op < 0x30;
        uint8_t variant = static_cast<uint8_t>(op & 0x0FU);
        static constexpr uint32_t kSrcBits[6] = {8, 8, 8, 16, 16, 32};
        static constexpr uint32_t kDstBits[6] = {16, 32, 64, 32, 64, 64};
        uint32_t src_bits = kSrcBits[variant];
        uint32_t dst_bits = kDstBits[variant];
        uint32_t total_dst_bits = enc.l ? 256U : 128U;
        uint32_t mem_bits = (total_dst_bits / dst_bits) * src_bits;
        uint64_t src_mask = bit_mask(src_bits);
        uint64_t dst_mask = bit_mask(dst_bits);
        if (modrm.operand.is_register) {
            uint8_t sr = modrm.operand.register_index;
            mov(X86_TEMP_C, xmm_low_index(sr));
            mov(X86_TEMP_D, xmm_high_index(sr));
        } else if (mem_bits == 128U) {
            emit_load_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
        } else {
            emit_load_mem(X86_TEMP_C, modrm.operand, mem_bits);
            mov(vm_reg(X86_TEMP_D), "0");
        }
        uint8_t dst = modrm.reg_field;
        uint32_t lanes_per_dst_q = 64U / dst_bits;
        for (uint32_t q = 0; q < enc.qwords(); ++q) {
            mov(vm_reg(X86_TEMP_E), "0");
            for (uint32_t i = 0; i < lanes_per_dst_q; ++i) {
                uint32_t bit_off = (q * lanes_per_dst_q + i) * src_bits;
                uint8_t src_q = bit_off < 64U ? X86_TEMP_C : X86_TEMP_D;
                uint32_t in_shift = bit_off & 63U;
                mov(X86_TEMP_A, src_q);
                if (in_shift != 0) {
                    emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(in_shift));
                }
                emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(src_mask));
                if (is_signed) {
                    sign_extend_vm(X86_TEMP_A, src_bits);
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(dst_mask));
                }
                uint32_t out_shift = i * dst_bits;
                if (out_shift != 0) {
                    emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(out_shift));
                }
                emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_A));
            }
            mov(x86_vec_q(dst, q), X86_TEMP_E);
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_ptest(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        mov(vm_reg(X86_TEMP_A), "0");
        mov(vm_reg(X86_TEMP_B), "0");
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s_lo, s_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                uint8_t s_q = h == 0U ? s_lo : s_hi;
                mov(X86_TEMP_E, d_q);
                emit("and " + vm_reg(X86_TEMP_E) + ", " + vm_reg(s_q));
                emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_E));
                mov(X86_TEMP_E, d_q);
                emit("nor " + vm_reg(X86_TEMP_E) + ", 0");
                emit("and " + vm_reg(X86_TEMP_E) + ", " + vm_reg(s_q));
                emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_E));
            }
        }
        std::string tag = "PTEST_" + hex_u64(pc);
        mov(vm_reg(X86_TEMP_C), "0");
        emit("cmp " + vm_reg(X86_TEMP_A) + ", 0");
        emit("jne " + tag + "_nz");
        emit("or " + vm_reg(X86_TEMP_C) + ", 4");
        emit(tag + "_nz:");
        emit("cmp " + vm_reg(X86_TEMP_B) + ", 0");
        emit("jne " + tag + "_nc");
        emit("or " + vm_reg(X86_TEMP_C) + ", 1");
        emit(tag + "_nc:");
        emit("push " + vm_reg(X86_TEMP_C));
        emit("popflags");
    }

    void emit_simd_round(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        bool is_scalar = op == 0x0A || op == 0x0B;
        bool is_single = op == 0x08 || op == 0x0A;
        uint64_t sel = (is_single ? vm::ext::RoundSSNearest
                                  : vm::ext::RoundSDNearest) + (imm & 3U);
        uint8_t dst = modrm.reg_field;
        if (is_scalar) {
            uint8_t s_lo = load_scalar_src(
                modrm.operand, is_single ? 32U : 64U, X86_TEMP_A);
            emit("push " + vm_reg(s_lo));
            emit_extop(sel);
            emit("pop " + vm_reg(X86_TEMP_D));
            emit_scalar_merge(enc, dst, enc.src1(dst), X86_TEMP_D, is_single);
            return;
        }
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s_lo, s_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            uint8_t d_lo = x86_vec_q(dst, lane * 2U);
            uint8_t d_hi = x86_vec_q(dst, lane * 2U + 1U);
            if (!is_single) {
                emit("push " + vm_reg(s_lo));
                emit_extop(sel);
                emit("pop " + vm_reg(X86_TEMP_A));
                emit("push " + vm_reg(s_hi));
                emit_extop(sel);
                emit("pop " + vm_reg(d_hi));
                mov(d_lo, X86_TEMP_A);
            } else {
                emit_pair32_unary_extop(s_lo, vm_reg(X86_TEMP_E), sel);
                emit_pair32_unary_extop(s_hi, vm_reg(d_hi), sel);
                mov(d_lo, X86_TEMP_E);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_blend_imm(const SimdEnc& enc, uint8_t op) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        uint32_t lane_bits = op == 0x0D ? 64U : (op == 0x0C ? 32U : 16U);
        uint32_t lanes_per_q = 64U / lane_bits;
        uint64_t lane_mask = bit_mask(lane_bits);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            uint8_t lane_imm = op == 0x0E
                ? imm
                : static_cast<uint8_t>(imm >> (lane * (128U / lane_bits)));
            for (uint32_t h = 0; h < 2U; ++h) {
                uint64_t take_src = 0;
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    if ((lane_imm >> (h * lanes_per_q + i)) & 1U) {
                        take_src |= lane_mask << (i * lane_bits);
                    }
                }
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                mov(X86_TEMP_A, b_q);
                emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(take_src));
                mov(X86_TEMP_B, a_q);
                emit("and " + vm_reg(X86_TEMP_B) + ", " + hex_imm(~take_src));
                emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                mov(d_q, X86_TEMP_A);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_blendv(const SimdEnc& enc, uint32_t lane_bits,
                          uint8_t mask_reg, const ModRmDecoded& modrm) {
        uint32_t lanes_per_q = 64U / lane_bits;
        uint64_t lane_mask = bit_mask(lane_bits);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            for (uint32_t h = 0; h < 2U; ++h) {
                uint8_t a_q = x86_vec_q(s1, lane * 2U + h);
                uint8_t b_q = h == 0U ? s2_lo : s2_hi;
                uint8_t m_q = x86_vec_q(mask_reg, lane * 2U + h);
                uint8_t d_q = x86_vec_q(dst, lane * 2U + h);
                mov(vm_reg(X86_TEMP_E), "0");
                for (uint32_t i = 0; i < lanes_per_q; ++i) {
                    uint32_t shift = i * lane_bits;
                    mov(X86_TEMP_A, m_q);
                    uint32_t top_shift = 64U - (shift + lane_bits);
                    if (top_shift != 0) {
                        emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(top_shift));
                    }
                    emit("sar " + vm_reg(X86_TEMP_A) + ", 63");
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    mov(X86_TEMP_B, b_q);
                    if (shift != 0) {
                        emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(shift));
                    }
                    emit("and " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_A));
                    emit("nor " + vm_reg(X86_TEMP_A) + ", 0");
                    emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(lane_mask));
                    mov(X86_VAL_REG, a_q);
                    if (shift != 0) {
                        emit("shr " + vm_reg(X86_VAL_REG) + ", " +
                             std::to_string(shift));
                    }
                    emit("and " + vm_reg(X86_VAL_REG) + ", " + vm_reg(X86_TEMP_A));
                    emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_VAL_REG));
                    if (shift != 0) {
                        emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(shift));
                    }
                    emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_B));
                }
                mov(d_q, X86_TEMP_E);
            }
        }
        finish_simd_dst(enc, dst);
    }

    void emit_simd_insertps(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t imm = fetch_u8();
        if (modrm.operand.is_register) {
            uint32_t count_s = (imm >> 6) & 3U;
            mov(X86_TEMP_A,
                count_s < 2U ? xmm_low_index(modrm.operand.register_index)
                             : xmm_high_index(modrm.operand.register_index));
            if ((count_s & 1U) != 0) {
                emit("shr " + vm_reg(X86_TEMP_A) + ", 32");
            }
        } else {
            emit_load_mem(X86_TEMP_A, modrm.operand, 32U);
        }
        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        if (dst != s1) {
            mov(xmm_low_index(dst), xmm_low_index(s1));
            mov(xmm_high_index(dst), xmm_high_index(s1));
        }
        uint32_t count_d = (imm >> 4) & 3U;
        uint8_t target_q = count_d < 2U ? xmm_low_index(dst)
                                        : xmm_high_index(dst);
        uint64_t keep_mask = (count_d & 1U) == 0U ? 0xFFFFFFFF00000000ULL
                                                  : 0x00000000FFFFFFFFULL;
        if ((count_d & 1U) != 0) {
            emit("shl " + vm_reg(X86_TEMP_A) + ", 32");
        }
        emit("and " + vm_reg(target_q) + ", " + hex_imm(keep_mask));
        emit("or " + vm_reg(target_q) + ", " + vm_reg(X86_TEMP_A));
        uint64_t lo_keep = ~0ULL;
        uint64_t hi_keep = ~0ULL;
        if (imm & 1U) lo_keep &= 0xFFFFFFFF00000000ULL;
        if (imm & 2U) lo_keep &= 0x00000000FFFFFFFFULL;
        if (imm & 4U) hi_keep &= 0xFFFFFFFF00000000ULL;
        if (imm & 8U) hi_keep &= 0x00000000FFFFFFFFULL;
        if (lo_keep != ~0ULL) {
            emit("and " + vm_reg(xmm_low_index(dst)) + ", " + hex_imm(lo_keep));
        }
        if (hi_keep != ~0ULL) {
            emit("and " + vm_reg(xmm_high_index(dst)) + ", " + hex_imm(hi_keep));
        }
        if (enc.is_vex) {
            emit_zero_ymm_upper(dst);
        }
    }

    // -----------------------------------------------------------------------
    // Two-byte 0F (including 0F 38 / 0F 3A) decoder
    // -----------------------------------------------------------------------
    X86DecodedInstruction decode_0f() {
        uint8_t second = fetch_u8();
        SimdEnc sse{false, prefix66, prefixF2, prefixF3,
                    (rex & 8U) != 0U, false, 0, rex};

        if (second == 0x01) {
            uint8_t third = byte_at(pc + len);
            if (third == 0xD0) {  // XGETBV
                (void)fetch_u8();
                emit("push r1");
                emit_extop(vm::ext::XGetBv);
                emit("pop r2");
                emit("pop r0");
                return finish();
            }
            if (third == 0xF9) {  // RDTSCP
                (void)fetch_u8();
                emit_extop(vm::ext::RdTsc);
                emit("pop r2");
                emit("pop r0");
                mov_imm(1U, 0);
                return finish();
            }
            throw Error("unsupported 0F 01 opcode 0x" + hex_u64(third) +
                        " at 0x" + hex_u64(pc));
        }
        if (second == 0x0D || (second >= 0x18 && second <= 0x1D)) {
            // PREFETCHW (0F 0D), PREFETCH* (0F 18), and hint NOPs (0F 19..1D).
            parse_modrm(rex);
            emit("nop");
            return finish();
        }
        if (second == 0x1E) {
            if (prefixF3 && byte_at(pc + len) == 0xFA) {
                (void)fetch_u8();
                emit("nop");  // ENDBR64
                return finish();
            }
            parse_modrm(rex);
            emit("nop");  // multi-byte NOP hint
            return finish();
        }
        if (second == 0x1F) {
            parse_modrm(rex);
            emit("nop");
            return finish();
        }
        if (second == 0x0B) {
            emit("trap");  // UD2
            return finish();
        }
        if (second == 0x31) {  // RDTSC
            emit_extop(vm::ext::RdTsc);
            emit("pop r2");
            emit("pop r0");
            return finish();
        }
        if (second == 0xA2) {  // CPUID
            emit("push r0");
            emit("push r1");
            emit_extop(vm::ext::CpuId);
            emit("pop r2");
            emit("pop r1");
            emit("pop r3");
            emit("pop r0");
            return finish();
        }
        if (second == 0xAE) {  // LDMXCSR / STMXCSR / MFENCE / LFENCE / SFENCE / CLFLUSH
            ModRmDecoded modrm = parse_modrm(rex);
            if (!modrm.operand.is_register && modrm.selector == 2U) {
                emit("nop");  // LDMXCSR
                return finish();
            }
            if (!modrm.operand.is_register && modrm.selector == 3U) {
                mov_imm(X86_VAL_REG, 0x1F80ULL);  // default MXCSR
                emit_store_mem(X86_VAL_REG, modrm.operand, 32U);
                return finish();
            }
            if ((modrm.operand.is_register &&
                 modrm.selector >= 5U && modrm.selector <= 7U) ||
                (!modrm.operand.is_register && modrm.selector == 7U)) {
                emit_extop(vm::ext::atomic_selector(vm::ext::AtomicFence, 8));
                return finish();
            }
            throw Error("unsupported 0F AE selector at 0x" + hex_u64(pc));
        }

        // BSWAP r32/r64 (0F C8..CF).
        if (second >= 0xC8 && second <= 0xCF) {
            uint8_t reg = static_cast<uint8_t>(
                (second - 0xC8) | ((rex & 1U) ? 8U : 0U));
            bool is_64 = (rex & 8U) != 0U;
            uint32_t width_bytes = is_64 ? 8U : 4U;
            mov(X86_TEMP_A, reg);
            if (!is_64) {
                emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
            }
            mov(vm_reg(X86_TEMP_C), "0");
            for (uint32_t i = 0; i < width_bytes; ++i) {
                mov(X86_TEMP_B, X86_TEMP_A);
                if (i != 0) {
                    emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                         std::to_string(i * 8U));
                }
                emit("and " + vm_reg(X86_TEMP_B) + ", 0xff");
                uint32_t out_shift = (width_bytes - 1U - i) * 8U;
                if (out_shift != 0) {
                    emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                         std::to_string(out_shift));
                }
                emit("or " + vm_reg(X86_TEMP_C) + ", " + vm_reg(X86_TEMP_B));
            }
            emit_write_reg(reg, vm_reg(X86_TEMP_C), is_64 ? 64U : 32U);
            return finish();
        }

        // POPCNT r, r/m (F3 0F B8).
        if (second == 0xB8 && prefixF3) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = operand_size;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            std::string tag = "POPCNT_" + hex_u64(pc);
            mov(vm_reg(X86_TEMP_B), "0");
            emit("cmp " + vm_reg(X86_TEMP_A) + ", 0");
            emit("je " + tag + "_zero");
            emit(tag + "_loop:");
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 1");
            emit("add " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            emit("shr " + vm_reg(X86_TEMP_A) + ", 1");
            emit("cmp " + vm_reg(X86_TEMP_A) + ", 0");
            emit("jne " + tag + "_loop");
            emit("push 0");
            emit("popflags");
            emit("jmp " + tag + "_done");
            emit(tag + "_zero:");
            emit("push 4");
            emit("popflags");
            emit(tag + "_done:");
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_B), width);
            return finish();
        }

        // XADD r/m, r (0F C0/C1).
        if (second == 0xC0 || second == 0xC1) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = second == 0xC0 ? 8U : operand_size;
            emit_read_reg_field(modrm, width, X86_TEMP_D, true);
            if (modrm.operand.is_memory) {
                std::string addr = emit_address(modrm.operand);
                emit("push " + addr);
                emit("push " + vm_reg(X86_TEMP_D));
                emit_extop(vm::ext::atomic_selector(vm::ext::AtomicAdd, width));
                emit("pop " + vm_reg(X86_TEMP_C));
                mov(X86_TEMP_B, X86_TEMP_C);
                emit_binary_vm("add", X86_TEMP_B, X86_TEMP_D, width, true, false);
                emit_write_reg_field(modrm, width, vm_reg(X86_TEMP_C));
            } else {
                emit_read_operand(modrm.operand, width, X86_TEMP_C, true);
                mov(X86_TEMP_B, X86_TEMP_C);
                emit_binary_vm("add", X86_TEMP_B, X86_TEMP_D, width, true, false);
                emit_write_reg_field(modrm, width, vm_reg(X86_TEMP_C));
                emit_write_operand(modrm.operand, width, X86_TEMP_B);
            }
            return finish();
        }

        // CMPXCHG r/m, r (0F B0/B1).
        if (second == 0xB0 || second == 0xB1) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = second == 0xB0 ? 8U : operand_size;
            std::string tag = "CMPXCHG_" + hex_u64(pc);
            mov(X86_TEMP_A, 0U);
            if (width < 64U) {
                emit("and " + vm_reg(X86_TEMP_A) + ", " +
                     hex_imm(bit_mask(width)));
            }
            emit_read_reg_field(modrm, width, X86_TEMP_B, true);
            if (modrm.operand.is_memory) {
                std::string addr = emit_address(modrm.operand);
                emit("push " + addr);
                emit("push " + vm_reg(X86_TEMP_A));
                emit("push " + vm_reg(X86_TEMP_B));
                emit_extop(vm::ext::atomic_selector(vm::ext::AtomicCas, width));
                emit("pop " + vm_reg(X86_TEMP_C));
                emit_compare(X86_TEMP_A, vm_reg(X86_TEMP_C), width);
                emit("je " + tag + "_ok");
                emit_write_reg(0U, vm_reg(X86_TEMP_C), width);
                emit(tag + "_ok:");
            } else {
                emit_read_operand(modrm.operand, width, X86_TEMP_C, true);
                emit_compare(X86_TEMP_A, vm_reg(X86_TEMP_C), width);
                emit("je " + tag + "_eq");
                emit_write_reg(0U, vm_reg(X86_TEMP_C), width);
                emit("jmp " + tag + "_ok");
                emit(tag + "_eq:");
                emit_write_operand(modrm.operand, width, X86_TEMP_B);
                emit(tag + "_ok:");
            }
            return finish();
        }

        // CMPXCHG8B / CMPXCHG16B (0F C7 /1).
        if (second == 0xC7) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector == 1U && modrm.operand.is_memory) {
                uint32_t half_bits = (rex & 8U) ? 64U : 32U;
                std::string tag = "CMPXCHGB_" + hex_u64(pc);
                std::string addr = emit_address(modrm.operand);
                emit("push " + addr);
                emit("push r0");
                emit("push r2");
                emit("push r3");
                emit("push r1");
                emit_extop(
                    vm::ext::atomic_selector(vm::ext::AtomicCasPair, half_bits));
                emit("pop " + vm_reg(X86_TEMP_C));  // success
                emit("pop " + vm_reg(X86_TEMP_B));  // actual hi
                emit("pop " + vm_reg(X86_TEMP_A));  // actual lo
                emit("pushflags");
                emit("pop " + vm_reg(X86_TEMP_D));
                emit("and " + vm_reg(X86_TEMP_D) + ", " + hex_imm(~4ULL));
                mov(X86_TEMP_E, X86_TEMP_C);
                emit("shl " + vm_reg(X86_TEMP_E) + ", 2");
                emit("or " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_E));
                emit("push " + vm_reg(X86_TEMP_D));
                emit("popflags");
                emit("je " + tag + "_ok");
                emit_write_reg(0U, vm_reg(X86_TEMP_A), half_bits);
                emit_write_reg(2U, vm_reg(X86_TEMP_B), half_bits);
                emit(tag + "_ok:");
                return finish();
            }
            throw Error("unsupported 0F C7 selector at 0x" + hex_u64(pc));
        }

        // BT / BTS / BTR / BTC (0F A3/AB/B3/BB reg; 0F BA /4..7 imm8).
        if (second == 0xA3 || second == 0xAB || second == 0xB3 ||
            second == 0xBB || second == 0xBA) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = operand_size;
            bool is_imm = second == 0xBA;
            uint8_t op_kind = 0;
            uint8_t imm_bit = 0;
            if (is_imm) {
                if (modrm.selector < 4U) {
                    throw Error("unsupported 0F BA selector at 0x" + hex_u64(pc));
                }
                op_kind = static_cast<uint8_t>(modrm.selector - 4U);
                imm_bit = fetch_u8();
            } else {
                op_kind = second == 0xA3 ? 0U
                    : (second == 0xAB ? 1U : (second == 0xB3 ? 2U : 3U));
            }
            auto apply_bit_rmw = [&](uint8_t dst_r) {
                mov(dst_r, X86_TEMP_C);
                if (op_kind == 1U) {
                    emit("or " + vm_reg(dst_r) + ", " + vm_reg(X86_TEMP_B));
                } else if (op_kind == 2U) {
                    mov(X86_TEMP_E, X86_TEMP_B);
                    emit("nor " + vm_reg(X86_TEMP_E) + ", 0");
                    emit("and " + vm_reg(dst_r) + ", " + vm_reg(X86_TEMP_E));
                } else {
                    emit("xor " + vm_reg(dst_r) + ", " + vm_reg(X86_TEMP_B));
                }
            };
            if (modrm.operand.is_register) {
                if (is_imm) {
                    mov(vm_reg(X86_TEMP_A),
                        std::to_string(imm_bit & (width - 1U)));
                } else {
                    mov(X86_TEMP_A, modrm.reg_field);
                    emit("and " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(width - 1U));
                }
                mov(vm_reg(X86_TEMP_B), "1");
                emit("shl " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_A));
                mov(X86_TEMP_C, modrm.operand.register_index);
                emit("and " + vm_reg(X86_TEMP_C) + ", " +
                     hex_imm(bit_mask(width)));
                if (op_kind != 0U) {
                    apply_bit_rmw(X86_TEMP_D);
                    emit_write_reg(modrm.operand.register_index,
                                   vm_reg(X86_TEMP_D), width);
                }
            } else {
                std::string addr = emit_address(modrm.operand);
                if (is_imm) {
                    mov(vm_reg(X86_TEMP_A),
                        std::to_string(imm_bit & (width - 1U)));
                } else {
                    uint32_t s_units = width == 64U ? 6U : (width == 32U ? 5U : 4U);
                    uint32_t s_bytes = width == 64U ? 3U : (width == 32U ? 2U : 1U);
                    mov(X86_TEMP_D, modrm.reg_field);
                    sign_extend_vm(X86_TEMP_D, width);
                    mov(X86_TEMP_A, X86_TEMP_D);
                    emit("and " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(width - 1U));
                    emit("sar " + vm_reg(X86_TEMP_D) + ", " +
                         std::to_string(s_units));
                    emit("shl " + vm_reg(X86_TEMP_D) + ", " +
                         std::to_string(s_bytes));
                    emit("add " + addr + ", " + vm_reg(X86_TEMP_D));
                }
                mov(vm_reg(X86_TEMP_B), "1");
                emit("shl " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_A));
                if (op_kind == 0U) {
                    emit(std::string(load_op_for_width(width)) + " " +
                         vm_reg(X86_TEMP_C) + ", " + addr + ", " +
                         vm_reg(X86_ZERO_REG));
                } else if (lock_prefix) {
                    uint64_t aop = op_kind == 1U ? vm::ext::AtomicOr
                        : (op_kind == 2U ? vm::ext::AtomicClr : vm::ext::AtomicXor);
                    emit("push " + addr);
                    emit("push " + vm_reg(X86_TEMP_B));
                    emit_extop(vm::ext::atomic_selector(aop, width));
                    emit("pop " + vm_reg(X86_TEMP_C));
                } else {
                    emit(std::string(load_op_for_width(width)) + " " +
                         vm_reg(X86_TEMP_C) + ", " + addr + ", " +
                         vm_reg(X86_ZERO_REG));
                    apply_bit_rmw(X86_TEMP_D);
                    emit(std::string(store_op_for_width(width)) + " " + addr +
                         ", " + vm_reg(X86_TEMP_D) + ", " +
                         vm_reg(X86_ZERO_REG));
                }
            }
            emit("shr " + vm_reg(X86_TEMP_C) + ", " + vm_reg(X86_TEMP_A));
            emit("and " + vm_reg(X86_TEMP_C) + ", 1");
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_D));
            emit("and " + vm_reg(X86_TEMP_D) + ", " + hex_imm(~1ULL));
            emit("or " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_C));
            emit("push " + vm_reg(X86_TEMP_D));
            emit("popflags");
            return finish();
        }

        // SHLD (0F A4/A5) and SHRD (0F AC/AD).
        if (second == 0xA4 || second == 0xA5 ||
            second == 0xAC || second == 0xAD) {
            ModRmDecoded modrm = parse_modrm(rex);
            bool is_right = second == 0xAC || second == 0xAD;
            bool is_imm = second == 0xA4 || second == 0xAC;
            uint32_t width = operand_size;
            uint32_t count_mask = width == 64U ? 63U : 31U;
            if (is_imm) {
                uint32_t c = fetch_u8() & count_mask;
                if (width == 16U) {
                    c %= 16U;
                }
                mov(vm_reg(X86_TEMP_A), std::to_string(c));
            } else {
                mov(X86_TEMP_A, 1U);
                emit("and " + vm_reg(X86_TEMP_A) + ", " +
                     std::to_string(width == 16U ? 15U : count_mask));
            }
            std::string tag = "SHLRD_" + hex_u64(pc);
            emit("pushflags");
            emit("cmp " + vm_reg(X86_TEMP_A) + ", 0");
            emit("je " + tag + "_skip");
            emit("pop " + vm_reg(X86_TEMP_E));
            emit_read_operand(modrm.operand, width, X86_TEMP_B, true);
            mov(X86_TEMP_C, modrm.reg_field);
            emit("and " + vm_reg(X86_TEMP_C) + ", " + hex_imm(bit_mask(width)));
            mov(vm_reg(X86_TEMP_D), std::to_string(width));
            emit("sub " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_A));
            if (is_right) {
                mov(X86_TEMP_E, X86_TEMP_A);
                emit("sub " + vm_reg(X86_TEMP_E) + ", 1");
                mov(X86_VAL_REG, X86_TEMP_B);
                emit("shr " + vm_reg(X86_VAL_REG) + ", " + vm_reg(X86_TEMP_E));
                emit("and " + vm_reg(X86_VAL_REG) + ", 1");
                mov(X86_TEMP_E, X86_VAL_REG);
                emit("shr " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_A));
                emit("shl " + vm_reg(X86_TEMP_C) + ", " + vm_reg(X86_TEMP_D));
            } else {
                mov(X86_TEMP_E, X86_TEMP_B);
                emit("shr " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_D));
                emit("and " + vm_reg(X86_TEMP_E) + ", 1");
                emit("shl " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_A));
                emit("shr " + vm_reg(X86_TEMP_C) + ", " + vm_reg(X86_TEMP_D));
            }
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            emit("and " + vm_reg(X86_TEMP_B) + ", " + hex_imm(bit_mask(width)));
            emit_write_operand(modrm.operand, width, X86_TEMP_B);
            emit_flag_zero(X86_TEMP_B, width);
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_D));
            emit("and " + vm_reg(X86_TEMP_D) + ", " + hex_imm(~1ULL));
            emit("or " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_E));
            emit("push " + vm_reg(X86_TEMP_D));
            emit("popflags");
            emit("jmp " + tag + "_done");
            emit(tag + "_skip:");
            emit("popflags");
            emit(tag + "_done:");
            return finish();
        }

        // BSF/BSR and F3 TZCNT/LZCNT (0F BC/BD).
        if (second == 0xBC || second == 0xBD) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (rex & 8U) ? 64U : 32U;
            uint64_t mask = bit_mask(width);
            bool is_leading = second == 0xBD;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            std::string tag = "BITSCAN_" + hex_u64(pc);
            mov(vm_reg(X86_TEMP_B), "0");
            mov(X86_TEMP_C, X86_TEMP_A);
            if (!is_leading) {  // BSF / TZCNT
                emit("cmp " + vm_reg(X86_TEMP_C) + ", 0");
                if (prefixF3) {
                    emit("jne " + tag + "_loop");
                    mov(vm_reg(X86_TEMP_B), std::to_string(width));
                    emit("jmp " + tag + "_done");
                } else {
                    emit("je " + tag + "_done");
                }
                emit(tag + "_loop:");
                mov(X86_TEMP_D, X86_TEMP_C);
                emit("and " + vm_reg(X86_TEMP_D) + ", 1");
                emit("cmp " + vm_reg(X86_TEMP_D) + ", 0");
                emit("jne " + tag + "_done");
                emit("shr " + vm_reg(X86_TEMP_C) + ", 1");
                emit("add " + vm_reg(X86_TEMP_B) + ", 1");
                emit("jmp " + tag + "_loop");
            } else if (prefixF3) {  // LZCNT
                emit("cmp " + vm_reg(X86_TEMP_C) + ", 0");
                emit("jne " + tag + "_loop");
                mov(vm_reg(X86_TEMP_B), std::to_string(width));
                emit("jmp " + tag + "_done");
                emit(tag + "_loop:");
                mov(X86_TEMP_D, X86_TEMP_C);
                emit("shr " + vm_reg(X86_TEMP_D) + ", " +
                     std::to_string(width - 1U));
                emit("cmp " + vm_reg(X86_TEMP_D) + ", 0");
                emit("jne " + tag + "_done");
                emit("shl " + vm_reg(X86_TEMP_C) + ", 1");
                emit("and " + vm_reg(X86_TEMP_C) + ", " + hex_imm(mask));
                emit("add " + vm_reg(X86_TEMP_B) + ", 1");
                emit("jmp " + tag + "_loop");
            } else {  // BSR
                emit(tag + "_loop:");
                mov(X86_TEMP_D, X86_TEMP_C);
                emit("shr " + vm_reg(X86_TEMP_D) + ", 1");
                emit("cmp " + vm_reg(X86_TEMP_D) + ", 0");
                emit("je " + tag + "_done");
                mov(X86_TEMP_C, X86_TEMP_D);
                emit("add " + vm_reg(X86_TEMP_B) + ", 1");
                emit("jmp " + tag + "_loop");
            }
            emit(tag + "_done:");
            mov(X86_VAL_REG, X86_TEMP_A);
            emit(std::string("andf") + std::to_string(width) + " " +
                 vm_reg(X86_VAL_REG) + ", " + hex_imm(mask));
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_B), width);
            return finish();
        }

        // Three-byte 0F 3A opcodes.
        if (second == 0x3A) {
            uint8_t third = fetch_u8();
            if (prefix66 && (third >= 0x08 && third <= 0x0B)) {
                emit_simd_round(sse, third);
                return finish();
            }
            if (prefix66 && third == 0x21) {
                emit_simd_insertps(sse);
                return finish();
            }
            if (prefix66 && (third == 0x0C || third == 0x0D || third == 0x0E)) {
                emit_simd_blend_imm(sse, third);
                return finish();
            }
            throw Error("unsupported x86-64 0F 3A opcode 0x" + hex_u64(third) +
                        " at 0x" + hex_u64(pc));
        }

        // Three-byte 0F 38 opcodes.
        if (second == 0x38) {
            uint8_t third = fetch_u8();
            if (prefix66) {
                if (third == 0x00) {
                    emit_simd_pshufb(sse);
                    return finish();
                }
                if (third == 0x29 || third == 0x37) {
                    emit_simd_pcmp_int(sse, 64U, third == 0x29);
                    return finish();
                }
                if (third == 0x10 || third == 0x14 || third == 0x15) {
                    ModRmDecoded modrm = parse_modrm(rex);
                    uint32_t bits = third == 0x15 ? 64U
                                  : (third == 0x14 ? 32U : 8U);
                    emit_simd_blendv(sse, bits, 0U, modrm);
                    return finish();
                }
                if (third >= 0x1C && third <= 0x1E) {
                    emit_simd_pabs(sse, 8U << (third - 0x1CU));
                    return finish();
                }
                if ((third >= 0x20 && third <= 0x25) ||
                    (third >= 0x30 && third <= 0x35)) {
                    emit_simd_pmov_ext(sse, third);
                    return finish();
                }
                if (third == 0x40) {
                    emit_simd_pmulld(sse);
                    return finish();
                }
                if (third >= 0x38 && third <= 0x3F) {
                    uint8_t sub = static_cast<uint8_t>(third & 3U);
                    emit_simd_pminmax(sse, sub == 0 ? 8U : (sub == 2 ? 16U : 32U),
                                      third >= 0x3C, sub >= 2U);
                    return finish();
                }
                if (third == 0x17) {
                    emit_simd_ptest(sse);
                    return finish();
                }
            }
            throw Error("unsupported x86-64 0F 38 opcode 0x" + hex_u64(third) +
                        " at 0x" + hex_u64(pc));
        }

        // CMOVcc r, r/m (0F 40..4F).
        if (second >= 0x40 && second <= 0x4F) {
            const char* cond = x86_cond_mnemonic(0x70 | (second & 0x0F));
            if (*cond == '\0') {
                throw Error("unsupported x86 CMOVcc opcode 0x" + hex_u64(second) +
                            " at 0x" + hex_u64(pc));
            }
            ModRmDecoded modrm = parse_modrm(rex);
            if (operand_size != 32U && operand_size != 64U) {
                throw Error("unsupported x86 CMOV width at 0x" + hex_u64(pc));
            }
            emit_read_operand(modrm.operand, operand_size, X86_VAL_REG, true);
            std::string tag = "CMOV_" + hex_u64(pc);
            emit(std::string(cond) + " " + tag + "_move");
            emit("jmp " + tag + "_end");
            emit(tag + "_move:");
            emit_write_reg(modrm.reg_field, vm_reg(X86_VAL_REG), operand_size);
            emit(tag + "_end:");
            return finish();
        }

        // SETcc r/m8 (0F 90..9F).
        if (second >= 0x90 && second <= 0x9F) {
            const char* cond = x86_cond_mnemonic(0x70 | (second & 0x0F));
            if (*cond == '\0') {
                throw Error("unsupported x86 SETcc opcode 0x" + hex_u64(second) +
                            " at 0x" + hex_u64(pc));
            }
            ModRmDecoded modrm = parse_modrm(rex);
            std::string tag = "SETCC_" + hex_u64(pc);
            mov(vm_reg(X86_VAL_REG), "0");
            emit(std::string(cond) + " " + tag + "_true");
            emit("jmp " + tag + "_end");
            emit(tag + "_true:");
            mov(vm_reg(X86_VAL_REG), "1");
            emit(tag + "_end:");
            emit_write_operand(modrm.operand, 8U, X86_VAL_REG);
            return finish();
        }

        // IMUL r, r/m (0F AF).
        if (second == 0xAF) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (operand_size != 16U && operand_size != 32U && operand_size != 64U) {
                throw Error("unsupported x86 IMUL width at 0x" + hex_u64(pc));
            }
            emit_read_operand(modrm.operand, operand_size, X86_VAL_REG);
            mov(X86_TEMP_A, modrm.reg_field);
            emit("push " + vm_reg(X86_TEMP_A));
            emit("push " + vm_reg(X86_VAL_REG));
            emit("mulexts" + std::to_string(operand_size));
            emit("pop " + vm_reg(X86_TEMP_B));
            emit("pop " + vm_reg(X86_TEMP_A));
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), operand_size);
            return finish();
        }

        // Jcc rel32 (0F 80..8F).
        if (second >= 0x80 && second <= 0x8F) {
            const char* mnemonic = x86_cond_mnemonic(second);
            if (*mnemonic != '\0') {
                int32_t rel = static_cast<int32_t>(fetch_u32());
                return emit_branch(mnemonic, pc + len + static_cast<uint64_t>(rel),
                                   true);
            }
        }

        // MOVZX / MOVSX (0F B6/B7/BE/BF).
        if (second == 0xB6 || second == 0xB7 ||
            second == 0xBE || second == 0xBF) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t src_w = (second == 0xB6 || second == 0xBE) ? 8U : 16U;
            uint32_t dst_w = (rex & 8U) ? 64U : 32U;
            emit_read_operand(modrm.operand, src_w, X86_VAL_REG, true);
            if (second == 0xBE || second == 0xBF) {
                sign_extend_vm(X86_VAL_REG, src_w);
            }
            emit_write_reg(modrm.reg_field, vm_reg(X86_VAL_REG), dst_w);
            return finish();
        }

        // SSE / SSE2 SIMD & FP dispatch (reusing shared SimdEnc helpers).
        if ((second == 0x16 || second == 0x12 || second == 0x17 ||
             second == 0x13) && !prefixF2 && !prefixF3) {
            emit_simd_mov_hl(sse, second);
            return finish();
        }
        if ((second == 0x12 || second == 0x16) &&
            (prefixF3 || (prefixF2 && second == 0x12))) {
            emit_simd_movdup(sse, second);
            return finish();
        }
        if ((second == 0x14 || second == 0x15) && !prefixF2 && !prefixF3) {
            emit_simd_unpck_fp(sse, second);
            return finish();
        }
        if (second == 0x10 || second == 0x11 || second == 0x28 ||
            second == 0x29 || second == 0x6F || second == 0x7F) {
            emit_simd_mov(sse, second);
            return finish();
        }
        if (prefix66 && !prefixF2 && !prefixF3 &&
            try_simd_int_binop(sse, second)) {
            return finish();
        }
        if (prefix66 && !prefixF2 && !prefixF3 &&
            (second == 0xE4 || second == 0xE5 || second == 0xF4)) {
            emit_simd_pmul_hi_udq(sse, second);
            return finish();
        }
        if (prefix66 && !prefixF2 && !prefixF3 &&
            ((second >= 0x64 && second <= 0x66) ||
             (second >= 0x74 && second <= 0x76))) {
            emit_simd_pcmp_int(sse, 8U << (second & 3U), second >= 0x74);
            return finish();
        }
        if (prefix66 && !prefixF2 && !prefixF3 &&
            (second == 0xDA || second == 0xDE ||
             second == 0xEA || second == 0xEE)) {
            bool is_unsigned = second == 0xDA || second == 0xDE;
            emit_simd_pminmax(sse, is_unsigned ? 8U : 16U,
                              second == 0xDE || second == 0xEE, is_unsigned);
            return finish();
        }
        if (prefix66 && !prefixF2 && !prefixF3 &&
            (second == 0x71 || second == 0x72 || second == 0x73)) {
            emit_simd_pshift_imm(sse, second);
            return finish();
        }
        if (second == 0x70 && (prefix66 || prefixF2 || prefixF3)) {
            emit_simd_pshuf(sse);
            return finish();
        }
        if (second == 0xC6 && !prefixF2 && !prefixF3) {
            emit_simd_shuf_fp(sse);
            return finish();
        }
        if (second == 0xC2) {
            emit_simd_cmp_fp(sse);
            return finish();
        }
        if ((prefix66 && !prefixF2 && !prefixF3 &&
             ((second >= 0x60 && second <= 0x62) ||
              (second >= 0x68 && second <= 0x6A))) ||
            second == 0x6C || second == 0x6D) {
            emit_simd_punpck(sse, second);
            return finish();
        }
        if (second == 0x6B && prefix66) {
            emit_simd_packssdw(sse);
            return finish();
        }
        if (second == 0x50 && !prefixF2 && !prefixF3) {
            // MOVMSKPS / MOVMSKPD.
            ModRmDecoded modrm = parse_modrm(rex);
            if (!modrm.operand.is_register) {
                throw Error("MOVMSKPS/MOVMSKPD requires register at 0x" +
                            hex_u64(pc));
            }
            uint8_t s_lo = xmm_low_index(modrm.operand.register_index);
            uint8_t s_hi = xmm_high_index(modrm.operand.register_index);
            mov(vm_reg(X86_TEMP_A), "0");
            if (prefix66) {
                for (uint32_t lane = 0; lane < 2U; ++lane) {
                    mov(X86_TEMP_B, lane == 0U ? s_lo : s_hi);
                    emit("shr " + vm_reg(X86_TEMP_B) + ", 63");
                    if (lane != 0U) {
                        emit("shl " + vm_reg(X86_TEMP_B) + ", 1");
                    }
                    emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                }
            } else {
                static constexpr uint32_t kShifts[4] = {31, 63, 31, 63};
                for (uint32_t lane = 0; lane < 4U; ++lane) {
                    mov(X86_TEMP_B, lane < 2U ? s_lo : s_hi);
                    emit("shr " + vm_reg(X86_TEMP_B) + ", " +
                         std::to_string(kShifts[lane]));
                    emit("and " + vm_reg(X86_TEMP_B) + ", 1");
                    if (lane != 0U) {
                        emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                             std::to_string(lane));
                    }
                    emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                }
            }
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), 32U);
            return finish();
        }
        if (second == 0xD7 && prefix66) {
            emit_simd_pmovmskb(sse);
            return finish();
        }
        if (second == 0x6E || second == 0x7E || second == 0xD6) {
            emit_simd_movd_movq(sse, second);
            return finish();
        }
        if (second == 0x51 || second == 0x58 || second == 0x59 ||
            second == 0x5C || second == 0x5D || second == 0x5E ||
            second == 0x5F) {
            emit_simd_fp_arith(sse, second);
            return finish();
        }
        if (second == 0x2E || second == 0x2F) {
            emit_simd_comi(sse);
            return finish();
        }
        if (second == 0x5A || (second == 0xE6 && (prefixF3 || prefix66 || prefixF2)) ||
            (second == 0x5B && !prefixF2) || second == 0x2A ||
            second == 0x2C || second == 0x2D) {
            emit_simd_cvt(sse, second);
            return finish();
        }
        if (second == 0x54 || second == 0x55 || second == 0x56 ||
            second == 0x57 || second == 0xDB || second == 0xDF ||
            second == 0xEB || second == 0xEF) {
            emit_simd_bitwise(sse, second);
            return finish();
        }

        throw Error("unsupported x86-64 0F opcode 0x" + hex_u64(second) +
                    " at 0x" + hex_u64(pc));
    }

    // -----------------------------------------------------------------------
    // VEX-encoded AVX / AVX2 / FMA3 / BMI1 / BMI2 decoder (C5 / C4)
    // -----------------------------------------------------------------------
    X86DecodedInstruction decode_vex(uint8_t opcode) {
        if (rex_seen || prefix66 || prefixF2 || prefixF3 || lock_prefix) {
            throw Error("invalid legacy prefix before VEX at 0x" + hex_u64(pc));
        }
        uint8_t vex_r = 0, vex_x = 0, vex_b = 0, vex_w = 0;
        uint8_t vex_m = 1, vex_vvvv = 0, vex_l = 0, vex_pp = 0;
        if (opcode == 0xC5) {
            uint8_t b1 = fetch_u8();
            vex_r = static_cast<uint8_t>((~(b1 >> 7)) & 1U);
            vex_vvvv = static_cast<uint8_t>((~(b1 >> 3)) & 0x0FU);
            vex_l = static_cast<uint8_t>((b1 >> 2) & 1U);
            vex_pp = static_cast<uint8_t>(b1 & 3U);
        } else {
            uint8_t b1 = fetch_u8();
            uint8_t b2 = fetch_u8();
            vex_r = static_cast<uint8_t>((~(b1 >> 7)) & 1U);
            vex_x = static_cast<uint8_t>((~(b1 >> 6)) & 1U);
            vex_b = static_cast<uint8_t>((~(b1 >> 5)) & 1U);
            vex_m = static_cast<uint8_t>(b1 & 0x1FU);
            vex_w = static_cast<uint8_t>((b2 >> 7) & 1U);
            vex_vvvv = static_cast<uint8_t>((~(b2 >> 3)) & 0x0FU);
            vex_l = static_cast<uint8_t>((b2 >> 2) & 1U);
            vex_pp = static_cast<uint8_t>(b2 & 3U);
        }
        SimdEnc vex;
        vex.is_vex = true;
        vex.p66 = vex_pp == 1U;
        vex.pF3 = vex_pp == 2U;
        vex.pF2 = vex_pp == 3U;
        vex.w = vex_w != 0U;
        vex.l = vex_l != 0U;
        vex.vvvv = vex_vvvv;
        vex.rex = (vex_w ? 8U : 0U) | (vex_r ? 4U : 0U) |
                  (vex_x ? 2U : 0U) | (vex_b ? 1U : 0U);
        uint8_t op = fetch_u8();

        if (vex_m == 1U) {
            if (op == 0x77 && vex.none()) {  // VZEROUPPER / VZEROALL
                for (uint8_t r = 0; r < 16U; ++r) {
                    if (vex.l) {
                        mov(vm_reg(xmm_low_index(r)), "0");
                        mov(vm_reg(xmm_high_index(r)), "0");
                    }
                    emit_zero_ymm_upper(r);
                }
                return finish();
            }
            if ((op == 0x10 || op == 0x11) ||
                ((op == 0x28 || op == 0x29) && (vex.none() || vex.p66)) ||
                ((op == 0x6F || op == 0x7F) && (vex.p66 || vex.pF3))) {
                emit_simd_mov(vex, op);
                return finish();
            }
            if ((op == 0x12 || op == 0x16 || op == 0x13 || op == 0x17) &&
                (vex.none() || vex.p66)) {
                emit_simd_mov_hl(vex, op);
                return finish();
            }
            if ((op == 0x12 || op == 0x16) &&
                (vex.pF3 || (vex.pF2 && op == 0x12))) {
                emit_simd_movdup(vex, op);
                return finish();
            }
            if ((op == 0x14 || op == 0x15) && (vex.none() || vex.p66)) {
                emit_simd_unpck_fp(vex, op);
                return finish();
            }
            if (try_simd_int_binop(vex, op)) {
                return finish();
            }
            if (((op >= 0x54 && op <= 0x57) && (vex.none() || vex.p66)) ||
                (op == 0xDF && vex.p66)) {
                emit_simd_bitwise(vex, op);
                return finish();
            }
            if (vex.p66 && (op == 0xE4 || op == 0xE5 || op == 0xF4)) {
                emit_simd_pmul_hi_udq(vex, op);
                return finish();
            }
            if (vex.p66 && ((op >= 0x64 && op <= 0x66) ||
                            (op >= 0x74 && op <= 0x76))) {
                emit_simd_pcmp_int(vex, 8U << (op & 3U), op >= 0x74);
                return finish();
            }
            if (vex.p66 && (op == 0xDA || op == 0xDE ||
                            op == 0xEA || op == 0xEE)) {
                bool is_unsigned = op == 0xDA || op == 0xDE;
                emit_simd_pminmax(vex, is_unsigned ? 8U : 16U,
                                  op == 0xDE || op == 0xEE, is_unsigned);
                return finish();
            }
            if (vex.p66 && (op == 0x71 || op == 0x72 || op == 0x73)) {
                emit_simd_pshift_imm(vex, op);
                return finish();
            }
            if (op == 0x70 && (vex.p66 || vex.pF2 || vex.pF3)) {
                emit_simd_pshuf(vex);
                return finish();
            }
            if (op == 0xC6 && (vex.none() || vex.p66)) {
                emit_simd_shuf_fp(vex);
                return finish();
            }
            if (op == 0xC2) {
                emit_simd_cmp_fp(vex);
                return finish();
            }
            if (vex.p66 && ((op >= 0x60 && op <= 0x62) ||
                            (op >= 0x68 && op <= 0x6A) ||
                            op == 0x6C || op == 0x6D)) {
                emit_simd_punpck(vex, op);
                return finish();
            }
            if (vex.p66 && op == 0x6B) {
                emit_simd_packssdw(vex);
                return finish();
            }
            if (vex.p66 && op == 0xD7) {
                emit_simd_pmovmskb(vex);
                return finish();
            }
            if ((op == 0x6E && vex.p66) || (op == 0x7E && (vex.pF3 || vex.p66)) ||
                (op == 0xD6 && vex.p66)) {
                emit_simd_movd_movq(vex, op);
                return finish();
            }
            if (op == 0x51 || op == 0x58 || op == 0x59 || op == 0x5C ||
                op == 0x5D || op == 0x5E || op == 0x5F) {
                emit_simd_fp_arith(vex, op);
                return finish();
            }
            if ((op == 0x2E || op == 0x2F) && (vex.none() || vex.p66)) {
                emit_simd_comi(vex);
                return finish();
            }
            if (op == 0x5A || (op == 0xE6 && (vex.pF3 || vex.p66 || vex.pF2)) ||
                (op == 0x5B && !vex.pF2) ||
                ((op == 0x2A || op == 0x2C || op == 0x2D) && (vex.pF3 || vex.pF2))) {
                emit_simd_cvt(vex, op);
                return finish();
            }
            if (op == 0xC4 && vex.p66 && !vex.l) {  // VPINSRW
                emit_vex_pinsr(vex, 16U);
                return finish();
            }
            if (op == 0xC5 && vex.p66 && !vex.l) {  // VPEXTRW reg, xmm, imm8
                ModRmDecoded modrm = parse_modrm(vex.rex);
                uint32_t idx = fetch_u8() & 7U;
                if (!modrm.operand.is_register) {
                    throw Error("VPEXTRW 0F C5 requires reg at 0x" + hex_u64(pc));
                }
                uint8_t src_q = idx < 4U ? xmm_low_index(modrm.reg_field)
                                         : xmm_high_index(modrm.reg_field);
                mov(X86_TEMP_A, src_q);
                uint32_t shift = (idx & 3U) * 16U;
                if (shift != 0) {
                    emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(shift));
                }
                emit("and " + vm_reg(X86_TEMP_A) + ", 0xffff");
                emit_write_reg(modrm.operand.register_index, vm_reg(X86_TEMP_A),
                               32U);
                return finish();
            }
            throw Error("unsupported x86-64 VEX 0F opcode 0x" + hex_u64(op) +
                        " at 0x" + hex_u64(pc));
        }

        if (vex_m == 2U) {
            return decode_vex_map2(vex, op);
        }
        if (vex_m == 3U) {
            return decode_vex_map3(vex, op);
        }
        throw Error("unsupported x86-64 VEX map " + std::to_string(vex_m) +
                    " opcode 0x" + hex_u64(op) + " at 0x" + hex_u64(pc));
    }

    void emit_vex_pinsr(const SimdEnc& vex, uint32_t elem_bits) {
        ModRmDecoded modrm = parse_modrm(vex.rex);
        uint32_t elems_per_q = 64U / elem_bits;
        uint32_t idx = fetch_u8() & (128U / elem_bits - 1U);
        emit_read_operand(modrm.operand, elem_bits, X86_TEMP_A, true);
        uint8_t dst = modrm.reg_field;
        mov(xmm_low_index(dst), xmm_low_index(vex.vvvv));
        mov(xmm_high_index(dst), xmm_high_index(vex.vvvv));
        uint8_t target_q = idx < elems_per_q ? xmm_low_index(dst)
                                             : xmm_high_index(dst);
        if (elem_bits == 64U) {
            mov(target_q, X86_TEMP_A);
        } else {
            uint32_t shift = (idx % elems_per_q) * elem_bits;
            if (shift != 0) {
                emit("shl " + vm_reg(X86_TEMP_A) + ", " + std::to_string(shift));
            }
            emit("and " + vm_reg(target_q) + ", " +
                 hex_imm(~(bit_mask(elem_bits) << shift)));
            emit("or " + vm_reg(target_q) + ", " + vm_reg(X86_TEMP_A));
        }
        emit_zero_ymm_upper(dst);
    }

    void emit_simd_pshufb(const SimdEnc& enc) {
        ModRmDecoded modrm = parse_modrm(enc.rex);
        uint8_t dst = modrm.reg_field;
        uint8_t s1 = enc.src1(dst);
        emit("pushflags");
        for (uint32_t lane = 0; lane < enc.lanes(); ++lane) {
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
            emit("push " + vm_reg(s2_hi));
            emit("push " + vm_reg(s2_lo));
            emit("push " + vm_reg(x86_vec_q(s1, lane * 2U + 1U)));
            emit("push " + vm_reg(x86_vec_q(s1, lane * 2U)));
            emit("pop " + vm_reg(X86_VAL_REG));
            emit("pop " + vm_reg(X86_EXTRA_REG));
            emit("pop " + vm_reg(X86_TEMP_C));
            emit("pop " + vm_reg(X86_TEMP_D));
            for (uint32_t half = 0; half < 2U; ++half) {
                uint8_t ctrl_q = half == 0U ? X86_TEMP_C : X86_TEMP_D;
                mov(vm_reg(X86_TEMP_E), "0");
                for (uint32_t bi = 0; bi < 8U; ++bi) {
                    std::string tag = "PSHFB_" + hex_u64(pc) + "_" +
                                      std::to_string(lane) + "_" +
                                      std::to_string(half) + "_" +
                                      std::to_string(bi);
                    mov(X86_TEMP_A, ctrl_q);
                    if (bi != 0) {
                        emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(bi * 8U));
                    }
                    emit("and " + vm_reg(X86_TEMP_A) + ", 0x8f");
                    emit("cmp " + vm_reg(X86_TEMP_A) + ", 0x80");
                    emit("jge " + tag + "_z");
                    mov(X86_TEMP_B, X86_TEMP_A);
                    emit("and " + vm_reg(X86_TEMP_B) + ", 7");
                    emit("shl " + vm_reg(X86_TEMP_B) + ", 3");
                    emit("cmp " + vm_reg(X86_TEMP_A) + ", 8");
                    emit("jge " + tag + "_hi");
                    mov(X86_TEMP_A, X86_VAL_REG);
                    emit("jmp " + tag + "_sh");
                    emit(tag + "_hi:");
                    mov(X86_TEMP_A, X86_EXTRA_REG);
                    emit(tag + "_sh:");
                    emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                         vm_reg(X86_TEMP_B));
                    emit("and " + vm_reg(X86_TEMP_A) + ", 0xff");
                    if (bi != 0) {
                        emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                             std::to_string(bi * 8U));
                    }
                    emit("or " + vm_reg(X86_TEMP_E) + ", " +
                         vm_reg(X86_TEMP_A));
                    emit(tag + "_z:");
                }
                mov(x86_vec_q(dst, lane * 2U + half), X86_TEMP_E);
            }
        }
        emit("popflags");
        finish_simd_dst(enc, dst);
    }

    X86DecodedInstruction decode_vex_map2(const SimdEnc& vex, uint8_t op) {
        // VPSHUFB (66 0F 38 00).
        if (op == 0x00 && vex.p66) {
            emit_simd_pshufb(vex);
            return finish();
        }

        // VBROADCASTSS/SD, VPBROADCASTB/W/D/Q.
        if (vex.p66 && (op == 0x18 || op == 0x19 || op == 0x78 || op == 0x79 ||
                        op == 0x58 || op == 0x59)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint32_t elem_bits = op == 0x78 ? 8U
                : (op == 0x79 ? 16U : ((op == 0x18 || op == 0x58) ? 32U : 64U));
            if (modrm.operand.is_register) {
                mov(X86_TEMP_A, xmm_low_index(modrm.operand.register_index));
            } else {
                emit_load_mem(X86_TEMP_A, modrm.operand, elem_bits);
            }
            if (elem_bits < 64U) {
                emit("and " + vm_reg(X86_TEMP_A) + ", " +
                     hex_imm(bit_mask(elem_bits)));
                for (uint32_t sh = elem_bits; sh < 64U; sh *= 2U) {
                    mov(X86_TEMP_B, X86_TEMP_A);
                    emit("shl " + vm_reg(X86_TEMP_B) + ", " + std::to_string(sh));
                    emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
                }
            }
            uint8_t dst = modrm.reg_field;
            for (uint32_t q = 0; q < vex.qwords(); ++q) {
                mov(x86_vec_q(dst, q), X86_TEMP_A);
            }
            finish_simd_dst(vex, dst);
            return finish();
        }

        if (vex.p66 && op >= 0x1C && op <= 0x1E) {
            emit_simd_pabs(vex, 8U << (op - 0x1CU));
            return finish();
        }
        if (vex.p66 && ((op >= 0x20 && op <= 0x25) ||
                        (op >= 0x30 && op <= 0x35))) {
            emit_simd_pmov_ext(vex, op);
            return finish();
        }
        if (vex.p66 && op == 0x17) {
            emit_simd_ptest(vex);
            return finish();
        }
        if (vex.p66 && (op == 0x29 || op == 0x37)) {
            emit_simd_pcmp_int(vex, 64U, op == 0x29);
            return finish();
        }
        if (vex.p66 && op >= 0x38 && op <= 0x3F) {
            uint8_t sub = static_cast<uint8_t>(op & 3U);
            emit_simd_pminmax(vex, sub == 0 ? 8U : (sub == 2 ? 16U : 32U),
                              op >= 0x3C, sub >= 2U);
            return finish();
        }
        if (vex.p66 && op == 0x40) {
            emit_simd_pmulld(vex);
            return finish();
        }

        // VPERMPS (16) / VPERMD (36), VEX.256.W0.
        if (vex.p66 && vex.l && !vex.w && (op == 0x16 || op == 0x36)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t dst = modrm.reg_field;
            std::string base_addr =
                modrm.operand.is_memory ? emit_address(modrm.operand) : "";
            for (uint32_t q = 0; q < 4U; ++q) {
                uint8_t idx_q = x86_vec_q(vex.vvvv, q);
                mov(vm_reg(X86_TEMP_E), "0");
                for (uint32_t half = 0; half < 2U; ++half) {
                    std::string tag = "VPERMD_" + hex_u64(pc) + "_" +
                                      std::to_string(q) + "_" +
                                      std::to_string(half);
                    mov(X86_TEMP_B, idx_q);
                    if (half != 0) {
                        emit("shr " + vm_reg(X86_TEMP_B) + ", 32");
                    }
                    emit("and " + vm_reg(X86_TEMP_B) + ", 7");
                    if (modrm.operand.is_memory) {
                        mov(X86_TEMP_C, X86_TEMP_B);
                        emit("shl " + vm_reg(X86_TEMP_C) + ", 2");
                        emit("load32 " + vm_reg(X86_TEMP_A) + ", " + base_addr +
                             ", " + vm_reg(X86_TEMP_C));
                    } else {
                        uint8_t src_reg = modrm.operand.register_index;
                        mov(X86_TEMP_D, X86_TEMP_B);
                        emit("and " + vm_reg(X86_TEMP_D) + ", 1");
                        mov(X86_TEMP_C, X86_TEMP_B);
                        emit("shr " + vm_reg(X86_TEMP_C) + ", 1");
                        for (uint32_t sq = 0; sq < 4U; ++sq) {
                            emit("cmp " + vm_reg(X86_TEMP_C) + ", " +
                                 std::to_string(sq));
                            emit("jne " + tag + "_n" + std::to_string(sq));
                            mov(X86_TEMP_A, x86_vec_q(src_reg, sq));
                            emit("jmp " + tag + "_picked");
                            emit(tag + "_n" + std::to_string(sq) + ":");
                        }
                        emit(tag + "_picked:");
                        emit("cmp " + vm_reg(X86_TEMP_D) + ", 0");
                        emit("je " + tag + "_lo");
                        emit("shr " + vm_reg(X86_TEMP_A) + ", 32");
                        emit(tag + "_lo:");
                        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                    }
                    if (half != 0) {
                        emit("shl " + vm_reg(X86_TEMP_A) + ", 32");
                    }
                    emit("or " + vm_reg(X86_TEMP_E) + ", " + vm_reg(X86_TEMP_A));
                }
                emit("push " + vm_reg(X86_TEMP_E));
            }
            for (int q = 3; q >= 0; --q) {
                emit("pop " + vm_reg(x86_vec_q(dst, static_cast<uint32_t>(q))));
            }
            return finish();
        }

        // FMA3: VFMADD/VFMSUB/VFNMADD/VFNMSUB 132/213/231 PS/PD/SS/SD.
        if (vex.p66 && ((op >= 0x98 && op <= 0x9F) ||
                        (op >= 0xA8 && op <= 0xAF) ||
                        (op >= 0xB8 && op <= 0xBF))) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            bool is_scalar = (op & 1U) != 0U;
            bool is_double = vex.w;
            uint8_t order = static_cast<uint8_t>((op >> 4) & 3U);
            static constexpr uint64_t kFmaSel[4][2] = {
                {vm::ext::FmaSS,    vm::ext::FmaSD},     // FMADD
                {vm::ext::FnmsubSS, vm::ext::FnmsubSD},  // FMSUB
                {vm::ext::FmsSS,    vm::ext::FmsSD},     // FNMADD
                {vm::ext::FnmaddSS, vm::ext::FnmaddSD},  // FNMSUB
            };
            uint64_t fma_sel = kFmaSel[(op >> 1) & 3U][is_double];
            auto push_fma = [&](uint8_t a, uint8_t v, uint8_t m) {
                uint8_t ra = order == 1U ? v : (order == 2U ? m : a);
                uint8_t rn = order == 3U ? v : a;
                uint8_t rm = order == 2U ? v : m;
                emit("push " + vm_reg(ra));
                emit("push " + vm_reg(rn));
                emit("push " + vm_reg(rm));
            };
            uint8_t dst = modrm.reg_field;
            if (is_scalar) {
                uint8_t s2_lo = load_scalar_src(
                    modrm.operand, is_double ? 64U : 32U, X86_TEMP_A);
                push_fma(xmm_low_index(dst), xmm_low_index(vex.vvvv), s2_lo);
                emit_extop(fma_sel);
                emit("pop " + vm_reg(X86_TEMP_D));
                emit_scalar_merge(vex, dst, dst, X86_TEMP_D, !is_double);
                return finish();
            }
            for (uint32_t lane = 0; lane < vex.lanes(); ++lane) {
                auto [s2_lo, s2_hi] =
                    load_src2_lane(modrm.operand, lane, X86_TEMP_C, X86_TEMP_D);
                for (uint32_t h = 0; h < 2U; ++h) {
                    uint8_t a_q = x86_vec_q(dst, lane * 2U + h);
                    uint8_t v_q = x86_vec_q(vex.vvvv, lane * 2U + h);
                    uint8_t m_q = h == 0U ? s2_lo : s2_hi;
                    if (is_double) {
                        push_fma(a_q, v_q, m_q);
                        emit_extop(fma_sel);
                        emit("pop " + vm_reg(a_q));
                    } else {
                        for (uint32_t hi = 0; hi < 2U; ++hi) {
                            mov(X86_TEMP_A, a_q);
                            mov(X86_TEMP_B, v_q);
                            mov(X86_TEMP_E, m_q);
                            if (hi != 0U) {
                                emit("shr " + vm_reg(X86_TEMP_A) + ", 32");
                                emit("shr " + vm_reg(X86_TEMP_B) + ", 32");
                                emit("shr " + vm_reg(X86_TEMP_E) + ", 32");
                            }
                            push_fma(X86_TEMP_A, X86_TEMP_B, X86_TEMP_E);
                            emit_extop(fma_sel);
                        }
                        emit("pop " + vm_reg(X86_TEMP_B));
                        emit("pop " + vm_reg(X86_TEMP_A));
                        emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                        emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
                        emit("shl " + vm_reg(X86_TEMP_B) + ", 32");
                        emit("or " + vm_reg(X86_TEMP_A) + ", " +
                             vm_reg(X86_TEMP_B));
                        mov(a_q, X86_TEMP_A);
                    }
                }
            }
            finish_simd_dst(vex, dst);
            return finish();
        }

        // BMI1: ANDN (F2), BLSR/BLSMSK/BLSI (F3 /1..3).
        if (op == 0xF2 && vex.none() && !vex.l) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint32_t width = vex.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A);
            mov(X86_TEMP_B, vex.vvvv);
            emit("nor " + vm_reg(X86_TEMP_B) + ", 0");
            emit("push " + vm_reg(X86_TEMP_B));
            emit("push " + vm_reg(X86_TEMP_A));
            emit("andf" + std::to_string(width));
            emit("pop " + vm_reg(X86_TEMP_D));
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_D), width);
            return finish();
        }
        if (op == 0xF3 && vex.none() && !vex.l) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            if (modrm.selector < 1U || modrm.selector > 3U) {
                throw Error("unsupported BMI1 F3 selector at 0x" + hex_u64(pc));
            }
            uint32_t width = vex.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            std::string cf_r = vm_reg(X86_TEMP_E);
            std::string tag = "BMI1_" + hex_u64(pc);
            emit("cmp " + vm_reg(X86_TEMP_A) + ", 0");
            mov(cf_r, "1");
            emit(std::string(modrm.selector == 3U ? "jne " : "je ") + tag + "_cf");
            mov(cf_r, "0");
            emit(tag + "_cf:");
            if (modrm.selector == 3U) {  // BLSI: (-src) & src
                mov(vm_reg(X86_TEMP_D), "0");
                emit("sub " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_A));
                emit("and " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_A));
            } else {  // BLSR: (src-1)&src, BLSMSK: (src-1)^src
                mov(X86_TEMP_D, X86_TEMP_A);
                emit("sub " + vm_reg(X86_TEMP_D) + ", 1");
                emit(std::string(modrm.selector == 1U ? "and " : "xor ") +
                     vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_A));
            }
            emit("and " + vm_reg(X86_TEMP_D) + ", " + hex_imm(bit_mask(width)));
            emit_bmi_cf_zf_sf_no_of(vm_reg(X86_TEMP_D), width, cf_r);
            emit_write_reg(vex.vvvv, vm_reg(X86_TEMP_D), width);
            return finish();
        }

        // BMI2: BZHI (F5), MULX (F6), SHLX/SARX/SHRX (F7).
        if (op == 0xF5 && vex.none() && !vex.l) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint32_t width = vex.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            mov(X86_TEMP_B, vex.vvvv);
            emit("and " + vm_reg(X86_TEMP_B) + ", 0xff");
            std::string cf_r = vm_reg(X86_TEMP_E);
            std::string tag = "BZHI_" + hex_u64(pc);
            emit("cmp " + vm_reg(X86_TEMP_B) + ", " + std::to_string(width));
            emit("jge " + tag + "_all");
            mov(cf_r, "0");
            mov(vm_reg(X86_TEMP_D), "1");
            emit("shl " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_B));
            emit("sub " + vm_reg(X86_TEMP_D) + ", 1");
            emit("and " + vm_reg(X86_TEMP_D) + ", " + vm_reg(X86_TEMP_A));
            emit("jmp " + tag + "_end");
            emit(tag + "_all:");
            mov(cf_r, "1");
            mov(X86_TEMP_D, X86_TEMP_A);
            emit(tag + "_end:");
            emit_bmi_cf_zf_sf_no_of(vm_reg(X86_TEMP_D), width, cf_r);
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_D), width);
            return finish();
        }
        if (op == 0xF6 && vex.pF2 && !vex.l) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint32_t width = vex.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            mov(X86_TEMP_B, 2U);
            if (width == 32U) {
                emit("and " + vm_reg(X86_TEMP_B) + ", 0xffffffff");
            }
            emit("pushflags");
            emit("push " + vm_reg(X86_TEMP_B));
            emit("push " + vm_reg(X86_TEMP_A));
            emit("mulextu" + std::to_string(width));
            emit("pop " + vm_reg(X86_TEMP_D));  // hi
            emit("pop " + vm_reg(X86_TEMP_C));  // lo
            emit("popflags");
            emit_write_reg(vex.vvvv, vm_reg(X86_TEMP_C), width);
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_D), width);
            return finish();
        }
        if (op == 0xF7 && (vex.p66 || vex.pF3 || vex.pF2) && !vex.l) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint32_t width = vex.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A);
            mov(X86_TEMP_B, vex.vvvv);
            emit("and " + vm_reg(X86_TEMP_B) + ", " + hex_imm(width - 1U));
            if (vex.p66) {
                emit("shl " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
            } else if (vex.pF2) {
                if (width == 32U) {
                    emit("and " + vm_reg(X86_TEMP_A) + ", 0xffffffff");
                }
                emit("shr " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
            } else {
                if (width == 32U) {
                    sign_extend_vm(X86_TEMP_A, 32U);
                }
                emit("sar " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
            }
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), width);
            return finish();
        }

        throw Error("unsupported x86-64 VEX 0F 38 opcode 0x" + hex_u64(op) +
                    " at 0x" + hex_u64(pc));
    }

    X86DecodedInstruction decode_vex_map3(const SimdEnc& vex, uint8_t op) {
        // VPERMQ (00) / VPERMPD (01).
        if (vex.p66 && vex.w && vex.l && (op == 0x00 || op == 0x01)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t imm = fetch_u8();
            uint8_t s_q[4];
            if (modrm.operand.is_register) {
                for (uint32_t i = 0; i < 4U; ++i) {
                    s_q[i] = x86_vec_q(modrm.operand.register_index, i);
                }
            } else {
                emit_load_mem128(X86_TEMP_A, X86_TEMP_B, modrm.operand);
                X86Operand hi_op = modrm.operand;
                hi_op.displacement += 16;
                emit_load_mem128(X86_TEMP_C, X86_TEMP_D, hi_op);
                s_q[0] = X86_TEMP_A;
                s_q[1] = X86_TEMP_B;
                s_q[2] = X86_TEMP_C;
                s_q[3] = X86_TEMP_D;
            }
            for (uint32_t i = 0; i < 4U; ++i) {
                emit("push " + vm_reg(s_q[(imm >> (i * 2U)) & 3U]));
            }
            for (int i = 3; i >= 0; --i) {
                emit("pop " + vm_reg(x86_vec_q(modrm.reg_field,
                                               static_cast<uint32_t>(i))));
            }
            return finish();
        }

        // VPERM2F128 (06) / VPERM2I128 (46).
        if (vex.p66 && vex.l && (op == 0x06 || op == 0x46)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t imm = fetch_u8();
            auto push_lane = [&](uint8_t sel) {
                if (sel & 8U) {
                    emit("push 0");
                    emit("push 0");
                    return;
                }
                uint32_t src_sel = sel & 3U;
                if (src_sel < 2U) {
                    emit("push " + vm_reg(x86_vec_q(vex.vvvv, src_sel * 2U)));
                    emit("push " + vm_reg(x86_vec_q(vex.vvvv, src_sel * 2U + 1U)));
                } else {
                    auto [lo, hi] = load_src2_lane(
                        modrm.operand, src_sel - 2U, X86_TEMP_C, X86_TEMP_D);
                    emit("push " + vm_reg(lo));
                    emit("push " + vm_reg(hi));
                }
            };
            push_lane(static_cast<uint8_t>(imm & 0x0FU));
            push_lane(static_cast<uint8_t>((imm >> 4) & 0x0FU));
            for (int q = 3; q >= 0; --q) {
                emit("pop " + vm_reg(x86_vec_q(modrm.reg_field,
                                               static_cast<uint32_t>(q))));
            }
            return finish();
        }

        if (vex.p66 && op >= 0x08 && op <= 0x0B) {
            emit_simd_round(vex, op);
            return finish();
        }
        if (vex.p66 && (op == 0x0C || op == 0x0D || op == 0x0E)) {
            emit_simd_blend_imm(vex, op);
            return finish();
        }

        // VPEXTRB (14), VPEXTRW (15), VPEXTRD/Q (16).
        if (vex.p66 && !vex.l && (op == 0x14 || op == 0x15 || op == 0x16)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t imm = fetch_u8();
            uint32_t elem_bits =
                op == 0x14 ? 8U : (op == 0x15 ? 16U : (vex.w ? 64U : 32U));
            uint32_t elems_per_q = 64U / elem_bits;
            uint32_t idx = imm & (128U / elem_bits - 1U);
            uint8_t src_q = idx < elems_per_q ? xmm_low_index(modrm.reg_field)
                                              : xmm_high_index(modrm.reg_field);
            mov(X86_TEMP_A, src_q);
            uint32_t shift = (idx % elems_per_q) * elem_bits;
            if (shift != 0) {
                emit("shr " + vm_reg(X86_TEMP_A) + ", " + std::to_string(shift));
            }
            if (elem_bits < 64U) {
                emit("and " + vm_reg(X86_TEMP_A) + ", " +
                     hex_imm(bit_mask(elem_bits)));
            }
            if (modrm.operand.is_register) {
                emit_write_reg(modrm.operand.register_index, vm_reg(X86_TEMP_A),
                               elem_bits == 64U ? 64U : 32U);
            } else {
                emit_store_mem(X86_TEMP_A, modrm.operand, elem_bits);
            }
            return finish();
        }

        // VINSERTF128 (18) / VINSERTI128 (38).
        if (vex.p66 && vex.l && (op == 0x18 || op == 0x38)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t sel = fetch_u8() & 1U;
            auto [s2_lo, s2_hi] =
                load_src2_lane(modrm.operand, 0, X86_TEMP_C, X86_TEMP_D);
            uint8_t dst = modrm.reg_field;
            emit("push " + vm_reg(s2_lo));
            emit("push " + vm_reg(s2_hi));
            uint32_t keep_base = sel == 0U ? 2U : 0U;
            uint32_t put_base = sel == 0U ? 0U : 2U;
            mov(x86_vec_q(dst, keep_base), x86_vec_q(vex.vvvv, keep_base));
            mov(x86_vec_q(dst, keep_base + 1U),
                x86_vec_q(vex.vvvv, keep_base + 1U));
            emit("pop " + vm_reg(x86_vec_q(dst, put_base + 1U)));
            emit("pop " + vm_reg(x86_vec_q(dst, put_base)));
            return finish();
        }

        // VEXTRACTF128 (19) / VEXTRACTI128 (39).
        if (vex.p66 && vex.l && (op == 0x19 || op == 0x39)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t sel = fetch_u8() & 1U;
            uint8_t s_lo = x86_vec_q(modrm.reg_field, sel * 2U);
            uint8_t s_hi = x86_vec_q(modrm.reg_field, sel * 2U + 1U);
            if (modrm.operand.is_register) {
                uint8_t dst = modrm.operand.register_index;
                mov(xmm_low_index(dst), s_lo);
                mov(xmm_high_index(dst), s_hi);
                emit_zero_ymm_upper(dst);
            } else {
                emit_store_mem128(s_lo, s_hi, modrm.operand);
            }
            return finish();
        }

        // VPINSRB (20), VPINSRD/Q (22).
        if (vex.p66 && !vex.l && (op == 0x20 || op == 0x22)) {
            emit_vex_pinsr(vex, op == 0x20 ? 8U : (vex.w ? 64U : 32U));
            return finish();
        }
        if (vex.p66 && !vex.l && op == 0x21) {
            emit_simd_insertps(vex);
            return finish();
        }
        if (vex.p66 && (op == 0x4A || op == 0x4B || op == 0x4C)) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t mask_reg = static_cast<uint8_t>((fetch_u8() >> 4) & 0x0FU);
            uint32_t bits = op == 0x4B ? 64U : (op == 0x4A ? 32U : 8U);
            emit_simd_blendv(vex, bits, mask_reg, modrm);
            return finish();
        }

        // BMI2: RORX (VEX.LZ.F2.0F3A.W0/W1 F0 imm8).
        if (op == 0xF0 && vex.pF2 && !vex.l) {
            ModRmDecoded modrm = parse_modrm(vex.rex);
            uint8_t imm = fetch_u8();
            uint32_t width = vex.w ? 64U : 32U;
            emit_read_operand(modrm.operand, width, X86_TEMP_A, true);
            uint32_t count = imm & (width - 1U);
            if (count != 0U) {
                mov(X86_TEMP_B, X86_TEMP_A);
                emit("shr " + vm_reg(X86_TEMP_A) + ", " + std::to_string(count));
                emit("shl " + vm_reg(X86_TEMP_B) + ", " +
                     std::to_string(width - count));
                emit("or " + vm_reg(X86_TEMP_A) + ", " + vm_reg(X86_TEMP_B));
            }
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), width);
            return finish();
        }

        throw Error("unsupported x86-64 VEX 0F 3A opcode 0x" + hex_u64(op) +
                    " at 0x" + hex_u64(pc));
    }

    // Minimal EVEX (AVX-512VL/BW, 128/256-bit unmasked) decoder for MSVC 2026
    // auto-vectorizer patterns (e.g. VPMOVWB/DB/QB/DW/QW/QD).
    X86DecodedInstruction decode_evex() {
        if (rex_seen || prefix66 || prefixF2 || prefixF3 || lock_prefix) {
            throw Error("invalid legacy prefix before EVEX at 0x" + hex_u64(pc));
        }
        uint8_t p0 = fetch_u8();
        uint8_t p1 = fetch_u8();
        uint8_t p2 = fetch_u8();
        uint8_t op = fetch_u8();
        uint8_t r_bit = static_cast<uint8_t>((~(p0 >> 7)) & 1U);
        uint8_t x_bit = static_cast<uint8_t>((~(p0 >> 6)) & 1U);
        uint8_t b_bit = static_cast<uint8_t>((~(p0 >> 5)) & 1U);
        uint8_t r_prime = static_cast<uint8_t>((~(p0 >> 4)) & 1U);
        uint8_t mm = static_cast<uint8_t>(p0 & 0x0FU);
        uint8_t w_bit = static_cast<uint8_t>((p1 >> 7) & 1U);
        uint8_t vvvv = static_cast<uint8_t>((~(p1 >> 3)) & 0x0FU);
        uint8_t pp = static_cast<uint8_t>(p1 & 3U);
        uint8_t z_bit = static_cast<uint8_t>((p2 >> 7) & 1U);
        uint8_t ll = static_cast<uint8_t>((p2 >> 5) & 3U);
        uint8_t bcst = static_cast<uint8_t>((p2 >> 4) & 1U);
        uint8_t v_prime = static_cast<uint8_t>((~(p2 >> 3)) & 1U);
        uint8_t aaa = static_cast<uint8_t>(p2 & 7U);

        if (r_prime != 0U || v_prime != 0U || z_bit != 0U || bcst != 0U ||
            aaa != 0U || ll > 1U) {
            throw Error("unsupported x86-64 EVEX prefix flags for opcode 0x" +
                        hex_u64(op) + " at 0x" + hex_u64(pc));
        }

        SimdEnc enc;
        enc.is_vex = true;
        enc.p66 = pp == 1U;
        enc.pF3 = pp == 2U;
        enc.pF2 = pp == 3U;
        enc.w = w_bit != 0U;
        enc.l = ll == 1U;
        enc.vvvv = vvvv;
        enc.rex = (w_bit ? 8U : 0U) | (r_bit ? 4U : 0U) |
                  (x_bit ? 2U : 0U) | (b_bit ? 1U : 0U);

        // VPMOVWB (30), VPMOVDB (31), VPMOVQB (32), VPMOVDW (33),
        // VPMOVQW (34), VPMOVQD (35): EVEX.128/256.F3.0F38.W0 30..35 /r.
        if (mm == 2U && enc.pF3 && !enc.w && op >= 0x30 && op <= 0x35) {
            uint8_t raw_modrm = byte_at(pc + len);
            ModRmDecoded modrm = parse_modrm(enc.rex);
            static constexpr uint32_t kSrcBits[6] = {16, 32, 64, 32, 64, 64};
            static constexpr uint32_t kDstBits[6] = {8,  8,  8,  16, 16, 32};
            uint32_t src_bits = kSrcBits[op - 0x30];
            uint32_t dst_bits = kDstBits[op - 0x30];
            uint32_t total_src_bits = enc.l ? 256U : 128U;
            uint32_t count = total_src_bits / src_bits;
            uint32_t dst_total_bits = count * dst_bits;
            if (!modrm.operand.is_register && ((raw_modrm >> 6) & 3U) == 1U) {
                modrm.operand.displacement *=
                    static_cast<int64_t>(dst_total_bits / 8U);
            }
            uint64_t dst_mask = bit_mask(dst_bits);
            uint8_t src_reg = modrm.reg_field;

            mov(vm_reg(X86_TEMP_C), "0");
            mov(vm_reg(X86_TEMP_D), "0");
            for (uint32_t i = 0; i < count; ++i) {
                uint32_t src_bit_off = i * src_bits;
                uint8_t src_q = x86_vec_q(src_reg, src_bit_off / 64U);
                uint32_t in_shift = src_bit_off & 63U;
                mov(X86_TEMP_A, src_q);
                if (in_shift != 0) {
                    emit("shr " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(in_shift));
                }
                emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(dst_mask));
                uint32_t dst_bit_off = i * dst_bits;
                uint8_t dst_acc = dst_bit_off < 64U ? X86_TEMP_C : X86_TEMP_D;
                uint32_t out_shift = dst_bit_off & 63U;
                if (out_shift != 0) {
                    emit("shl " + vm_reg(X86_TEMP_A) + ", " +
                         std::to_string(out_shift));
                }
                emit("or " + vm_reg(dst_acc) + ", " + vm_reg(X86_TEMP_A));
            }
            if (modrm.operand.is_register) {
                uint8_t dst = modrm.operand.register_index;
                mov(xmm_low_index(dst), X86_TEMP_C);
                mov(xmm_high_index(dst), X86_TEMP_D);
                emit_zero_ymm_upper(dst);
            } else if (dst_total_bits == 128U) {
                emit_store_mem128(X86_TEMP_C, X86_TEMP_D, modrm.operand);
            } else {
                emit_store_mem(X86_TEMP_C, modrm.operand, dst_total_bits);
            }
            return finish();
        }

        throw Error("unsupported x86-64 EVEX map " + std::to_string(mm) +
                    " opcode 0x" + hex_u64(op) + " at 0x" + hex_u64(pc));
    }

    // -----------------------------------------------------------------------
    // Primary (one-byte) legacy x86-64 decoder
    // -----------------------------------------------------------------------
    X86DecodedInstruction decode_one() {
        while (true) {
            uint8_t p = byte_at(pc + len);
            if (p >= 0x40 && p <= 0x4F) {
                rex = p & 0x0FU;
                rex_seen = true;
            } else if (p == 0x66) {
                operand16 = true;
                prefix66 = true;
            } else if (p == 0xF0) {
                lock_prefix = true;
            } else if (p == 0xF2) {
                prefixF2 = true;
            } else if (p == 0xF3) {
                rep = true;
                prefixF3 = true;
            } else if (p == 0x67) {
                address32 = true;
            } else if (p == 0x64 || p == 0x65) {
                segment_override = p;
            } else if (p != 0x2E && p != 0x3E && p != 0x26 && p != 0x36) {
                break;
            }
            ++len;
        }
        operand_size = (operand16 && !(rex & 8U)) ? 16U
                                                  : ((rex & 8U) ? 64U : 32U);
        uint8_t opcode = fetch_u8();

        if (opcode == 0xCC) {  // INT3 padding / unreachable
            return finish(false, false, 0, true);
        }
        if (opcode == 0xCD) {  // INT imm8 (e.g. int 0x29 = __fastfail)
            (void)fetch_u8();
            emit("trap");
            return finish();
        }
        if (opcode == 0xC3 || opcode == 0xC2) {
            if (opcode == 0xC2) {
                len += 2;
            }
            emit("ret r0");
            return finish(true);
        }
        if (opcode == 0x0F) {
            return decode_0f();
        }
        if (opcode == 0xC5 || opcode == 0xC4) {
            return decode_vex(opcode);
        }
        if (opcode == 0x62) {
            return decode_evex();
        }

        // Short Jcc (70..7F), JMP rel8 (EB), CALL rel32 (E8), JMP rel32 (E9).
        if (opcode >= 0x70 && opcode <= 0x7F) {
            const char* mnemonic = x86_cond_mnemonic(opcode);
            if (*mnemonic == '\0') {
                throw Error("unsupported x86 conditional jump 0x" +
                            hex_u64(opcode) + " at 0x" + hex_u64(pc));
            }
            int8_t rel = static_cast<int8_t>(fetch_u8());
            return emit_branch(mnemonic, pc + len + static_cast<uint64_t>(rel),
                               false);
        }
        if (opcode == 0xEB || opcode == 0xE9) {
            int64_t rel = opcode == 0xEB
                ? static_cast<int64_t>(static_cast<int8_t>(fetch_u8()))
                : static_cast<int64_t>(static_cast<int32_t>(fetch_u32()));
            return emit_branch(nullptr, pc + len + static_cast<uint64_t>(rel),
                               true);
        }
        if (opcode == 0xE8) {  // CALL rel32
            int32_t rel = static_cast<int32_t>(fetch_u32());
            uint64_t target_addr = pc + len + static_cast<uint64_t>(rel);
            emit("callnative " + hex_imm(target_addr - info.image_base));
            return finish();
        }

        // MOV r8, imm8 (B0..B7).
        if (opcode >= 0xB0 && opcode <= 0xB7) {
            uint8_t raw = static_cast<uint8_t>(opcode - 0xB0);
            bool high_byte = !rex_seen && raw >= 4U && raw <= 7U;
            uint8_t dst = static_cast<uint8_t>(raw | ((rex & 1U) ? 8U : 0U));
            uint64_t val = fetch_u8();
            emit_write_byte_reg(dst, high_byte, hex_imm(val));
            return finish();
        }

        // CBW / CWDE / CDQE (98) and CWD / CDQ / CQO (99).
        if (opcode == 0x98) {
            mov(X86_VAL_REG, 0U);
            sign_extend_vm(X86_VAL_REG, operand_size / 2U);
            emit_write_reg(0U, vm_reg(X86_VAL_REG), operand_size);
            return finish();
        }
        if (opcode == 0x99) {
            mov(X86_VAL_REG, 0U);
            if (operand_size < 64U) {
                emit("shl " + vm_reg(X86_VAL_REG) + ", " +
                     std::to_string(64U - operand_size));
            }
            emit("sar " + vm_reg(X86_VAL_REG) + ", 63");
            emit_write_reg(2U, vm_reg(X86_VAL_REG), operand_size);
            return finish();
        }

        // LEAVE (C9).
        if (opcode == 0xC9) {
            mov(4U, 5U);
            emit("load64 " + vm_reg(X86_TEMP_A) + ", r4, " +
                 vm_reg(X86_ZERO_REG));
            emit("add r4, 8");
            mov(5U, X86_TEMP_A);
            return finish();
        }

        // NOP / XCHG rAX, r (90..97) and XCHG r/m, r (86/87).
        if (opcode >= 0x90 && opcode <= 0x97) {
            uint8_t reg = static_cast<uint8_t>(
                (opcode - 0x90) | ((rex & 1U) ? 8U : 0U));
            if (reg == 0U) {
                emit("nop");
            } else {
                mov(X86_TEMP_A, 0U);
                mov(X86_TEMP_B, reg);
                emit_write_reg(0U, vm_reg(X86_TEMP_B), operand_size);
                emit_write_reg(reg, vm_reg(X86_TEMP_A), operand_size);
            }
            return finish();
        }
        if (opcode == 0x86 || opcode == 0x87) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = opcode == 0x86 ? 8U : operand_size;
            if (modrm.operand.is_register) {
                emit_read_operand(modrm.operand, width, X86_TEMP_A);
                emit_read_reg_field(modrm, width, X86_TEMP_B);
                emit_write_operand(modrm.operand, width, X86_TEMP_B);
                emit_write_reg_field(modrm, width, vm_reg(X86_TEMP_A));
            } else {
                // XCHG with memory is implicitly locked on x86.
                emit_read_reg_field(modrm, width, X86_TEMP_B);
                std::string addr = emit_address(modrm.operand);
                emit("push " + addr);
                emit("push " + vm_reg(X86_TEMP_B));
                emit_extop(vm::ext::atomic_selector(vm::ext::AtomicSwap, width));
                emit("pop " + vm_reg(X86_VAL_REG));
                emit_write_reg_field(modrm, width, vm_reg(X86_VAL_REG));
            }
            return finish();
        }

        // MOV r, imm (B8..BF).
        if (opcode >= 0xB8 && opcode <= 0xBF) {
            uint8_t dst = static_cast<uint8_t>(
                (opcode - 0xB8) | ((rex & 1U) ? 8U : 0U));
            uint32_t width = (rex & 8U) ? 64U : operand_size;
            uint64_t val = width == 64U ? fetch_u64()
                : (width == 32U ? static_cast<uint64_t>(fetch_u32())
                                : static_cast<uint64_t>(fetch_u16()));
            emit_write_reg(dst, hex_imm(val), width);
            return finish();
        }

        // PUSH / POP register and PUSH imm8/imm32.
        if (opcode >= 0x50 && opcode <= 0x57) {
            emit_push_vm(static_cast<uint8_t>(
                (opcode - 0x50) | ((rex & 1U) ? 8U : 0U)));
            return finish();
        }
        if (opcode >= 0x58 && opcode <= 0x5F) {
            emit_pop_x86(static_cast<uint8_t>(
                (opcode - 0x58) | ((rex & 1U) ? 8U : 0U)));
            return finish();
        }
        if (opcode == 0x68 || opcode == 0x6A) {
            int64_t imm = opcode == 0x68
                ? static_cast<int64_t>(static_cast<int32_t>(fetch_u32()))
                : static_cast<int64_t>(static_cast<int8_t>(fetch_u8()));
            mov_imm(X86_VAL_REG, static_cast<uint64_t>(imm));
            emit_push_vm(X86_VAL_REG);
            return finish();
        }

        if (opcode == 0xF4) {  // HLT
            emit("trap");
            return finish();
        }
        if (opcode == 0xFC) {  // CLD
            emit("nop");
            return finish();
        }
        if (opcode == 0xF5 || opcode == 0xF8 || opcode == 0xF9) {  // CMC/CLC/STC
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_A));
            if (opcode == 0xF8) {
                emit("and " + vm_reg(X86_TEMP_A) + ", " + hex_imm(~1ULL));
            } else if (opcode == 0xF9) {
                emit("or " + vm_reg(X86_TEMP_A) + ", 1");
            } else {
                emit("xor " + vm_reg(X86_TEMP_A) + ", 1");
            }
            emit("push " + vm_reg(X86_TEMP_A));
            emit("popflags");
            return finish();
        }
        if (opcode == 0x9C) {  // PUSHFQ
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_A));
            mov_imm(X86_TEMP_B, 2ULL);  // reserved bit 1 always set
            // CF (vm bit 0 -> rflags bit 0)
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 1");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            // OF (vm bit 1 -> rflags bit 11)
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 2");
            emit("shl " + vm_reg(X86_TEMP_C) + ", 10");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            // ZF (vm bit 2 -> rflags bit 6)
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 4");
            emit("shl " + vm_reg(X86_TEMP_C) + ", 4");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            // SF (vm bit 3 -> rflags bit 7)
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 8");
            emit("shl " + vm_reg(X86_TEMP_C) + ", 4");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            emit_push_vm(X86_TEMP_B);
            return finish();
        }
        if (opcode == 0x9D) {  // POPFQ
            emit("load64 " + vm_reg(X86_TEMP_A) + ", r4, " +
                 vm_reg(X86_ZERO_REG));
            emit("add r4, 8");
            mov(X86_TEMP_B, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_B) + ", 1");  // CF -> bit 0
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("shr " + vm_reg(X86_TEMP_C) + ", 10");
            emit("and " + vm_reg(X86_TEMP_C) + ", 2");  // OF -> bit 1
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("shr " + vm_reg(X86_TEMP_C) + ", 4");
            emit("and " + vm_reg(X86_TEMP_C) + ", 12");  // ZF(6)->2, SF(7)->3
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            emit("push " + vm_reg(X86_TEMP_B));
            emit("popflags");
            return finish();
        }
        if (opcode == 0x9F) {  // LAHF (AH <- SF:ZF:0:AF:0:PF:1:CF)
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_A));
            mov_imm(X86_TEMP_B, 2ULL);
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 1");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 12");
            emit("shl " + vm_reg(X86_TEMP_C) + ", 4");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            emit_write_byte_reg(4U, true, vm_reg(X86_TEMP_B));
            return finish();
        }
        if (opcode == 0x9E) {  // SAHF
            emit_read_byte_reg(4U, true, X86_TEMP_A);
            emit("pushflags");
            emit("pop " + vm_reg(X86_TEMP_B));
            emit("and " + vm_reg(X86_TEMP_B) + ", 2");  // preserve OF
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("and " + vm_reg(X86_TEMP_C) + ", 1");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            mov(X86_TEMP_C, X86_TEMP_A);
            emit("shr " + vm_reg(X86_TEMP_C) + ", 4");
            emit("and " + vm_reg(X86_TEMP_C) + ", 12");
            emit("or " + vm_reg(X86_TEMP_B) + ", " + vm_reg(X86_TEMP_C));
            emit("push " + vm_reg(X86_TEMP_B));
            emit("popflags");
            return finish();
        }
        if (opcode >= 0xA0 && opcode <= 0xA3) {  // MOV AL/rAX, moffs / MOV moffs, AL/rAX
            uint64_t addr_val = address32 ? static_cast<uint64_t>(fetch_u32())
                                          : fetch_u64();
            uint32_t width = (opcode == 0xA0 || opcode == 0xA2) ? 8U : operand_size;
            bool to_mem = opcode == 0xA2 || opcode == 0xA3;
            std::string addr = vm_reg(X86_ADDR_REG);
            mov(addr, hex_imm(addr_val));
            if (segment_override == 0x64 || segment_override == 0x65) {
                emit("add " + addr + ", " + vm_reg(X86_TLS_REG));
            }
            if (to_mem) {
                emit(std::string(store_op_for_width(width)) + " " + addr +
                     ", r0, " + vm_reg(X86_ZERO_REG));
            } else if (width >= 32U) {
                emit(std::string(load_op_for_width(width)) + " r0, " + addr +
                     ", " + vm_reg(X86_ZERO_REG));
            } else {
                emit(std::string(load_op_for_width(width)) + " " +
                     vm_reg(X86_VAL_REG) + ", " + addr + ", " +
                     vm_reg(X86_ZERO_REG));
                emit_write_reg(0U, vm_reg(X86_VAL_REG), width);
            }
            return finish();
        }
        if (opcode == 0x8F) {  // POP r/m64 (or r/m16)
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector != 0U) {
                throw Error("unsupported 8F selector at 0x" + hex_u64(pc));
            }
            uint32_t width = operand16 ? 16U : 64U;
            emit(std::string(load_op_for_width(width)) + " " +
                 vm_reg(X86_VAL_REG) + ", r4, " + vm_reg(X86_ZERO_REG));
            emit("add r4, " + std::to_string(width / 8U));
            emit_write_operand(modrm.operand, width, X86_VAL_REG);
            return finish();
        }

        // MOV r/m, r and MOV r, r/m (88/8A/89/8B).
        if (opcode == 0x88 || opcode == 0x8A ||
            opcode == 0x89 || opcode == 0x8B) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode == 0x88 || opcode == 0x8A) ? 8U : operand_size;
            bool to_rm = opcode == 0x88 || opcode == 0x89;
            if (width == 8U) {
                if (to_rm) {
                    emit_read_reg_field(modrm, 8U, X86_TEMP_A);
                    emit_write_operand(modrm.operand, 8U, X86_TEMP_A);
                } else {
                    emit_read_operand(modrm.operand, 8U, X86_VAL_REG);
                    emit_write_reg_field(modrm, 8U, vm_reg(X86_VAL_REG));
                }
            } else if (to_rm) {
                emit_write_operand(modrm.operand, width, modrm.reg_field);
            } else if (modrm.operand.is_register) {
                emit_write_reg(modrm.reg_field,
                               vm_reg(modrm.operand.register_index), width);
            } else if (width >= 32U) {
                emit_load_mem(modrm.reg_field, modrm.operand, width);
            } else {
                emit_load_mem(X86_VAL_REG, modrm.operand, width);
                emit_write_reg(modrm.reg_field, vm_reg(X86_VAL_REG), width);
            }
            return finish();
        }

        // LEA (8D).
        if (opcode == 0x8D) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (!modrm.operand.is_memory) {
                throw Error("LEA requires a memory operand at 0x" + hex_u64(pc));
            }
            if (modrm.operand.rip_relative) {
                uint64_t target_va =
                    pc + len + static_cast<uint64_t>(modrm.operand.displacement);
                if (address_in_text_sections(target_va, info)) {
                    rip_data_targets.insert(target_va);
                }
            }
            emit_address(modrm.operand, false);
            emit_write_reg(modrm.reg_field, vm_reg(X86_ADDR_REG), operand_size);
            return finish();
        }

        // MOVSXD (63).
        if (opcode == 0x63) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t dst_w = (rex & 8U) ? 64U : operand_size;
            emit_read_operand(modrm.operand, 32U, X86_VAL_REG, true);
            sign_extend_vm(X86_VAL_REG, 32U);
            emit_write_reg(modrm.reg_field, vm_reg(X86_VAL_REG), dst_w);
            return finish();
        }

        // MOV r/m, imm (C6 /0, C7 /0).
        if (opcode == 0xC6 || opcode == 0xC7) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector != 0U) {
                throw Error(std::string("unsupported ") +
                            (opcode == 0xC6 ? "C6" : "C7") +
                            " selector at 0x" + hex_u64(pc));
            }
            uint32_t width = opcode == 0xC6 ? 8U : operand_size;
            uint64_t val = fetch_imm_for_width(width);
            if (modrm.operand.is_register) {
                if (width == 8U && modrm.operand.high_byte) {
                    emit_write_byte_reg(modrm.operand.register_index, true,
                                        hex_imm(val));
                } else {
                    emit_write_reg(modrm.operand.register_index, hex_imm(val),
                                   width);
                }
            } else {
                mov_imm(X86_VAL_REG, val);
                emit_store_mem(X86_VAL_REG, modrm.operand, width);
            }
            return finish();
        }

        // IMUL r, r/m, imm (69/6B).
        if (opcode == 0x69 || opcode == 0x6B) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (operand_size != 16U && operand_size != 32U && operand_size != 64U) {
                throw Error("unsupported x86 IMUL width at 0x" + hex_u64(pc));
            }
            uint64_t imm = opcode == 0x6B
                ? static_cast<uint64_t>(static_cast<int64_t>(
                      static_cast<int8_t>(fetch_u8())))
                : fetch_imm_for_width(operand_size);
            emit_read_operand(modrm.operand, operand_size, X86_VAL_REG);
            emit("push " + vm_reg(X86_VAL_REG));
            emit("push " + hex_imm(imm));
            emit("mulexts" + std::to_string(operand_size));
            emit("pop " + vm_reg(X86_TEMP_B));
            emit("pop " + vm_reg(X86_TEMP_A));
            emit_write_reg(modrm.reg_field, vm_reg(X86_TEMP_A), operand_size);
            return finish();
        }

        // Shifts/rotates: C0/C1 (imm8), D0/D1 (by 1), D2/D3 (by CL).
        if (opcode == 0xC0 || opcode == 0xC1 ||
            opcode == 0xD0 || opcode == 0xD1 ||
            opcode == 0xD2 || opcode == 0xD3) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode & 1U) == 0 ? 8U : operand_size;
            static constexpr const char* kShiftOps[8] = {
                "rol", "ror", nullptr, nullptr, "shl", "shr", "shl", "sar",
            };
            const char* mnemonic = kShiftOps[modrm.selector];
            if (mnemonic == nullptr) {
                throw Error("unsupported x86 shift selector at 0x" + hex_u64(pc));
            }
            if (opcode == 0xC0 || opcode == 0xC1) {
                emit_shift(mnemonic, modrm, width,
                           hex_imm(fetch_u8() & (width - 1U)));
            } else if (opcode == 0xD0 || opcode == 0xD1) {
                emit_shift(mnemonic, modrm, width, hex_imm(1ULL));
            } else {
                mov(X86_EXTRA_REG, 1U);
                emit("and " + vm_reg(X86_EXTRA_REG) + ", " +
                     hex_imm(width - 1U));
                emit_shift(mnemonic, modrm, width, vm_reg(X86_EXTRA_REG));
            }
            return finish();
        }

        // Immediate ALU group 80/81/83.
        if (opcode == 0x80 || opcode == 0x81 || opcode == 0x83) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = opcode == 0x80 ? 8U : operand_size;
            uint64_t imm = opcode == 0x81
                ? fetch_imm_for_width(width)
                : static_cast<uint64_t>(static_cast<int64_t>(
                      static_cast<int8_t>(fetch_u8())));
            if (modrm.selector == 7U) {  // CMP
                if (modrm.operand.is_register && !(width == 8U && modrm.operand.high_byte)) {
                    emit_compare(modrm.operand.register_index, hex_imm(imm), width);
                } else {
                    emit_read_operand(modrm.operand, width, X86_VAL_REG);
                    emit_compare(X86_VAL_REG, hex_imm(imm), width);
                }
                return finish();
            }
            static constexpr const char* kAluOps[7] = {
                "add", "or", "adc", "sbb", "and", "sub", "xor",
            };
            const char* mnemonic = kAluOps[modrm.selector];
            if (modrm.operand.is_register && width == 8U &&
                modrm.operand.high_byte) {
                emit_read_byte_reg(modrm.operand.register_index, true, X86_VAL_REG);
                emit_binary_imm(mnemonic, X86_VAL_REG, imm, width, true, false);
                emit_write_byte_reg(modrm.operand.register_index, true,
                                    vm_reg(X86_VAL_REG));
            } else if (modrm.operand.is_register) {
                emit_binary_imm(mnemonic, modrm.operand.register_index, imm,
                                width, true, true);
            } else if (lock_prefix) {
                mov_imm(X86_TEMP_D, imm & bit_mask(width));
                emit_locked_mem_rmw(mnemonic, modrm.operand, X86_TEMP_D, width);
            } else {
                emit_load_mem(X86_VAL_REG, modrm.operand, width);
                emit_binary_imm(mnemonic, X86_VAL_REG, imm, width, true, false);
                emit_store_mem(X86_VAL_REG, modrm.operand, width);
            }
            return finish();
        }

        // Accumulator immediate ALU/CMP (04/05, 0C/0D, ..., 3C/3D).
        if (opcode <= 0x3D && (opcode & 0x06U) == 0x04U) {
            static constexpr const char* kAccOps[8] = {
                "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp",
            };
            uint8_t group = static_cast<uint8_t>(opcode >> 3);
            uint32_t width = (opcode & 1U) == 0 ? 8U : operand_size;
            uint64_t imm = fetch_imm_for_width(width, false);
            if (group == 7U) {
                emit_compare(0U, hex_imm(imm), width);
            } else {
                emit_binary_imm(kAccOps[group], 0U, imm, width, true, true);
            }
            return finish();
        }

        // Register/memory ALU (00..03, 08..0B, 10..13, 18..1B, 20..23, 28..2B, 30..33)
        // and CMP (38..3B).
        if (opcode <= 0x3B && (opcode & 0x04U) == 0U) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = (opcode & 1U) == 0 ? 8U : operand_size;
            bool dest_is_reg = (opcode & 2U) != 0U;
            uint8_t group = static_cast<uint8_t>(opcode >> 3);

            if (group == 7U) {  // CMP
                uint8_t reg_vm_idx = modrm.reg_field;
                uint8_t rm_vm_idx = modrm.operand.is_register
                    ? modrm.operand.register_index : X86_VAL_REG;
                if (!modrm.operand.is_register ||
                    (width == 8U && modrm.operand.high_byte)) {
                    emit_read_operand(modrm.operand, width, X86_TEMP_B);
                    rm_vm_idx = X86_TEMP_B;
                }
                if (width == 8U && modrm.reg_field_high_byte) {
                    emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_A);
                    reg_vm_idx = X86_TEMP_A;
                }
                emit_compare(dest_is_reg ? reg_vm_idx : rm_vm_idx,
                             vm_reg(dest_is_reg ? rm_vm_idx : reg_vm_idx), width);
                return finish();
            }

            static constexpr const char* kRmOps[7] = {
                "add", "or", "adc", "sbb", "and", "sub", "xor",
            };
            const char* op = kRmOps[group];
            if (dest_is_reg) {
                uint8_t src_vm = modrm.operand.is_register
                    ? modrm.operand.register_index : X86_VAL_REG;
                if (!modrm.operand.is_register ||
                    (width == 8U && modrm.operand.high_byte)) {
                    emit_read_operand(modrm.operand, width, X86_TEMP_B);
                    src_vm = X86_TEMP_B;
                }
                if (width == 8U && modrm.reg_field_high_byte) {
                    emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_A);
                    emit_binary_vm(op, X86_TEMP_A, src_vm, width, true, false);
                    emit_write_byte_reg(modrm.reg_field, true,
                                        vm_reg(X86_TEMP_A));
                } else {
                    emit_binary_vm(op, modrm.reg_field, src_vm, width, true,
                                   true);
                }
            } else {
                uint8_t src_vm = modrm.reg_field;
                if (width == 8U && modrm.reg_field_high_byte) {
                    emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_B);
                    src_vm = X86_TEMP_B;
                }
                if (modrm.operand.is_register && width == 8U &&
                    modrm.operand.high_byte) {
                    emit_read_byte_reg(modrm.operand.register_index, true,
                                       X86_TEMP_A);
                    emit_binary_vm(op, X86_TEMP_A, src_vm, width, true, false);
                    emit_write_byte_reg(modrm.operand.register_index, true,
                                        vm_reg(X86_TEMP_A));
                } else if (modrm.operand.is_register) {
                    emit_binary_vm(op, modrm.operand.register_index, src_vm,
                                   width, true, true);
                } else if (lock_prefix) {
                    emit_locked_mem_rmw(op, modrm.operand, src_vm, width);
                } else {
                    emit_load_mem(X86_VAL_REG, modrm.operand, width);
                    emit_binary_vm(op, X86_VAL_REG, src_vm, width, true, false);
                    emit_store_mem(X86_VAL_REG, modrm.operand, width);
                }
            }
            return finish();
        }

        // TEST AL/rAX, imm (A8/A9) and TEST r/m, r (84/85).
        if (opcode == 0xA8 || opcode == 0xA9) {
            uint32_t width = opcode == 0xA8 ? 8U : operand_size;
            uint64_t imm = fetch_imm_for_width(width, false);
            mov(X86_VAL_REG, 0U);
            emit("and " + vm_reg(X86_VAL_REG) + ", " +
                 hex_imm(imm & bit_mask(width)));
            emit_flag_zero(X86_VAL_REG, width);
            return finish();
        }
        if (opcode == 0x84 || opcode == 0x85) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = opcode == 0x84 ? 8U : operand_size;
            emit_read_operand(modrm.operand, width, X86_VAL_REG, true);
            uint8_t rhs_vm = modrm.reg_field;
            if (width == 8U && modrm.reg_field_high_byte) {
                emit_read_byte_reg(modrm.reg_field, true, X86_TEMP_B);
                rhs_vm = X86_TEMP_B;
            }
            emit("and " + vm_reg(X86_VAL_REG) + ", " + vm_reg(rhs_vm));
            if (width < 64U) {
                emit("and " + vm_reg(X86_VAL_REG) + ", " +
                     hex_imm(bit_mask(width)));
            }
            emit_flag_zero(X86_VAL_REG, width);
            return finish();
        }

        // FE group: INC/DEC r/m8.
        if (opcode == 0xFE) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector > 1U) {
                throw Error("unsupported FE selector at 0x" + hex_u64(pc));
            }
            emit_incdec(modrm.selector == 0U ? "inc" : "dec", modrm, 8U);
            return finish();
        }

        // FF group: INC, DEC, CALL r/m64, JMP r/m64, PUSH r/m64.
        if (opcode == 0xFF) {
            ModRmDecoded modrm = parse_modrm(rex);
            if (modrm.selector <= 1U) {
                emit_incdec(modrm.selector == 0U ? "inc" : "dec", modrm,
                            operand_size);
                return finish();
            }
            uint8_t target_vm = modrm.operand.is_register
                ? modrm.operand.register_index : X86_VAL_REG;
            if (!modrm.operand.is_register) {
                emit_load_mem(X86_VAL_REG, modrm.operand, 64U);
            }
            if (modrm.selector == 2U) {
                emit("callnativereg " + vm_reg(target_vm));
                return finish();
            }
            if (modrm.selector == 4U) {
                emit("add r4, 8");
                emit("callnativereg " + vm_reg(target_vm));
                emit("ret r0");
                return finish(true);
            }
            if (modrm.selector == 6U) {
                emit_push_vm(target_vm);
                return finish();
            }
            throw Error("unsupported FF selector at 0x" + hex_u64(pc));
        }

        // F6/F7 group: TEST imm, NOT, NEG, MUL/IMUL/DIV/IDIV.
        if (opcode == 0xF6 || opcode == 0xF7) {
            ModRmDecoded modrm = parse_modrm(rex);
            uint32_t width = opcode == 0xF6 ? 8U : operand_size;
            if (modrm.selector <= 1U) {  // TEST r/m, imm
                uint64_t imm = fetch_imm_for_width(width, false);
                emit_read_operand(modrm.operand, width, X86_VAL_REG);
                emit("and " + vm_reg(X86_VAL_REG) + ", " +
                     hex_imm(imm & bit_mask(width)));
                emit_flag_zero(X86_VAL_REG, width);
                return finish();
            }
            if (modrm.selector == 2U) {  // NOT (no flag change)
                if (lock_prefix && modrm.operand.is_memory) {
                    std::string addr = emit_address(modrm.operand);
                    emit("push " + addr);
                    emit("push " + hex_imm(bit_mask(width)));
                    emit_extop(vm::ext::atomic_selector(vm::ext::AtomicXor, width));
                    emit("pop " + vm_reg(X86_VAL_REG));
                } else if (modrm.operand.is_register &&
                           !(width == 8U && modrm.operand.high_byte)) {
                    emit_binary_imm("nor", modrm.operand.register_index, 0ULL,
                                    width, false, true);
                } else {
                    emit_read_operand(modrm.operand, width, X86_VAL_REG);
                    emit_binary_imm("nor", X86_VAL_REG, 0ULL, width, false,
                                    false);
                    emit_write_operand(modrm.operand, width, X86_VAL_REG);
                }
                return finish();
            }
            if (modrm.selector == 3U) {  // NEG (0 - x)
                if (lock_prefix && modrm.operand.is_memory) {
                    emit_locked_cas_loop("LOCKNEG", modrm.operand, width, [&]() {
                        mov(vm_reg(X86_VAL_REG), "0");
                        emit_binary_vm("sub", X86_VAL_REG, X86_TEMP_C, width,
                                       true, false);
                    });
                } else {
                    emit_read_operand(modrm.operand, width, X86_TEMP_B);
                    mov(vm_reg(X86_VAL_REG), "0");
                    emit_binary_vm("sub", X86_VAL_REG, X86_TEMP_B, width, true,
                                   false);
                    emit_write_operand(modrm.operand, width, X86_VAL_REG);
                }
                return finish();
            }
            if (modrm.selector >= 4U && modrm.selector <= 7U) {
                bool is_signed = modrm.selector == 5U || modrm.selector == 7U;
                bool is_divide = modrm.selector >= 6U;
                emit_read_operand(modrm.operand, width, X86_TEMP_A);
                std::string op_name = (is_divide ? "divext" : "mulext") +
                    std::string(is_signed ? "s" : "u") + std::to_string(width);
                if (is_divide && width == 8U) {
                    mov(X86_TEMP_B, 0U);
                    emit("and " + vm_reg(X86_TEMP_B) + ", 0xff");
                    mov(X86_TEMP_C, 0U);
                    emit("shr " + vm_reg(X86_TEMP_C) + ", 8");
                    emit("and " + vm_reg(X86_TEMP_C) + ", 0xff");
                    emit("push " + vm_reg(X86_TEMP_C));
                    emit("push " + vm_reg(X86_TEMP_B));
                } else {
                    if (is_divide) {
                        emit("push r2");
                    }
                    emit("push r0");
                }
                emit("push " + vm_reg(X86_TEMP_A));
                emit(op_name);
                if (width >= 32U) {
                    emit("pop r2");
                    emit("pop r0");
                } else {
                    emit("pop " + vm_reg(X86_TEMP_D));  // hi / rem
                    emit("pop " + vm_reg(X86_TEMP_A));  // lo / quot
                    if (width == 16U) {
                        emit_write_reg(2U, vm_reg(X86_TEMP_D), 16U);
                        emit_write_reg(0U, vm_reg(X86_TEMP_A), 16U);
                    } else {  // 8-bit: result packed in AX (AH:AL)
                        emit("shl " + vm_reg(X86_TEMP_D) + ", 8");
                        emit("or " + vm_reg(X86_TEMP_D) + ", " +
                             vm_reg(X86_TEMP_A));
                        emit_write_reg(0U, vm_reg(X86_TEMP_D), 16U);
                    }
                }
                return finish();
            }
            throw Error("unsupported F6/F7 selector at 0x" + hex_u64(pc));
        }

        // [REP] STOS (AA/AB) and [REP] MOVS (A4/A5).
        if (opcode == 0xAA || opcode == 0xAB ||
            opcode == 0xA4 || opcode == 0xA5) {
            bool is_stos = opcode == 0xAA || opcode == 0xAB;
            uint32_t width = (opcode == 0xAA || opcode == 0xA4)
                ? 1U : (operand_size / 8U);
            auto emit_step = [&]() {
                if (is_stos) {
                    emit(std::string(store_op_for_width(width * 8U)) +
                         " r7, r0, " + vm_reg(X86_ZERO_REG));
                } else {
                    emit(std::string(load_op_for_width(width * 8U)) + " " +
                         vm_reg(X86_TEMP_A) + ", r6, " + vm_reg(X86_ZERO_REG));
                    emit(std::string(store_op_for_width(width * 8U)) +
                         " r7, " + vm_reg(X86_TEMP_A) + ", " +
                         vm_reg(X86_ZERO_REG));
                    emit("add r6, " + std::to_string(width));
                }
                emit("add r7, " + std::to_string(width));
            };
            if (rep) {
                std::string tag = std::string(is_stos ? "REP_STOS_" : "REP_MOVS_") +
                                  hex_u64(pc);
                emit("pushflags");
                emit(tag + "_loop:");
                emit("cmp r1, 0");
                emit("je " + tag + "_done");
                emit_step();
                emit("sub r1, 1");
                emit("jmp " + tag + "_loop");
                emit(tag + "_done:");
                emit("popflags");
            } else {
                emit_step();
            }
            return finish();
        }

        throw Error("unsupported x86-64 instruction opcode 0x" +
                    hex_u64(opcode) + " at 0x" + hex_u64(pc));
    }
};

uint64_t pe64_leaf_function_size(std::span<const uint8_t> target,
                                 const binary::BinaryInfo& info,
                                 uint64_t start_va, uint64_t max_size) {
    if (max_size == 0) return 0;
    const size_t start_foff = address_to_file_offset(target, info, start_va, 1);
    if (target[start_foff] == 0xCCU) {
        return 0;
    }
    if (max_size >= 5 && target[start_foff] == 0xE9U) {
        return 5;
    }
    if (max_size >= 6 && start_foff + 1 < target.size() &&
        target[start_foff] == 0xFFU && target[start_foff + 1] == 0x25U) {
        return 6;
    }
    const uint64_t limit = start_va + max_size;
    std::vector<std::string> lines;
    std::unordered_set<uint64_t> rip_targets;
    std::vector<std::pair<uint64_t, uint64_t>> dummy_ranges{{start_va, limit}};
    uint64_t pc = start_va;
    uint64_t max_fwd_target = start_va;
    bool saw_indirect_jmp = false;
    try {
        while (pc < limit) {
            const size_t foff = address_to_file_offset(target, info, pc, 1);
            if (target[foff] == 0xCCU) {
                break;
            }
            lines.clear();
            X86Decoder decoder(target, info, pc, lines, rip_targets,
                               &dummy_ranges);
            X86DecodedInstruction dec = decoder.decode_one();
            if (dec.stop_decoding) {
                break;
            }
            if (dec.next_pc <= pc || dec.next_pc > limit) {
                break;
            }
            if (dec.has_branch_target &&
                dec.branch_target >= start_va &&
                dec.branch_target < limit &&
                dec.branch_target > max_fwd_target) {
                max_fwd_target = dec.branch_target;
            }
            const uint8_t op = target[foff];
            if (op == 0xFFU && foff + 1 < target.size()) {
                const uint8_t modrm = target[foff + 1];
                if (((modrm >> 3) & 7U) == 4U && modrm != 0x25U) {
                    saw_indirect_jmp = true;
                }
            }
            pc = dec.next_pc;
            if (dec.is_ret && !saw_indirect_jmp && pc > max_fwd_target) {
                if (pc >= limit) break;
                const size_t next_off =
                    address_to_file_offset(target, info, pc, 1);
                if (target[next_off] == 0xCCU || (pc & 15ULL) == 0ULL ||
                    (next_off + 1 < target.size() &&
                     target[next_off] == 0xFFU &&
                     target[next_off + 1] == 0x25U)) {
                    break;
                }
            }
        }
    } catch (const Error&) {
        return pc > start_va ? (pc - start_va) : 0;
    }
    return pc > start_va ? (pc - start_va) : 0;
}

Translation translate_x86_entry(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    uint64_t seed,
    std::span<const uint64_t> selected_functions,
    const std::vector<std::pair<uint64_t, uint64_t>>* ultra_ranges = nullptr,
    bool all_ultra = false,
    const std::vector<std::pair<uint64_t, uint64_t>>* explicit_ranges = nullptr) {
    if (info.architecture != binary::Architecture::X86_64 || !info.is_64) {
        throw Error("x86 translator requires a 64-bit x86-64 image");
    }
    if (info.entry_point == 0) {
        throw Error("target has no entry point");
    }

    const bool selective = !selected_functions.empty();
    const bool has_explicit = explicit_ranges != nullptr && !explicit_ranges->empty();
    std::vector<FunctionInfo> selected_infos;
    std::vector<std::pair<uint64_t, uint64_t>> ranges;
    if (selective) {
        selected_infos = select_function_infos(target, info, selected_functions);
        ranges.reserve(selected_infos.size());
        for (const FunctionInfo& fn : selected_infos) {
            ranges.emplace_back(fn.address, fn.address + fn.size);
        }
    } else if (has_explicit) {
        ranges = *explicit_ranges;
    } else {
        ranges = user_code_ranges(info);
    }
    if (ranges.empty()) {
        throw Error("x86-64 target has no user executable code section (.text/__text)");
    }

    const auto* active_ranges = (selective || has_explicit) ? &ranges : nullptr;
    std::vector<uint64_t> boundary_candidates =
        collect_boundary_candidates(target, info);

    std::vector<X86Block> blocks;
    std::unordered_set<uint64_t> decoded_addresses;
    std::unordered_set<uint64_t> rip_data_targets;
    std::vector<std::pair<uint64_t, uint64_t>> preserved_ranges;
    const size_t max_instructions = 500000;

    for (const auto& range : ranges) {
        std::vector<uint64_t> range_boundaries =
            sorted_boundaries_in_range(boundary_candidates, range);
        size_t boundary_index = 0;
        std::unordered_set<uint64_t> branch_targets;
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
            bool at_boundary = std::binary_search(range_boundaries.begin(),
                                                  range_boundaries.end(), pc);

            // Detect embedded switch jump tables (4-byte signed offsets
            // relative to table start) before decoding as instructions and
            // preserve their bytes from code scrubbing.
            if (pc != range.first && branch_targets.count(pc) == 0) {
                bool rip_referenced = rip_data_targets.count(pc) != 0;
                bool after_pad_or_ret = false;
                if (!at_boundary && (pc & 3U) == 0U) {
                    uint8_t prev = target[address_to_file_offset(target, info, pc - 1, 1)];
                    after_pad_or_ret =
                        prev == 0x90 || prev == 0xCC || prev == 0x00 || prev == 0xC3;
                }
                if (rip_referenced || after_pad_or_ret) {
                    size_t valid_entries = 0;
                    bool is_pe_rva_table = false;
                    uint64_t limit = std::min(next_boundary, range.second);
                    if (info.format == binary::Format::PE) {
                        // MSVC x64 switch jump tables in .text store 32-bit RVAs
                        // relative to image_base (check before pc-relative so
                        // small RVAs don't accidentally match pc + rva < range.second).
                        for (uint64_t at = pc; at + 4 <= limit; at += 4) {
                            uint32_t rva = static_cast<uint32_t>(
                                x86_read_u32(target, info, at));
                            uint64_t dest = info.image_base + rva;
                            if (dest < range.first || dest >= range.second) {
                                break;
                            }
                            if (++valid_entries > 4096) {
                                break;
                            }
                        }
                        if (valid_entries >= 2) {
                            is_pe_rva_table = true;
                        } else {
                            valid_entries = 0;
                        }
                    }
                    if (valid_entries < 2) {
                        for (uint64_t at = pc; at + 4 <= limit; at += 4) {
                            int32_t relative =
                                static_cast<int32_t>(x86_read_u32(target, info, at));
                            uint64_t dest = pc + static_cast<uint64_t>(
                                static_cast<int64_t>(relative));
                            if (dest < range.first || dest >= range.second) {
                                break;
                            }
                            if (++valid_entries > 4096) {
                                break;
                            }
                        }
                    }
                    if (valid_entries >= 2) {
                        uint64_t table_bytes = valid_entries * 4ULL;
                        size_t table_off =
                            address_to_file_offset(target, info, pc, table_bytes);
                        preserved_ranges.emplace_back(
                            static_cast<uint64_t>(table_off), table_bytes);
                        pc += table_bytes;
                        // MSVC sparse switches emit a 2nd-level byte-index table
                        // immediately after the 4-byte RVA table (each byte < valid_entries).
                        if (is_pe_rva_table && valid_entries <= 256 && pc < limit) {
                            uint64_t idx_end = pc;
                            while (idx_end < limit) {
                                uint8_t b = target[address_to_file_offset(
                                    target, info, idx_end, 1)];
                                if (b >= valid_entries) {
                                    break;
                                }
                                ++idx_end;
                            }
                            const uint64_t idx_bytes = idx_end - pc;
                            bool ends_cleanly = idx_end >= limit;
                            if (!ends_cleanly) {
                                uint8_t next_b = target[address_to_file_offset(
                                    target, info, idx_end, 1)];
                                ends_cleanly = (next_b == 0xCC || next_b == 0x90 ||
                                                next_b == 0x00);
                            }
                            if (idx_bytes >= 2 &&
                                (ends_cleanly || rip_data_targets.count(pc) != 0)) {
                                size_t idx_off = address_to_file_offset(
                                    target, info, pc, idx_bytes);
                                preserved_ranges.emplace_back(
                                    static_cast<uint64_t>(idx_off), idx_bytes);
                                pc = idx_end;
                            }
                        }
                        continue;
                    }
                }
            }

            X86Block block;
            block.address = pc;
            X86Decoder decoder(target, info, pc, block.lines, rip_data_targets,
                               active_ranges);
            X86DecodedInstruction decoded = decoder.decode_one();
            if (decoded.has_branch_target) {
                branch_targets.insert(decoded.branch_target);
            }
            if (decoded.stop_decoding) {
                if (info.format == binary::Format::PE) {
                    // On MSVC PE64, INT3 (0xCC) pads between functions (including
                    // small leaf functions absent from .pdata). Skip contiguous
                    // 0xCC padding rather than jumping past unindexed leaf funcs,
                    // always advancing past `decoded.next_pc` for strict progress
                    // even on prefixed INT3 sequences (e.g. `66 CC` / `48 CC`).
                    uint64_t p = std::min(range.second,
                                          std::max(pc + 1, decoded.next_pc));
                    while (p < next_boundary && p < range.second &&
                           target[address_to_file_offset(target, info, p, 1)] == 0xCC) {
                        ++p;
                    }
                    if (p >= range.second) {
                        break;
                    }
                    // If the remainder of the range is only zero/INT3 padding, stop.
                    bool all_pad = true;
                    for (uint64_t q = p; q < range.second && q < p + 64; ++q) {
                        uint8_t b = target[address_to_file_offset(target, info, q, 1)];
                        if (b != 0x00 && b != 0xCC) {
                            all_pad = false;
                            break;
                        }
                    }
                    if (all_pad && p >= next_boundary) {
                        break;
                    }
                    pc = p;
                    continue;
                }
                if (next_boundary <= pc || next_boundary >= range.second) {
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

    if (info.format == binary::Format::PE) {
        // On MSVC Debug/incremental PEs, native code in `.tjsdk` calls other
        // `.tjsdk` helpers via 5-byte ILT jump thunks (`E9 rel32`) and DLL
        // imports via 6-byte IAT thunks (`FF 25 disp32`) living inside `.text`.
        // Preserve those tiny thunk stubs from code scrubbing so native `.tjsdk`
        // functions continue working in full Target VM mode.
        std::vector<const binary::Section*> sdk_secs;
        for (const binary::Section& sec : info.sections) {
            if (sec.executable &&
                (sec.name == ".tjsdk" || sec.name == "__tjsdk") &&
                sec.file_size > 0) {
                sdk_secs.push_back(&sec);
            }
        }
        auto in_sdk_sec = [&](uint64_t va) -> bool {
            for (const binary::Section* s : sdk_secs) {
                if (va >= s->address && va < s->address + s->file_size) {
                    return true;
                }
            }
            return false;
        };
        std::unordered_set<uint64_t> preserved_thunks;
        auto preserve_thunk = [&](uint64_t va, uint64_t len) {
            if (!preserved_thunks.insert(va).second) return;
            const size_t foff = address_to_file_offset(target, info, va, len);
            preserved_ranges.emplace_back(static_cast<uint64_t>(foff), len);
        };
        for (const binary::Section* sdk : sdk_secs) {
            const uint64_t sdk_len =
                sdk->size > 0 ? std::min(sdk->size, sdk->file_size) : sdk->file_size;
            if (sdk->file_offset > target.size() ||
                sdk_len > target.size() - sdk->file_offset) {
                continue;
            }
            const size_t base = static_cast<size_t>(sdk->file_offset);
            for (uint64_t i = 0; i + 5 <= sdk_len; ++i) {
                const uint8_t op = target[base + static_cast<size_t>(i)];
                if (op != 0xE8U && op != 0xE9U) continue;
                int32_t rel = 0;
                std::memcpy(&rel, target.data() + base + static_cast<size_t>(i) + 1, 4);
                const uint64_t dest = static_cast<uint64_t>(
                    static_cast<int64_t>(sdk->address + i + 5) + rel);
                if (!address_in_code_ranges(dest, ranges)) continue;
                const size_t dest_off = address_to_file_offset(target, info, dest, 1);
                if (dest_off + 5 <= target.size() && target[dest_off] == 0xE9U) {
                    int32_t rel2 = 0;
                    std::memcpy(&rel2, target.data() + dest_off + 1, 4);
                    const uint64_t dest2 = static_cast<uint64_t>(
                        static_cast<int64_t>(dest + 5) + rel2);
                    if (in_sdk_sec(dest2)) {
                        preserve_thunk(dest, 5);
                    } else if (address_in_text_sections(dest2, info)) {
                        const size_t dest2_off =
                            address_to_file_offset(target, info, dest2, 1);
                        if (dest2_off + 6 <= target.size() &&
                            target[dest2_off] == 0xFFU &&
                            target[dest2_off + 1] == 0x25U) {
                            preserve_thunk(dest, 5);
                            preserve_thunk(dest2, 6);
                        }
                    }
                } else if (dest_off + 6 <= target.size() &&
                           target[dest_off] == 0xFFU &&
                           target[dest_off + 1] == 0x25U) {
                    preserve_thunk(dest, 6);
                }
            }
        }
    }

    std::string prologue = "mov r" + std::to_string(X86_ZERO_REG) + ", 0\n";
    return finalize_translation(target, info, blocks, decoded_addresses, ranges,
                                std::move(preserved_ranges), "x86-64", "x86",
                                prologue, seed,
                                selective ? &selected_infos : nullptr,
                                ultra_ranges, all_ultra, &rip_data_targets,
                                has_explicit);
}

Translation translate_single_vm(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    uint64_t seed,
    std::span<const uint64_t> selected_functions,
    const std::vector<std::pair<uint64_t, uint64_t>>* ultra_ranges,
    bool all_ultra,
    const std::vector<std::pair<uint64_t, uint64_t>>* explicit_ranges = nullptr) {
    if (info.architecture == binary::Architecture::ARM_64 && info.is_64) {
        return translate_arm64_entry(target, info, seed, selected_functions,
                                     ultra_ranges, all_ultra, explicit_ranges);
    }
    if (info.architecture == binary::Architecture::X86_64 && info.is_64) {
        return translate_x86_entry(target, info, seed, selected_functions,
                                   ultra_ranges, all_ultra, explicit_ranges);
    }
    throw Error("target entry machine-code virtualization supports 64-bit "
                "ARM64 and x86-64 images");
}

}  // namespace

Translation translate_entry(std::span<const uint8_t> target,
                            const binary::BinaryInfo& info,
                            uint64_t seed,
                            std::span<const uint64_t> selected_functions) {
    return translate_single_vm(target, info, seed, selected_functions, nullptr,
                               false);
}

Translation translate_with_options(std::span<const uint8_t> target,
                                   const binary::BinaryInfo& info,
                                   const TranslateOptions& options) {
    const uint32_t vm_count = std::clamp<uint32_t>(options.vm_count, 1, 8);
    const uint64_t base_seed =
        options.seed != 0 ? options.seed : random_u64();

    // Case 1: Full-binary mode (no per-function rules).
    if (options.rules.empty()) {
        const bool all_ultra = (options.default_mode == ProtectionMode::Ultra);
        if (vm_count == 1) {
            Translation t = translate_single_vm(
                target, info, options.seed, {}, nullptr, all_ultra);
            if (all_ultra) {
                ParsedBundle pb;
                pb.program = t.program;
                pb.entries = t.functions;
                pb.instruction_map = t.instruction_map;
                pb.selective = false;
                t.blob = serialize_bundle_v4(pb);
            }
            return t;
        }
        // Multi-VM full binary: partition the entire user code section(s) into
        // contiguous function-boundary chunks across `vm_count` heterogeneous
        // VMs so every instruction (including leaf functions, switch tables,
        // and MSVC Debug ILT thunks) is covered with zero untranslated holes.
        const std::vector<std::pair<uint64_t, uint64_t>> full_ranges =
            user_code_ranges(info);
        const std::vector<FunctionInfo> discovered =
            discover_functions(target, info);
        std::vector<std::pair<uint64_t, uint64_t>> chunks;
        for (const auto& sec_range : full_ranges) {
            std::vector<uint64_t> split_points;
            uint64_t max_end = sec_range.first;
            for (const FunctionInfo& fn : discovered) {
                if (fn.address <= sec_range.first ||
                    fn.address >= sec_range.second) {
                    if (fn.address >= sec_range.first &&
                        fn.address < sec_range.second) {
                        max_end = std::max(max_end, fn.address + fn.size);
                    }
                    continue;
                }
                if (fn.address >= max_end) {
                    split_points.push_back(fn.address);
                }
                max_end = std::max(max_end, fn.address + fn.size);
            }
            const size_t wanted = std::min<size_t>(
                vm_count, split_points.size() + 1U);
            if (wanted <= 1) {
                chunks.push_back(sec_range);
            } else {
                uint64_t prev = sec_range.first;
                for (size_t k = 1; k < wanted; ++k) {
                    const size_t idx =
                        (k * split_points.size()) / wanted;
                    const uint64_t sp = split_points[idx];
                    if (sp > prev && sp < sec_range.second) {
                        chunks.emplace_back(prev, sp);
                        prev = sp;
                    }
                }
                if (prev < sec_range.second) {
                    chunks.emplace_back(prev, sec_range.second);
                }
            }
        }
        if (chunks.size() < 2) {
            return translate_single_vm(target, info, options.seed, {}, nullptr,
                                       all_ultra);
        }
        const size_t buckets = std::min<size_t>(vm_count, chunks.size());
        std::vector<std::vector<std::pair<uint64_t, uint64_t>>> bucket_ranges(
            buckets);
        for (size_t i = 0; i < chunks.size(); ++i) {
            bucket_ranges[i % buckets].push_back(chunks[i]);
        }
        const uint64_t primary_entry =
            (info.format == binary::Format::PE && info.entry_point != 0)
                ? info.entry_point
                : (info.main_entry_point != 0 ? info.main_entry_point
                                              : info.entry_point);
        for (size_t v = 1; v < buckets; ++v) {
            if (address_in_code_ranges(primary_entry, bucket_ranges[v])) {
                std::swap(bucket_ranges[0], bucket_ranges[v]);
                break;
            }
        }

        auto mix64 = [](uint64_t v) -> uint64_t {
            uint64_t s = v;
            return splitmix64(s);
        };
        Translation multi;
        multi.selective = false;
        multi.architecture =
            info.architecture == binary::Architecture::ARM_64 ? "arm64" : "x86-64";
        for (size_t v = 0; v < buckets; ++v) {
            const uint64_t bucket_seed =
                options.seed != 0
                    ? (mix64(base_seed ^ (0x9E3779B97F4A7C15ULL * (v + 1))) | 1ULL)
                    : 0;
            Translation part = translate_single_vm(
                target, info, bucket_seed, {}, nullptr, all_ultra,
                &bucket_ranges[v]);
            for (BundleEntry& e : part.functions) {
                e.vm_index = static_cast<uint16_t>(v);
                multi.functions.push_back(e);
            }
            for (BundleEntry& e : part.instruction_map) {
                e.vm_index = static_cast<uint16_t>(v);
                multi.instruction_map.push_back(e);
            }
            multi.preserved_ranges.insert(multi.preserved_ranges.end(),
                                          part.preserved_ranges.begin(),
                                          part.preserved_ranges.end());
            if (v == 0) {
                multi.program = std::move(part.program);
                multi.entry_address = part.entry_address;
                multi.entry_instruction = part.entry_instruction;
            } else {
                multi.extra_programs.push_back(std::move(part.program));
            }
        }
        ParsedBundle pb;
        pb.program = multi.program;
        pb.extra_programs = multi.extra_programs;
        pb.entries = multi.functions;
        pb.instruction_map = multi.instruction_map;
        pb.selective = false;
        multi.blob = serialize_bundle_v4(pb);
        return multi;
    }

    // Case 2: Selective per-function rules (Mutation / Virtualization / Ultra / Lock-to-Key).
    const std::vector<FunctionInfo> all_funcs = discover_functions(target, info);
    std::unordered_map<uint64_t, const FunctionInfo*> by_addr;
    by_addr.reserve(all_funcs.size());
    for (const FunctionInfo& fn : all_funcs) {
        by_addr.emplace(fn.address, &fn);
    }

    std::vector<FunctionRule> dedup_rules;
    std::unordered_map<uint64_t, size_t> rule_pos;
    for (const FunctionRule& r : options.rules) {
        if (r.mode == ProtectionMode::Native && !r.lock_to_key) {
            continue;
        }
        auto it = by_addr.find(r.address);
        if (it == by_addr.end()) {
            throw Error("selected function at 0x" + hex_u64(r.address) +
                        " was not found in target user code sections");
        }
        if (auto existing = rule_pos.find(r.address); existing != rule_pos.end()) {
            dedup_rules[existing->second] = r;
        } else {
            rule_pos.emplace(r.address, dedup_rules.size());
            dedup_rules.push_back(r);
        }
    }
    if (dedup_rules.empty()) {
        throw Error("no protected functions configured in rules");
    }
    std::sort(dedup_rules.begin(), dedup_rules.end(),
              [](const FunctionRule& a, const FunctionRule& b) {
                  return a.address < b.address;
              });

    std::vector<mutator::MutatedFunction> mutated_funcs;
    std::vector<LockedFunction> locked_funcs;
    std::vector<const FunctionInfo*> vm_funcs;
    std::vector<std::pair<uint64_t, uint64_t>> ultra_ranges;
    std::vector<std::pair<uint64_t, uint64_t>> scrub_ranges;
    std::vector<std::pair<uint64_t, uint64_t>> preserved_ranges;

    auto mix64 = [](uint64_t v) -> uint64_t {
        uint64_t s = v;
        return splitmix64(s);
    };
    uint64_t nonce_rng = mix64(base_seed ^ 0xA24BAED4963EE407ULL);
    auto make_nonce = [&]() -> std::array<uint8_t, 12> {
        if (options.seed == 0) {
            return random_bytes<12>();
        }
        std::array<uint8_t, 12> n{};
        uint64_t a = splitmix64(nonce_rng);
        uint64_t b = splitmix64(nonce_rng);
        std::memcpy(n.data(), &a, 8);
        std::memcpy(n.data() + 8, &b, 4);
        return n;
    };

    for (const FunctionRule& rule : dedup_rules) {
        const FunctionInfo& fn = *by_addr.at(rule.address);
        if (rule.lock_to_key) {
            if (!options.lock_key.has_value()) {
                throw Error("Lock-to-Key requires --lock-key or --license-secret");
            }
            if (rule.mode == ProtectionMode::Mutation) {
                throw Error("Lock-to-Key requires Virtualization or Ultra mode for function " +
                            fn.name);
            }
            if (!fn.is_entry && !fn.can_hook_native) {
                throw Error("locked function " + fn.name + " (" + std::to_string(fn.size) +
                            " B) is too small for native entry hook");
            }
            const bool is_ultra = (rule.mode == ProtectionMode::Ultra);
            std::vector<std::pair<uint64_t, uint64_t>> fn_ultra;
            if (is_ultra) {
                fn_ultra.emplace_back(fn.address, fn.address + fn.size);
            }
            const std::array<uint64_t, 1> single_addr{fn.address};
            const uint64_t fn_seed =
                options.seed != 0
                    ? (mix64(base_seed ^ fn.address) | 1ULL)
                    : 0;
            Translation sub = translate_single_vm(
                target, info, fn_seed, single_addr,
                is_ultra ? &fn_ultra : nullptr, false);

            // Serialize isolated sub-bundle (v4 if Ultra so ENTRY_FLAG_ULTRA persists).
            std::vector<uint8_t> sub_blob = std::move(sub.blob);
            if (is_ultra) {
                ParsedBundle sub_pb;
                sub_pb.program = std::move(sub.program);
                sub_pb.entries = std::move(sub.functions);
                sub_pb.instruction_map = std::move(sub.instruction_map);
                sub_pb.selective = true;
                sub_blob = serialize_bundle_v4(sub_pb);
            }

            const std::array<uint8_t, 32> key =
                derive_locked_function_key(*options.lock_key, fn.image_offset);
            const std::array<uint8_t, 12> nonce = make_nonce();
            crypto::encrypt_bytes(sub_blob, key, nonce);

            LockedFunction lf;
            lf.image_offset = fn.image_offset;
            lf.original_size = static_cast<uint32_t>(
                std::min<uint64_t>(fn.size, std::numeric_limits<uint32_t>::max()));
            lf.nonce = nonce;
            lf.encrypted_bundle = std::move(sub_blob);
            locked_funcs.push_back(std::move(lf));

            const size_t file_off =
                address_to_file_offset(target, info, fn.address, fn.size);
            scrub_ranges.emplace_back(static_cast<uint64_t>(file_off), fn.size);
            preserved_ranges.insert(preserved_ranges.end(),
                                    sub.preserved_ranges.begin(),
                                    sub.preserved_ranges.end());
            continue;
        }

        if (rule.mode == ProtectionMode::Mutation) {
            if (!fn.can_hook_native) {
                throw Error("function " + fn.name + " (" + std::to_string(fn.size) +
                            " B) is too small for native mutation hook");
            }
            const uint64_t fn_seed =
                mix64(base_seed ^ (fn.address * 0x9E3779B97F4A7C15ULL)) | 1ULL;
            mutator::MutatedFunction mf =
                mutator::mutate_native_function(target, info, fn.address, fn.size, fn_seed);
            mutated_funcs.push_back(std::move(mf));
            const size_t file_off =
                address_to_file_offset(target, info, fn.address, fn.size);
            scrub_ranges.emplace_back(static_cast<uint64_t>(file_off), fn.size);
            continue;
        }

        // Virtualization or Ultra
        vm_funcs.push_back(&fn);
        if (rule.mode == ProtectionMode::Ultra) {
            ultra_ranges.emplace_back(fn.address, fn.address + fn.size);
        }
    }

    Translation result;
    result.selective = true;
    result.architecture =
        info.architecture == binary::Architecture::ARM_64 ? "arm64" : "x86-64";
    result.mutated_functions = std::move(mutated_funcs);
    result.locked_functions = std::move(locked_funcs);
    result.preserved_ranges = std::move(preserved_ranges);
    result.scrub_ranges = std::move(scrub_ranges);

    if (!vm_funcs.empty()) {
        const size_t buckets = std::min<size_t>(vm_count, vm_funcs.size());
        std::vector<std::vector<uint64_t>> bucket_addrs(buckets);
        for (size_t i = 0; i < vm_funcs.size(); ++i) {
            bucket_addrs[i % buckets].push_back(vm_funcs[i]->address);
        }
        for (size_t v = 0; v < buckets; ++v) {
            const uint64_t bucket_seed =
                options.seed != 0
                    ? (buckets == 1
                           ? options.seed
                           : (mix64(base_seed ^ (0x9E3779B97F4A7C15ULL * (v + 1))) | 1ULL))
                    : 0;
            Translation part = translate_single_vm(
                target, info, bucket_seed, bucket_addrs[v],
                ultra_ranges.empty() ? nullptr : &ultra_ranges, false);
            for (BundleEntry& e : part.functions) {
                e.vm_index = static_cast<uint16_t>(v);
                result.functions.push_back(e);
            }
            for (BundleEntry& e : part.instruction_map) {
                e.vm_index = static_cast<uint16_t>(v);
                result.instruction_map.push_back(e);
            }
            result.preserved_ranges.insert(result.preserved_ranges.end(),
                                           part.preserved_ranges.begin(),
                                           part.preserved_ranges.end());
            result.scrub_ranges.insert(result.scrub_ranges.end(),
                                       part.scrub_ranges.begin(),
                                       part.scrub_ranges.end());
            if (v == 0) {
                result.program = std::move(part.program);
                result.entry_address = part.entry_address;
                result.entry_instruction = part.entry_instruction;
            } else {
                result.extra_programs.push_back(std::move(part.program));
            }
        }
    } else {
        result.entry_address = info.entry_point;
        result.entry_instruction = 0;
    }

    const bool needs_v4 = !result.mutated_functions.empty() ||
                          !result.locked_functions.empty() ||
                          !result.extra_programs.empty() ||
                          !ultra_ranges.empty();
    if (needs_v4) {
        ParsedBundle pb;
        pb.program = result.program;
        pb.extra_programs = result.extra_programs;
        pb.entries = result.functions;
        pb.instruction_map = result.instruction_map;
        pb.mutated_functions = result.mutated_functions;
        pb.locked_functions = result.locked_functions;
        pb.selective = result.selective;
        result.blob = serialize_bundle_v4(pb);
    } else {
        result.blob = serialize_bundle(result.program, result.functions,
                                       result.instruction_map, result.selective);
    }
    return result;
}

}  // namespace tajimari::targetvm
