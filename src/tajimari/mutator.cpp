#include "tajimari/mutator.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "tajimari/base.hpp"

namespace tajimari::mutator {

namespace {

inline int64_t sign_extend(uint64_t value, unsigned bits) {
    const uint64_t sign_bit = uint64_t{1} << (bits - 1U);
    if ((value & sign_bit) != 0) {
        return static_cast<int64_t>(value - (sign_bit << 1));
    }
    return static_cast<int64_t>(value);
}

size_t va_to_file_offset(std::span<const uint8_t> target,
                         const binary::BinaryInfo& info,
                         uint64_t address,
                         size_t length) {
    for (const binary::Section& sec : info.sections) {
        if (address < sec.address || address >= sec.address + sec.file_size) {
            continue;
        }
        const uint64_t delta = address - sec.address;
        if (delta + length > sec.file_size) {
            throw Error("function extends past section raw data");
        }
        const uint64_t off = sec.file_offset + delta;
        if (off + length > target.size()) {
            throw Error("function extends past file");
        }
        return static_cast<size_t>(off);
    }
    throw Error("function address 0x" + hex_u64(address) +
                " not found in file-backed section");
}

// ---------------------------------------------------------------------------
// ARM64 Native Code Mutator
// ---------------------------------------------------------------------------
// Emits semantically identical, flag-preserving ARM64 code with:
//   - MBA arithmetic identities (ADD / SUB / EOR)
//   - Immediate constant splitting (MOVZ / ADD imm12)
//   - Flag-free opaque predicates (EOR X16, X17, X17; CBNZ X16, dead_trap)
//   - Register-neutral junk operations
//   - Full PC-relative relocation (ADRP / ADR / LDR literal / BL / B)
//   - Seed-driven basic-block shuffling

struct ArmEmit {
    std::vector<uint8_t> bytes;
    std::vector<MutatedReloc> relocs;

    size_t pos() const { return bytes.size(); }

    void emit32(uint32_t word) { append_u32(bytes, word); }

    void emit64(uint64_t value) { append_u64(bytes, value); }

    // Loads `host_base + target_image_offset` (or page-aligned for ADRP) into
    // `rd` using an inline 64-bit literal pool entry skipped by `B #12`.
    void emit_load_reloc(uint8_t rd, uint64_t target_image_offset,
                         RelocKind kind) {
        emit32(0x58000040U | (rd & 31U));  // LDR Xd, #8
        emit32(0x14000003U);               // B #12 (skip 8-byte .quad)
        const uint32_t reloc_off = static_cast<uint32_t>(bytes.size());
        emit64(0);
        relocs.push_back(MutatedReloc{reloc_off, kind, target_image_offset});
    }
};

struct ArmPendingBranch {
    enum class Kind : uint8_t { B, BL, BCond, Cbz, Tbz };
    Kind kind = Kind::B;
    size_t code_offset = 0;
    uint32_t orig_word = 0;
    size_t target_block = 0;
};

bool arm64_uses_x16_or_x17(std::span<const uint32_t> words) {
    for (uint32_t w : words) {
        // Conservative check: any low register field encoding 16 or 17 in
        // typical Rd/Rn/Rm/Rt2 positions marks scratch registers as busy.
        const uint32_t rd = w & 31U;
        const uint32_t rn = (w >> 5) & 31U;
        const uint32_t rt2 = (w >> 10) & 31U;
        const uint32_t rm = (w >> 16) & 31U;
        // Skip unconditional B/BL/NOP/RET where bitfields aren't GPRs.
        if ((w >> 26) == 5U || (w >> 26) == 37U || w == 0xD503201FU ||
            w == 0xD65F03C0U) {
            continue;
        }
        if (rd == 16U || rd == 17U || rn == 16U || rn == 17U ||
            rm == 16U || rm == 17U) {
            return true;
        }
        // LDP/STP also encode Rt2 in bits [14:10].
        if (((w >> 27) & 0x7U) == 0x5U && (rt2 == 16U || rt2 == 17U)) {
            return true;
        }
    }
    return false;
}

MutatedFunction mutate_arm64_function(std::span<const uint8_t> target,
                                      const binary::BinaryInfo& info,
                                      uint64_t func_address,
                                      uint64_t func_size,
                                      uint64_t seed) {
    if (func_size < 4 || (func_size & 3U) != 0) {
        throw Error("ARM64 function size must be a positive multiple of 4");
    }
    const size_t file_off = va_to_file_offset(target, info, func_address,
                                              static_cast<size_t>(func_size));
    const size_t count = static_cast<size_t>(func_size / 4);
    std::vector<uint32_t> words(count);
    for (size_t i = 0; i < count; ++i) {
        words[i] = read_u32(target, file_off + i * 4, "ARM64 instruction");
    }

    const uint64_t func_end = func_address + func_size;
    const bool scratch_free = !arm64_uses_x16_or_x17(words);

    // 1. Discover internal branch targets & verify no inline data literals
    //    inside the function body (e.g. switch tables referenced via ADR/LDR).
    std::unordered_set<uint64_t> block_starts;
    block_starts.insert(func_address);

    auto mark_internal = [&](uint64_t dest) {
        if (dest >= func_address && dest < func_end &&
            ((dest - func_address) & 3U) == 0) {
            block_starts.insert(dest);
        }
    };

    for (size_t i = 0; i < count; ++i) {
        const uint64_t pc = func_address + i * 4ULL;
        const uint32_t w = words[i];
        const uint32_t op6 = w >> 26;
        if (op6 == 5U) {  // B
            mark_internal(pc + static_cast<uint64_t>(sign_extend(w & 0x03FFFFFFU, 26) * 4LL));
            if (i + 1 < count) block_starts.insert(pc + 4);
        } else if (op6 == 37U) {  // BL
            const uint64_t dest = pc + static_cast<uint64_t>(sign_extend(w & 0x03FFFFFFU, 26) * 4LL);
            mark_internal(dest);
        } else if ((w & 0xFF000010U) == 0x54000000U) {  // B.cond
            mark_internal(pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL));
            if (i + 1 < count) block_starts.insert(pc + 4);
        } else if ((w & 0x7E000000U) == 0x34000000U) {  // CBZ/CBNZ
            mark_internal(pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL));
            if (i + 1 < count) block_starts.insert(pc + 4);
        } else if ((w & 0x7E000000U) == 0x36000000U) {  // TBZ/TBNZ
            mark_internal(pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x3FFFU, 14) * 4LL));
            if (i + 1 < count) block_starts.insert(pc + 4);
        } else if (w == 0xD65F03C0U || (w & 0xFFFFFC1FU) == 0xD61F0000U ||
                   (w & 0xFFFFFC1FU) == 0xD65F0000U) {  // RET / BR
            if (i + 1 < count) block_starts.insert(pc + 4);
        } else if ((w & 0x9F000000U) == 0x10000000U) {  // ADR
            const uint32_t immlo = (w >> 29) & 3U;
            const uint32_t immhi = (w >> 5) & 0x7FFFFU;
            const uint64_t dest = pc + static_cast<uint64_t>(sign_extend((immhi << 2) | immlo, 21));
            if (dest >= func_address && dest < func_end) {
                throw Error("ARM64 mutation skipped: internal ADR data reference at 0x" + hex_u64(pc));
            }
        } else if ((w & 0x3B000000U) == 0x18000000U) {  // LDR literal
            const uint64_t dest = pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL);
            if (dest >= func_address && dest < func_end) {
                throw Error("ARM64 mutation skipped: internal literal pool at 0x" + hex_u64(pc));
            }
        }
    }

    // 2. Build basic blocks in original order.
    struct Block {
        size_t start_idx = 0;
        size_t end_idx = 0;
        bool falls_through = false;
    };
    std::vector<uint64_t> sorted_starts(block_starts.begin(), block_starts.end());
    std::sort(sorted_starts.begin(), sorted_starts.end());

    std::unordered_map<uint64_t, size_t> addr_to_block;
    std::vector<Block> blocks;
    blocks.reserve(sorted_starts.size());
    for (size_t b = 0; b < sorted_starts.size(); ++b) {
        const size_t s = static_cast<size_t>((sorted_starts[b] - func_address) / 4);
        const size_t e = (b + 1 < sorted_starts.size())
                             ? static_cast<size_t>((sorted_starts[b + 1] - func_address) / 4)
                             : count;
        addr_to_block[sorted_starts[b]] = b;
        bool falls = (b + 1 < sorted_starts.size());
        if (e > s) {
            const uint32_t last = words[e - 1];
            const bool is_uncond_end =
                (last >> 26) == 5U ||                      // B
                (last & 0xFFFFFC1FU) == 0xD61F0000U ||     // BR
                (last & 0xFFFFFC1FU) == 0xD65F0000U ||     // RET
                last == 0xD65F0BFFU || last == 0xD65F0FFFU;  // RETAA/RETAB
            if (is_uncond_end) falls = false;
        }
        blocks.push_back(Block{s, e, falls});
    }

    // 3. Deterministic basic-block permutation (keep block 0 first or jump to it).
    uint64_t rng = (seed != 0 ? seed : 0x51A7C3E9D2B46F81ULL) ^
                   (func_address * 0x9E3779B97F4A7C15ULL);
    std::vector<size_t> order(blocks.size());
    for (size_t i = 0; i < blocks.size(); ++i) order[i] = i;
    if (order.size() > 2) {
        // Shuffle blocks [1..N-1] while keeping block 0 at offset 0 for zero-overhead entry.
        for (size_t i = order.size() - 1; i >= 2; --i) {
            const size_t j = 1 + static_cast<size_t>(splitmix64(rng) % i);
            std::swap(order[i], order[j]);
        }
    }

    ArmEmit out;
    std::vector<size_t> block_code_offset(blocks.size(), 0);
    std::vector<ArmPendingBranch> pending;

    auto emit_noise = [&]() {
        if (!scratch_free) return;
        const uint64_t r = splitmix64(rng);
        switch (r & 3ULL) {
            case 0: {
                // Flag-free opaque predicate: X16 = X17 ^ X17 (= 0); CBNZ X16, +8; B +8; BRK
                out.emit32(0xCA110230U);  // EOR X16, X17, X17
                out.emit32(0xB5000040U | 16U);  // CBNZ X16, +8 (never taken)
                out.emit32(0x14000002U);        // B +8 (skip dead trap)
                const uint32_t trap_imm = static_cast<uint32_t>(splitmix64(rng) & 0xFFFFU);
                out.emit32(0xD4200000U | (trap_imm << 5));  // dead BRK
                break;
            }
            case 1: {
                // Reversible scratch scramble (zero flags, zero guest regs)
                const uint32_t imm = static_cast<uint32_t>(splitmix64(rng) & 0xFFFFU);
                out.emit32(0xD2800000U | (imm << 5) | 16U);  // MOVZ X16, #imm
                out.emit32(0xCA100210U);                     // EOR X16, X16, X16
                break;
            }
            case 2:
                out.emit32(0xAA1F0210U);  // ORR X16, X16, XZR
                break;
            default:
                break;
        }
    };

    for (size_t pos_idx = 0; pos_idx < order.size(); ++pos_idx) {
        const size_t b = order[pos_idx];
        block_code_offset[b] = out.pos();
        const Block& blk = blocks[b];

        // Emit entry noise occasionally.
        if (scratch_free && (splitmix64(rng) & 1ULL) == 0) {
            emit_noise();
        }

        for (size_t i = blk.start_idx; i < blk.end_idx; ++i) {
            const uint64_t pc = func_address + i * 4ULL;
            const uint32_t w = words[i];
            const uint32_t op6 = w >> 26;

            // --- PC-relative control flow & addressing ---
            if (op6 == 5U) {  // B
                const uint64_t dest =
                    pc + static_cast<uint64_t>(sign_extend(w & 0x03FFFFFFU, 26) * 4LL);
                if (auto it = addr_to_block.find(dest); it != addr_to_block.end()) {
                    pending.push_back({ArmPendingBranch::Kind::B, out.pos(), w, it->second});
                    out.emit32(0x14000000U);
                } else {
                    out.emit_load_reloc(16, dest - info.image_base, RelocKind::Abs64);
                    out.emit32(0xD61F0200U);  // BR X16
                }
                continue;
            }
            if (op6 == 37U) {  // BL
                const uint64_t dest =
                    pc + static_cast<uint64_t>(sign_extend(w & 0x03FFFFFFU, 26) * 4LL);
                if (auto it = addr_to_block.find(dest); it != addr_to_block.end()) {
                    pending.push_back({ArmPendingBranch::Kind::BL, out.pos(), w, it->second});
                    out.emit32(0x94000000U);
                } else {
                    out.emit_load_reloc(16, dest - info.image_base, RelocKind::Abs64);
                    out.emit32(0xD63F0200U);  // BLR X16
                }
                continue;
            }
            if ((w & 0xFF000010U) == 0x54000000U) {  // B.cond
                const uint64_t dest =
                    pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL);
                if (auto it = addr_to_block.find(dest); it != addr_to_block.end()) {
                    pending.push_back({ArmPendingBranch::Kind::BCond, out.pos(), w, it->second});
                    out.emit32(w & 0xFF00001FU);
                } else {
                    // Invert condition and skip external jump stub (4B B.!cond + 16B reloc + 4B BR = 24B = 6 words)
                    const uint32_t inv_cond = (w & 0xFU) ^ 1U;
                    out.emit32(0x54000000U | (6U << 5) | inv_cond);  // B.!cond +24
                    out.emit_load_reloc(16, dest - info.image_base, RelocKind::Abs64);  // 16B
                    out.emit32(0xD61F0200U);                                            // 4B
                }
                continue;
            }
            if ((w & 0x7E000000U) == 0x34000000U) {  // CBZ / CBNZ
                const uint64_t dest =
                    pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL);
                if (auto it = addr_to_block.find(dest); it != addr_to_block.end()) {
                    pending.push_back({ArmPendingBranch::Kind::Cbz, out.pos(), w, it->second});
                    out.emit32(w & 0xFF00001FU);
                } else {
                    const uint32_t inv = (w ^ (1U << 24)) & 0xFF00001FU;
                    out.emit32(inv | (6U << 5));  // CBZ/CBNZ_inv +24
                    out.emit_load_reloc(16, dest - info.image_base, RelocKind::Abs64);
                    out.emit32(0xD61F0200U);
                }
                continue;
            }
            if ((w & 0x7E000000U) == 0x36000000U) {  // TBZ / TBNZ
                const uint64_t dest =
                    pc + static_cast<uint64_t>(sign_extend((w >> 5) & 0x3FFFU, 14) * 4LL);
                if (auto it = addr_to_block.find(dest); it != addr_to_block.end()) {
                    pending.push_back({ArmPendingBranch::Kind::Tbz, out.pos(), w, it->second});
                    out.emit32(w & 0xFFF8001FU);
                } else {
                    const uint32_t inv = (w ^ (1U << 24)) & 0xFFF8001FU;
                    out.emit32(inv | (6U << 5));
                    out.emit_load_reloc(16, dest - info.image_base, RelocKind::Abs64);
                    out.emit32(0xD61F0200U);
                }
                continue;
            }
            if ((w & 0x9F000000U) == 0x90000000U) {  // ADRP
                const uint32_t rd = w & 31U;
                const uint32_t immlo = (w >> 29) & 3U;
                const uint32_t immhi = (w >> 5) & 0x7FFFFU;
                const int64_t imm = sign_extend((immhi << 2) | immlo, 21) << 12;
                const uint64_t page_va = (pc & ~0xFFFULL) + static_cast<uint64_t>(imm);
                out.emit_load_reloc(static_cast<uint8_t>(rd),
                                    page_va - info.image_base,
                                    RelocKind::Abs64Page);
                continue;
            }
            if ((w & 0x9F000000U) == 0x10000000U) {  // ADR (external)
                const uint32_t rd = w & 31U;
                const uint32_t immlo = (w >> 29) & 3U;
                const uint32_t immhi = (w >> 5) & 0x7FFFFU;
                const int64_t imm = sign_extend((immhi << 2) | immlo, 21);
                const uint64_t target_va = pc + static_cast<uint64_t>(imm);
                out.emit_load_reloc(static_cast<uint8_t>(rd),
                                    target_va - info.image_base,
                                    RelocKind::Abs64);
                continue;
            }
            if ((w & 0x3B000000U) == 0x18000000U) {  // LDR (literal)
                const uint32_t opc = (w >> 30) & 3U;
                const uint32_t is_vec = (w >> 26) & 1U;
                const uint32_t rt = w & 31U;
                const int64_t imm = sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL;
                const uint64_t target_va = pc + static_cast<uint64_t>(imm);
                if (opc == 3U && is_vec == 0U) {
                    // PRFM literal -> NOP
                    out.emit32(0xD503201FU);
                } else {
                    out.emit_load_reloc(16, target_va - info.image_base, RelocKind::Abs64);
                    if (is_vec == 0U) {
                        if (opc == 0U) out.emit32(0xB9400200U | rt);       // LDR Wt, [X16]
                        else if (opc == 1U) out.emit32(0xF9400200U | rt);  // LDR Xt, [X16]
                        else out.emit32(0xB9800200U | rt);                 // LDRSW Xt, [X16]
                    } else {
                        if (opc == 0U) out.emit32(0xBD400200U | rt);       // LDR St, [X16]
                        else if (opc == 1U) out.emit32(0xFD400200U | rt);  // LDR Dt, [X16]
                        else out.emit32(0x3DC00200U | rt);                 // LDR Qt, [X16]
                    }
                }
                continue;
            }

            // --- Semantic-preserving MBA & constant-splitting mutations ---
            if (scratch_free) {
                // 1) MOVZ Xd/Wd, #imm16, LSL #(hw*16) -> XOR constant split
                if ((w & 0x7F800000U) == 0x52800000U) {
                    const uint32_t sf = (w >> 31) & 1U;
                    const uint32_t hw = (w >> 21) & 3U;
                    const uint32_t imm16 = (w >> 5) & 0xFFFFU;
                    const uint32_t rd = w & 31U;
                    if (rd < 31U) {
                        const uint32_t k = static_cast<uint32_t>(splitmix64(rng) & 0xFFFFU);
                        const uint32_t base_movz = (sf << 31) | 0x52800000U | (hw << 21);
                        out.emit32(base_movz | ((imm16 ^ k) << 5) | rd);
                        out.emit32(base_movz | (k << 5) | 16U);
                        const uint32_t eor_op = sf ? 0xCA000000U : 0x4A000000U;
                        out.emit32(eor_op | (16U << 16) | (rd << 5) | rd);
                        continue;
                    }
                }
                // 2) ADD Xd/Wd, Xn, Xm (unshifted, non-flag-setting) -> MBA (a^b) + 2*(a&b)
                if ((w & 0x7FE0FC00U) == 0x0B000000U) {
                    const uint32_t sf = (w >> 31) & 1U;
                    const uint32_t rm = (w >> 16) & 31U;
                    const uint32_t rn = (w >> 5) & 31U;
                    const uint32_t rd = w & 31U;
                    if (rd < 31U && rn < 31U && rm < 31U) {
                        const uint32_t eor_op = sf ? 0xCA000000U : 0x4A000000U;
                        const uint32_t and_op = sf ? 0x8A000000U : 0x0A000000U;
                        const uint32_t add_op = sf ? 0x8B000000U : 0x0B000000U;
                        out.emit32(eor_op | (rm << 16) | (rn << 5) | 16U);           // X16 = a ^ b
                        out.emit32(and_op | (rm << 16) | (rn << 5) | 17U);           // X17 = a & b
                        out.emit32(add_op | (17U << 16) | (1U << 10) | (16U << 5) | rd);  // Rd = X16 + (X17 << 1)
                        continue;
                    }
                }
                // 3) SUB Xd/Wd, Xn, Xm (unshifted, non-flag-setting) -> MBA (a^b) - 2*(~a & b)
                if ((w & 0x7FE0FC00U) == 0x4B000000U) {
                    const uint32_t sf = (w >> 31) & 1U;
                    const uint32_t rm = (w >> 16) & 31U;
                    const uint32_t rn = (w >> 5) & 31U;
                    const uint32_t rd = w & 31U;
                    if (rd < 31U && rn < 31U && rm < 31U) {
                        const uint32_t eor_op = sf ? 0xCA000000U : 0x4A000000U;
                        const uint32_t bic_op = sf ? 0x8A200000U : 0x0A200000U;
                        const uint32_t sub_op = sf ? 0xCB000000U : 0x4B000000U;
                        out.emit32(eor_op | (rm << 16) | (rn << 5) | 16U);           // X16 = a ^ b
                        out.emit32(bic_op | (rn << 16) | (rm << 5) | 17U);           // X17 = b & ~a
                        out.emit32(sub_op | (17U << 16) | (1U << 10) | (16U << 5) | rd);  // Rd = X16 - (X17 << 1)
                        continue;
                    }
                }
                // 4) EOR Xd/Wd, Xn, Xm (unshifted) -> MBA (a|b) - (a&b)
                if ((w & 0x7FE0FC00U) == 0x4A000000U) {
                    const uint32_t sf = (w >> 31) & 1U;
                    const uint32_t rm = (w >> 16) & 31U;
                    const uint32_t rn = (w >> 5) & 31U;
                    const uint32_t rd = w & 31U;
                    if (rd < 31U && rn < 31U && rm < 31U) {
                        const uint32_t orr_op = sf ? 0xAA000000U : 0x2A000000U;
                        const uint32_t and_op = sf ? 0x8A000000U : 0x0A000000U;
                        const uint32_t sub_op = sf ? 0xCB000000U : 0x4B000000U;
                        out.emit32(orr_op | (rm << 16) | (rn << 5) | 16U);  // X16 = a | b
                        out.emit32(and_op | (rm << 16) | (rn << 5) | 17U);  // X17 = a & b
                        out.emit32(sub_op | (17U << 16) | (16U << 5) | rd); // Rd = X16 - X17
                        continue;
                    }
                }
                // 5) ADD Xd/Wd, Xn, #imm12 (sh==0, non-SP) -> split imm12 into two steps
                if ((w & 0x7FC00000U) == 0x11000000U) {
                    const uint32_t sf = (w >> 31) & 1U;
                    const uint32_t imm12 = (w >> 10) & 0xFFFU;
                    const uint32_t rn = (w >> 5) & 31U;
                    const uint32_t rd = w & 31U;
                    if (rd < 31U && rn < 31U && imm12 >= 2U) {
                        const uint32_t a = 1U + static_cast<uint32_t>(splitmix64(rng) % (imm12 - 1U));
                        const uint32_t b_part = imm12 - a;
                        const uint32_t add_imm = sf ? 0x91000000U : 0x11000000U;
                        out.emit32(add_imm | (a << 10) | (rn << 5) | 16U);
                        out.emit32(add_imm | (b_part << 10) | (16U << 5) | rd);
                        continue;
                    }
                }
            }

            // Default: keep instruction verbatim.
            out.emit32(w);
        }

        // If block originally fell through to `b + 1`, emit explicit jump when
        // shuffling separated `b` and `b + 1`.
        if (blk.falls_through) {
            const bool next_is_contiguous =
                (pos_idx + 1 < order.size() && order[pos_idx + 1] == b + 1);
            if (!next_is_contiguous) {
                pending.push_back({ArmPendingBranch::Kind::B, out.pos(), 0x14000000U, b + 1});
                out.emit32(0x14000000U);
            }
        }
    }

    // 4. Patch all internal branch displacements.
    for (const ArmPendingBranch& br : pending) {
        const int64_t delta =
            static_cast<int64_t>(block_code_offset[br.target_block]) -
            static_cast<int64_t>(br.code_offset);
        if ((delta & 3LL) != 0) {
            throw Error("unaligned internal ARM64 branch target");
        }
        const int64_t words_delta = delta / 4;
        uint32_t patched = br.orig_word;
        switch (br.kind) {
            case ArmPendingBranch::Kind::B:
                patched = 0x14000000U | (static_cast<uint32_t>(words_delta) & 0x03FFFFFFU);
                break;
            case ArmPendingBranch::Kind::BL:
                patched = 0x94000000U | (static_cast<uint32_t>(words_delta) & 0x03FFFFFFU);
                break;
            case ArmPendingBranch::Kind::BCond:
                if (words_delta < -(1 << 18) || words_delta >= (1 << 18)) {
                    throw Error("mutated ARM64 B.cond target out of range");
                }
                patched = (br.orig_word & 0xFF00001FU) |
                          ((static_cast<uint32_t>(words_delta) & 0x7FFFFU) << 5);
                break;
            case ArmPendingBranch::Kind::Cbz:
                if (words_delta < -(1 << 18) || words_delta >= (1 << 18)) {
                    throw Error("mutated ARM64 CBZ/CBNZ target out of range");
                }
                patched = (br.orig_word & 0xFF00001FU) |
                          ((static_cast<uint32_t>(words_delta) & 0x7FFFFU) << 5);
                break;
            case ArmPendingBranch::Kind::Tbz:
                if (words_delta < -(1 << 13) || words_delta >= (1 << 13)) {
                    throw Error("mutated ARM64 TBZ/TBNZ target out of range");
                }
                patched = (br.orig_word & 0xFFF8001FU) |
                          ((static_cast<uint32_t>(words_delta) & 0x3FFFU) << 5);
                break;
        }
        std::memcpy(out.bytes.data() + br.code_offset, &patched, sizeof(patched));
    }

    MutatedFunction fn;
    fn.image_offset = func_address - info.image_base;
    fn.original_size = static_cast<uint32_t>(func_size);
    fn.code = std::move(out.bytes);
    fn.relocs = std::move(out.relocs);
    return fn;
}

// ---------------------------------------------------------------------------
// x86-64 Native Code Mutator (length-decoding + relocation + flag-free noise)
// ---------------------------------------------------------------------------

struct X86Insn {
    size_t offset = 0;
    size_t length = 0;
    bool has_rel_branch = false;
    bool is_call = false;
    bool is_uncond_jmp = false;
    bool is_cond_jmp = false;
    bool is_ret = false;
    bool is_indirect_jmp = false;
    bool is_rip_indirect_jmp = false;
    bool has_rip_mem = false;
    uint8_t cond_code = 0;
    int64_t rel_target_delta = 0;
    size_t rip_disp_pos = 0;  // offset inside instruction of disp32
};

// Lightweight x86-64 instruction length & branch/RIP-relative classifier.
bool decode_x86_length(std::span<const uint8_t> code, size_t at, X86Insn& out) {
    out = X86Insn{};
    out.offset = at;
    size_t p = at;
    const size_t n = code.size();
    bool op66 = false;
    bool addr67 = false;
    bool had_legacy_simd_prefix = false;
    uint8_t rex = 0;

    while (p < n) {
        const uint8_t b = code[p];
        if (b == 0x66) { op66 = true; had_legacy_simd_prefix = true; ++p; }
        else if (b == 0x67) { addr67 = true; ++p; }
        else if (b == 0xF0 || b == 0xF2 || b == 0xF3) {
            had_legacy_simd_prefix = true;
            ++p;
        } else if (b == 0x2E || b == 0x3E || b == 0x26 || b == 0x36 ||
                   b == 0x64 || b == 0x65) {
            ++p;
        } else {
            break;
        }
    }
    if (p < n && (code[p] & 0xF0U) == 0x40U) {
        rex = code[p++];
    }
    if (p >= n) return false;

    auto consume_modrm = [&](bool has_modrm_rip_check) -> bool {
        if (p >= n) return false;
        const uint8_t modrm = code[p++];
        const uint8_t mod = modrm >> 6;
        const uint8_t rm = modrm & 7U;
        if (mod != 3U && rm == 4U) {  // SIB
            if (p >= n) return false;
            const uint8_t sib = code[p++];
            if (mod == 0U && (sib & 7U) == 5U) {
                if (p + 4 > n) return false;
                p += 4;
                return true;
            }
        }
        if (mod == 0U && rm == 5U) {  // RIP-relative disp32
            if (p + 4 > n) return false;
            if (has_modrm_rip_check) {
                out.has_rip_mem = true;
                out.rip_disp_pos = p - at;
            }
            p += 4;
        } else if (mod == 1U) {
            if (p + 1 > n) return false;
            p += 1;
        } else if (mod == 2U) {
            if (p + 4 > n) return false;
            p += 4;
        }
        return true;
    };

    const uint8_t op = code[p++];
    // VEX 2-byte (C5) / 3-byte (C4) prefixes (only valid without REX/66/F2/F3/F0).
    if ((op == 0xC4 || op == 0xC5) && rex == 0 && !had_legacy_simd_prefix) {
        uint8_t map = 1;
        if (op == 0xC5) {
            if (p + 2 > n) return false;
            ++p;  // b1
        } else {
            if (p + 3 > n) return false;
            map = static_cast<uint8_t>(code[p] & 0x1FU);
            p += 2;  // b1, b2
        }
        const uint8_t vop = code[p++];
        if (map == 1U) {
            if (vop == 0x77) {  // VZEROUPPER / VZEROALL
                out.length = p - at;
                return true;
            }
            if (!consume_modrm(true)) return false;
            if ((vop >= 0x70 && vop <= 0x73) || vop == 0xC2 ||
                vop == 0xC4 || vop == 0xC5 || vop == 0xC6) {
                if (p + 1 > n) return false;
                p += 1;
            }
            out.length = p - at;
            return true;
        }
        if (map == 2U) {  // 0F 38
            if (!consume_modrm(true)) return false;
            out.length = p - at;
            return true;
        }
        if (map == 3U) {  // 0F 3A
            if (!consume_modrm(true) || p + 1 > n) return false;
            p += 1;
            out.length = p - at;
            return true;
        }
        return false;
    }
    // EVEX 4-byte prefix (62 P0 P1 P2 op).
    if (op == 0x62 && rex == 0 && !had_legacy_simd_prefix) {
        if (p + 4 > n) return false;
        const uint8_t mm = static_cast<uint8_t>(code[p] & 0x0FU);
        p += 3;  // P0, P1, P2
        const uint8_t eop = code[p++];
        if (mm == 1U) {
            if (!consume_modrm(true)) return false;
            if ((eop >= 0x70 && eop <= 0x73) || eop == 0xC2 ||
                eop == 0xC4 || eop == 0xC5 || eop == 0xC6) {
                if (p + 1 > n) return false;
                p += 1;
            }
            out.length = p - at;
            return true;
        }
        if (mm == 2U) {
            if (!consume_modrm(true)) return false;
            out.length = p - at;
            return true;
        }
        if (mm == 3U) {
            if (!consume_modrm(true) || p + 1 > n) return false;
            p += 1;
            out.length = p - at;
            return true;
        }
        return false;
    }

    // Simple 1-byte opcodes (NOP, RET, LEAVE, INT3, HLT, PUSH/POP reg, XCHG,
    // CBW/CDQ, PUSHF/POPF/SAHF/LAHF, WAIT, string ops, flag ops).
    if (op == 0x90 || op == 0xC3 || op == 0xC9 || op == 0xCC || op == 0xF4 ||
        op == 0xF5 || (op >= 0xF8 && op <= 0xFD) || op == 0xD7 ||
        (op >= 0x50 && op <= 0x5F) || (op >= 0x91 && op <= 0x99) ||
        (op >= 0x9B && op <= 0x9F) ||
        (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF)) {
        out.is_ret = (op == 0xC3);
        out.length = p - at;
        return true;
    }
    if (op == 0xCD) {  // INT imm8 (e.g. int 0x29 = __fastfail)
        if (p + 1 > n) return false;
        p += 1;
        out.length = p - at;
        return true;
    }
    if (op >= 0xA0 && op <= 0xA3) {  // MOV AL/rAX, moffs / MOV moffs, AL/rAX
        const size_t moffs_sz = addr67 ? 4 : 8;
        if (p + moffs_sz > n) return false;
        p += moffs_sz;
        out.length = p - at;
        return true;
    }
    if (op == 0xC2) {  // RET imm16
        if (p + 2 > n) return false;
        p += 2;
        out.is_ret = true;
        out.length = p - at;
        return true;
    }
    if (op == 0xE8 || op == 0xE9) {  // CALL / JMP rel32
        if (p + 4 > n) return false;
        int32_t disp = 0;
        std::memcpy(&disp, code.data() + p, 4);
        p += 4;
        out.has_rel_branch = true;
        out.is_call = (op == 0xE8);
        out.is_uncond_jmp = (op == 0xE9);
        out.rel_target_delta = static_cast<int64_t>(p - at) + disp;
        out.length = p - at;
        return true;
    }
    if (op == 0xEB) {  // JMP rel8
        if (p + 1 > n) return false;
        const int8_t disp = static_cast<int8_t>(code[p++]);
        out.has_rel_branch = true;
        out.is_uncond_jmp = true;
        out.rel_target_delta = static_cast<int64_t>(p - at) + disp;
        out.length = p - at;
        return true;
    }
    if (op >= 0x70 && op <= 0x7F) {  // Jcc rel8
        if (p + 1 > n) return false;
        const int8_t disp = static_cast<int8_t>(code[p++]);
        out.has_rel_branch = true;
        out.is_cond_jmp = true;
        out.cond_code = static_cast<uint8_t>(op - 0x70);
        out.rel_target_delta = static_cast<int64_t>(p - at) + disp;
        out.length = p - at;
        return true;
    }
    if (op >= 0xB0 && op <= 0xB7) {  // MOV r8, imm8
        if (p + 1 > n) return false;
        p += 1;
        out.length = p - at;
        return true;
    }
    if (op >= 0xB8 && op <= 0xBF) {  // MOV r, imm16/32/64
        const size_t imm_sz = (rex & 8U) ? 8 : (op66 ? 2 : 4);
        if (p + imm_sz > n) return false;
        p += imm_sz;
        out.length = p - at;
        return true;
    }
    if (op == 0x6A) { if (p + 1 > n) return false; p += 1; out.length = p - at; return true; }
    if (op == 0x68) { const size_t sz = (op66 && !(rex & 8U)) ? 2 : 4; if (p + sz > n) return false; p += sz; out.length = p - at; return true; }
    if ((op <= 0x3D && (op & 6U) == 4U) || op == 0xA8 || op == 0xA9) {
        const size_t sz = (op & 1U) == 0 ? 1 : ((op66 && !(rex & 8U)) ? 2 : 4);
        if (p + sz > n) return false;
        p += sz;
        out.length = p - at;
        return true;
    }
    if (op == 0x8F) {
        if (p >= n || ((code[p] >> 3) & 7U) != 0U) return false;
        if (!consume_modrm(true)) return false;
        out.length = p - at;
        return true;
    }
    if (op == 0xFF) {
        if (p >= n) return false;
        const uint8_t modrm = code[p];
        const uint8_t reg = (modrm >> 3) & 7U;
        if (reg == 7U) return false;
        if (reg == 4U) {
            out.is_indirect_jmp = true;
            out.is_rip_indirect_jmp = ((modrm >> 6) == 0U && (modrm & 7U) == 5U);
        }
        if (!consume_modrm(true)) return false;
        out.length = p - at;
        return true;
    }
    if ((op <= 0x3B && (op & 4U) == 0U) || op == 0x63 ||
        (op >= 0x84 && op <= 0x8B) || op == 0x8D || op == 0xFE ||
        op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) {
        if (!consume_modrm(true)) return false;
        out.length = p - at;
        return true;
    }
    if (op == 0x80 || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6 || op == 0x6B) {
        if (!consume_modrm(true) || p + 1 > n) return false;
        p += 1;
        out.length = p - at;
        return true;
    }
    if (op == 0x81 || op == 0xC7 || op == 0x69) {
        const size_t sz = (op66 && !(rex & 8U)) ? 2 : 4;
        if (!consume_modrm(true) || p + sz > n) return false;
        p += sz;
        out.length = p - at;
        return true;
    }
    if (op == 0xF6 || op == 0xF7) {
        if (p >= n) return false;
        const uint8_t reg = (code[p] >> 3) & 7U;
        if (!consume_modrm(true)) return false;
        if (reg <= 1U) {
            const size_t sz = (op == 0xF6) ? 1 : ((op66 && !(rex & 8U)) ? 2 : 4);
            if (p + sz > n) return false;
            p += sz;
        }
        out.length = p - at;
        return true;
    }
    if (op == 0x0F) {
        if (p >= n) return false;
        const uint8_t op2 = code[p++];
        if (op2 == 0x0B || op2 == 0x31 || op2 == 0x77 || op2 == 0xA2) {
            // UD2, RDTSC, EMMS, CPUID
            out.length = p - at;
            return true;
        }
        if (op2 >= 0x80 && op2 <= 0x8F) {  // Jcc rel32
            if (p + 4 > n) return false;
            int32_t disp = 0;
            std::memcpy(&disp, code.data() + p, 4);
            p += 4;
            out.has_rel_branch = true;
            out.is_cond_jmp = true;
            out.cond_code = static_cast<uint8_t>(op2 - 0x80);
            out.rel_target_delta = static_cast<int64_t>(p - at) + disp;
            out.length = p - at;
            return true;
        }
        if (op2 == 0x1E && p < n && code[p] == 0xFA) {  // ENDBR64
            ++p;
            out.length = p - at;
            return true;
        }
        if (op2 == 0x01 || op2 == 0x0D ||
            (op2 >= 0x18 && op2 <= 0x1F) ||
            (op2 >= 0x40 && op2 <= 0x4F) ||
            (op2 >= 0x90 && op2 <= 0x9F) || op2 == 0xAE || op2 == 0xAF ||
            op2 == 0xB0 || op2 == 0xB1 || op2 == 0xB6 || op2 == 0xB7 ||
            op2 == 0xB8 || op2 == 0xBE || op2 == 0xBF ||
            op2 == 0xBC || op2 == 0xBD || op2 == 0xC0 || op2 == 0xC1 ||
            op2 == 0xC7 || op2 == 0xA3 || op2 == 0xA5 || op2 == 0xAB ||
            op2 == 0xAD || op2 == 0xB3 || op2 == 0xBB ||
            (op2 >= 0x10 && op2 <= 0x17) || (op2 >= 0x28 && op2 <= 0x2F) ||
            (op2 >= 0x50 && op2 <= 0x5F) ||
            (op2 >= 0x60 && op2 <= 0x6F) ||
            (op2 >= 0x74 && op2 <= 0x76) ||
            (op2 >= 0x7C && op2 <= 0x7F) ||
            (op2 >= 0xD0 && op2 <= 0xFE)) {
            if (!consume_modrm(true)) return false;
            out.length = p - at;
            return true;
        }
        if ((op2 >= 0x70 && op2 <= 0x73) || op2 == 0xA4 || op2 == 0xAC ||
            op2 == 0xBA || op2 == 0xC2 || op2 == 0xC4 || op2 == 0xC5 ||
            op2 == 0xC6) {
            if (!consume_modrm(true) || p + 1 > n) return false;
            p += 1;
            out.length = p - at;
            return true;
        }
        if (op2 == 0x38) {
            if (p >= n) return false;
            ++p;
            if (!consume_modrm(true)) return false;
            out.length = p - at;
            return true;
        }
        if (op2 == 0x3A) {
            if (p >= n) return false;
            ++p;
            if (!consume_modrm(true) || p + 1 > n) return false;
            p += 1;
            out.length = p - at;
            return true;
        }
        if (op2 >= 0xC8 && op2 <= 0xCF) {  // BSWAP
            out.length = p - at;
            return true;
        }
        return false;
    }
    return false;
}

struct Pe64UnwindMeta {
    bool has_pdata = false;
    bool preserve_exact_offsets = false;
    uint8_t prolog_size = 0;
};

Pe64UnwindMeta inspect_pe64_function_unwind(std::span<const uint8_t> target,
                                            const binary::BinaryInfo& info,
                                            uint64_t func_address,
                                            uint64_t func_size) {
    Pe64UnwindMeta meta;
    if (info.format != binary::Format::PE || !info.is_64 ||
        target.size() < 0x100 || target[0] != 'M' || target[1] != 'Z' ||
        func_address < info.image_base) {
        return meta;
    }
    const uint32_t nt_off = read_u32(target, 0x3C, "PE e_lfanew");
    if (nt_off + 0x108 > target.size() ||
        read_u32(target, nt_off, "PE sig") != 0x00004550U ||
        read_u16(target, nt_off + 24, "PE opt magic") != 0x20BU) {
        return meta;
    }
    const uint16_t num_secs = read_u16(target, nt_off + 6, "PE secs");
    const uint16_t opt_sz = read_u16(target, nt_off + 20, "PE opt sz");
    const size_t opt_off = static_cast<size_t>(nt_off) + 24U;
    const size_t sec_table = opt_off + opt_sz;
    if (opt_off + 144U > target.size() ||
        sec_table + static_cast<size_t>(num_secs) * 40U > target.size()) {
        return meta;
    }
    const uint32_t num_rva_sizes = read_u32(target, opt_off + 108, "PE dd cnt");
    if (num_rva_sizes <= 3) return meta;
    const uint32_t pdata_rva = read_u32(target, opt_off + 136, "PE pdata rva");
    const uint32_t pdata_sz = read_u32(target, opt_off + 140, "PE pdata sz");
    if (pdata_rva == 0 || pdata_sz < 12) return meta;

    auto rva_to_off = [&](uint32_t rva, size_t len) -> size_t {
        for (uint16_t i = 0; i < num_secs; ++i) {
            const size_t sh = sec_table + static_cast<size_t>(i) * 40U;
            const uint32_t va = read_u32(target, sh + 12, "va");
            const uint32_t rsz = read_u32(target, sh + 16, "rsz");
            const uint32_t roff = read_u32(target, sh + 20, "roff");
            if (rva >= va && static_cast<uint64_t>(rva - va) + len <= rsz) {
                const size_t off = static_cast<size_t>(roff) + (rva - va);
                if (off + len <= target.size()) return off;
            }
        }
        return SIZE_MAX;
    };

    const size_t pdata_off = rva_to_off(pdata_rva, pdata_sz);
    if (pdata_off == SIZE_MAX) return meta;

    const uint64_t fn_begin = func_address - info.image_base;
    const uint64_t fn_end = fn_begin + func_size;
    size_t overlap_count = 0;
    const size_t rf_count = pdata_sz / 12U;
    for (size_t i = 0; i < rf_count; ++i) {
        const size_t at = pdata_off + i * 12U;
        const uint32_t b = read_u32(target, at + 0, "rf begin");
        const uint32_t e = read_u32(target, at + 4, "rf end");
        uint32_t u = read_u32(target, at + 8, "rf unwind");
        if (b >= e) continue;
        if (e <= fn_begin || b >= fn_end) continue;
        meta.has_pdata = true;
        ++overlap_count;
        if ((u & 1U) != 0U) {
            const size_t redir = rva_to_off(u & ~1U, 12);
            if (redir == SIZE_MAX) {
                meta.preserve_exact_offsets = true;
                continue;
            }
            u = read_u32(target, redir + 8, "rf redir unwind");
        }
        const size_t u_off = rva_to_off(u, 4);
        if (u_off == SIZE_MAX) {
            meta.preserve_exact_offsets = true;
            continue;
        }
        const uint8_t flags = static_cast<uint8_t>((target[u_off] >> 3) & 0x1FU);
        if ((flags & 0x07U) != 0U) {
            meta.preserve_exact_offsets = true;
        }
        if (b == fn_begin) {
            meta.prolog_size = target[u_off + 1];
        }
    }
    if (overlap_count > 1) {
        meta.preserve_exact_offsets = true;
    }
    return meta;
}

MutatedFunction mutate_x86_function(std::span<const uint8_t> target,
                                    const binary::BinaryInfo& info,
                                    uint64_t func_address,
                                    uint64_t func_size,
                                    uint64_t seed) {
    if (func_size == 0) {
        throw Error("x86-64 function size is zero");
    }
    const size_t file_off = va_to_file_offset(target, info, func_address,
                                              static_cast<size_t>(func_size));
    const std::span<const uint8_t> raw =
        target.subspan(file_off, static_cast<size_t>(func_size));
    Pe64UnwindMeta pe_unwind =
        inspect_pe64_function_unwind(target, info, func_address, func_size);

    std::vector<X86Insn> insns;
    std::unordered_set<uint64_t> block_starts;
    block_starts.insert(func_address);
    const uint64_t func_end = func_address + func_size;

    size_t cursor = 0;
    while (cursor < raw.size()) {
        X86Insn insn;
        if (!decode_x86_length(raw, cursor, insn) || insn.length == 0) {
            throw Error("x86-64 mutation encountered unsupported instruction at 0x" +
                        hex_u64(func_address + cursor));
        }
        const uint64_t pc = func_address + cursor;
        if (insn.is_indirect_jmp && !insn.is_rip_indirect_jmp) {
            // Indirect jumps through registers/tables (e.g. PIC switch jump
            // tables in .rodata) may target interior offsets of the original
            // function body, which in-place injection scrubs with INT3.
            throw Error("x86-64 mutation skips function with indirect jump at 0x" +
                        hex_u64(pc));
        }
        if (insn.has_rel_branch) {
            if (pe_unwind.has_pdata && cursor < pe_unwind.prolog_size) {
                // Keep exact prologue offsets when e.g. `call __chkstk` runs
                // inside a PE64 prologue.
                pe_unwind.preserve_exact_offsets = true;
            }
            const uint64_t dest = static_cast<uint64_t>(
                static_cast<int64_t>(pc) + insn.rel_target_delta);
            if (dest >= func_address && dest < func_end) {
                block_starts.insert(dest);
            }
            if (!insn.is_call && cursor + insn.length < raw.size()) {
                block_starts.insert(pc + insn.length);
            }
        } else if ((insn.is_ret || insn.is_indirect_jmp) &&
                   cursor + insn.length < raw.size()) {
            block_starts.insert(pc + insn.length);
        }
        insns.push_back(insn);
        cursor += insn.length;
    }

    // For PE64 functions with EH/SEH/GS handlers, chained unwind info, or
    // multi-chunk .pdata spans, relocate the function into .tjm with exact
    // 1-to-1 instruction offsets so IPToStateMap / Catch Continuations /
    // SCOPE_TABLE / UNWIND_CODE offsets remain 100% exact.
    if (pe_unwind.preserve_exact_offsets) {
        std::vector<uint8_t> bytes(raw.begin(), raw.end());
        std::vector<MutatedReloc> relocs;
        for (const X86Insn& insn : insns) {
            const uint64_t pc = func_address + insn.offset;
            if (insn.has_rel_branch) {
                const uint64_t dest = static_cast<uint64_t>(
                    static_cast<int64_t>(pc) + insn.rel_target_delta);
                if (dest < func_address || dest >= func_end) {
                    if (insn.length < 5) {
                        throw Error("x86-64 PE64 EH function has external short branch at 0x" +
                                    hex_u64(pc));
                    }
                    relocs.push_back({
                        static_cast<uint32_t>(insn.offset + insn.length - 4),
                        RelocKind::Rel32,
                        dest - info.image_base,
                    });
                }
            } else if (insn.has_rip_mem) {
                int32_t orig_disp = 0;
                std::memcpy(&orig_disp, raw.data() + insn.offset + insn.rip_disp_pos, 4);
                const uint64_t orig_rip_next = pc + insn.length;
                const uint64_t target_va = static_cast<uint64_t>(
                    static_cast<int64_t>(orig_rip_next) + orig_disp);
                if (target_va < func_address || target_va >= func_end) {
                    const uint64_t imm_tail = insn.length - (insn.rip_disp_pos + 4);
                    relocs.push_back({
                        static_cast<uint32_t>(insn.offset + insn.rip_disp_pos),
                        RelocKind::Rel32,
                        (target_va - info.image_base) - imm_tail,
                    });
                }
            }
        }
        MutatedFunction fn;
        fn.image_offset = func_address - info.image_base;
        fn.original_size = static_cast<uint32_t>(func_size);
        fn.code = std::move(bytes);
        fn.relocs = std::move(relocs);
        return fn;
    }

    // Group into basic blocks.
    struct Block {
        size_t start_i = 0;
        size_t end_i = 0;
        bool falls_through = false;
    };
    std::unordered_map<uint64_t, size_t> addr_to_block;
    std::vector<Block> blocks;
    for (size_t i = 0; i < insns.size(); ++i) {
        const uint64_t pc = func_address + insns[i].offset;
        if (block_starts.count(pc) != 0) {
            if (!blocks.empty()) {
                blocks.back().end_i = i;
                const X86Insn& prev = insns[i - 1];
                blocks.back().falls_through =
                    !prev.is_uncond_jmp && !prev.is_ret && !prev.is_indirect_jmp;
            }
            addr_to_block[pc] = blocks.size();
            blocks.push_back(Block{i, insns.size(), false});
        }
    }

    uint64_t rng = (seed != 0 ? seed : 0xA4C2E18B76D3F509ULL) ^
                   (func_address * 0x9E3779B97F4A7C15ULL);
    std::vector<size_t> order(blocks.size());
    for (size_t i = 0; i < blocks.size(); ++i) order[i] = i;
    if (order.size() > 2) {
        for (size_t i = order.size() - 1; i >= 2; --i) {
            const size_t j = 1 + static_cast<size_t>(splitmix64(rng) % i);
            std::swap(order[i], order[j]);
        }
    }

    std::vector<uint8_t> bytes;
    std::vector<MutatedReloc> relocs;
    std::vector<size_t> block_code_off(blocks.size(), 0);
    struct Patch32 { size_t disp_off; size_t target_block; };
    std::vector<Patch32> patches;

    auto emit_flag_free_noise = [&]() {
        const uint8_t d = static_cast<uint8_t>(1U + (splitmix64(rng) % 63U));
        switch (splitmix64(rng) & 3ULL) {
            case 0:
                // LEA R11, [R11 + d]; LEA R11, [R11 - d] (zero flags modified)
                bytes.insert(bytes.end(), {0x4D, 0x8D, 0x5B, d,
                                           0x4D, 0x8D, 0x5B, static_cast<uint8_t>(-static_cast<int8_t>(d))});
                break;
            case 1:
                // XCHG R11, R11; LEA R11, [R11 + d]; LEA R11, [R11 - d]
                bytes.insert(bytes.end(), {0x4D, 0x87, 0xDB,
                                           0x4D, 0x8D, 0x5B, d,
                                           0x4D, 0x8D, 0x5B, static_cast<uint8_t>(-static_cast<int8_t>(d))});
                break;
            case 2:
                // Multi-byte NOP + LEA R11, [R11 + 0]
                bytes.insert(bytes.end(), {0x0F, 0x1F, 0x40, d, 0x4D, 0x8D, 0x5B, 0x00});
                break;
            default:
                // LEA R11, [R11 + 0] + XCHG R11, R11
                bytes.insert(bytes.end(), {0x4D, 0x8D, 0x5B, 0x00, 0x4D, 0x87, 0xDB});
                break;
        }
    };

    for (size_t pos_idx = 0; pos_idx < order.size(); ++pos_idx) {
        const size_t b = order[pos_idx];
        block_code_off[b] = bytes.size();
        const Block& blk = blocks[b];
        // On PE64 with .pdata, defer block-0 noise until after the function
        // prologue so UNWIND_INFO SizeOfProlog & CodeOffsets stay exact.
        const bool defer_pe_prolog_noise =
            (b == 0 && pe_unwind.has_pdata && pe_unwind.prolog_size > 0);
        bool emitted_deferred_noise = false;
        if (!defer_pe_prolog_noise) {
            emit_flag_free_noise();
        }

        for (size_t i = blk.start_i; i < blk.end_i; ++i) {
            const X86Insn& insn = insns[i];
            if (defer_pe_prolog_noise && !emitted_deferred_noise &&
                insn.offset >= pe_unwind.prolog_size) {
                emit_flag_free_noise();
                emitted_deferred_noise = true;
            }
            const uint64_t pc = func_address + insn.offset;

            if (insn.has_rel_branch) {
                const uint64_t dest = static_cast<uint64_t>(
                    static_cast<int64_t>(pc) + insn.rel_target_delta);
                auto it = addr_to_block.find(dest);
                if (it != addr_to_block.end()) {
                    if (insn.is_call) {
                        bytes.push_back(0xE8);
                    } else if (insn.is_uncond_jmp) {
                        bytes.push_back(0xE9);
                    } else {
                        bytes.push_back(0x0F);
                        bytes.push_back(static_cast<uint8_t>(0x80 + insn.cond_code));
                    }
                    patches.push_back({bytes.size(), it->second});
                    append_u32(bytes, 0);
                } else {
                    // External call/branch: emit 64-bit indirect jump/call via
                    // R11 so it works at arbitrary memory distance.
                    if (insn.is_cond_jmp) {
                        // J!cc +13 (skip movabs r11, imm64 [10B] + jmp r11 [3B])
                        bytes.push_back(static_cast<uint8_t>(0x70 + (insn.cond_code ^ 1U)));
                        bytes.push_back(13);
                    }
                    bytes.push_back(0x49);
                    bytes.push_back(0xBB);  // movabs r11, imm64
                    relocs.push_back({static_cast<uint32_t>(bytes.size()),
                                      RelocKind::Abs64, dest - info.image_base});
                    append_u64(bytes, 0);
                    bytes.push_back(0x41);
                    bytes.push_back(0xFF);
                    bytes.push_back(insn.is_call ? 0xD3 : 0xE3);  // call r11 / jmp r11
                }
                continue;
            }

            const size_t insn_out_start = bytes.size();
            bytes.insert(bytes.end(), raw.data() + insn.offset,
                         raw.data() + insn.offset + insn.length);
            if (insn.has_rip_mem) {
                int32_t orig_disp = 0;
                std::memcpy(&orig_disp, raw.data() + insn.offset + insn.rip_disp_pos, 4);
                const uint64_t orig_rip_next = pc + insn.length;
                const uint64_t target_va = static_cast<uint64_t>(
                    static_cast<int64_t>(orig_rip_next) + orig_disp);
                if (target_va > func_address && target_va < func_end) {
                    throw Error("x86-64 mutation cannot relocate intra-function RIP-relative reference at 0x" +
                                hex_u64(pc));
                }
                const uint64_t imm_tail = insn.length - (insn.rip_disp_pos + 4);
                relocs.push_back({
                    static_cast<uint32_t>(insn_out_start + insn.rip_disp_pos),
                    RelocKind::Rel32,
                    (target_va - info.image_base) - imm_tail,
                });
            }
        }

        if (blk.falls_through) {
            const bool contiguous =
                (pos_idx + 1 < order.size() && order[pos_idx + 1] == b + 1);
            if (!contiguous) {
                bytes.push_back(0xE9);
                patches.push_back({bytes.size(), b + 1});
                append_u32(bytes, 0);
            }
        } else if (b + 1 == blocks.size() && blk.end_i > blk.start_i) {
            const X86Insn& last_insn = insns[blk.end_i - 1];
            const uint8_t last_b0 = raw[last_insn.offset];
            const bool is_trap =
                last_b0 == 0xCC || last_b0 == 0xCD ||
                (last_insn.length >= 2 && last_b0 == 0x0F &&
                 raw[last_insn.offset + 1] == 0x0B);
            if (!last_insn.is_uncond_jmp && !last_insn.is_ret &&
                !last_insn.is_indirect_jmp && !is_trap) {
                // Function slice falls through past func_end (e.g. an unmerged
                // PE64 shrink-wrapped primary .pdata chunk continuing into its
                // chained cold block). Emit an external jump to func_end.
                bytes.push_back(0x49);
                bytes.push_back(0xBB);  // movabs r11, imm64
                relocs.push_back({static_cast<uint32_t>(bytes.size()),
                                  RelocKind::Abs64, func_end - info.image_base});
                append_u64(bytes, 0);
                bytes.push_back(0x41);
                bytes.push_back(0xFF);
                bytes.push_back(0xE3);  // jmp r11
            }
        }
    }

    for (const Patch32& p : patches) {
        const int64_t delta = static_cast<int64_t>(block_code_off[p.target_block]) -
                              static_cast<int64_t>(p.disp_off + 4);
        const int32_t disp = static_cast<int32_t>(delta);
        std::memcpy(bytes.data() + p.disp_off, &disp, sizeof(disp));
    }

    MutatedFunction fn;
    fn.image_offset = func_address - info.image_base;
    fn.original_size = static_cast<uint32_t>(func_size);
    fn.code = std::move(bytes);
    fn.relocs = std::move(relocs);
    return fn;
}

}  // namespace

MutatedFunction mutate_native_function(std::span<const uint8_t> target,
                                       const binary::BinaryInfo& info,
                                       uint64_t func_address,
                                       uint64_t func_size,
                                       uint64_t seed) {
    if (info.architecture == binary::Architecture::ARM_64 && info.is_64) {
        return mutate_arm64_function(target, info, func_address, func_size, seed);
    }
    if (info.architecture == binary::Architecture::X86_64 && info.is_64) {
        return mutate_x86_function(target, info, func_address, func_size, seed);
    }
    throw Error("native mutation supports 64-bit ARM64 and x86-64 binaries");
}

std::vector<uint64_t> collect_external_branch_targets(
    std::span<const uint8_t> target,
    const binary::BinaryInfo& info,
    uint64_t func_address,
    uint64_t func_size) {
    std::vector<uint64_t> targets;
    if (func_size == 0 || !info.is_64) {
        return targets;
    }
    size_t file_off = 0;
    try {
        file_off = va_to_file_offset(target, info, func_address,
                                     static_cast<size_t>(func_size));
    } catch (const Error&) {
        return targets;
    }
    const std::span<const uint8_t> raw =
        target.subspan(file_off, static_cast<size_t>(func_size));
    const uint64_t func_end = func_address + func_size;

    if (info.architecture == binary::Architecture::X86_64) {
        size_t cursor = 0;
        while (cursor < raw.size()) {
            X86Insn insn;
            if (!decode_x86_length(raw, cursor, insn) || insn.length == 0) {
                break;
            }
            const uint64_t pc = func_address + cursor;
            if (insn.has_rel_branch) {
                const uint64_t dest = static_cast<uint64_t>(
                    static_cast<int64_t>(pc) + insn.rel_target_delta);
                if (dest < func_address || dest >= func_end) {
                    targets.push_back(dest);
                }
            }
            cursor += insn.length;
        }
    } else if (info.architecture == binary::Architecture::ARM_64) {
        for (size_t off = 0; off + 4 <= raw.size(); off += 4) {
            const uint32_t w = read_u32(raw, off, "ARM64 branch scan");
            const uint64_t pc = func_address + off;
            int64_t delta = 0;
            bool is_branch = false;
            if ((w & 0x7C000000U) == 0x14000000U) {  // B / BL
                delta = sign_extend(w & 0x03FFFFFFU, 26) * 4LL;
                is_branch = true;
            } else if ((w & 0xFF000010U) == 0x54000000U ||  // B.cond
                       (w & 0x7E000000U) == 0x34000000U) {  // CBZ / CBNZ
                delta = sign_extend((w >> 5) & 0x7FFFFU, 19) * 4LL;
                is_branch = true;
            } else if ((w & 0x7E000000U) == 0x36000000U) {  // TBZ / TBNZ
                delta = sign_extend((w >> 5) & 0x3FFFU, 14) * 4LL;
                is_branch = true;
            }
            if (is_branch) {
                const uint64_t dest = static_cast<uint64_t>(
                    static_cast<int64_t>(pc) + delta);
                if (dest < func_address || dest >= func_end) {
                    targets.push_back(dest);
                }
            }
        }
    }
    return targets;
}

// ---------------------------------------------------------------------------
// Ultra-Mode TJVM IR Mutation Pass
// ---------------------------------------------------------------------------
// Uses scratch VM registers r128..r131 (disjoint from ARM64 r0..r103/r123..127
// and x86-64 r0..r63/r104..127) to apply exact 64-bit MBA expansions, constant
// splitting, and flag-preserving opaque predicates to TJVM IR before assembly.

namespace {

bool is_scratch_vm_reg(const std::string& tok) {
    if (tok.size() < 2 || tok[0] != 'r') return false;
    try {
        size_t consumed = 0;
        const unsigned long idx = std::stoul(tok.substr(1), &consumed, 10);
        return consumed == tok.size() - 1 && idx >= 128 && idx <= 131;
    } catch (...) {
        return false;
    }
}

bool is_vm_reg_token(const std::string& tok) {
    if (tok.size() < 2 || tok[0] != 'r') return false;
    for (size_t i = 1; i < tok.size(); ++i) {
        if (tok[i] < '0' || tok[i] > '9') return false;
    }
    return true;
}

bool try_parse_u64_token(const std::string& tok, uint64_t& val_out) {
    if (tok.empty() || tok[0] == 'r') return false;
    try {
        size_t consumed = 0;
        val_out = std::stoull(tok, &consumed, 0);
        return consumed == tok.size();
    } catch (...) {
        return false;
    }
}

bool split_two_operand_line(const std::string& line, std::string& op,
                            std::string& dst, std::string& rhs) {
    const size_t sp = line.find(' ');
    if (sp == std::string::npos) return false;
    const size_t comma = line.find(',', sp + 1);
    if (comma == std::string::npos) return false;
    // Reject 3-operand lines like load64/store64.
    if (line.find(',', comma + 1) != std::string::npos) return false;
    auto trim = [](std::string s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(s.begin());
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
        return s;
    };
    op = line.substr(0, sp);
    dst = trim(line.substr(sp + 1, comma - (sp + 1)));
    rhs = trim(line.substr(comma + 1));
    return !op.empty() && !dst.empty() && !rhs.empty();
}

}  // namespace

std::string mutate_vm_script(const std::string& script, uint64_t seed) {
    uint64_t rng = seed != 0 ? seed : 0xD1B54A32D192ED03ULL;
    const uint64_t tag_salt = splitmix64(rng);
    std::string out;
    out.reserve(script.size() * 2);

    uint64_t label_counter = 0;
    size_t pos = 0;
    while (pos < script.size()) {
        size_t end = script.find('\n', pos);
        if (end == std::string::npos) end = script.size();
        std::string line = script.substr(pos, end - pos);
        pos = end + 1;

        std::string trimmed = line;
        while (!trimmed.empty() && (trimmed.front() == ' ' || trimmed.front() == '\t')) {
            trimmed.erase(trimmed.begin());
        }
        while (!trimmed.empty() && (trimmed.back() == ' ' || trimmed.back() == '\t' ||
                                    trimmed.back() == '\r')) {
            trimmed.pop_back();
        }
        if (trimmed.empty() || trimmed.front() == '#' || trimmed.back() == ':') {
            out += line;
            out.push_back('\n');
            continue;
        }

        // Occasionally inject a flag-preserving opaque predicate before safe lines.
        if ((splitmix64(rng) & 15ULL) == 0 && trimmed.rfind("j", 0) != 0 &&
            trimmed != "ret" && trimmed.rfind("ret ", 0) != 0) {
            const uint64_t k = splitmix64(rng);
            const std::string tag =
                "ULT_OPQ_" + hex_u64(tag_salt ^ k) + "_" + std::to_string(label_counter++);
            out += "pushflags\n"
                   "mov r128, 0x" + hex_u64(k) + "\n"
                   "cmp r128, 0x" + hex_u64(k) + "\n"
                   "je " + tag + "\n"
                   "trap\n" +
                   tag + ":\n"
                   "popflags\n";
        }

        // 1) Split `push <immediate>`
        if (trimmed.rfind("push ", 0) == 0 && trimmed.size() > 5) {
            uint64_t val = 0;
            if (try_parse_u64_token(trimmed.substr(5), val)) {
                const uint64_t k = splitmix64(rng);
                if ((splitmix64(rng) & 1ULL) == 0) {
                    out += "push 0x" + hex_u64(val ^ k) + "\n";
                    out += "push 0x" + hex_u64(k) + "\n";
                    out += "xor\n";
                } else {
                    out += "push 0x" + hex_u64(val - k) + "\n";
                    out += "push 0x" + hex_u64(k) + "\n";
                    out += "add\n";
                }
                continue;
            }
        }

        // 2) Two-operand register forms (`mov rD, imm`, `add/sub/xor rD, rhs`)
        std::string op, dst, rhs;
        if (split_two_operand_line(trimmed, op, dst, rhs) &&
            is_vm_reg_token(dst) && !is_scratch_vm_reg(dst) &&
            !is_scratch_vm_reg(rhs)) {
            if (op == "mov") {
                uint64_t val = 0;
                if (try_parse_u64_token(rhs, val) && val != 0 &&
                    (splitmix64(rng) & 1ULL) == 0) {
                    const uint64_t k = splitmix64(rng);
                    if ((splitmix64(rng) & 1ULL) == 0) {
                        out += "push 0x" + hex_u64(val ^ k) + "\n";
                        out += "push 0x" + hex_u64(k) + "\n";
                        out += "xor\npop " + dst + "\n";
                    } else {
                        out += "push 0x" + hex_u64(val - k) + "\n";
                        out += "push 0x" + hex_u64(k) + "\n";
                        out += "add\npop " + dst + "\n";
                    }
                    continue;
                }
            } else if (op == "add" && (splitmix64(rng) & 1ULL) == 0) {
                // a + b = (a ^ b) + ((a & b) << 1)
                out += "mov r128, " + dst + "\nmov r129, " + rhs + "\n"
                       "push r128\npush r129\nxor\npop r130\n"
                       "push r128\npush r129\nand\npush 1\nshl\n"
                       "push r130\nadd\npop " + dst + "\n";
                continue;
            } else if (op == "sub" && (splitmix64(rng) & 1ULL) == 0) {
                // a - b = a + (~b + 1), ~b = nor(b, 0)
                out += "mov r128, " + dst + "\nmov r129, " + rhs + "\n"
                       "push r129\npush 0\nnor\npush 1\nadd\n"
                       "push r128\nadd\npop " + dst + "\n";
                continue;
            } else if (op == "xor" && (splitmix64(rng) & 1ULL) == 0) {
                // a ^ b = (a | b) - (a & b)
                out += "mov r128, " + dst + "\nmov r129, " + rhs + "\n"
                       "push r128\npush r129\nor\npop r130\n"
                       "push r128\npush r129\nand\npop r131\n"
                       "push r130\npush r131\nsub\npop " + dst + "\n";
                continue;
            }
        }

        // 3) Pure stack ALU instructions (`add`, `sub`, `xor`)
        if (trimmed == "add" && (splitmix64(rng) & 1ULL) == 0) {
            out += "pop r129\npop r128\n"
                   "push r128\npush r129\nxor\npop r130\n"
                   "push r128\npush r129\nand\npush 1\nshl\n"
                   "push r130\nadd\n";
            continue;
        }
        if (trimmed == "sub" && (splitmix64(rng) & 1ULL) == 0) {
            out += "pop r129\npop r128\n"
                   "push r129\npush 0\nnor\npush 1\nadd\n"
                   "push r128\nadd\n";
            continue;
        }
        if (trimmed == "xor" && (splitmix64(rng) & 1ULL) == 0) {
            out += "pop r129\npop r128\n"
                   "push r128\npush r129\nor\npop r130\n"
                   "push r128\npush r129\nand\npop r131\n"
                   "push r130\npush r131\nsub\n";
            continue;
        }

        out += line;
        out.push_back('\n');
    }

    return out;
}

}  // namespace tajimari::mutator
