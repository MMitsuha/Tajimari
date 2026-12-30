#include "tajimari/injector.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"

namespace tajimari::injector {

namespace {

uint64_t align_up(uint64_t v, uint64_t align) {
    return (v + align - 1ULL) & ~(align - 1ULL);
}

void write_le_u16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
    buf[off + 0] = static_cast<uint8_t>(v & 0xFFU);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
}

void write_le_u32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
    buf[off + 0] = static_cast<uint8_t>(v & 0xFFU);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
}

void write_le_u64(std::vector<uint8_t>& buf, size_t off, uint64_t v) {
    for (size_t i = 0; i < 8; ++i) {
        buf[off + i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

// Appends an obfuscated watermark record scannable by project::scan_watermark().
void append_embedded_watermark(std::vector<uint8_t>& blob,
                               std::span<const uint8_t> watermark) {
    if (watermark.empty() || watermark.size() > 4096) return;
    while ((blob.size() & 15U) != 0) blob.push_back(0);
    const std::string marker_seed = "TJ-in-place-watermark-v1";
    const auto marker_hash = crypto::sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(marker_seed.data()),
        marker_seed.size()));
    blob.insert(blob.end(), marker_hash.begin(), marker_hash.begin() + 8);
    append_u16(blob, static_cast<uint16_t>(watermark.size()));
    for (size_t j = 0; j < watermark.size(); ++j) {
        blob.push_back(static_cast<uint8_t>(
            watermark[j] ^ marker_hash[(8 + j) % marker_hash.size()] ^
            static_cast<uint8_t>(j * 0x5DU)));
    }
    const uint32_t crc = static_cast<uint32_t>(fnv1a64(watermark));
    append_u32(blob, crc);
}

// Rewrites MutatedFunction relocations to ASLR-invariant PC-relative
// instructions inside the in-place injected section.
void rewrite_relocs_pc_relative(
    binary::Architecture arch,
    uint64_t image_base,
    uint64_t slot_va,
    std::span<uint8_t> code,
    std::span<const mutator::MutatedReloc> relocs) {
    for (const mutator::MutatedReloc& r : relocs) {
        const uint64_t target_va = image_base + r.target_image_offset;
        if (arch == binary::Architecture::ARM_64) {
            // mutator::ArmEmit::emit_load_reloc emitted at [code_offset - 8]:
            //   +0: LDR Xd, #8 (0x58000040 | rd)
            //   +4: B   #12    (0x14000003)
            //   +8: .quad 0    (code_offset points here)
            if (r.code_offset < 8 || r.code_offset + 8 > code.size()) {
                throw Error("in-place ARM64 relocation offset out of bounds");
            }
            const size_t stub_off = static_cast<size_t>(r.code_offset - 8);
            const uint32_t ldr_word = read_u32(code, stub_off, "ARM64 reloc LDR");
            const uint32_t rd = ldr_word & 31U;
            const uint64_t pc_va = slot_va + stub_off;
            const uint64_t pc_page = pc_va & ~0xFFFULL;
            const uint64_t target_page = target_va & ~0xFFFULL;
            const int64_t page_delta =
                (static_cast<int64_t>(target_page) - static_cast<int64_t>(pc_page)) >> 12;
            if (page_delta < -(1LL << 20) || page_delta >= (1LL << 20)) {
                throw Error("in-place ARM64 ADRP target out of ±4 GiB range");
            }
            const uint32_t imm21 = static_cast<uint32_t>(page_delta) & 0x1FFFFFU;
            const uint32_t adrp = 0x90000000U |
                                  ((imm21 & 3U) << 29) |
                                  (((imm21 >> 2) & 0x7FFFFU) << 5) |
                                  rd;
            uint32_t w1 = 0xD503201FU;  // NOP
            if (r.kind == mutator::RelocKind::Abs64) {
                const uint32_t page_off = static_cast<uint32_t>(target_va & 0xFFFULL);
                // ADD Xd, Xd, #page_off
                w1 = 0x91000000U | (page_off << 10) | (rd << 5) | rd;
            }
            const uint32_t nop = 0xD503201FU;
            std::memcpy(code.data() + stub_off + 0, &adrp, 4);
            std::memcpy(code.data() + stub_off + 4, &w1, 4);
            std::memcpy(code.data() + stub_off + 8, &nop, 4);
            std::memcpy(code.data() + stub_off + 12, &nop, 4);
        } else if (arch == binary::Architecture::X86_64) {
            if (r.kind == mutator::RelocKind::Rel32) {
                if (r.code_offset + 4 > code.size()) {
                    throw Error("in-place x86-64 Rel32 relocation out of bounds");
                }
                const int64_t delta =
                    static_cast<int64_t>(target_va) -
                    static_cast<int64_t>(slot_va + r.code_offset + 4);
                if (delta < INT32_MIN || delta > INT32_MAX) {
                    throw Error("in-place x86-64 Rel32 target out of ±2 GiB range");
                }
                const int32_t disp = static_cast<int32_t>(delta);
                std::memcpy(code.data() + r.code_offset, &disp, 4);
                continue;
            }
            // mutator::mutate_x86_function emitted at [code_offset - 2]:
            //   +0: 49 BB <imm64>  (10B: movabs r11, imm64; code_offset = +2)
            //   +10: 41 FF D3/E3   (3B: call r11 / jmp r11)
            if (r.code_offset < 2 || r.code_offset + 11 > code.size()) {
                throw Error("in-place x86-64 relocation offset out of bounds");
            }
            const size_t stub_off = static_cast<size_t>(r.code_offset - 2);
            const bool is_call = (code[stub_off + 12] == 0xD3);
            const uint64_t next_rip = slot_va + stub_off + 5;
            const int64_t delta =
                static_cast<int64_t>(target_va) - static_cast<int64_t>(next_rip);
            if (delta < INT32_MIN || delta > INT32_MAX) {
                throw Error("in-place x86-64 branch target out of ±2 GiB range");
            }
            code[stub_off] = is_call ? 0xE8 : 0xE9;
            const int32_t disp = static_cast<int32_t>(delta);
            std::memcpy(code.data() + stub_off + 1, &disp, 4);
            std::memset(code.data() + stub_off + 5, 0x90, 8);
        }
    }
}

// Locates the file offset of `va` inside an executable section of `info`.
size_t find_exec_file_offset(const binary::BinaryInfo& info,
                             size_t file_size, uint64_t va, size_t length) {
    for (const binary::Section& sec : info.sections) {
        if (!sec.executable || sec.file_size == 0 || va < sec.address) continue;
        const uint64_t delta = va - sec.address;
        if (delta >= sec.file_size || length > sec.file_size - delta) continue;
        const uint64_t off = sec.file_offset + delta;
        if (off <= file_size && length <= file_size - off) {
            return static_cast<size_t>(off);
        }
    }
    throw Error("in-place injector could not map function VA 0x" + hex_u64(va));
}

// Patches each original function's entry with a direct PC-relative jump to its
// mutated slot and scrubs the remaining original bytes with deterministic noise.
void patch_and_scrub_originals(
    std::vector<uint8_t>& image,
    const binary::BinaryInfo& info,
    const std::vector<mutator::MutatedFunction>& mutated_functions,
    const std::vector<uint64_t>& slot_vas,
    uint64_t scrub_seed) {
    uint64_t rng = scrub_seed != 0 ? scrub_seed : 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < mutated_functions.size(); ++i) {
        const mutator::MutatedFunction& mf = mutated_functions[i];
        const uint64_t orig_va = info.image_base + mf.image_offset;
        const uint64_t dest_va = slot_vas[i];
        const size_t file_off = find_exec_file_offset(
            info, image.size(), orig_va, mf.original_size);

        size_t hook_len = 0;
        if (info.architecture == binary::Architecture::ARM_64) {
            if (mf.original_size < 4) {
                throw Error("ARM64 function too small for in-place branch");
            }
            const int64_t delta =
                static_cast<int64_t>(dest_va) - static_cast<int64_t>(orig_va);
            if ((delta & 3LL) != 0 ||
                delta < -(1LL << 27) || delta >= (1LL << 27)) {
                throw Error("in-place ARM64 jump target out of ±128 MiB range");
            }
            const uint32_t b_insn =
                0x14000000U | (static_cast<uint32_t>(delta / 4) & 0x03FFFFFFU);
            write_le_u32(image, file_off, b_insn);
            hook_len = 4;
            // Scrub remaining body with deterministic BRK #imm16 traps (valid
            // 4-byte aligned ARM64 traps so disassemblers & unaligned scanners
            // see no residual original code).
            for (size_t p = hook_len; p + 4 <= mf.original_size; p += 4) {
                const uint32_t brk =
                    0xD4200000U |
                    (static_cast<uint32_t>(splitmix64(rng) & 0xFFFFU) << 5);
                write_le_u32(image, file_off + p, brk);
            }
        } else if (info.architecture == binary::Architecture::X86_64) {
            if (mf.original_size < 5) {
                throw Error("x86-64 function too small for in-place JMP rel32");
            }
            const int64_t delta =
                static_cast<int64_t>(dest_va) - static_cast<int64_t>(orig_va + 5);
            if (delta < INT32_MIN || delta > INT32_MAX) {
                throw Error("in-place x86-64 jump target out of ±2 GiB range");
            }
            image[file_off] = 0xE9;
            const int32_t disp = static_cast<int32_t>(delta);
            std::memcpy(image.data() + file_off + 1, &disp, 4);
            hook_len = 5;
            for (size_t p = hook_len; p < mf.original_size; ++p) {
                image[file_off + p] = 0xCC;  // INT3 trap padding
            }
        } else {
            throw Error("in-place injection supports 64-bit ARM64 and x86-64");
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Mach-O 64-bit In-Place Section Injector (Executables + .dylibs)
// ---------------------------------------------------------------------------

InPlaceResult inject_macho64(
    std::span<const uint8_t> original_image,
    const binary::BinaryInfo& info,
    const std::vector<mutator::MutatedFunction>& mutated_functions,
    uint64_t scrub_seed,
    std::span<const uint8_t> watermark) {
    if (original_image.size() < 32 ||
        read_u32(original_image, 0, "Mach-O magic") != 0xFEEDFACFU) {
        throw Error("in-place Mach-O injection requires thin 64-bit Mach-O");
    }
    const uint32_t orig_ncmds = read_u32(original_image, 16, "Mach-O ncmds");
    const uint32_t orig_sizeofcmds =
        read_u32(original_image, 20, "Mach-O sizeofcmds");
    if (32ULL + orig_sizeofcmds > original_image.size()) {
        throw Error("Mach-O load commands extend past file");
    }

    // Collect load commands, locating __LINKEDIT, stripping LC_CODE_SIGNATURE,
    // and finding minimum non-zero section fileoff for header padding check.
    struct CmdSlice {
        uint32_t cmd = 0;
        uint32_t size = 0;
        std::vector<uint8_t> bytes;
    };
    std::vector<CmdSlice> cmds;
    cmds.reserve(orig_ncmds + 1);

    int linkedit_idx = -1;
    uint64_t linkedit_vmaddr = 0;
    uint64_t linkedit_fileoff = 0;
    uint64_t linkedit_filesize = 0;
    uint64_t code_sig_off = 0;
    uint64_t min_section_fileoff = UINT64_MAX;
    uint64_t text_vmaddr = 0;
    uint64_t text_fileoff = 0;
    uint64_t text_filesize = 0;
    uint64_t text_used_end = 0;

    size_t cursor = 32;
    for (uint32_t i = 0; i < orig_ncmds; ++i) {
        if (cursor + 8 > 32U + orig_sizeofcmds) {
            throw Error("Mach-O load command table truncated");
        }
        const uint32_t cmd = read_u32(original_image, cursor, "lc cmd");
        const uint32_t cmdsize = read_u32(original_image, cursor + 4, "lc size");
        if (cmdsize < 8 || cursor + cmdsize > 32U + orig_sizeofcmds) {
            throw Error("Mach-O load command size invalid");
        }
        if (cmd == 0x1DU) {  // LC_CODE_SIGNATURE -> strip (will re-sign!)
            if (cmdsize >= 16) {
                code_sig_off = read_u32(original_image, cursor + 8, "codesig off");
            }
            cursor += cmdsize;
            continue;
        }
        CmdSlice s;
        s.cmd = cmd;
        s.size = cmdsize;
        s.bytes.assign(original_image.data() + cursor,
                       original_image.data() + cursor + cmdsize);
        if (cmd == 0x19U && cmdsize >= 72) {  // LC_SEGMENT_64
            char segname[17] = {};
            std::memcpy(segname, s.bytes.data() + 8, 16);
            const uint32_t nsects = read_u32(s.bytes, 64, "nsects");
            if (std::strcmp(segname, "__LINKEDIT") == 0) {
                linkedit_idx = static_cast<int>(cmds.size());
                linkedit_vmaddr = read_u64(s.bytes, 24, "linkedit vmaddr");
                linkedit_fileoff = read_u64(s.bytes, 40, "linkedit fileoff");
                linkedit_filesize = read_u64(s.bytes, 48, "linkedit filesize");
            } else if (std::strcmp(segname, "__TEXT") == 0) {
                text_vmaddr = read_u64(s.bytes, 24, "text vmaddr");
                text_fileoff = read_u64(s.bytes, 40, "text fileoff");
                text_filesize = read_u64(s.bytes, 48, "text filesize");
                for (uint32_t si = 0; si < nsects && 72U + (si + 1U) * 80U <= cmdsize;
                     ++si) {
                    const uint64_t sec_sz = read_u64(s.bytes, 72U + si * 80U + 40U, "sec sz");
                    const uint32_t sec_off = read_u32(s.bytes, 72U + si * 80U + 48U, "sec off");
                    if (sec_off + sec_sz > text_used_end) {
                        text_used_end = sec_off + sec_sz;
                    }
                }
            }
            for (uint32_t si = 0; si < nsects && 72U + (si + 1U) * 80U <= cmdsize;
                 ++si) {
                const uint32_t sec_off =
                    read_u32(s.bytes, 72U + si * 80U + 48U, "sec off");
                if (sec_off > 0 && sec_off < min_section_fileoff) {
                    min_section_fileoff = sec_off;
                }
            }
        }
        cmds.push_back(std::move(s));
        cursor += cmdsize;
    }

    if (linkedit_idx < 0) {
        throw Error("Mach-O binary has no __LINKEDIT segment");
    }

    // Measure total needed bytes for mutated code + optional watermark.
    size_t est_bytes = 0;
    for (const mutator::MutatedFunction& mf : mutated_functions) {
        est_bytes = (est_bytes + 15U) & ~size_t{15};
        est_bytes += mf.code.size();
    }
    if (!watermark.empty()) {
        est_bytes = ((est_bytes + 15U) & ~size_t{15}) + 14U + watermark.size();
    }

    // Tier 1: Zero-overhead __TEXT executable page-tail cave (works on every
    // Mach-O executable and .dylib even when header padding is 0 bytes, with
    // +0 bytes file size growth and zero __LINKEDIT shifts).
    const uint64_t cave_fileoff = align_up(text_used_end, 16ULL);
    if (text_filesize > 0 && text_used_end > 0 &&
        cave_fileoff + est_bytes <= text_fileoff + text_filesize) {
        const uint64_t cave_vmaddr = text_vmaddr + (cave_fileoff - text_fileoff);
        std::vector<uint8_t> inj_blob;
        std::vector<uint64_t> slot_vas;
        slot_vas.reserve(mutated_functions.size());
        for (const mutator::MutatedFunction& mf : mutated_functions) {
            while ((inj_blob.size() & 15U) != 0) inj_blob.push_back(0);
            const size_t slot_off = inj_blob.size();
            const uint64_t slot_va = cave_vmaddr + slot_off;
            slot_vas.push_back(slot_va);
            inj_blob.insert(inj_blob.end(), mf.code.begin(), mf.code.end());
            rewrite_relocs_pc_relative(
                info.architecture, info.image_base, slot_va,
                std::span<uint8_t>(inj_blob.data() + slot_off, mf.code.size()),
                mf.relocs);
        }
        const size_t pure_code_bytes = inj_blob.size();
        append_embedded_watermark(inj_blob, watermark);

        // Trim stripped LC_CODE_SIGNATURE bytes from end of file cleanly.
        const uint64_t page_size =
            info.architecture == binary::Architecture::ARM_64 ? 16384ULL : 4096ULL;
        uint64_t kept_linkedit_size = linkedit_filesize;
        if (code_sig_off >= linkedit_fileoff &&
            code_sig_off < linkedit_fileoff + linkedit_filesize) {
            kept_linkedit_size = code_sig_off - linkedit_fileoff;
        }
        if (linkedit_fileoff + kept_linkedit_size > original_image.size()) {
            kept_linkedit_size = original_image.size() - linkedit_fileoff;
        }
        {
            auto& le = cmds[static_cast<size_t>(linkedit_idx)].bytes;
            write_le_u64(le, 32, align_up(std::max<uint64_t>(kept_linkedit_size, 1), page_size));
            write_le_u64(le, 48, kept_linkedit_size);
        }
        const size_t final_size = static_cast<size_t>(linkedit_fileoff + kept_linkedit_size);
        std::vector<uint8_t> out(original_image.begin(),
                                 original_image.begin() + std::min(final_size, original_image.size()));
        if (out.size() < final_size) out.resize(final_size, 0);

        size_t new_sizeofcmds = 0;
        for (const CmdSlice& c : cmds) new_sizeofcmds += c.size;
        std::memset(out.data() + 32, 0, orig_sizeofcmds);
        write_le_u32(out, 16, static_cast<uint32_t>(cmds.size()));
        write_le_u32(out, 20, static_cast<uint32_t>(new_sizeofcmds));
        size_t write_cur = 32;
        for (const CmdSlice& c : cmds) {
            std::memcpy(out.data() + write_cur, c.bytes.data(), c.bytes.size());
            write_cur += c.size;
        }

        std::memcpy(out.data() + cave_fileoff, inj_blob.data(), inj_blob.size());
        patch_and_scrub_originals(out, info, mutated_functions, slot_vas, scrub_seed);

        InPlaceResult res;
        res.image = std::move(out);
        res.injected_va = cave_vmaddr;
        res.injected_file_offset = cave_fileoff;
        res.injected_code_bytes = pure_code_bytes;
        res.mutated_functions_count = mutated_functions.size();
        return res;
    }

    // Tier 2: Inject a brand-new LC_SEGMENT_64 (__TJM, r-x) before __LINKEDIT.
    // Use 152B (segment + section_64) when header padding allows; otherwise use
    // compact 72B segment-only header (reclaiming optional metadata commands if
    // needed).
    auto cmds_size = [&]() {
        size_t s = 0;
        for (const CmdSlice& c : cmds) s += c.size;
        return s;
    };
    // Reserve 16 bytes for codesign to re-append LC_CODE_SIGNATURE!
    constexpr uint64_t kCodeSigReserve = 16ULL;
    bool include_section_hdr =
        (32ULL + cmds_size() + 152ULL + kCodeSigReserve <= min_section_fileoff);
    if (!include_section_hdr &&
        32ULL + cmds_size() + 72ULL + kCodeSigReserve > min_section_fileoff) {
        // Reclaim optional non-runtime metadata commands (LC_DATA_IN_CODE,
        // LC_SOURCE_VERSION, LC_FUNCTION_STARTS) to make room for the 72-byte
        // LC_SEGMENT_64 plus 16 bytes for codesign's LC_CODE_SIGNATURE.
        for (uint32_t drop_cmd :
             {0x29U /*LC_DATA_IN_CODE*/, 0x2AU /*LC_SOURCE_VERSION*/,
              0x26U /*LC_FUNCTION_STARTS*/}) {
            if (32ULL + cmds_size() + 72ULL + kCodeSigReserve <= min_section_fileoff) {
                break;
            }
            for (auto it = cmds.begin(); it != cmds.end(); ++it) {
                if (it->cmd == drop_cmd) {
                    const int pos = static_cast<int>(it - cmds.begin());
                    cmds.erase(it);
                    if (pos < linkedit_idx) --linkedit_idx;
                    break;
                }
            }
        }
    }
    const size_t new_seg_cmd_size = include_section_hdr ? (72U + 80U) : 72U;
    const size_t new_sizeofcmds = cmds_size() + new_seg_cmd_size;
    if (32ULL + new_sizeofcmds + kCodeSigReserve > min_section_fileoff) {
        throw Error("insufficient Mach-O header padding for in-place segment injection "
                    "(relink with -Wl,-headerpad_max_install_names)");
    }

    // Build injected code blob + compute per-function VA offsets.
    const uint64_t page_size =
        info.architecture == binary::Architecture::ARM_64 ? 16384ULL : 4096ULL;
    const uint64_t inj_vmaddr = align_up(linkedit_vmaddr, page_size);
    const uint64_t inj_fileoff = align_up(linkedit_fileoff, page_size);

    std::vector<uint8_t> inj_blob;
    std::vector<uint64_t> slot_vas;
    slot_vas.reserve(mutated_functions.size());
    for (const mutator::MutatedFunction& mf : mutated_functions) {
        while ((inj_blob.size() & 15U) != 0) inj_blob.push_back(0);
        const size_t slot_off = inj_blob.size();
        const uint64_t slot_va = inj_vmaddr + slot_off;
        slot_vas.push_back(slot_va);
        inj_blob.insert(inj_blob.end(), mf.code.begin(), mf.code.end());
        rewrite_relocs_pc_relative(
            info.architecture, info.image_base, slot_va,
            std::span<uint8_t>(inj_blob.data() + slot_off, mf.code.size()),
            mf.relocs);
    }
    const size_t pure_code_bytes = inj_blob.size();
    append_embedded_watermark(inj_blob, watermark);

    const uint64_t inj_seg_size = align_up(
        std::max<size_t>(inj_blob.size(), 16), page_size);
    const uint64_t new_linkedit_fileoff = inj_fileoff + inj_seg_size;
    const uint64_t file_delta = new_linkedit_fileoff - linkedit_fileoff;
    const uint64_t new_linkedit_vmaddr = inj_vmaddr + inj_seg_size;

    // Effective __LINKEDIT size (trimmed at stripped code signature if present).
    uint64_t kept_linkedit_size = linkedit_filesize;
    if (code_sig_off >= linkedit_fileoff &&
        code_sig_off < linkedit_fileoff + linkedit_filesize) {
        kept_linkedit_size = code_sig_off - linkedit_fileoff;
    }
    if (linkedit_fileoff + kept_linkedit_size > original_image.size()) {
        kept_linkedit_size = original_image.size() - linkedit_fileoff;
    }

    // Build the updated __LINKEDIT payload. If LC_DYLD_CHAINED_FIXUPS is
    // present, insert a zero seg_info_offset slot for the newly injected __TJM
    // segment so dyld's `seg_count == segment_count` check passes cleanly.
    std::vector<uint8_t> new_linkedit(
        original_image.begin() + static_cast<std::ptrdiff_t>(linkedit_fileoff),
        original_image.begin() + static_cast<std::ptrdiff_t>(linkedit_fileoff + kept_linkedit_size));

    uint64_t fixups_orig_end = 0;
    uint64_t fixups_extra_delta = 0;
    {
        uint32_t linkedit_seg_ordinal = 0;
        for (int i = 0; i < linkedit_idx; ++i) {
            if (cmds[static_cast<size_t>(i)].cmd == 0x19U) {
                ++linkedit_seg_ordinal;
            }
        }
        for (CmdSlice& c : cmds) {
            if (c.cmd != 0x80000034U || c.bytes.size() < 16) continue;
            const uint32_t fx_off = read_u32(c.bytes, 8, "chained fixups off");
            const uint32_t fx_sz = read_u32(c.bytes, 12, "chained fixups size");
            if (fx_off < linkedit_fileoff || fx_sz < 28 ||
                fx_off - linkedit_fileoff + fx_sz > new_linkedit.size()) {
                break;
            }
            const size_t rel_off = static_cast<size_t>(fx_off - linkedit_fileoff);
            const uint32_t starts_off = read_u32(new_linkedit, rel_off + 4, "fx starts_off");
            const uint32_t imports_off = read_u32(new_linkedit, rel_off + 8, "fx imports_off");
            const uint32_t symbols_off = read_u32(new_linkedit, rel_off + 12, "fx symbols_off");
            if (starts_off + 4 > fx_sz) break;
            const uint32_t orig_seg_count =
                read_u32(new_linkedit, rel_off + starts_off, "fx seg_count");
            if (starts_off + 4U + orig_seg_count * 4U > fx_sz ||
                linkedit_seg_ordinal > orig_seg_count) {
                break;
            }

            const size_t insert_in_fx = starts_off + 4U + linkedit_seg_ordinal * 4U;
            std::vector<uint8_t> updated_fx;
            updated_fx.reserve(fx_sz + 8);
            updated_fx.insert(updated_fx.end(),
                              new_linkedit.begin() + static_cast<std::ptrdiff_t>(rel_off),
                              new_linkedit.begin() + static_cast<std::ptrdiff_t>(rel_off + insert_in_fx));
            append_u32(updated_fx, 0U);  // __TJM has no chained fixups
            updated_fx.insert(updated_fx.end(),
                              new_linkedit.begin() + static_cast<std::ptrdiff_t>(rel_off + insert_in_fx),
                              new_linkedit.begin() + static_cast<std::ptrdiff_t>(rel_off + fx_sz));
            while ((updated_fx.size() & 7U) != 0) updated_fx.push_back(0);

            write_le_u32(updated_fx, starts_off, orig_seg_count + 1U);
            for (uint32_t k = 0; k < orig_seg_count + 1U; ++k) {
                const size_t e_at = starts_off + 4U + k * 4U;
                const uint32_t so = read_u32(updated_fx, e_at, "fx seg_info_off");
                if (so != 0 && starts_off + so >= insert_in_fx) {
                    write_le_u32(updated_fx, e_at, so + 4U);
                }
            }
            if (imports_off >= insert_in_fx) {
                write_le_u32(updated_fx, 8, imports_off + 4U);
            }
            if (symbols_off >= insert_in_fx) {
                write_le_u32(updated_fx, 12, symbols_off + 4U);
            }

            fixups_orig_end = static_cast<uint64_t>(fx_off) + fx_sz;
            fixups_extra_delta = updated_fx.size() - fx_sz;
            write_le_u32(c.bytes, 12, static_cast<uint32_t>(updated_fx.size()));

            std::vector<uint8_t> rebuilt;
            rebuilt.reserve(new_linkedit.size() + fixups_extra_delta);
            rebuilt.insert(rebuilt.end(), new_linkedit.begin(),
                           new_linkedit.begin() + static_cast<std::ptrdiff_t>(rel_off));
            rebuilt.insert(rebuilt.end(), updated_fx.begin(), updated_fx.end());
            rebuilt.insert(rebuilt.end(),
                           new_linkedit.begin() + static_cast<std::ptrdiff_t>(rel_off + fx_sz),
                           new_linkedit.end());
            new_linkedit = std::move(rebuilt);
            break;
        }
    }

    const uint64_t final_linkedit_size = new_linkedit.size();
    const uint64_t new_linkedit_vmsize =
        align_up(std::max<uint64_t>(final_linkedit_size, 1), page_size);

    // Shift all __LINKEDIT file offsets inside every load command by file_delta
    // (plus fixups_extra_delta for data that followed expanded chained fixups).
    auto shift_u32_if_linkedit = [&](std::vector<uint8_t>& buf, size_t off) {
        if (off + 4 > buf.size()) return;
        const uint32_t v = read_u32(buf, off, "linkedit off");
        if (v >= linkedit_fileoff) {
            const uint64_t extra =
                (fixups_extra_delta != 0 && v >= fixups_orig_end) ? fixups_extra_delta : 0ULL;
            write_le_u32(buf, off, static_cast<uint32_t>(v + file_delta + extra));
        }
    };

    for (CmdSlice& c : cmds) {
        if (c.cmd == 0x02U) {  // LC_SYMTAB
            shift_u32_if_linkedit(c.bytes, 8);   // symoff
            shift_u32_if_linkedit(c.bytes, 16);  // stroff
        } else if (c.cmd == 0x0BU) {  // LC_DYSYMTAB
            for (size_t off : {32U, 40U, 48U, 56U, 64U, 72U}) {
                shift_u32_if_linkedit(c.bytes, off);
            }
        } else if (c.cmd == 0x22U || c.cmd == 0x80000022U) {  // LC_DYLD_INFO[_ONLY]
            for (size_t off : {8U, 16U, 24U, 32U, 40U}) {
                shift_u32_if_linkedit(c.bytes, off);
            }
        } else if (c.cmd == 0x26U || c.cmd == 0x29U ||
                   c.cmd == 0x80000033U || c.cmd == 0x80000034U) {
            // LC_FUNCTION_STARTS / LC_DATA_IN_CODE / EXPORTS_TRIE / CHAINED_FIXUPS
            shift_u32_if_linkedit(c.bytes, 8);
        }
    }

    // Update __LINKEDIT LC_SEGMENT_64 header.
    {
        auto& le = cmds[static_cast<size_t>(linkedit_idx)].bytes;
        write_le_u64(le, 24, new_linkedit_vmaddr);
        write_le_u64(le, 32, new_linkedit_vmsize);
        write_le_u64(le, 40, new_linkedit_fileoff);
        write_le_u64(le, 48, final_linkedit_size);
    }

    // Construct new LC_SEGMENT_64 (__TJM) (+ optional section_64 __tjm).
    CmdSlice seg_cmd;
    seg_cmd.cmd = 0x19U;
    seg_cmd.size = static_cast<uint32_t>(new_seg_cmd_size);
    seg_cmd.bytes.assign(new_seg_cmd_size, 0);
    write_le_u32(seg_cmd.bytes, 0, 0x19U);
    write_le_u32(seg_cmd.bytes, 4, static_cast<uint32_t>(new_seg_cmd_size));
    std::memcpy(seg_cmd.bytes.data() + 8, "__TJM", 5);
    write_le_u64(seg_cmd.bytes, 24, inj_vmaddr);
    write_le_u64(seg_cmd.bytes, 32, inj_seg_size);
    write_le_u64(seg_cmd.bytes, 40, inj_fileoff);
    write_le_u64(seg_cmd.bytes, 48, inj_seg_size);
    write_le_u32(seg_cmd.bytes, 56, 5U);  // maxprot = R|X
    write_le_u32(seg_cmd.bytes, 60, 5U);  // initprot = R|X
    write_le_u32(seg_cmd.bytes, 64, include_section_hdr ? 1U : 0U);
    if (include_section_hdr) {
        std::memcpy(seg_cmd.bytes.data() + 72 + 0, "__tjm", 5);
        std::memcpy(seg_cmd.bytes.data() + 72 + 16, "__TJM", 5);
        write_le_u64(seg_cmd.bytes, 72 + 32, inj_vmaddr);
        write_le_u64(seg_cmd.bytes, 72 + 40, inj_blob.size());
        write_le_u32(seg_cmd.bytes, 72 + 48, static_cast<uint32_t>(inj_fileoff));
        write_le_u32(seg_cmd.bytes, 72 + 52, 4U);          // align = 2^4 = 16B
        write_le_u32(seg_cmd.bytes, 72 + 64, 0x80000400U); // PURE_INSTRUCTIONS | SOME_INSTRUCTIONS
    }

    // Insert __TJM right before __LINKEDIT so __LINKEDIT stays last.
    cmds.insert(cmds.begin() + linkedit_idx, std::move(seg_cmd));

    // Assemble output Mach-O image.
    const size_t final_size = static_cast<size_t>(new_linkedit_fileoff + final_linkedit_size);
    std::vector<uint8_t> out(final_size, 0);
    // Copy pre-LINKEDIT image bytes intact.
    const size_t prefix_copy = std::min<size_t>(
        static_cast<size_t>(linkedit_fileoff), original_image.size());
    std::memcpy(out.data(), original_image.data(), prefix_copy);

    // Zero old load command region and write updated header + load commands.
    std::memset(out.data() + 32, 0, orig_sizeofcmds);
    write_le_u32(out, 16, static_cast<uint32_t>(cmds.size()));
    write_le_u32(out, 20, static_cast<uint32_t>(new_sizeofcmds));
    size_t write_cur = 32;
    for (const CmdSlice& c : cmds) {
        std::memcpy(out.data() + write_cur, c.bytes.data(), c.bytes.size());
        write_cur += c.size;
    }

    // Write injected __TJM section bytes.
    std::memcpy(out.data() + inj_fileoff, inj_blob.data(), inj_blob.size());

    // Copy updated __LINKEDIT payload.
    std::memcpy(out.data() + new_linkedit_fileoff,
                new_linkedit.data(), new_linkedit.size());

    // Patch original __text function entries and scrub original bodies.
    patch_and_scrub_originals(out, info, mutated_functions, slot_vas, scrub_seed);

    InPlaceResult res;
    res.image = std::move(out);
    res.injected_va = inj_vmaddr;
    res.injected_file_offset = inj_fileoff;
    res.injected_code_bytes = pure_code_bytes;
    res.mutated_functions_count = mutated_functions.size();
    return res;
}

// ---------------------------------------------------------------------------
// 2. ELF 64-bit In-Place Segment Injector (Executables + .so)
// ---------------------------------------------------------------------------

InPlaceResult inject_elf64(
    std::span<const uint8_t> original_image,
    const binary::BinaryInfo& info,
    const std::vector<mutator::MutatedFunction>& mutated_functions,
    uint64_t scrub_seed,
    std::span<const uint8_t> watermark) {
    if (original_image.size() < 64 || original_image[4] != 2 ||
        original_image[5] != 1) {
        throw Error("in-place ELF injection requires 64-bit little-endian ELF");
    }
    const uint64_t phoff = read_u64(original_image, 32, "ELF e_phoff");
    const uint16_t phentsize = read_u16(original_image, 54, "ELF e_phentsize");
    const uint16_t phnum = read_u16(original_image, 56, "ELF e_phnum");
    if (phentsize < 56 || phoff + static_cast<uint64_t>(phentsize) * phnum > original_image.size()) {
        throw Error("ELF program header table invalid");
    }

    uint64_t max_vaddr = 0;
    int note_ph_idx = -1;
    for (uint16_t i = 0; i < phnum; ++i) {
        const size_t at = static_cast<size_t>(phoff + static_cast<uint64_t>(i) * phentsize);
        const uint32_t p_type = read_u32(original_image, at, "p_type");
        if (p_type == 1U) {  // PT_LOAD
            const uint64_t vaddr = read_u64(original_image, at + 16, "p_vaddr");
            const uint64_t memsz = read_u64(original_image, at + 40, "p_memsz");
            if (vaddr + memsz > max_vaddr) max_vaddr = vaddr + memsz;
        } else if (p_type == 4U) {  // PT_NOTE (prefer last one, after all PT_LOAD)
            note_ph_idx = static_cast<int>(i);
        }
    }
    if (note_ph_idx < 0) {
        throw Error("ELF binary lacks a convertible PT_NOTE header for in-place PT_LOAD injection");
    }

    constexpr uint64_t kPage = 4096ULL;
    const uint64_t inj_fileoff = align_up(original_image.size(), kPage);
    const uint64_t inj_vaddr = align_up(max_vaddr, kPage) + (inj_fileoff & (kPage - 1ULL));

    std::vector<uint8_t> inj_blob;
    std::vector<uint64_t> slot_vas;
    slot_vas.reserve(mutated_functions.size());
    for (const mutator::MutatedFunction& mf : mutated_functions) {
        while ((inj_blob.size() & 15U) != 0) inj_blob.push_back(0);
        const size_t slot_off = inj_blob.size();
        const uint64_t slot_va = inj_vaddr + slot_off;
        slot_vas.push_back(slot_va);
        inj_blob.insert(inj_blob.end(), mf.code.begin(), mf.code.end());
        rewrite_relocs_pc_relative(
            info.architecture, info.image_base, slot_va,
            std::span<uint8_t>(inj_blob.data() + slot_off, mf.code.size()),
            mf.relocs);
    }
    const size_t pure_code_bytes = inj_blob.size();
    append_embedded_watermark(inj_blob, watermark);

    std::vector<uint8_t> out(static_cast<size_t>(inj_fileoff + inj_blob.size()), 0);
    std::memcpy(out.data(), original_image.data(), original_image.size());
    std::memcpy(out.data() + inj_fileoff, inj_blob.data(), inj_blob.size());

    // Convert PT_NOTE -> PT_LOAD (PF_R | PF_X = 5).
    const size_t ph_at = static_cast<size_t>(phoff + static_cast<uint64_t>(note_ph_idx) * phentsize);
    write_le_u32(out, ph_at + 0, 1U);                    // PT_LOAD
    write_le_u32(out, ph_at + 4, 5U);                    // PF_R | PF_X
    write_le_u64(out, ph_at + 8, inj_fileoff);           // p_offset
    write_le_u64(out, ph_at + 16, inj_vaddr);            // p_vaddr
    write_le_u64(out, ph_at + 24, inj_vaddr);            // p_paddr
    write_le_u64(out, ph_at + 32, inj_blob.size());      // p_filesz
    write_le_u64(out, ph_at + 40, inj_blob.size());      // p_memsz
    write_le_u64(out, ph_at + 48, kPage);                // p_align

    patch_and_scrub_originals(out, info, mutated_functions, slot_vas, scrub_seed);

    InPlaceResult res;
    res.image = std::move(out);
    res.injected_va = inj_vaddr;
    res.injected_file_offset = inj_fileoff;
    res.injected_code_bytes = pure_code_bytes;
    res.mutated_functions_count = mutated_functions.size();
    return res;
}

// ---------------------------------------------------------------------------
// 3. PE 64-bit In-Place Section Injector (.exe + .dll)
// ---------------------------------------------------------------------------

struct PeRuntimeFunction {
    uint32_t begin_rva = 0;
    uint32_t end_rva = 0;
    uint32_t unwind_rva = 0;
};

// Returns the number of 2-byte UNWIND_CODE slots occupied by an x64 UNWIND_OP.
size_t pe64_unwind_code_slots(uint8_t op_and_info) {
    const uint8_t op = op_and_info & 0x0FU;
    const uint8_t info = (op_and_info >> 4) & 0x0FU;
    switch (op) {
        case 0: return 1;                   // UWOP_PUSH_NONVOL
        case 1: return info == 0 ? 2 : 3;   // UWOP_ALLOC_LARGE
        case 2: return 1;                   // UWOP_ALLOC_SMALL
        case 3: return 1;                   // UWOP_SET_FPREG
        case 4: return 2;                   // UWOP_SAVE_NONVOL
        case 5: return 3;                   // UWOP_SAVE_NONVOL_FAR
        case 6: return 1;                   // UWOP_EPILOG (v2)
        case 7: return 2;                   // UWOP_SPARE_CODE (v2)
        case 8: return 2;                   // UWOP_SAVE_XMM128
        case 9: return 3;                   // UWOP_SAVE_XMM128_FAR
        case 10: return 1;                  // UWOP_PUSH_MACHFRAME
        default: return 1;
    }
}

// Appends a 4-byte aligned Version-1 UNWIND_INFO header + unwind codes
// (stripping any Version-2 UWOP_EPILOG slots so RtlVirtualUnwind uses pattern
// epilog matching regardless of mutated function size/layout). Returns the
// byte offset inside `blob` where the UNWIND_INFO starts.
size_t append_pe64_v1_unwind_header(std::vector<uint8_t>& blob,
                                    std::span<const uint8_t> image,
                                    size_t orig_unwind_off,
                                    uint8_t flags,
                                    uint8_t prolog_size,
                                    uint8_t orig_code_count,
                                    uint8_t frame_reg_off,
                                    bool strip_epilog) {
    while ((blob.size() & 3U) != 0) blob.push_back(0);
    const size_t start = blob.size();

    std::vector<uint8_t> codes;
    codes.reserve(static_cast<size_t>(orig_code_count) * 2U);
    size_t idx = 0;
    while (idx < orig_code_count) {
        const size_t slot_off = orig_unwind_off + 4U + idx * 2U;
        if (slot_off + 2U > image.size()) break;
        const uint8_t op_info = image[slot_off + 1];
        const size_t slots = std::min<size_t>(
            pe64_unwind_code_slots(op_info),
            static_cast<size_t>(orig_code_count) - idx);
        if (!strip_epilog || (op_info & 0x0FU) != 6U) {
            const size_t byte_len = slots * 2U;
            if (slot_off + byte_len <= image.size()) {
                codes.insert(codes.end(), image.data() + slot_off,
                             image.data() + slot_off + byte_len);
            }
        }
        idx += slots;
    }
    const uint8_t new_count = static_cast<uint8_t>(codes.size() / 2U);
    blob.push_back(static_cast<uint8_t>(1U | ((flags & 0x1FU) << 3)));
    blob.push_back(prolog_size);
    blob.push_back(new_count);
    blob.push_back(frame_reg_off);
    blob.insert(blob.end(), codes.begin(), codes.end());
    if ((new_count & 1U) != 0U) {
        blob.push_back(0);
        blob.push_back(0);
    }
    return start;
}

// Decodes an FH4 compressed unsigned integer (ehdata4_export.h ReadUnsigned).
bool fh4_read_unsigned(std::span<const uint8_t> buf, size_t& pos, uint32_t& out) {
    if (pos >= buf.size()) return false;
    static constexpr uint8_t kLen[16] = {
        1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5
    };
    static constexpr uint8_t kShift[16] = {
        1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 8
    };
    const uint8_t lb = buf[pos] & 0x0FU;
    const size_t len = kLen[lb];
    if (pos + len > buf.size()) return false;
    if (len == 5) {
        out = read_u32(buf, pos + 1, "FH4 u32");
    } else {
        uint32_t v = 0;
        for (size_t i = 0; i < len; ++i) {
            v |= static_cast<uint32_t>(buf[pos + i]) << (i * 8U);
        }
        out = v >> kShift[lb];
    }
    pos += len;
    return true;
}

InPlaceResult inject_pe64(
    std::span<const uint8_t> original_image,
    const binary::BinaryInfo& info,
    const std::vector<mutator::MutatedFunction>& mutated_functions,
    uint64_t scrub_seed,
    std::span<const uint8_t> watermark) {
    if (original_image.size() < 0x100 || original_image[0] != 'M' ||
        original_image[1] != 'Z') {
        throw Error("in-place PE injection requires valid PE64 image");
    }
    const uint32_t nt_off = read_u32(original_image, 0x3C, "PE e_lfanew");
    if (nt_off + 0x108 > original_image.size() ||
        read_u32(original_image, nt_off, "PE sig") != 0x00004550U ||
        read_u16(original_image, nt_off + 24, "PE opt magic") != 0x20BU) {
        throw Error("in-place PE injection requires 64-bit PE32+");
    }
    const uint16_t num_secs = read_u16(original_image, nt_off + 6, "PE secs");
    const uint16_t opt_sz = read_u16(original_image, nt_off + 20, "PE opt sz");
    const size_t opt_off = static_cast<size_t>(nt_off) + 24U;
    const uint32_t sec_align = read_u32(original_image, opt_off + 32, "PE sec align");
    const uint32_t file_align = read_u32(original_image, opt_off + 36, "PE file align");
    const uint32_t orig_img_size = read_u32(original_image, opt_off + 56, "PE img sz");
    const uint32_t hdr_size = read_u32(original_image, opt_off + 60, "PE hdr sz");
    const uint32_t num_rva_sizes = read_u32(original_image, opt_off + 108, "PE dd cnt");
    const size_t sec_table = opt_off + opt_sz;
    const size_t new_sec_hdr = sec_table + static_cast<size_t>(num_secs) * 40U;
    if (new_sec_hdr + 40U > hdr_size || new_sec_hdr + 40U > original_image.size()) {
        throw Error("insufficient PE header padding for new .tjm section");
    }

    auto pe_rva_to_off = [&](uint32_t rva, size_t len) -> std::optional<size_t> {
        for (uint16_t i = 0; i < num_secs; ++i) {
            const size_t sh = sec_table + static_cast<size_t>(i) * 40U;
            const uint32_t va = read_u32(original_image, sh + 12, "sec va");
            const uint32_t rsz = read_u32(original_image, sh + 16, "sec rsz");
            const uint32_t roff = read_u32(original_image, sh + 20, "sec roff");
            if (rva >= va && static_cast<uint64_t>(rva - va) + len <= rsz) {
                const size_t off = static_cast<size_t>(roff) + (rva - va);
                if (off + len <= original_image.size()) return off;
            }
        }
        return std::nullopt;
    };

    // Parse original DataDirectory[3] (.pdata) RUNTIME_FUNCTION table.
    std::vector<PeRuntimeFunction> orig_rfs;
    if (num_rva_sizes > 3 && opt_off + 144U <= original_image.size()) {
        const uint32_t pdata_rva = read_u32(original_image, opt_off + 136, "PE pdata rva");
        const uint32_t pdata_sz = read_u32(original_image, opt_off + 140, "PE pdata sz");
        if (pdata_rva != 0 && pdata_sz >= 12) {
            if (auto pdata_off = pe_rva_to_off(pdata_rva, pdata_sz); pdata_off.has_value()) {
                const size_t count = pdata_sz / 12U;
                orig_rfs.reserve(count);
                for (size_t i = 0; i < count; ++i) {
                    const size_t at = *pdata_off + i * 12U;
                    PeRuntimeFunction rf{
                        read_u32(original_image, at + 0, "rf begin"),
                        read_u32(original_image, at + 4, "rf end"),
                        read_u32(original_image, at + 8, "rf unwind"),
                    };
                    if (rf.begin_rva < rf.end_rva) {
                        orig_rfs.push_back(rf);
                    }
                }
            }
        }
    }

    const uint64_t inj_rva = align_up(orig_img_size, std::max<uint32_t>(sec_align, 0x1000U));
    const uint64_t inj_va = info.image_base + inj_rva;
    const uint64_t inj_fileoff =
        align_up(original_image.size(), std::max<uint32_t>(file_align, 0x200U));

    std::vector<uint8_t> inj_blob;
    std::vector<uint64_t> slot_vas;
    slot_vas.reserve(mutated_functions.size());
    for (const mutator::MutatedFunction& mf : mutated_functions) {
        while ((inj_blob.size() & 15U) != 0) inj_blob.push_back(0);
        const size_t slot_off = inj_blob.size();
        const uint64_t slot_va = inj_va + slot_off;
        slot_vas.push_back(slot_va);
        inj_blob.insert(inj_blob.end(), mf.code.begin(), mf.code.end());
        rewrite_relocs_pc_relative(
            info.architecture, info.image_base, slot_va,
            std::span<uint8_t>(inj_blob.data() + slot_off, mf.code.size()),
            mf.relocs);
    }
    const size_t pure_code_bytes = inj_blob.size();

    // Synthesize / remap PE64 .pdata RUNTIME_FUNCTION & UNWIND_INFO records in
    // .tjm so C++ exceptions, SEH, and stack unwinding work through every
    // relocated mutated function.
    struct PendingCatchPatch {
        uint32_t catch_rva = 0;
        uint32_t orig_begin = 0;
        uint32_t orig_end = 0;
        uint32_t new_begin = 0;
    };
    struct PendingRvaPatch {
        size_t file_offset = 0;
        uint32_t new_rva = 0;
    };
    std::vector<PendingCatchPatch> pending_catch_patches;
    std::vector<PendingRvaPatch> pending_rva_patches;
    std::unordered_map<uint32_t, PeRuntimeFunction> orig_rf_by_begin;
    std::unordered_map<uint32_t, PeRuntimeFunction> remapped_by_orig_begin;
    for (const PeRuntimeFunction& rf : orig_rfs) {
        orig_rf_by_begin[rf.begin_rva] = rf;
    }

    uint32_t new_pdata_rva = 0;
    uint32_t new_pdata_size = 0;
    if (!orig_rfs.empty()) {
        std::vector<PeRuntimeFunction> new_rfs;
        struct PendingChainFixup {
            size_t blob_rf_offset = 0;
            uint32_t orig_parent_begin = 0;
        };
        std::vector<PendingChainFixup> pending_chains;

        auto resolve_unwind = [&](uint32_t u_rva) -> std::optional<uint32_t> {
            if ((u_rva & 1U) != 0U) {
                auto redir = pe_rva_to_off(u_rva & ~1U, 12);
                if (!redir.has_value()) return std::nullopt;
                u_rva = read_u32(original_image, *redir + 8, "rf redir unwind");
            }
            return u_rva;
        };

        for (size_t fi = 0; fi < mutated_functions.size(); ++fi) {
            const mutator::MutatedFunction& mf = mutated_functions[fi];
            const uint32_t fn_orig_begin = static_cast<uint32_t>(mf.image_offset);
            const uint32_t fn_orig_end = fn_orig_begin + mf.original_size;
            const uint32_t slot_rva = static_cast<uint32_t>(slot_vas[fi] - info.image_base);
            const bool exact_offsets = (mf.code.size() == mf.original_size);

            for (const PeRuntimeFunction& orig_rf : orig_rfs) {
                if (orig_rf.end_rva <= fn_orig_begin || orig_rf.begin_rva >= fn_orig_end) {
                    continue;
                }
                if (exact_offsets &&
                    (orig_rf.begin_rva < fn_orig_begin || orig_rf.end_rva > fn_orig_end)) {
                    continue;
                }
                if (!exact_offsets && orig_rf.begin_rva != fn_orig_begin) {
                    continue;
                }
                const auto u_rva_opt = resolve_unwind(orig_rf.unwind_rva);
                if (!u_rva_opt.has_value()) continue;
                const uint32_t orig_u_rva = *u_rva_opt;
                const auto u_off_opt = pe_rva_to_off(orig_u_rva, 4);
                if (!u_off_opt.has_value()) continue;
                const size_t u_off = *u_off_opt;

                const uint8_t version = original_image[u_off] & 0x07U;
                const uint8_t flags = static_cast<uint8_t>((original_image[u_off] >> 3) & 0x1FU);
                const uint8_t prolog_size = original_image[u_off + 1];
                const uint8_t code_count = original_image[u_off + 2];
                const uint8_t frame_reg_off = original_image[u_off + 3];
                const size_t base_sz = 4U + static_cast<size_t>((code_count + 1U) & ~1U) * 2U;
                if (u_off + base_sz > original_image.size()) continue;

                const uint32_t rf_new_begin =
                    exact_offsets
                        ? (slot_rva + (orig_rf.begin_rva - fn_orig_begin))
                        : slot_rva;
                const uint32_t rf_new_end =
                    exact_offsets
                        ? (slot_rva + (orig_rf.end_rva - fn_orig_begin))
                        : (slot_rva + static_cast<uint32_t>(mf.code.size()));
                const int64_t rva_delta =
                    static_cast<int64_t>(rf_new_begin) -
                    static_cast<int64_t>(orig_rf.begin_rva);

                uint32_t out_unwind_rva = orig_u_rva;

                if ((flags & 0x04U) != 0U) {
                    // UNW_FLAG_CHAININFO: clone header + codes (v1) + 12B chained RF.
                    if (u_off + base_sz + 12U <= original_image.size()) {
                        const size_t uw_start = append_pe64_v1_unwind_header(
                            inj_blob, original_image, u_off, flags, prolog_size,
                            code_count, frame_reg_off, !exact_offsets && version == 2U);
                        const size_t chain_blob_off = inj_blob.size();
                        const uint32_t parent_begin =
                            read_u32(original_image, u_off + base_sz + 0, "chain begin");
                        const uint32_t parent_end =
                            read_u32(original_image, u_off + base_sz + 4, "chain end");
                        const uint32_t parent_uw =
                            read_u32(original_image, u_off + base_sz + 8, "chain uw");
                        append_u32(inj_blob, parent_begin);
                        append_u32(inj_blob, parent_end);
                        append_u32(inj_blob, parent_uw);
                        pending_chains.push_back({chain_blob_off, parent_begin});
                        out_unwind_rva = static_cast<uint32_t>(inj_rva + uw_start);
                    }
                } else if ((flags & 0x03U) == 0U) {
                    // Non-EH function: emit a clean Version-1 UNWIND_INFO in .tjm
                    // (stripping any v2 UWOP_EPILOG offsets that no longer match).
                    const size_t uw_start = append_pe64_v1_unwind_header(
                        inj_blob, original_image, u_off, flags, prolog_size,
                        code_count, frame_reg_off, version == 2U);
                    out_unwind_rva = static_cast<uint32_t>(inj_rva + uw_start);
                } else if (u_off + base_sz + 4U <= original_image.size()) {
                    // UNW_FLAG_EHANDLER / UNW_FLAG_UHANDLER (with exact 1-to-1 offsets).
                    const uint32_t handler_rva =
                        read_u32(original_image, u_off + base_sz, "eh handler rva");
                    const size_t exc_data_off = u_off + base_sz + 4U;

                    bool handled_special = false;

                    // 1) Check for C++ FuncInfo3 (__CxxFrameHandler3 / __GSHandlerCheck_EH):
                    //    exc_data[0..3] = FuncInfo3 RVA whose magic is 0x19930520..0x19930522.
                    if (exc_data_off + 4U <= original_image.size()) {
                        const uint32_t fi3_rva =
                            read_u32(original_image, exc_data_off, "fi3 rva");
                        if (auto fi3_off = pe_rva_to_off(fi3_rva, 40); fi3_off.has_value()) {
                            const uint32_t magic =
                                read_u32(original_image, *fi3_off, "fi3 magic") & 0x1FFFFFFFU;
                            if (magic == 0x19930520U || magic == 0x19930521U ||
                                magic == 0x19930522U) {
                                const uint32_t n_ip =
                                    read_u32(original_image, *fi3_off + 20, "fi3 nIP");
                                const uint32_t ip_map_rva =
                                    read_u32(original_image, *fi3_off + 24, "fi3 ipMap");
                                uint32_t new_ip_map_rva = ip_map_rva;
                                uint32_t new_n_ip = n_ip;
                                if (n_ip > 0 && n_ip <= 4096) {
                                    if (auto ip_off = pe_rva_to_off(ip_map_rva, static_cast<size_t>(n_ip) * 8U);
                                        ip_off.has_value()) {
                                        std::vector<std::pair<uint32_t, uint32_t>> ip_entries;
                                        ip_entries.reserve(static_cast<size_t>(n_ip) + 1U);
                                        uint32_t first_parent_orig_ip = UINT32_MAX;
                                        uint32_t pre_parent_state = 0xFFFFFFFFU;
                                        for (uint32_t k = 0; k < n_ip; ++k) {
                                            uint32_t ip = read_u32(original_image, *ip_off + k * 8U, "fi3 ip");
                                            const uint32_t state = read_u32(original_image, *ip_off + k * 8U + 4U, "fi3 st");
                                            if (ip >= orig_rf.begin_rva && ip <= orig_rf.end_rva) {
                                                if (first_parent_orig_ip == UINT32_MAX) {
                                                    first_parent_orig_ip = ip;
                                                }
                                                ip = static_cast<uint32_t>(static_cast<int64_t>(ip) + rva_delta);
                                            } else if (ip < orig_rf.begin_rva) {
                                                pre_parent_state = state;
                                            }
                                            ip_entries.emplace_back(ip, state);
                                        }
                                        // Preserve the state active at rf_new_begin before the first
                                        // parent IP entry so catch-funclet entries sorted before .tjm
                                        // do not bleed into the relocated parent prologue.
                                        if (first_parent_orig_ip != UINT32_MAX &&
                                            first_parent_orig_ip > orig_rf.begin_rva) {
                                            ip_entries.emplace_back(rf_new_begin, pre_parent_state);
                                        }
                                        // __CxxFrameHandler3 searches IPToStateMap assuming ascending IP order.
                                        std::stable_sort(ip_entries.begin(), ip_entries.end(),
                                                         [](const auto& a, const auto& b) {
                                                             return a.first < b.first;
                                                         });
                                        while ((inj_blob.size() & 3U) != 0) inj_blob.push_back(0);
                                        new_ip_map_rva = static_cast<uint32_t>(inj_rva + inj_blob.size());
                                        new_n_ip = static_cast<uint32_t>(ip_entries.size());
                                        for (const auto& [ip, state] : ip_entries) {
                                            append_u32(inj_blob, ip);
                                            append_u32(inj_blob, state);
                                        }
                                    }
                                }
                                while ((inj_blob.size() & 3U) != 0) inj_blob.push_back(0);
                                const uint32_t new_fi3_rva =
                                    static_cast<uint32_t>(inj_rva + inj_blob.size());
                                const size_t fi3_blob_off = inj_blob.size();
                                inj_blob.insert(inj_blob.end(),
                                                original_image.data() + *fi3_off,
                                                original_image.data() + *fi3_off + 40);
                                write_le_u32(inj_blob, fi3_blob_off + 20, new_n_ip);
                                write_le_u32(inj_blob, fi3_blob_off + 24, new_ip_map_rva);

                                const size_t uw_start = append_pe64_v1_unwind_header(
                                    inj_blob, original_image, u_off, flags, prolog_size,
                                    code_count, frame_reg_off, false);
                                append_u32(inj_blob, handler_rva);
                                append_u32(inj_blob, new_fi3_rva);
                                if (exc_data_off + 8U <= original_image.size()) {
                                    // Preserve trailing GSData for __GSHandlerCheck_EH.
                                    append_u32(inj_blob, read_u32(original_image, exc_data_off + 4U, "gs"));
                                }
                                out_unwind_rva = static_cast<uint32_t>(inj_rva + uw_start);
                                handled_special = true;

                                // Record FH3 catch funclets so their `lea rax, [rip+disp32]`
                                // continuation return pointers are retargeted to .tjm.
                                const uint32_t n_tb =
                                    read_u32(original_image, *fi3_off + 12, "fi3 nTB");
                                const uint32_t tb_rva =
                                    read_u32(original_image, *fi3_off + 16, "fi3 tbMap");
                                if (n_tb > 0 && n_tb <= 256) {
                                    if (auto tb_off = pe_rva_to_off(tb_rva, static_cast<size_t>(n_tb) * 20U);
                                        tb_off.has_value()) {
                                        for (uint32_t t = 0; t < n_tb; ++t) {
                                            const uint32_t n_cat = read_u32(
                                                original_image, *tb_off + t * 20U + 12U, "fi3 nCat");
                                            const uint32_t ha_rva = read_u32(
                                                original_image, *tb_off + t * 20U + 16U, "fi3 ha");
                                            if (n_cat == 0 || n_cat > 64) continue;
                                            if (auto ha_off = pe_rva_to_off(ha_rva, static_cast<size_t>(n_cat) * 20U);
                                                ha_off.has_value()) {
                                                for (uint32_t c = 0; c < n_cat; ++c) {
                                                    const uint32_t catch_rva = read_u32(
                                                        original_image, *ha_off + c * 20U + 12U, "fi3 catch");
                                                    if (catch_rva != 0 && orig_rf_by_begin.count(catch_rva) != 0) {
                                                        pending_catch_patches.push_back(
                                                            {catch_rva, orig_rf.begin_rva, orig_rf.end_rva, rf_new_begin});
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // 2) Check for SEH SCOPE_TABLE (__C_specific_handler / __GSHandlerCheck_SEH).
                    if (!handled_special && exc_data_off + 20U <= original_image.size()) {
                        const uint32_t count =
                            read_u32(original_image, exc_data_off, "scope count");
                        if (count >= 1U && count <= 128U &&
                            exc_data_off + 4U + static_cast<size_t>(count) * 16U <= original_image.size()) {
                            bool looks_scope_table = true;
                            for (uint32_t k = 0; k < count; ++k) {
                                const size_t rec = exc_data_off + 4U + static_cast<size_t>(k) * 16U;
                                const uint32_t sb = read_u32(original_image, rec + 0, "sb");
                                const uint32_t se = read_u32(original_image, rec + 4, "se");
                                if (sb < orig_rf.begin_rva || sb >= se || se > orig_rf.end_rva) {
                                    looks_scope_table = false;
                                    break;
                                }
                            }
                            if (looks_scope_table) {
                                const size_t uw_start = append_pe64_v1_unwind_header(
                                    inj_blob, original_image, u_off, flags, prolog_size,
                                    code_count, frame_reg_off, false);
                                append_u32(inj_blob, handler_rva);
                                append_u32(inj_blob, count);
                                for (uint32_t k = 0; k < count; ++k) {
                                    const size_t rec = exc_data_off + 4U + static_cast<size_t>(k) * 16U;
                                    for (size_t f = 0; f < 4; ++f) {
                                        uint32_t r = read_u32(original_image, rec + f * 4U, "scope rva");
                                        if (r >= orig_rf.begin_rva && r <= orig_rf.end_rva) {
                                            r = static_cast<uint32_t>(static_cast<int64_t>(r) + rva_delta);
                                        }
                                        append_u32(inj_blob, r);
                                    }
                                }
                                const size_t gs_off = exc_data_off + 4U + static_cast<size_t>(count) * 16U;
                                if (gs_off + 4U <= original_image.size()) {
                                    // Preserve trailing GSData for __GSHandlerCheck_SEH.
                                    append_u32(inj_blob, read_u32(original_image, gs_off, "seh gs"));
                                }
                                out_unwind_rva = static_cast<uint32_t>(inj_rva + uw_start);
                                handled_special = true;
                            }
                        }
                    }

                    // 3) C++ FH4 (__CxxFrameHandler4 / __GSHandlerCheck_EH4) or __GSHandlerCheck:
                    //    For standard non-separated FH4 (isSeparated == 0), IPToStateMap and
                    //    Catch Continuations are BeginAddress-relative, so with exact 1-to-1
                    //    offsets the original FuncInfo4 works verbatim! For separated FH4
                    //    (isSeparated == 1), clone FuncInfo4 + SepIPtoStateMap4 with shifted
                    //    addrStartRVA.
                    if (!handled_special && exc_data_off + 4U <= original_image.size()) {
                        const uint32_t fi4_rva =
                            read_u32(original_image, exc_data_off, "fi4 rva");
                        if (auto fi4_off = pe_rva_to_off(fi4_rva, 5); fi4_off.has_value()) {
                            const uint8_t hdr = original_image[*fi4_off];
                            const bool is_sep = (hdr & 0x02U) != 0U;
                            const bool valid_reserved = (hdr & 0x80U) == 0U;
                            if (valid_reserved) {
                                // Walk FH4 TryBlockMap4 -> HandlerMap4 (for BOTH non-separated
                                // and separated FH4) to retarget catch funclets that return a
                                // RIP-relative continuation address directly in RAX (contAddr==0,
                                // e.g. Debug /Od builds) and any RVA-encoded continuations.
                                size_t t_scan = *fi4_off + 1U;
                                uint32_t skip_u = 0;
                                bool scan_ok = true;
                                if ((hdr & 0x04U) != 0U) {  // BBT
                                    scan_ok = fh4_read_unsigned(original_image, t_scan, skip_u);
                                }
                                if (scan_ok && (hdr & 0x08U) != 0U) {  // dispUnwindMap
                                    scan_ok = (t_scan + 4U <= original_image.size());
                                    t_scan += 4U;
                                }
                                if (scan_ok && (hdr & 0x10U) != 0U &&
                                    t_scan + 4U <= original_image.size()) {
                                    const uint32_t tb4_rva =
                                        read_u32(original_image, t_scan, "fh4 tb rva");
                                    if (auto tb4_off = pe_rva_to_off(tb4_rva, 1); tb4_off.has_value()) {
                                        size_t tp = *tb4_off;
                                        uint32_t num_tb = 0;
                                        if (fh4_read_unsigned(original_image, tp, num_tb) &&
                                            num_tb > 0 && num_tb <= 256) {
                                            for (uint32_t t = 0; t < num_tb; ++t) {
                                                uint32_t u1 = 0, u2 = 0, u3 = 0;
                                                if (!fh4_read_unsigned(original_image, tp, u1) ||
                                                    !fh4_read_unsigned(original_image, tp, u2) ||
                                                    !fh4_read_unsigned(original_image, tp, u3) ||
                                                    tp + 4U > original_image.size()) {
                                                    break;
                                                }
                                                const uint32_t ha4_rva =
                                                    read_u32(original_image, tp, "fh4 ha rva");
                                                tp += 4U;
                                                auto ha4_off = pe_rva_to_off(ha4_rva, 1);
                                                if (!ha4_off.has_value()) continue;
                                                size_t hp = *ha4_off;
                                                uint32_t num_h = 0;
                                                if (!fh4_read_unsigned(original_image, hp, num_h) ||
                                                    num_h == 0 || num_h > 64) {
                                                    continue;
                                                }
                                                for (uint32_t h = 0; h < num_h; ++h) {
                                                    if (hp >= original_image.size()) break;
                                                    const uint8_t h_hdr = original_image[hp++];
                                                    uint32_t tmp_u = 0;
                                                    if ((h_hdr & 0x01U) != 0U &&
                                                        !fh4_read_unsigned(original_image, hp, tmp_u)) {
                                                        break;
                                                    }
                                                    if ((h_hdr & 0x02U) != 0U) {
                                                        if (hp + 4U > original_image.size()) break;
                                                        hp += 4U;
                                                    }
                                                    if ((h_hdr & 0x04U) != 0U &&
                                                        !fh4_read_unsigned(original_image, hp, tmp_u)) {
                                                        break;
                                                    }
                                                    if (hp + 4U > original_image.size()) break;
                                                    const uint32_t catch_rva =
                                                        read_u32(original_image, hp, "fh4 catch");
                                                    hp += 4U;
                                                    const uint8_t cont_cnt =
                                                        static_cast<uint8_t>((h_hdr >> 4) & 3U);
                                                    const bool cont_is_rva = (h_hdr & 0x08U) != 0U;
                                                    if (cont_cnt == 1U || cont_cnt == 2U) {
                                                        if (cont_is_rva) {
                                                            for (uint8_t ck = 0; ck < cont_cnt; ++ck) {
                                                                if (hp + 4U > original_image.size()) break;
                                                                const uint32_t crva = read_u32(
                                                                    original_image, hp, "fh4 cont rva");
                                                                if (crva >= orig_rf.begin_rva &&
                                                                    crva < orig_rf.end_rva) {
                                                                    pending_rva_patches.push_back(
                                                                        {hp, static_cast<uint32_t>(
                                                                                 static_cast<int64_t>(crva) +
                                                                                 rva_delta)});
                                                                }
                                                                hp += 4U;
                                                            }
                                                        } else {
                                                            for (uint8_t ck = 0; ck < cont_cnt; ++ck) {
                                                                if (!fh4_read_unsigned(original_image, hp, tmp_u)) {
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                    } else if (cont_cnt == 0U && catch_rva != 0 &&
                                                               orig_rf_by_begin.count(catch_rva) != 0) {
                                                        pending_catch_patches.push_back(
                                                            {catch_rva, orig_rf.begin_rva,
                                                             orig_rf.end_rva, rf_new_begin});
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if (valid_reserved && is_sep) {
                                size_t pos = *fi4_off + 1U;
                                uint32_t dummy = 0;
                                bool ok = true;
                                if ((hdr & 0x04U) != 0U) {  // BBT
                                    ok = fh4_read_unsigned(original_image, pos, dummy);
                                }
                                if (ok && (hdr & 0x08U) != 0U) pos += 4U;  // dispUnwindMap
                                if (ok && (hdr & 0x10U) != 0U) pos += 4U;  // dispTryBlockMap
                                const size_t sep_field_rel = pos - *fi4_off;
                                if (ok && pos + 4U <= original_image.size()) {
                                    const uint32_t sep_rva =
                                        read_u32(original_image, pos, "fh4 sep rva");
                                    pos += 4U;
                                    if ((hdr & 0x01U) != 0U) {  // isCatch -> dispFrame
                                        ok = fh4_read_unsigned(original_image, pos, dummy);
                                    }
                                    const size_t fi4_len = pos - *fi4_off;
                                    if (ok && sep_rva != 0) {
                                        if (auto sep_off = pe_rva_to_off(sep_rva, 4); sep_off.has_value()) {
                                            size_t spos = *sep_off;
                                            uint32_t num_segs = 0;
                                            if (fh4_read_unsigned(original_image, spos, num_segs) &&
                                                num_segs > 0 && num_segs <= 256 &&
                                                spos + static_cast<size_t>(num_segs) * 8U <= original_image.size()) {
                                                const size_t sep_hdr_len = spos - *sep_off;
                                                while ((inj_blob.size() & 3U) != 0) inj_blob.push_back(0);
                                                const uint32_t new_sep_rva =
                                                    static_cast<uint32_t>(inj_rva + inj_blob.size());
                                                inj_blob.insert(inj_blob.end(),
                                                                original_image.data() + *sep_off,
                                                                original_image.data() + *sep_off + sep_hdr_len);
                                                for (uint32_t s = 0; s < num_segs; ++s) {
                                                    uint32_t seg_rva = read_u32(original_image, spos + s * 8U, "seg rva");
                                                    const uint32_t seg_map = read_u32(original_image, spos + s * 8U + 4U, "seg map");
                                                    if (seg_rva == orig_rf.begin_rva) {
                                                        seg_rva = rf_new_begin;
                                                    }
                                                    append_u32(inj_blob, seg_rva);
                                                    append_u32(inj_blob, seg_map);
                                                }
                                                while ((inj_blob.size() & 3U) != 0) inj_blob.push_back(0);
                                                const uint32_t new_fi4_rva =
                                                    static_cast<uint32_t>(inj_rva + inj_blob.size());
                                                const size_t fi4_blob_off = inj_blob.size();
                                                inj_blob.insert(inj_blob.end(),
                                                                original_image.data() + *fi4_off,
                                                                original_image.data() + *fi4_off + fi4_len);
                                                write_le_u32(inj_blob, fi4_blob_off + sep_field_rel, new_sep_rva);

                                                const size_t uw_start = append_pe64_v1_unwind_header(
                                                    inj_blob, original_image, u_off, flags, prolog_size,
                                                    code_count, frame_reg_off, false);
                                                append_u32(inj_blob, handler_rva);
                                                append_u32(inj_blob, new_fi4_rva);
                                                if (exc_data_off + 8U <= original_image.size()) {
                                                    append_u32(inj_blob, read_u32(original_image, exc_data_off + 4U, "fh4 gs"));
                                                }
                                                out_unwind_rva = static_cast<uint32_t>(inj_rva + uw_start);
                                                handled_special = true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Standard FH4 (isSeparated == 0) & __GSHandlerCheck: reuse orig_u_rva
                    // directly when Version 1 (or exact offsets), as all IP/continuation
                    // offsets are BeginAddress-relative.
                    if (!handled_special) {
                        out_unwind_rva = orig_u_rva;
                    }
                }

                PeRuntimeFunction new_rf{rf_new_begin, rf_new_end, out_unwind_rva};
                new_rfs.push_back(new_rf);
                remapped_by_orig_begin[orig_rf.begin_rva] = new_rf;
            }
        }

        // Resolve chained UNWIND_INFO parent pointers to their remapped .tjm entries.
        for (const PendingChainFixup& fix : pending_chains) {
            auto it = remapped_by_orig_begin.find(fix.orig_parent_begin);
            if (it != remapped_by_orig_begin.end()) {
                write_le_u32(inj_blob, fix.blob_rf_offset + 0, it->second.begin_rva);
                write_le_u32(inj_blob, fix.blob_rf_offset + 4, it->second.end_rva);
                write_le_u32(inj_blob, fix.blob_rf_offset + 8, it->second.unwind_rva);
            }
        }

        if (!new_rfs.empty()) {
            std::vector<PeRuntimeFunction> combined = orig_rfs;
            combined.insert(combined.end(), new_rfs.begin(), new_rfs.end());
            std::sort(combined.begin(), combined.end(),
                      [](const PeRuntimeFunction& a, const PeRuntimeFunction& b) {
                          return a.begin_rva < b.begin_rva;
                      });
            while ((inj_blob.size() & 3U) != 0) inj_blob.push_back(0);
            new_pdata_rva = static_cast<uint32_t>(inj_rva + inj_blob.size());
            new_pdata_size = static_cast<uint32_t>(combined.size() * 12U);
            for (const PeRuntimeFunction& rf : combined) {
                append_u32(inj_blob, rf.begin_rva);
                append_u32(inj_blob, rf.end_rva);
                append_u32(inj_blob, rf.unwind_rva);
            }
        }
    }

    append_embedded_watermark(inj_blob, watermark);

    const uint32_t raw_size = static_cast<uint32_t>(
        align_up(std::max<size_t>(inj_blob.size(), 16),
                 std::max<uint32_t>(file_align, 0x200U)));
    const uint32_t new_img_size = static_cast<uint32_t>(
        align_up(inj_rva + inj_blob.size(), std::max<uint32_t>(sec_align, 0x1000U)));

    std::vector<uint8_t> out(static_cast<size_t>(inj_fileoff + raw_size), 0);
    std::memcpy(out.data(), original_image.data(), original_image.size());
    std::memcpy(out.data() + inj_fileoff, inj_blob.data(), inj_blob.size());

    // Write new IMAGE_SECTION_HEADER `.tjm`.
    std::memset(out.data() + new_sec_hdr, 0, 40);
    std::memcpy(out.data() + new_sec_hdr, ".tjm", 4);
    write_le_u32(out, new_sec_hdr + 8, static_cast<uint32_t>(inj_blob.size()));  // VirtualSize
    write_le_u32(out, new_sec_hdr + 12, static_cast<uint32_t>(inj_rva));         // VirtualAddress
    write_le_u32(out, new_sec_hdr + 16, raw_size);                               // SizeOfRawData
    write_le_u32(out, new_sec_hdr + 20, static_cast<uint32_t>(inj_fileoff));     // PointerToRawData
    write_le_u32(out, new_sec_hdr + 36, 0x60000020U);                            // CNT_CODE | R | X

    write_le_u16(out, nt_off + 6, static_cast<uint16_t>(num_secs + 1));
    write_le_u32(out, opt_off + 56, new_img_size);  // SizeOfImage
    write_le_u32(out, opt_off + 64, 0);             // CheckSum = 0

    // Clear IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) so .tjm jumps/calls
    // don't trip Control Flow Guard.
    if (opt_off + 72U <= out.size()) {
        const uint16_t dll_chars = read_u16(out, opt_off + 70, "PE dll chars");
        if ((dll_chars & 0x4000U) != 0U) {
            write_le_u16(out, opt_off + 70, static_cast<uint16_t>(dll_chars & ~0x4000U));
        }
    }

    // Point DataDirectory[3] (Exception Directory) to the rebuilt sorted .pdata table.
    if (new_pdata_rva != 0 && new_pdata_size != 0 && num_rva_sizes > 3 &&
        opt_off + 144U <= out.size()) {
        write_le_u32(out, opt_off + 136, new_pdata_rva);
        write_le_u32(out, opt_off + 140, new_pdata_size);
    }

    // Apply any RVA-encoded FH4 continuation patches and retarget RIP-relative
    // continuation loads (`lea reg, [rip+disp32]`) inside C++ FH3/FH4 catch
    // funclets so catch handlers resume inside the relocated .tjm parent body.
    for (const PendingRvaPatch& rp : pending_rva_patches) {
        if (rp.file_offset + 4U <= out.size()) {
            write_le_u32(out, rp.file_offset, rp.new_rva);
        }
    }
    for (const PendingCatchPatch& cp : pending_catch_patches) {
        auto rf_it = orig_rf_by_begin.find(cp.catch_rva);
        if (rf_it == orig_rf_by_begin.end() ||
            rf_it->second.end_rva <= rf_it->second.begin_rva) {
            continue;
        }
        uint32_t c_begin = rf_it->second.begin_rva;
        uint32_t c_size = rf_it->second.end_rva - rf_it->second.begin_rva;
        size_t c_foff = SIZE_MAX;
        auto remap_it = remapped_by_orig_begin.find(cp.catch_rva);
        if (remap_it != remapped_by_orig_begin.end() &&
            remap_it->second.begin_rva >= inj_rva) {
            c_begin = remap_it->second.begin_rva;
            c_size = remap_it->second.end_rva - remap_it->second.begin_rva;
            c_foff = static_cast<size_t>(inj_fileoff + (c_begin - inj_rva));
        } else if (auto orig_foff = pe_rva_to_off(c_begin, c_size); orig_foff.has_value()) {
            c_foff = *orig_foff;
        }
        if (c_foff == SIZE_MAX || c_size < 7U || c_foff + c_size > out.size()) {
            continue;
        }
        for (uint32_t i = 0; i + 7U <= c_size; ++i) {
            const uint8_t b0 = out[c_foff + i + 0];
            const uint8_t b1 = out[c_foff + i + 1];
            const uint8_t b2 = out[c_foff + i + 2];
            // REX.W (0x48 / 0x4C) + LEA (0x8D) + ModRM (mod=00, rm=5 -> RIP+disp32)
            if ((b0 == 0x48U || b0 == 0x4CU) && b1 == 0x8DU && (b2 & 0xC7U) == 0x05U) {
                int32_t disp = 0;
                std::memcpy(&disp, out.data() + c_foff + i + 3, 4);
                const int64_t target_rva =
                    static_cast<int64_t>(c_begin) + static_cast<int64_t>(i) + 7LL + disp;
                if (target_rva >= static_cast<int64_t>(cp.orig_begin) &&
                    target_rva < static_cast<int64_t>(cp.orig_end)) {
                    const int64_t new_target_rva =
                        static_cast<int64_t>(cp.new_begin) +
                        (target_rva - static_cast<int64_t>(cp.orig_begin));
                    const int64_t new_disp =
                        new_target_rva -
                        (static_cast<int64_t>(c_begin) + static_cast<int64_t>(i) + 7LL);
                    if (new_disp >= INT32_MIN && new_disp <= INT32_MAX) {
                        const int32_t d32 = static_cast<int32_t>(new_disp);
                        std::memcpy(out.data() + c_foff + i + 3, &d32, 4);
                        i += 6U;
                    }
                }
            }
        }
    }

    patch_and_scrub_originals(out, info, mutated_functions, slot_vas, scrub_seed);

    InPlaceResult res;
    res.image = std::move(out);
    res.injected_va = inj_va;
    res.injected_file_offset = inj_fileoff;
    res.injected_code_bytes = pure_code_bytes;
    res.mutated_functions_count = mutated_functions.size();
    return res;
}

}  // namespace

InPlaceResult inject_mutated_functions(
    std::span<const uint8_t> original_image,
    const binary::BinaryInfo& info,
    const std::vector<mutator::MutatedFunction>& mutated_functions,
    uint64_t scrub_seed,
    std::span<const uint8_t> watermark) {
    if (mutated_functions.empty()) {
        throw Error("in-place section injection requires at least one mutated function");
    }
    if (info.format == binary::Format::MachO) {
        return inject_macho64(original_image, info, mutated_functions, scrub_seed, watermark);
    }
    if (info.format == binary::Format::ELF) {
        return inject_elf64(original_image, info, mutated_functions, scrub_seed, watermark);
    }
    if (info.format == binary::Format::PE) {
        return inject_pe64(original_image, info, mutated_functions, scrub_seed, watermark);
    }
    throw Error("in-place section injection supports 64-bit Mach-O, ELF, and PE");
}

}  // namespace tajimari::injector
