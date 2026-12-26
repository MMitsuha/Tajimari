#include "tajimari/shell.hpp"

#include <algorithm>
#include <atomic>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <iostream>
#include <string>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

#define TAJIMARI_SDK_IMPLEMENTATION
#include "tajimari_sdk.h"

namespace tajimari::shell {

namespace {

// ARM64 native call trampoline: loads target VM registers x0..x8 into actual
// CPU registers (x8 is the AAPCS64 indirect result pointer for large returned
// structs), branches to the host address, and returns x0/x1.
#if defined(__aarch64__) && !defined(_WIN32)
std::array<uint64_t, 2> invoke_arm64_native(uint64_t host_address,
                                          const uint64_t* vm_registers) {
    uint64_t result0 = 0;
    uint64_t result1 = 0;
    __asm__ __volatile__(
        "str x30, [sp, #-16]!\n"
        "ldp x0, x1, [%[regs]]\n"
        "ldp x2, x3, [%[regs], #16]\n"
        "ldp x4, x5, [%[regs], #32]\n"
        "ldp x6, x7, [%[regs], #48]\n"
        "ldr x8, [%[regs], #64]\n"
        "mov x12, %[addr]\n"
        "blr x12\n"
        "ldr x30, [sp], #16\n"
        "mov %[res0], x0\n"
        "mov %[res1], x1\n"
        : [res0] "=r" (result0), [res1] "=r" (result1)
        : [regs] "r" (vm_registers), [addr] "r" (host_address)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
          "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
          "x16", "x17", "x30", "cc", "memory");
    return {result0, result1};
}
#endif

class HostNativeBridge;

// Native callback trampolines and the C++ dispatcher share this frame layout:
//   gp[0..15]  bytes 0..127   (ARM64 x0..x8 + x30 in gp[9]; gp[10] points at
//                              the host caller's stack arguments on x86/ARM64)
//   fp[0..15]  bytes 128..255 (low/high qword pairs for v0..v7 / xmm0..xmm7)
// Doubles/floats cross the callback boundary in the fp half; integer and
// pointer arguments/returns use the gp half.
struct CallbackSavedState {
    uint64_t gp[16];
    uint64_t fp[16];
};
static_assert(sizeof(CallbackSavedState) == 256, "callback frame size");
static_assert(offsetof(CallbackSavedState, fp) == 128, "callback fp offset");

// Native invocation frame for the generated host-ABI trampoline. Keeping the
// argument arrays separate lets the bridge pass both integer and vector
// registers and collect both integer and floating-point return values. The
// trampoline switches the host stack pointer to `stack_pointer` for the call,
// so stack-passed arguments live in the VM's virtual stack layout directly.
struct NativeCallFrame {
    uint64_t address;
    const uint64_t* gp_args;
    const uint64_t* vec_args;
    uint64_t* gp_out;
    uint64_t* vec_out;
    uint64_t stack_pointer;
};

struct CallbackTarget {
    const HostNativeBridge* bridge = nullptr;
    uint32_t vm_entry = 0;
};

void dispatch_callback(CallbackTarget* target, CallbackSavedState* saved);

#if defined(__aarch64__) || defined(_M_ARM64) || \
    defined(__x86_64__) || defined(_M_X64)

#if defined(__aarch64__) || defined(_M_ARM64)
void callback_append_arm64_word(std::vector<uint8_t>& code, uint32_t word) {
    for (int i = 0; i < 4; ++i) {
        code.push_back(static_cast<uint8_t>((word >> (i * 8)) & 0xFF));
    }
}

void callback_arm64_mov_imm(std::vector<uint8_t>& code, uint8_t rd,
                            uint64_t value) {
    uint16_t chunk0 = static_cast<uint16_t>(value & 0xFFFFULL);
    callback_append_arm64_word(
        code, 0xD2800000U | (static_cast<uint32_t>(chunk0) << 5) | rd);
    for (uint32_t hw = 1; hw < 4; ++hw) {
        uint16_t chunk =
            static_cast<uint16_t>((value >> (hw * 16U)) & 0xFFFFULL);
        if (chunk == 0) {
            continue;
        }
        callback_append_arm64_word(
            code, 0xF2800000U | (hw << 21) |
                      (static_cast<uint32_t>(chunk) << 5) | rd);
    }
}

void arm64_emit_add_imm(std::vector<uint8_t>& code, uint8_t rd, uint8_t rn,
                        unsigned immediate) {
    callback_append_arm64_word(
        code, 0x91000000U | ((static_cast<uint32_t>(immediate) & 0xFFFU) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rd);
}

void arm64_emit_sub_imm(std::vector<uint8_t>& code, uint8_t rd, uint8_t rn,
                        unsigned immediate) {
    callback_append_arm64_word(
        code, 0xD1000000U | ((static_cast<uint32_t>(immediate) & 0xFFFU) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rd);
}

void arm64_emit_ldr_x(std::vector<uint8_t>& code, uint8_t rt, uint8_t rn,
                      unsigned offset) {
    callback_append_arm64_word(
        code, 0xF9400000U | ((offset / 8U) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_emit_str_x(std::vector<uint8_t>& code, uint8_t rt, uint8_t rn,
                      unsigned offset) {
    callback_append_arm64_word(
        code, 0xF9000000U | ((offset / 8U) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_emit_stp_x(std::vector<uint8_t>& code, uint8_t rt, uint8_t rt2,
                      uint8_t rn, unsigned offset) {
    callback_append_arm64_word(
        code, 0xA9000000U | (((offset / 8U) & 0x7FU) << 15) |
                  (static_cast<uint32_t>(rt2) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_emit_ldp_q(std::vector<uint8_t>& code, uint8_t rt, uint8_t rt2,
                      uint8_t rn, unsigned offset) {
    callback_append_arm64_word(
        code, 0xAD400000U | (((offset / 16U) & 0x7FU) << 15) |
                  (static_cast<uint32_t>(rt2) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_emit_stp_q(std::vector<uint8_t>& code, uint8_t rt, uint8_t rt2,
                      uint8_t rn, unsigned offset) {
    callback_append_arm64_word(
        code, 0xAD000000U | (((offset / 16U) & 0x7FU) << 15) |
                  (static_cast<uint32_t>(rt2) << 10) |
                  (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_emit_blr(std::vector<uint8_t>& code, uint8_t rn) {
    callback_append_arm64_word(code, 0xD63F0000U | (static_cast<uint32_t>(rn) << 5));
}

void build_callback_stub(std::vector<uint8_t>& code,
                         const CallbackTarget* target) {
    const uint64_t dispatch_address = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(&dispatch_callback));
    // 256-byte frame: gp words 0..15 at 0..127, vector q0..q7 at 128..255.
    arm64_emit_sub_imm(code, 31, 31, 256);
    for (uint8_t r = 0; r <= 8; ++r) {
        arm64_emit_str_x(code, r, 31, static_cast<unsigned>(r) * 8U);
    }
    arm64_emit_str_x(code, 30, 31, 72);
    arm64_emit_stp_q(code, 0, 1, 31, 128);
    arm64_emit_stp_q(code, 2, 3, 31, 160);
    arm64_emit_stp_q(code, 4, 5, 31, 192);
    arm64_emit_stp_q(code, 6, 7, 31, 224);
    // Entry SP points at incoming stack arguments; preserve it in gp[10].
    arm64_emit_add_imm(code, 9, 31, 256);
    arm64_emit_str_x(code, 9, 31, 80);
    callback_arm64_mov_imm(
        code, 0, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
    arm64_emit_add_imm(code, 1, 31, 0);  // x1 = &CallbackSavedState
    callback_arm64_mov_imm(code, 16, dispatch_address);
    arm64_emit_blr(code, 16);
    for (uint8_t r = 0; r <= 8; ++r) {
        arm64_emit_ldr_x(code, r, 31, static_cast<unsigned>(r) * 8U);
    }
    arm64_emit_ldr_x(code, 30, 31, 72);
    arm64_emit_ldp_q(code, 0, 1, 31, 128);
    arm64_emit_ldp_q(code, 2, 3, 31, 160);
    arm64_emit_ldp_q(code, 4, 5, 31, 192);
    arm64_emit_ldp_q(code, 6, 7, 31, 224);
    arm64_emit_add_imm(code, 31, 31, 256);
    callback_append_arm64_word(code, 0xD65F03C0U);  // ret
}

void build_native_call_stub(std::vector<uint8_t>& code) {
    // void (NativeCallFrame* frame) with frame in x0. Save x19..x24/x30,
    // load target x0..x8 and q0..q7, switch SP to the VM virtual stack so
    // stack-passed arguments are visible to the native callee, then capture
    // x0/x1 and q0..q7 before restoring the host SP.
    arm64_emit_sub_imm(code, 31, 31, 64);
    for (uint8_t r = 19; r <= 24; ++r) {
        arm64_emit_str_x(code, r, 31, static_cast<unsigned>(r - 19) * 8U);
    }
    arm64_emit_str_x(code, 30, 31, 48);
    arm64_emit_ldr_x(code, 19, 0, 0);    // address
    arm64_emit_ldr_x(code, 20, 0, 8);    // gp_args
    arm64_emit_ldr_x(code, 21, 0, 16);   // vec_args
    arm64_emit_ldr_x(code, 22, 0, 24);   // gp_out
    arm64_emit_ldr_x(code, 23, 0, 32);   // vec_out
    arm64_emit_ldr_x(code, 10, 0, 40);   // virtual stack pointer
    for (uint8_t r = 0; r <= 8; ++r) {
        arm64_emit_ldr_x(code, r, 20, static_cast<unsigned>(r) * 8U);
    }
    arm64_emit_ldp_q(code, 0, 1, 21, 0);
    arm64_emit_ldp_q(code, 2, 3, 21, 32);
    arm64_emit_ldp_q(code, 4, 5, 21, 64);
    arm64_emit_ldp_q(code, 6, 7, 21, 96);
    arm64_emit_add_imm(code, 24, 31, 0);  // save host SP in x24
    arm64_emit_add_imm(code, 31, 10, 0);  // switch SP to virtual stack
    arm64_emit_add_imm(code, 9, 19, 0);   // x9 = target address
    arm64_emit_blr(code, 9);
    arm64_emit_add_imm(code, 31, 24, 0);  // restore host SP
    arm64_emit_stp_x(code, 0, 1, 22, 0);
    arm64_emit_stp_q(code, 0, 1, 23, 0);
    arm64_emit_stp_q(code, 2, 3, 23, 32);
    arm64_emit_stp_q(code, 4, 5, 23, 64);
    arm64_emit_stp_q(code, 6, 7, 23, 96);
    for (uint8_t r = 19; r <= 24; ++r) {
        arm64_emit_ldr_x(code, r, 31, static_cast<unsigned>(r - 19) * 8U);
    }
    arm64_emit_ldr_x(code, 30, 31, 48);
    arm64_emit_add_imm(code, 31, 31, 64);
    callback_append_arm64_word(code, 0xD65F03C0U);  // ret
}
#else
void callback_x86_mov_imm64(std::vector<uint8_t>& code, uint8_t reg,
                            uint64_t value) {
    code.push_back(static_cast<uint8_t>(0x48U | ((reg >= 8) ? 0x01U : 0U)));
    code.push_back(static_cast<uint8_t>(0xB8U + (reg & 7U)));
    for (int i = 0; i < 8; ++i) {
        code.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFFULL));
    }
}

#ifndef _WIN32
void callback_x86_mov_imm32(std::vector<uint8_t>& code, uint8_t reg,
                            uint32_t value) {
    if (reg >= 8) {
        code.push_back(0x41);
    }
    code.push_back(static_cast<uint8_t>(0xB8U + (reg & 7U)));
    for (int i = 0; i < 4; ++i) {
        code.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFFU));
    }
}
#endif

void x86_emit_rex(std::vector<uint8_t>& code, bool wide, bool rex_r,
                  bool rex_x, bool rex_b) {
    uint8_t rex = static_cast<uint8_t>(
        0x40U | (wide ? 0x08U : 0U) | (rex_r ? 0x04U : 0U) |
        (rex_x ? 0x02U : 0U) | (rex_b ? 0x01U : 0U));
    if (rex != 0x40U) {
        code.push_back(rex);
    }
}

void x86_emit_mov_rr(std::vector<uint8_t>& code, uint8_t dst, uint8_t src) {
    // opcode 89 encodes reg=source, r/m=destination.
    x86_emit_rex(code, true, src >= 8, false, dst >= 8);
    code.push_back(0x89);
    code.push_back(static_cast<uint8_t>(0xC0U | ((src & 7U) << 3) | (dst & 7U)));
}

void x86_emit_load_disp8(std::vector<uint8_t>& code, uint8_t dst,
                         uint8_t base, uint8_t displacement) {
    x86_emit_rex(code, true, dst >= 8, false, base >= 8);
    code.push_back(0x8B);
    code.push_back(static_cast<uint8_t>(0x40U | ((dst & 7U) << 3) | (base & 7U)));
    code.push_back(displacement);
}

void x86_emit_store_disp8(std::vector<uint8_t>& code, uint8_t base,
                          uint8_t src, uint8_t displacement) {
    x86_emit_rex(code, true, src >= 8, false, base >= 8);
    code.push_back(0x89);
    code.push_back(static_cast<uint8_t>(0x40U | ((src & 7U) << 3) | (base & 7U)));
    code.push_back(displacement);
}

void callback_x86_store_rsp(std::vector<uint8_t>& code, uint8_t reg,
                            uint32_t displacement) {
    code.push_back(static_cast<uint8_t>(0x48U | ((reg >= 8) ? 0x04U : 0U)));
    code.push_back(0x89);
    if (displacement <= 127U) {
        code.push_back(static_cast<uint8_t>(0x44U | ((reg & 7U) << 3)));
        code.push_back(0x24);
        code.push_back(static_cast<uint8_t>(displacement));
    } else {
        code.push_back(static_cast<uint8_t>(0x84U | ((reg & 7U) << 3)));
        code.push_back(0x24);
        for (int i = 0; i < 4; ++i) {
            code.push_back(static_cast<uint8_t>((displacement >> (i * 8)) & 0xFFU));
        }
    }
}

void callback_x86_load_rsp(std::vector<uint8_t>& code, uint8_t reg,
                           uint32_t displacement) {
    code.push_back(static_cast<uint8_t>(0x48U | ((reg >= 8) ? 0x04U : 0U)));
    code.push_back(0x8B);
    if (displacement <= 127U) {
        code.push_back(static_cast<uint8_t>(0x44U | ((reg & 7U) << 3)));
        code.push_back(0x24);
        code.push_back(static_cast<uint8_t>(displacement));
    } else {
        code.push_back(static_cast<uint8_t>(0x84U | ((reg & 7U) << 3)));
        code.push_back(0x24);
        for (int i = 0; i < 4; ++i) {
            code.push_back(static_cast<uint8_t>((displacement >> (i * 8)) & 0xFFU));
        }
    }
}

#ifndef _WIN32
void callback_x86_mov_reg_rsp(std::vector<uint8_t>& code, uint8_t reg) {
    x86_emit_mov_rr(code, reg, 4);
}
#endif

void callback_x86_lea_rsp(std::vector<uint8_t>& code, uint8_t dst,
                          uint32_t displacement) {
    x86_emit_rex(code, true, dst >= 8, false, false);
    code.push_back(0x8D);
    if (displacement <= 127U) {
        code.push_back(static_cast<uint8_t>(0x44U | ((dst & 7U) << 3)));
        code.push_back(0x24);
        code.push_back(static_cast<uint8_t>(displacement));
    } else {
        code.push_back(static_cast<uint8_t>(0x84U | ((dst & 7U) << 3)));
        code.push_back(0x24);
        for (int i = 0; i < 4; ++i) {
            code.push_back(static_cast<uint8_t>((displacement >> (i * 8)) & 0xFFU));
        }
    }
}

void callback_x86_movdqu_rsp(std::vector<uint8_t>& code, uint8_t opcode,
                             uint8_t xmm, uint32_t displacement) {
    code.push_back(0xF3);
    if (xmm >= 8) {
        x86_emit_rex(code, false, true, false, false);
    }
    code.push_back(0x0F);
    code.push_back(opcode);
    if (displacement <= 127U) {
        code.push_back(static_cast<uint8_t>(0x44U | ((xmm & 7U) << 3)));
        code.push_back(0x24);
        code.push_back(static_cast<uint8_t>(displacement));
    } else {
        code.push_back(static_cast<uint8_t>(0x84U | ((xmm & 7U) << 3)));
        code.push_back(0x24);
        for (int i = 0; i < 4; ++i) {
            code.push_back(static_cast<uint8_t>((displacement >> (i * 8)) & 0xFFU));
        }
    }
}

void x86_emit_movdqu_disp8(std::vector<uint8_t>& code, uint8_t opcode,
                           uint8_t xmm, uint8_t base, uint8_t displacement) {
    code.push_back(0xF3);
    if (xmm >= 8 || base >= 8) {
        x86_emit_rex(code, false, xmm >= 8, false, base >= 8);
    }
    code.push_back(0x0F);
    code.push_back(opcode);
    code.push_back(static_cast<uint8_t>(0x40U | ((xmm & 7U) << 3) | (base & 7U)));
    code.push_back(displacement);
}

void x86_emit_push(std::vector<uint8_t>& code, uint8_t reg) {
    if (reg >= 8) {
        code.push_back(0x41);
    }
    code.push_back(static_cast<uint8_t>(0x50U + (reg & 7U)));
}

void x86_emit_pop(std::vector<uint8_t>& code, uint8_t reg) {
    if (reg >= 8) {
        code.push_back(0x41);
    }
    code.push_back(static_cast<uint8_t>(0x58U + (reg & 7U)));
}

void x86_emit_call_reg(std::vector<uint8_t>& code, uint8_t reg) {
    if (reg >= 8) {
        code.push_back(0x41);
    }
    code.push_back(0xFF);
    code.push_back(static_cast<uint8_t>(0xD0U | (reg & 7U)));
}

void x86_emit_sub_rsp(std::vector<uint8_t>& code, uint32_t amount) {
    code.push_back(0x48);
    code.push_back(0x81);
    code.push_back(0xEC);
    for (int i = 0; i < 4; ++i) {
        code.push_back(static_cast<uint8_t>((amount >> (i * 8)) & 0xFFU));
    }
}

void x86_emit_add_rsp(std::vector<uint8_t>& code, uint32_t amount) {
    code.push_back(0x48);
    code.push_back(0x81);
    code.push_back(0xC4);
    for (int i = 0; i < 4; ++i) {
        code.push_back(static_cast<uint8_t>((amount >> (i * 8)) & 0xFFU));
    }
}

void build_callback_stub(std::vector<uint8_t>& code,
                         const CallbackTarget* target) {
    const uint64_t dispatch_address = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(&dispatch_callback));
#ifdef _WIN32
    constexpr uint32_t kFrameOffset = 32;  // caller shadow space at rsp..rsp+31
    constexpr uint32_t kAllocation = 296;
    constexpr size_t kXmmArgs = 4;
#else
    constexpr uint32_t kFrameOffset = 0;
    constexpr uint32_t kAllocation = 264;
    constexpr size_t kXmmArgs = 8;
#endif
    x86_emit_sub_rsp(code, kAllocation);
    auto save_gp = [&](uint8_t gp_reg, uint32_t word) {
        callback_x86_store_rsp(code, gp_reg,
                               kFrameOffset + word * 8U);
    };
    save_gp(0, 0);  // RAX
    save_gp(1, 1);  // RCX
    save_gp(2, 2);  // RDX
#ifndef _WIN32
    save_gp(6, 6);  // RSI
    save_gp(7, 7);  // RDI
#endif
    save_gp(8, 8);  // R8
    save_gp(9, 9);  // R9
    for (size_t i = 0; i < kXmmArgs; ++i) {
        callback_x86_movdqu_rsp(code, 0x7F, static_cast<uint8_t>(i),
                                kFrameOffset + 128U +
                                    static_cast<uint32_t>(i) * 16U);
    }
#ifdef _WIN32
    // Entry RSP is rsp + kAllocation; Windows stack args start after the
    // 32-byte home/shadow area at entry RSP + 40.
    constexpr uint32_t kStackArgsDisplacement = kAllocation + 40U;
#else
    // Entry RSP points at the return address; SysV stack args start at +8.
    constexpr uint32_t kStackArgsDisplacement = kAllocation + 8U;
#endif
    callback_x86_lea_rsp(code, 0, kStackArgsDisplacement);
    callback_x86_store_rsp(code, 0, kFrameOffset + 80U);  // gp[10]
#ifdef _WIN32
    callback_x86_mov_imm64(
        code, 1, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
    callback_x86_lea_rsp(code, 2, kFrameOffset);
#else
    callback_x86_mov_imm64(
        code, 7, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
    callback_x86_mov_reg_rsp(code, 6);
#endif
    callback_x86_mov_imm64(code, 0, dispatch_address);
    x86_emit_call_reg(code, 0);
    for (size_t i = 0; i < kXmmArgs; ++i) {
        callback_x86_movdqu_rsp(code, 0x6F, static_cast<uint8_t>(i),
                                kFrameOffset + 128U +
                                    static_cast<uint32_t>(i) * 16U);
    }
    callback_x86_load_rsp(code, 2, kFrameOffset + 16U);  // RDX word 2
    callback_x86_load_rsp(code, 0, kFrameOffset);        // RAX word 0
    x86_emit_add_rsp(code, kAllocation);
    code.push_back(0xC3);
}

void build_native_call_stub(std::vector<uint8_t>& code) {
    // void (NativeCallFrame* frame). Save callee-saved registers, populate
    // target ABI argument registers, switch RSP to the VM virtual stack so
    // stack-passed arguments and shadow space are in place, call, restore the
    // host RSP, then capture integer and vector return registers.
#ifdef _WIN32
    x86_emit_push(code, 3);   // rbx
    x86_emit_push(code, 12);  // r12
    x86_emit_push(code, 13);  // r13
    x86_emit_mov_rr(code, 13, 1);  // r13 = frame (RCX)
    x86_emit_load_disp8(code, 3, 13, 0);    // rbx = frame->address
    x86_emit_load_disp8(code, 10, 13, 8);   // r10 = frame->gp_args
    x86_emit_load_disp8(code, 1, 10, 0);    // RCX
    x86_emit_load_disp8(code, 2, 10, 8);    // RDX
    x86_emit_load_disp8(code, 8, 10, 16);   // R8
    x86_emit_load_disp8(code, 9, 10, 24);   // R9
    x86_emit_load_disp8(code, 11, 13, 16);  // r11 = frame->vec_args
    for (uint8_t i = 0; i < 4; ++i) {
        x86_emit_movdqu_disp8(code, 0x6F, i, 11, static_cast<uint8_t>(i * 16U));
    }
    x86_emit_mov_rr(code, 12, 4);           // r12 = host RSP
    x86_emit_load_disp8(code, 10, 13, 40);  // r10 = virtual SP
    x86_emit_mov_rr(code, 4, 10);           // RSP = virtual SP
    x86_emit_call_reg(code, 3);
    x86_emit_mov_rr(code, 4, 12);           // restore host RSP
    x86_emit_load_disp8(code, 10, 13, 24);  // r10 = frame->gp_out
    x86_emit_store_disp8(code, 10, 0, 0);   // gp_out[0] = RAX
    x86_emit_store_disp8(code, 10, 2, 8);   // gp_out[1] = RDX
    x86_emit_load_disp8(code, 11, 13, 32);  // r11 = frame->vec_out
    for (uint8_t i = 0; i < 4; ++i) {
        x86_emit_movdqu_disp8(code, 0x7F, i, 11, static_cast<uint8_t>(i * 16U));
    }
    x86_emit_pop(code, 13);
    x86_emit_pop(code, 12);
    x86_emit_pop(code, 3);
    code.push_back(0xC3);
#else
    x86_emit_push(code, 3);   // rbx
    x86_emit_push(code, 12);  // r12
    x86_emit_push(code, 13);  // r13
    x86_emit_mov_rr(code, 13, 7);  // r13 = frame (RDI)
    x86_emit_load_disp8(code, 3, 13, 0);    // rbx = frame->address
    x86_emit_load_disp8(code, 10, 13, 8);   // r10 = frame->gp_args
    x86_emit_load_disp8(code, 7, 10, 0);    // RDI
    x86_emit_load_disp8(code, 6, 10, 8);    // RSI
    x86_emit_load_disp8(code, 2, 10, 16);   // RDX
    x86_emit_load_disp8(code, 1, 10, 24);   // RCX
    x86_emit_load_disp8(code, 8, 10, 32);   // R8
    x86_emit_load_disp8(code, 9, 10, 40);   // R9
    x86_emit_load_disp8(code, 11, 13, 16);  // r11 = frame->vec_args
    for (uint8_t i = 0; i < 8; ++i) {
        x86_emit_movdqu_disp8(code, 0x6F, i, 11, static_cast<uint8_t>(i * 16U));
    }
    callback_x86_mov_imm32(code, 0, 8);     // SysV variadic vector count
    x86_emit_mov_rr(code, 12, 4);           // r12 = host RSP
    x86_emit_load_disp8(code, 10, 13, 40);  // r10 = virtual SP
    x86_emit_mov_rr(code, 4, 10);           // RSP = virtual SP
    x86_emit_call_reg(code, 3);
    x86_emit_mov_rr(code, 4, 12);           // restore host RSP
    x86_emit_load_disp8(code, 10, 13, 24);  // r10 = frame->gp_out
    x86_emit_store_disp8(code, 10, 0, 0);   // gp_out[0] = RAX
    x86_emit_store_disp8(code, 10, 2, 8);   // gp_out[1] = RDX
    x86_emit_load_disp8(code, 11, 13, 32);  // r11 = frame->vec_out
    for (uint8_t i = 0; i < 8; ++i) {
        x86_emit_movdqu_disp8(code, 0x7F, i, 11, static_cast<uint8_t>(i * 16U));
    }
    x86_emit_pop(code, 13);
    x86_emit_pop(code, 12);
    x86_emit_pop(code, 3);
    code.push_back(0xC3);
#endif
}
#endif

#endif

struct ActiveVmStack {
    uint64_t base = 0;
    uint64_t end = 0;
};

ActiveVmStack& active_vm_stack() {
    static thread_local ActiveVmStack bounds;
    return bounds;
}

class ActiveVmStackScope {
public:
    ActiveVmStackScope(const uint8_t* data, size_t size)
        : previous_(active_vm_stack()) {
        uint64_t base =
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(data));
        active_vm_stack() =
            ActiveVmStack{base, base + static_cast<uint64_t>(size)};
    }
    ~ActiveVmStackScope() { active_vm_stack() = previous_; }
    ActiveVmStackScope(const ActiveVmStackScope&) = delete;
    ActiveVmStackScope& operator=(const ActiveVmStackScope&) = delete;

private:
    ActiveVmStack previous_;
};

// Calls a native target-image function through the host ABI. VM registers are
// laid out as target machine registers, so native calls preserve both integer
// and floating-point argument registers used by ordinary compiled functions.
class HostNativeBridge final : public vm::NativeBridge {
    struct StructPatch {
        uint8_t* slot = nullptr;
        uint64_t original = 0;
        uint64_t stub = 0;
    };

public:
    HostNativeBridge(binary::Architecture architecture, uint64_t host_base,
                     const vm::Program* program,
                     const std::unordered_map<uint64_t, uint32_t>* function_entries)
        : architecture_(architecture), program_(program),
          function_entries_(function_entries) {
        image_base = host_base;
        callback_stack_arena_ = std::make_unique<uint8_t[]>(
            kCallbackStackSlotCount * kCallbackStackBytes);
    }

    void invoke(uint64_t host_address, std::vector<uint64_t>& registers) const override {
        // If the call target is a virtualized user function (or one of our
        // own callback trampolines patched into a vtable/data table), execute
        // its VM program entry directly instead of taking a native detour.
        uint32_t vm_target = 0;
        if (resolve_vm_entry(host_address, &vm_target)) {
            size_t& depth = thread_recursion_depth();
            if (depth >= 512) {
                throw Error("VM native bridge recursion depth exceeded");
            }
            uint64_t budget = current_step_budget();
            std::vector<uint64_t> callee_registers;
            uint64_t used_steps = 0;
            ++depth;
            uint64_t result = 0;
            // x86-64 CALL pushes a return address that the VM does not
            // emulate as a native call. Synthesize the 8-byte return slot
            // so the callee sees the SysV/Windows stack layout (RSP % 16
            // == 8 at entry, stack arguments at RSP+8 after the return
            // address), then restore the caller's RSP on return.
            uint64_t caller_rsp = 0;
            if (architecture_ == binary::Architecture::X86_64 &&
                registers.size() > 4 && registers[4] > 8) {
                caller_rsp = registers[4];
                registers[4] = caller_rsp - 8;
            }
            try {
                result = vm::execute_from(
                    *program_, vm_target, registers, nullptr,
                    budget, this, &callee_registers, &used_steps);
            } catch (...) {
                --depth;
                throw;
            }
            --depth;
            consume_step_budget(used_steps);
            // Propagate all guest-visible integer and vector registers so
            // FP arguments and return values survive recursive VM calls.
            propagate_guest_registers(registers, callee_registers);
            if (caller_rsp != 0) {
                registers[4] = caller_rsp;
            }
            registers[0] = result;
            return;
        }

        if (architecture_ == binary::Architecture::ARM_64) {
            if (registers.size() < 9) {
                throw Error("ARM64 native call needs at least 9 VM registers");
            }
            uint64_t stack_pointer =
                registers.size() > 31 ? registers[31] : 0;
            if (stack_pointer == 0) {
                throw Error("ARM64 native call requires a valid target SP");
            }
            std::array<uint64_t, 9> gp_args{};
            for (size_t i = 0; i < 8; ++i) {
                gp_args[i] = redirect_callback(registers[i]);
            }
            // x8 is the AAPCS64 indirect result pointer, not a callback.
            gp_args[8] = registers[8];
            alignas(16) std::array<uint64_t, 16> vec_args{};
            for (size_t i = 0; i < 16; ++i) {
                size_t index = 40U + i;
                if (index < registers.size()) {
                    vec_args[i] = registers[index];
                }
            }
            std::array<uint64_t, 2> gp_out{};
            alignas(16) std::array<uint64_t, 16> vec_out{};
            NativeCallFrame frame{host_address, gp_args.data(), vec_args.data(),
                                  gp_out.data(), vec_out.data(), stack_pointer};

            std::vector<StructPatch> patches;
            std::vector<platform::MemoryWriteScope> write_scopes;
            try {
                patch_struct_callbacks(gp_args.data(), 8, patches, write_scopes);
                if (void* native_stub = ensure_native_call_stub();
                    native_stub != nullptr) {
                    using CallFunction = void (*)(NativeCallFrame*);
                    reinterpret_cast<CallFunction>(native_stub)(&frame);
                    registers[0] = gp_out[0];
                    registers[1] = gp_out[1];
                    for (size_t i = 0; i < 8; ++i) {
                        size_t low = 40U + 2U * i;
                        size_t high = low + 1U;
                        if (low < registers.size()) {
                            registers[low] = vec_out[2U * i];
                        }
                        if (high < registers.size()) {
                            registers[high] = vec_out[2U * i + 1U];
                        }
                    }
                } else {
#if defined(__aarch64__) && !defined(_WIN32)
                    std::vector<uint64_t> call_registers = registers;
                    for (size_t i = 0; i < 8; ++i) {
                        call_registers[i] = gp_args[i];
                    }
                    std::array<uint64_t, 2> result =
                        invoke_arm64_native(host_address, call_registers.data());
                    registers[0] = result[0];
                    registers[1] = result[1];
#else
                    using Function = uint64_t (*)(
                        uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                        uint64_t, uint64_t, uint64_t);
                    auto function = reinterpret_cast<Function>(host_address);
                    uint64_t result = function(
                        gp_args[0], gp_args[1], gp_args[2], gp_args[3],
                        gp_args[4], gp_args[5], gp_args[6], gp_args[7]);
                    registers[0] = result;
#endif
                }
            } catch (...) {
                restore_struct_callbacks(patches, write_scopes);
                throw;
            }
            restore_struct_callbacks(patches, write_scopes);
            return;
        }

        if (architecture_ == binary::Architecture::X86_64) {
            if (registers.size() < 10) {
                throw Error("x86-64 native call needs at least 10 VM registers");
            }
            uint64_t stack_pointer = registers[4];
            if (stack_pointer == 0) {
                throw Error("x86-64 native call requires a valid target SP");
            }
            alignas(16) std::array<uint64_t, 16> vec_args{};
            for (size_t i = 0; i < 16; ++i) {
                size_t index = 32U + i;
                if (index < registers.size()) {
                    vec_args[i] = registers[index];
                }
            }
            std::array<uint64_t, 2> gp_out{};
            alignas(16) std::array<uint64_t, 16> vec_out{};
            std::vector<StructPatch> patches;
            std::vector<platform::MemoryWriteScope> write_scopes;
            try {
#ifdef _WIN32
                // Windows x64: RCX, RDX, R8, R9; return RAX/XMM0.
                std::array<uint64_t, 4> gp_args{};
                gp_args[0] = redirect_callback(registers[1]);
                gp_args[1] = redirect_callback(registers[2]);
                gp_args[2] = redirect_callback(registers[8]);
                gp_args[3] = redirect_callback(registers[9]);
                NativeCallFrame frame{host_address, gp_args.data(),
                                      vec_args.data(), gp_out.data(),
                                      vec_out.data(), stack_pointer};
                patch_struct_callbacks(gp_args.data(), gp_args.size(), patches,
                                       write_scopes);
                if (void* native_stub = ensure_native_call_stub();
                    native_stub != nullptr) {
                    using CallFunction = void (*)(NativeCallFrame*);
                    reinterpret_cast<CallFunction>(native_stub)(&frame);
                    registers[0] = gp_out[0];
                    if (registers.size() > 2) {
                        registers[2] = gp_out[1];
                    }
                    // Only XMM0..XMM3 are integer/FP arguments on Windows;
                    // leave callee-saved XMM6..XMM15 untouched.
                    for (size_t i = 0; i < 4; ++i) {
                        size_t low = 32U + 2U * i;
                        size_t high = low + 1U;
                        if (low < registers.size()) {
                            registers[low] = vec_out[2U * i];
                        }
                        if (high < registers.size()) {
                            registers[high] = vec_out[2U * i + 1U];
                        }
                    }
                } else {
                    using Function = uint64_t (*)(uint64_t, uint64_t,
                                                  uint64_t, uint64_t);
                    auto function = reinterpret_cast<Function>(host_address);
                    uint64_t result = function(gp_args[0], gp_args[1],
                                               gp_args[2], gp_args[3]);
                    registers[0] = result;
                }
#else
                // SysV x86-64: RDI, RSI, RDX, RCX, R8, R9; return RAX:RDX
                // and XMM0:XMM1.
                std::array<uint64_t, 6> gp_args{};
                gp_args[0] = redirect_callback(registers[7]);
                gp_args[1] = redirect_callback(registers[6]);
                gp_args[2] = redirect_callback(registers[2]);
                gp_args[3] = redirect_callback(registers[1]);
                gp_args[4] = redirect_callback(registers[8]);
                gp_args[5] = redirect_callback(registers[9]);
                NativeCallFrame frame{host_address, gp_args.data(),
                                      vec_args.data(), gp_out.data(),
                                      vec_out.data(), stack_pointer};
                patch_struct_callbacks(gp_args.data(), gp_args.size(), patches,
                                       write_scopes);
                if (void* native_stub = ensure_native_call_stub();
                    native_stub != nullptr) {
                    using CallFunction = void (*)(NativeCallFrame*);
                    reinterpret_cast<CallFunction>(native_stub)(&frame);
                    registers[0] = gp_out[0];
                    registers[2] = gp_out[1];
                    for (size_t i = 0; i < 8; ++i) {
                        size_t low = 32U + 2U * i;
                        size_t high = low + 1U;
                        if (low < registers.size()) {
                            registers[low] = vec_out[2U * i];
                        }
                        if (high < registers.size()) {
                            registers[high] = vec_out[2U * i + 1U];
                        }
                    }
                } else {
                    struct NativePair {
                        uint64_t first = 0;
                        uint64_t second = 0;
                    };
                    using Function = NativePair (*)(uint64_t, uint64_t,
                                                    uint64_t, uint64_t,
                                                    uint64_t, uint64_t);
                    auto function = reinterpret_cast<Function>(host_address);
                    NativePair result = function(
                        gp_args[0], gp_args[1], gp_args[2], gp_args[3],
                        gp_args[4], gp_args[5]);
                    registers[0] = result.first;
                    registers[2] = result.second;
                }
#endif
            } catch (...) {
                restore_struct_callbacks(patches, write_scopes);
                throw;
            }
            restore_struct_callbacks(patches, write_scopes);
            return;
        }

        throw Error("native calls are supported only on ARM64 and x86-64 hosts");
    }

    // Invoked from a generated native callback trampoline when a native
    // library calls a virtualized function pointer. `saved` holds the target
    // ABI integer and vector argument registers captured by the trampoline.
    void invoke_callback(uint32_t vm_entry, CallbackSavedState* saved) const {
        if (program_ == nullptr || function_entries_ == nullptr || saved == nullptr) {
            throw Error("VM native callback invoked without an active VM program");
        }
        if (vm_entry >= program_->instructions.size()) {
            throw Error("VM native callback entry index is out of range");
        }
        size_t& depth = thread_recursion_depth();
        if (depth >= 512) {
            throw Error("VM native callback recursion depth exceeded");
        }
        if (architecture_ == binary::Architecture::ARM_64) {
            if (program_->register_count < 37) {
                throw Error("ARM64 callback VM program does not declare scratch registers");
            }
        } else if (architecture_ == binary::Architecture::X86_64) {
            if (program_->register_count < 20) {
                throw Error("x86-64 callback VM program does not declare scratch registers");
            }
        } else {
            throw Error("native callbacks are supported only on ARM64 and x86-64 hosts");
        }
        uint64_t budget = current_step_budget();

        CallbackStackLease stack = acquire_callback_stack();

        // Copy incoming stack-passed arguments from the host caller's stack
        // into a VM stack layout that matches the target ABI: ARM64 args at
        // SP+0, SysV args at SP+8 (after a return-address slot), and Windows
        // args at SP+40 (after return slot and 32-byte shadow space).
        // Capture a generous window of incoming stack-passed arguments.
        // 64 KiB covers very wide ABI calls (hundreds of integer or vector
        // arguments) while leaving ample room in the 1 MiB callback stack.
        constexpr size_t kCallbackStackArgumentBytes = 64 * 1024;
        const uint64_t host_stack_args = saved->gp[10];
        const ActiveVmStack caller_stack = active_vm_stack();
        size_t copied_stack_args = 0;
        if (host_stack_args != 0 && stack.size > 128) {
            uint64_t available = 0;
            bool have_bounds = false;
            if (caller_stack.end > caller_stack.base &&
                host_stack_args >= caller_stack.base &&
                host_stack_args < caller_stack.end) {
                available = caller_stack.end - host_stack_args;
                have_bounds = true;
            } else {
                platform::MemoryRegionInfo region;
                if (platform::query_memory_region(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(host_stack_args)),
                        &region) &&
                    region.readable) {
                    uint64_t region_end = region.base + region.size;
                    if (region_end > region.base &&
                        host_stack_args >= region.base &&
                        host_stack_args < region_end) {
                        available = region_end - host_stack_args;
                        have_bounds = true;
                    }
                }
            }
            if (have_bounds) {
                size_t max_copy = static_cast<size_t>(
                    std::min<uint64_t>(available,
                                       kCallbackStackArgumentBytes));
                // Stage reads at stack.data[0..max_copy) so the temporary
                // region cannot overlap the aligned target frame at stack_end.
                max_copy = std::min(max_copy, (stack.size - 128) / 2);
                // Read in 4 KiB page-bounded chunks via safe_read_memory so
                // guard pages that do not split /proc/self/maps VMAs (Linux
                // MADV_GUARD_INSTALL) stop the copy cleanly instead of raising
                // SIGSEGV inside memcpy.
                constexpr size_t kGuardChunkBytes = 4096;
                while (copied_stack_args < max_copy) {
                    uint64_t cursor = host_stack_args + copied_stack_args;
                    size_t to_page_end = static_cast<size_t>(
                        kGuardChunkBytes -
                        (cursor & (kGuardChunkBytes - 1U)));
                    size_t chunk =
                        std::min(max_copy - copied_stack_args, to_page_end);
                    size_t got = platform::safe_read_memory(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(cursor)),
                        stack.data + copied_stack_args, chunk);
                    copied_stack_args += got;
                    if (got < chunk) {
                        break;
                    }
                }
            }
        }
        uint64_t stack_end =
            reinterpret_cast<uint64_t>(stack.data + stack.size);
        uint64_t stack_pointer = stack_end;
        size_t stack_argument_offset = 0;
        if (architecture_ == binary::Architecture::ARM_64) {
            stack_pointer =
                stack_end >= copied_stack_args ? stack_end - copied_stack_args
                                               : stack_end;
            stack_pointer &= ~uint64_t{15};
        } else {
#ifdef _WIN32
            stack_argument_offset = 40;
#else
            stack_argument_offset = 8;
#endif
            uint64_t needed = stack_argument_offset + copied_stack_args;
            stack_pointer = stack_end >= needed ? stack_end - needed : stack_end;
            while ((stack_pointer & 0xFU) != 8U &&
                   stack_pointer > reinterpret_cast<uint64_t>(stack.data) + 16U) {
                --stack_pointer;
            }
        }
        size_t stack_top_offset = static_cast<size_t>(
            stack_pointer - reinterpret_cast<uint64_t>(stack.data));
        std::fill(stack.data + stack_top_offset, stack.data + stack.size, 0);
        if (copied_stack_args > 0 &&
            stack_top_offset + stack_argument_offset + copied_stack_args <=
                stack.size) {
            std::memcpy(stack.data + stack_top_offset + stack_argument_offset,
                        stack.data, copied_stack_args);
        }

        std::vector<uint64_t> registers(program_->register_count, 0);
        if (architecture_ == binary::Architecture::ARM_64) {
            for (size_t i = 0; i < 9; ++i) {
                registers[i] = saved->gp[i];
            }
            registers[31] = stack_pointer;
            registers[32] = image_base;
            registers[33] = 0;
            registers[35] = 0;
            registers[36] = 8;
            // Seed v0..v7 with the floating-point/vector argument registers.
            for (size_t i = 0; i < 8; ++i) {
                size_t low = 40U + 2U * i;
                size_t high = low + 1U;
                if (low < registers.size()) {
                    registers[low] = saved->fp[2U * i];
                }
                if (high < registers.size()) {
                    registers[high] = saved->fp[2U * i + 1U];
                }
            }
        } else {
            registers[0] = saved->gp[0];
#ifdef _WIN32
            registers[1] = saved->gp[1];
            registers[2] = saved->gp[2];
            registers[8] = saved->gp[8];
            registers[9] = saved->gp[9];
            constexpr size_t kFpArgumentRegisters = 4;
#else
            registers[1] = saved->gp[1];
            registers[2] = saved->gp[2];
            registers[6] = saved->gp[6];
            registers[7] = saved->gp[7];
            registers[8] = saved->gp[8];
            registers[9] = saved->gp[9];
            constexpr size_t kFpArgumentRegisters = 8;
#endif
            registers[4] = stack_pointer;
            registers[16] = image_base;
            registers[19] = 0;
            if (registers.size() > 26) {
                registers[26] = platform::thread_local_base();
            }
            for (size_t i = 0; i < kFpArgumentRegisters; ++i) {
                size_t low = 32U + 2U * i;
                size_t high = low + 1U;
                if (low < registers.size()) {
                    registers[low] = saved->fp[2U * i];
                }
                if (high < registers.size()) {
                    registers[high] = saved->fp[2U * i + 1U];
                }
            }
        }

        std::vector<uint64_t> final_registers;
        uint64_t used_steps = 0;
        uint64_t result = 0;
        ++depth;
        try {
            ActiveVmStackScope stack_scope(stack.data, stack.size);
            result = vm::execute_from(*program_, vm_entry, registers, nullptr,
                                      budget, this, &final_registers,
                                      &used_steps);
        } catch (...) {
            --depth;
            throw;
        }
        --depth;
        consume_step_budget(used_steps);
        if (architecture_ == binary::Architecture::ARM_64) {
            saved->gp[0] = final_registers.size() > 0 ? final_registers[0] : result;
            saved->gp[1] = final_registers.size() > 1 ? final_registers[1] : 0;
            for (size_t i = 0; i < 8; ++i) {
                size_t low = 40U + 2U * i;
                size_t high = low + 1U;
                if (low < final_registers.size()) {
                    saved->fp[2U * i] = final_registers[low];
                    saved->fp[2U * i + 1U] =
                        high < final_registers.size() ? final_registers[high] : 0;
                }
            }
        } else {
            saved->gp[0] = final_registers.size() > 0 ? final_registers[0] : result;
            saved->gp[2] = final_registers.size() > 2 ? final_registers[2] : 0;
#ifdef _WIN32
            constexpr size_t kFpReturnRegisters = 4;
#else
            constexpr size_t kFpReturnRegisters = 8;
#endif
            for (size_t i = 0; i < kFpReturnRegisters; ++i) {
                size_t low = 32U + 2U * i;
                size_t high = low + 1U;
                if (low < final_registers.size()) {
                    saved->fp[2U * i] = final_registers[low];
                    saved->fp[2U * i + 1U] =
                        high < final_registers.size() ? final_registers[high] : 0;
                }
            }
        }
    }

    // Redirects relocated function pointers in the loaded payload's data
    // sections (C++ vtables in .data.rel.ro / __DATA_CONST,__const / .rdata
    // and global callback tables in .data / __DATA,__data) to permanent JIT
    // callback trampolines. Native libraries (such as libstdc++'s std::thread
    // worker dispatcher) can then invoke virtual methods on scrubbed target
    // code asynchronously across threads, while VM-to-VM calls still resolve
    // directly back to the VM via resolve_vm_entry().
    void redirect_image_data_callbacks(const binary::BinaryInfo& info) const {
        if (program_ == nullptr || function_entries_ == nullptr) {
            return;
        }
        auto should_scan_section = [&](const binary::Section& section) -> bool {
            if (section.executable || section.size < sizeof(uint64_t)) {
                return false;
            }
            if (info.format == binary::Format::ELF) {
                return section.name == ".data.rel.ro" ||
                       section.name == ".data.rel.ro.local" ||
                       section.name == ".data";
            }
            if (info.format == binary::Format::MachO) {
                // __TEXT,__const has section.executable == true (from __TEXT
                // initprot), while __DATA_CONST,__const and __DATA,__data are
                // non-executable.
                return section.name == "__const" || section.name == "__data";
            }
            if (info.format == binary::Format::PE) {
                return section.name == ".rdata" || section.name == ".data";
            }
            return false;
        };

        constexpr size_t kChunkBytes = 4096;
        std::array<uint8_t, kChunkBytes> buffer{};
        for (const binary::Section& section : info.sections) {
            if (!should_scan_section(section) ||
                section.address < info.image_base) {
                continue;
            }
            uint64_t relative = section.address - info.image_base;
            if (relative > UINT64_MAX - image_base) {
                continue;
            }
            uint64_t start = image_base + relative;
            uint64_t align_pad = (8U - (start & 7U)) & 7U;
            if (align_pad >= section.size) {
                continue;
            }
            uint64_t cursor = start + align_pad;
            uint64_t remaining = (section.size - align_pad) & ~uint64_t{7};
            while (remaining >= sizeof(uint64_t)) {
                size_t chunk = static_cast<size_t>(
                    std::min<uint64_t>(remaining, kChunkBytes));
                chunk &= ~size_t{7};
                if (chunk < sizeof(uint64_t)) {
                    break;
                }
                platform::MemoryRegionInfo region;
                if (!platform::query_memory_region(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(cursor)),
                        &region) ||
                    !region.readable || region.executable) {
                    cursor += chunk;
                    remaining -= chunk;
                    continue;
                }
                uint64_t region_end = region.base + region.size;
                if (region_end <= cursor || cursor < region.base) {
                    cursor += chunk;
                    remaining -= chunk;
                    continue;
                }
                size_t readable = static_cast<size_t>(
                    std::min<uint64_t>(chunk, region_end - cursor));
                readable &= ~size_t{7};
                if (readable < sizeof(uint64_t)) {
                    cursor += chunk;
                    remaining -= chunk;
                    continue;
                }
                size_t copied = platform::safe_read_memory(
                    reinterpret_cast<const void*>(
                        static_cast<uintptr_t>(cursor)),
                    buffer.data(), readable);
                copied &= ~size_t{7};
                uint8_t* base = reinterpret_cast<uint8_t*>(
                    static_cast<uintptr_t>(cursor));
                for (size_t offset = 0; offset + sizeof(uint64_t) <= copied;
                     offset += sizeof(uint64_t)) {
                    uint64_t value = 0;
                    std::memcpy(&value, buffer.data() + offset, sizeof(value));
                    if (value < image_base) {
                        continue;
                    }
                    uint64_t image_offset = value - image_base;
                    auto it = function_entries_->find(image_offset);
                    if (it == function_entries_->end()) {
                        continue;
                    }
                    void* stub = ensure_callback_stub(
                        image_offset, it->second, /*allow_shared_page=*/true);
                    if (stub == nullptr) {
                        continue;
                    }
                    uint64_t stub_address = reinterpret_cast<uint64_t>(stub);
                    if (stub_address == value) {
                        continue;
                    }
                    uint8_t* slot = base + offset;
                    platform::MemoryWriteScope scope;
                    if (!platform::begin_memory_write(
                            slot, sizeof(uint64_t), &scope)) {
                        continue;
                    }
                    std::memcpy(slot, &stub_address, sizeof(stub_address));
                    platform::end_memory_write(scope);
                }
                cursor += readable;
                remaining -= readable;
            }
        }
    }

    ~HostNativeBridge() override {
        for (const CallbackPage& page : callback_pages_) {
            platform::free_executable_code(page.code, page.size);
        }
        if (native_call_stub_ != nullptr) {
            platform::free_executable_code(native_call_stub_, native_call_stub_size_);
        }
    }

    HostNativeBridge(const HostNativeBridge&) = delete;
    HostNativeBridge& operator=(const HostNativeBridge&) = delete;

private:
    struct CallbackPage {
        void* code = nullptr;
        size_t size = 0;
        size_t used = 0;
    };

    static constexpr size_t kCallbackStackSlotCount = 8;
    static constexpr size_t kCallbackStackBytes = 1U << 20;

    struct CallbackStackLease {
        const HostNativeBridge* owner = nullptr;
        uint8_t* data = nullptr;
        size_t size = 0;
        int slot = -1;
        std::vector<uint8_t> fallback;

        CallbackStackLease() = default;
        ~CallbackStackLease() { release(); }
        CallbackStackLease(const CallbackStackLease&) = delete;
        CallbackStackLease& operator=(const CallbackStackLease&) = delete;
        CallbackStackLease(CallbackStackLease&& other) noexcept {
            *this = std::move(other);
        }
        CallbackStackLease& operator=(CallbackStackLease&& other) noexcept {
            if (this != &other) {
                release();
                owner = other.owner;
                data = other.data;
                size = other.size;
                slot = other.slot;
                fallback = std::move(other.fallback);
                if (!fallback.empty()) {
                    data = fallback.data();
                    size = fallback.size();
                }
                other.owner = nullptr;
                other.data = nullptr;
                other.size = 0;
                other.slot = -1;
            }
            return *this;
        }
        void release() {
            if (owner != nullptr && slot >= 0) {
                owner->callback_stack_slots_.fetch_and(
                    ~(1U << static_cast<unsigned>(slot)),
                    std::memory_order_release);
            }
            owner = nullptr;
            data = nullptr;
            size = 0;
            slot = -1;
            fallback.clear();
        }
    };

    static size_t& thread_recursion_depth() {
        static thread_local size_t depth = 0;
        return depth;
    }

    uint64_t current_step_budget() const {
        uint64_t budget = remaining_steps_.load(std::memory_order_relaxed);
        if (budget == 0) {
            throw Error("VM execution exceeded its step budget");
        }
        return budget;
    }

    void consume_step_budget(uint64_t used_steps) const {
        uint64_t current = remaining_steps_.load(std::memory_order_relaxed);
        while (true) {
            uint64_t next = used_steps >= current ? 0 : current - used_steps;
            if (remaining_steps_.compare_exchange_weak(
                    current, next, std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                break;
            }
            if (current == 0) {
                break;
            }
        }
    }

    CallbackStackLease acquire_callback_stack() const {
        CallbackStackLease lease;
        lease.owner = this;
        const uint32_t all_slots =
            (1U << static_cast<unsigned>(kCallbackStackSlotCount)) - 1U;
        while (true) {
            uint32_t mask =
                callback_stack_slots_.load(std::memory_order_relaxed);
            uint32_t available = (~mask) & all_slots;
            if (available == 0) {
                break;
            }
            uint32_t bit = available & (~available + 1U);
            if ((callback_stack_slots_.fetch_or(
                     bit, std::memory_order_acquire) & bit) == 0) {
                int slot = 0;
                while ((bit >> (slot + 1)) != 0) {
                    ++slot;
                }
                lease.slot = slot;
                lease.data = callback_stack_arena_.get() +
                             static_cast<size_t>(slot) * kCallbackStackBytes;
                lease.size = kCallbackStackBytes;
                return lease;
            }
        }
        // Rare fallback for more concurrent callbacks than preallocated slots.
        lease.fallback.resize(kCallbackStackBytes, 0);
        lease.data = lease.fallback.data();
        lease.size = lease.fallback.size();
        return lease;
    }

    void propagate_guest_registers(std::vector<uint64_t>& destination,
                                   const std::vector<uint64_t>& source) const {
        auto copy_range = [&](size_t begin, size_t end) {
            size_t limit = std::min(end, std::min(destination.size(), source.size()));
            for (size_t i = begin; i < limit; ++i) {
                destination[i] = source[i];
            }
        };
        if (architecture_ == binary::Architecture::ARM_64) {
            copy_range(0, 32);    // x0..x30, SP
            copy_range(40, 104);  // v0..v31
        } else {
            copy_range(0, 16);    // RAX..R15
            copy_range(26, 27);   // FS/TLS base scratch
            copy_range(32, 64);   // XMM0..XMM15
        }
    }

    // Scans bounded non-executable data behind integer pointer arguments for
    // values naming translated instructions and temporarily replaces them
    // with callback trampolines. Read-only data pages (e.g. const callback
    // tables) are made writable for the duration of the native call.
    void patch_struct_callbacks(
        const uint64_t* candidates, size_t count,
        std::vector<StructPatch>& patches,
        std::vector<platform::MemoryWriteScope>& write_scopes) const {
        if (program_ == nullptr || function_entries_ == nullptr) {
            return;
        }
        constexpr uint64_t kScanBytes = 4096;
        std::array<uint8_t, static_cast<size_t>(kScanBytes)> scan_buffer{};
        for (size_t index = 0; index < count; ++index) {
            uint64_t candidate = candidates[index];
            if (candidate == 0) {
                continue;
            }
            platform::MemoryRegionInfo region;
            if (!platform::query_memory_region(
                    reinterpret_cast<const void*>(static_cast<uintptr_t>(candidate)),
                    &region) ||
                !region.readable || region.executable) {
                continue;
            }
            uint64_t region_end = region.base + region.size;
            if (region_end < region.base || candidate < region.base ||
                candidate >= region_end) {
                continue;
            }
            uint64_t available = region_end - candidate;
            uint64_t scan_length = std::min<uint64_t>(available, kScanBytes);
            size_t copied = platform::safe_read_memory(
                reinterpret_cast<const void*>(
                    static_cast<uintptr_t>(candidate)),
                scan_buffer.data(), static_cast<size_t>(scan_length));
            scan_length = std::min<uint64_t>(scan_length, copied);
            uint8_t* base =
                reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(candidate));
            for (uint64_t offset = 0; offset + sizeof(uint64_t) <= scan_length;
                 offset += sizeof(uint64_t)) {
                uint64_t value = 0;
                std::memcpy(&value, scan_buffer.data() + offset,
                            sizeof(value));
                if (value < image_base) {
                    continue;
                }
                uint64_t image_offset = value - image_base;
                auto it = function_entries_->find(image_offset);
                if (it == function_entries_->end()) {
                    continue;
                }
                void* stub = ensure_callback_stub(image_offset, it->second);
                if (stub == nullptr) {
                    continue;
                }
                uint64_t stub_address = reinterpret_cast<uint64_t>(stub);
                if (stub_address == value) {
                    continue;
                }
                uint8_t* slot = base + offset;
                bool already_patched = false;
                for (const StructPatch& patch : patches) {
                    if (patch.slot == slot) {
                        already_patched = true;
                        break;
                    }
                }
                if (already_patched) {
                    continue;
                }
                platform::MemoryWriteScope scope;
                if (!platform::begin_memory_write(slot, sizeof(uint64_t), &scope)) {
                    continue;
                }
                if (scope.address != nullptr) {
                    write_scopes.push_back(scope);
                }
                std::memcpy(slot, &stub_address, sizeof(stub_address));
                patches.push_back(StructPatch{slot, value, stub_address});
            }
        }
    }

    void restore_struct_callbacks(
        std::vector<StructPatch>& patches,
        std::vector<platform::MemoryWriteScope>& write_scopes) const {
        for (auto it = patches.rbegin(); it != patches.rend(); ++it) {
            if (it->slot == nullptr) {
                continue;
            }
            platform::MemoryRegionInfo region;
            if (!platform::query_memory_region(it->slot, &region) ||
                !region.readable || !region.writable) {
                continue;
            }
            uint64_t address =
                static_cast<uint64_t>(reinterpret_cast<uintptr_t>(it->slot));
            uint64_t region_end = region.base + region.size;
            if (region_end < region.base || address < region.base ||
                region_end - address < sizeof(uint64_t)) {
                continue;
            }
            uint64_t current = 0;
            std::memcpy(&current, it->slot, sizeof(current));
            if (current == it->stub) {
                std::memcpy(it->slot, &it->original, sizeof(it->original));
            }
        }
        patches.clear();
        for (auto it = write_scopes.rbegin(); it != write_scopes.rend(); ++it) {
            platform::end_memory_write(*it);
        }
        write_scopes.clear();
    }

    void* ensure_native_call_stub() const {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (native_call_stub_ != nullptr) {
            return native_call_stub_;
        }
        if (native_call_unavailable_) {
            return nullptr;
        }
#if !defined(__aarch64__) && !defined(_M_ARM64) && \
    !defined(__x86_64__) && !defined(_M_X64)
        native_call_unavailable_ = true;
        return nullptr;
#else
        std::vector<uint8_t> code;
        code.reserve(512);
        build_native_call_stub(code);
        constexpr size_t kPageSize = 4096;
        if (code.empty() || code.size() > kPageSize) {
            native_call_unavailable_ = true;
            return nullptr;
        }
        void* memory = platform::allocate_executable_code(kPageSize);
        if (memory == nullptr) {
            native_call_unavailable_ = true;
            return nullptr;
        }
        auto* bytes = static_cast<uint8_t*>(memory);
        for (size_t i = 0; i < code.size(); ++i) {
            bytes[i] = code[i];
        }
        platform::seal_executable_code(memory, kPageSize);
        native_call_stub_ = memory;
        native_call_stub_size_ = kPageSize;
        return memory;
#endif
    }

    bool resolve_vm_entry(uint64_t host_address, uint32_t* vm_entry) const {
        if (program_ == nullptr || function_entries_ == nullptr) {
            return false;
        }
        if (host_address >= image_base) {
            auto it = function_entries_->find(host_address - image_base);
            if (it != function_entries_->end()) {
                *vm_entry = it->second;
                return true;
            }
        }
        if (has_callback_stubs_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lock(state_mutex_);
            auto stub_it = callback_stub_entries_.find(host_address);
            if (stub_it != callback_stub_entries_.end()) {
                *vm_entry = stub_it->second;
                return true;
            }
        }
        return false;
    }

    uint64_t redirect_callback(uint64_t value) const {
        if (program_ == nullptr || function_entries_ == nullptr) {
            return value;
        }
        if (value < image_base) {
            return value;
        }
        uint64_t offset = value - image_base;
        auto it = function_entries_->find(offset);
        if (it == function_entries_->end()) {
            return value;
        }
        void* stub = ensure_callback_stub(offset, it->second);
        return stub == nullptr ? value : reinterpret_cast<uint64_t>(stub);
    }

    void* ensure_callback_stub(uint64_t image_offset, uint32_t vm_entry,
                               bool allow_shared_page = false) const {
        std::lock_guard<std::mutex> lock(state_mutex_);
        auto found = callback_stubs_.find(image_offset);
        if (found != callback_stubs_.end()) {
            return found->second;
        }
#if !defined(__aarch64__) && !defined(_M_ARM64) && \
    !defined(__x86_64__) && !defined(_M_X64)
        (void)vm_entry;
        (void)allow_shared_page;
        return nullptr;
#else
        constexpr size_t kStubStride = 512;
        constexpr size_t kSharedPageSize = 64U * 1024U;
#if defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
        constexpr size_t kDedicatedPageSize = 16U * 1024U;
#else
        constexpr size_t kDedicatedPageSize = 4096;
#endif
        // Share executable pages only during single-threaded load setup
        // (allow_shared_page == true). Lazy runtime stubs always get a fresh
        // dedicated page sealed once before publishing its address so active
        // executable pages are never rewritten or invalidated while concurrent
        // threads execute from them.
        const bool can_share_page = allow_shared_page;
        callback_targets_.push_back(CallbackTarget{this, vm_entry});
        const CallbackTarget* target = &callback_targets_.back();
        std::vector<uint8_t> code;
        code.reserve(kStubStride);
        build_callback_stub(code, target);
        if (code.size() > kStubStride) {
            callback_targets_.pop_back();
            throw Error("native callback stub exceeds slot stride");
        }

        CallbackPage* page = nullptr;
        if (can_share_page) {
            for (CallbackPage& candidate : callback_pages_) {
                if (candidate.used + kStubStride <= candidate.size) {
                    page = &candidate;
                    break;
                }
            }
        }
        uint8_t* destination = nullptr;
        if (page == nullptr) {
            size_t alloc_size =
                can_share_page ? kSharedPageSize : kDedicatedPageSize;
            void* memory = platform::allocate_executable_code(alloc_size);
            if (memory == nullptr) {
                callback_targets_.pop_back();
                return nullptr;
            }
            destination = static_cast<uint8_t*>(memory);
            for (size_t i = 0; i < code.size(); ++i) {
                destination[i] = code[i];
            }
            platform::seal_executable_code(memory, alloc_size);
            size_t used = can_share_page ? kStubStride : alloc_size;
            callback_pages_.push_back(CallbackPage{memory, alloc_size, used});
        } else {
            destination = static_cast<uint8_t*>(page->code) + page->used;
            platform::set_executable_code_writable(page->code, page->size, true);
            for (size_t i = 0; i < code.size(); ++i) {
                destination[i] = code[i];
            }
            platform::set_executable_code_writable(page->code, page->size, false);
            page->used += can_share_page ? kStubStride : page->size;
        }
        callback_stubs_.emplace(image_offset, destination);
        callback_stub_entries_.emplace(
            reinterpret_cast<uint64_t>(destination), vm_entry);
        has_callback_stubs_.store(true, std::memory_order_release);
        return destination;
#endif
    }

    binary::Architecture architecture_;
    const vm::Program* program_;
    const std::unordered_map<uint64_t, uint32_t>* function_entries_;
    mutable std::mutex state_mutex_;
    mutable std::atomic<uint64_t> remaining_steps_{50'000'000};
    mutable std::atomic<bool> has_callback_stubs_{false};
    mutable std::vector<CallbackPage> callback_pages_;
    mutable std::unordered_map<uint64_t, void*> callback_stubs_;
    mutable std::unordered_map<uint64_t, uint32_t> callback_stub_entries_;
    mutable std::deque<CallbackTarget> callback_targets_;
    mutable std::unique_ptr<uint8_t[]> callback_stack_arena_;
    mutable std::atomic<uint32_t> callback_stack_slots_{0};
    mutable void* native_call_stub_ = nullptr;
    mutable size_t native_call_stub_size_ = 0;
    mutable bool native_call_unavailable_ = false;
};

void dispatch_callback(CallbackTarget* target, CallbackSavedState* saved) {
    target->bridge->invoke_callback(target->vm_entry, saved);
}

// ---------------------------------------------------------------------------
// SDK runtime services (licensing, virtual files, protected string decryption)
// ---------------------------------------------------------------------------
// The target image links against sdk/tajimari_sdk.cpp stubs. Those stubs look
// up the exported `tajimari_sdk_dispatch` symbol in the shell executable and
// forward SDK API calls here. State lives in a heap allocation for the whole
// process so delayed callbacks can still call SDK APIs.

struct SdkRuntimeState {
    std::mutex mutex;
    bool active = false;
    bool has_license_secret = false;
    std::array<uint8_t, 32> license_secret{};
    bool has_license_public_key = false;
    std::array<uint8_t, 32> license_public_key{};
    license::Date build_date;
    std::chrono::steady_clock::time_point start_time{};
    bool has_serial = false;
    license::SerialData serial_data;
    std::string hwid;
    std::vector<runtime::VirtualFile> virtual_files;
    std::unordered_map<void*, size_t> decrypted_allocations;
};

SdkRuntimeState& sdk_runtime_state() {
    static auto* state = new SdkRuntimeState();
    return *state;
}

void configure_sdk_runtime(const runtime::Config& config) {
    SdkRuntimeState& state = sdk_runtime_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.active = true;
    state.has_license_secret = config.has_license_secret;
    state.license_secret = config.license_secret;
    state.has_license_public_key = config.has_license_public_key;
    state.license_public_key = config.license_public_key;
    state.build_date = config.build_date;
    state.virtual_files = config.virtual_files;
    state.start_time = std::chrono::steady_clock::now();
    state.hwid = license::current_hwid();
    state.has_serial = false;
    state.serial_data = license::SerialData{};
    state.serial_data.state = license::SERIAL_STATE_FLAG_INVALID;
    for (const auto& allocation : state.decrypted_allocations) {
        volatile uint8_t* bytes =
            reinterpret_cast<volatile uint8_t*>(allocation.first);
        for (size_t i = 0; i < allocation.second; ++i) {
            bytes[i] = 0;
        }
        delete[] reinterpret_cast<uint8_t*>(allocation.first);
    }
    state.decrypted_allocations.clear();
}

std::string sdk_read_cstring(uint64_t address, size_t max_length = 4096) {
    std::string result;
    if (address == 0) {
        return result;
    }
    uint64_t cursor = address;
    while (result.size() < max_length) {
        platform::MemoryRegionInfo region;
        if (!platform::query_memory_region(
                reinterpret_cast<const void*>(static_cast<uintptr_t>(cursor)),
                &region) ||
            !region.readable) {
            break;
        }
        uint64_t region_end = region.base + region.size;
        if (region_end <= cursor || region.base > cursor) {
            break;
        }
        size_t remaining = max_length - result.size();
        uint64_t available = region_end - cursor;
        size_t chunk = static_cast<size_t>(
            std::min<uint64_t>(remaining, std::min<uint64_t>(available, 256)));
        if (chunk == 0) {
            break;
        }
        uint8_t buffer[256];
        size_t copied = platform::safe_read_memory(
            reinterpret_cast<const void*>(static_cast<uintptr_t>(cursor)),
            buffer, chunk);
        if (copied == 0) {
            break;
        }
        for (size_t i = 0; i < copied; ++i) {
            if (buffer[i] == 0) {
                return result;
            }
            result.push_back(static_cast<char>(buffer[i]));
        }
        cursor += copied;
        if (copied < chunk) {
            break;
        }
    }
    return result;
}

void sdk_write_wide(TAJIMARI_SDK_WCHAR* destination, size_t capacity,
                    const std::string& text) {
    if (destination == nullptr || capacity == 0) {
        return;
    }
    size_t out = 0;
    auto emit = [&](uint16_t unit) {
        if (out + 1 < capacity) {
            destination[out++] = static_cast<TAJIMARI_SDK_WCHAR>(unit);
        }
    };
    size_t i = 0;
    while (i < text.size() && out + 1 < capacity) {
        uint8_t byte = static_cast<uint8_t>(text[i++]);
        uint32_t code_point = 0xFFFD;
        if (byte < 0x80) {
            code_point = byte;
        } else if ((byte & 0xE0) == 0xC0 && i < text.size()) {
            uint8_t b1 = static_cast<uint8_t>(text[i++]);
            code_point = ((byte & 0x1FU) << 6) | (b1 & 0x3FU);
        } else if ((byte & 0xF0) == 0xE0 && i + 1 < text.size()) {
            uint8_t b1 = static_cast<uint8_t>(text[i++]);
            uint8_t b2 = static_cast<uint8_t>(text[i++]);
            code_point = ((byte & 0x0FU) << 12) | ((b1 & 0x3FU) << 6) |
                         (b2 & 0x3FU);
        } else if ((byte & 0xF8) == 0xF0 && i + 2 < text.size()) {
            uint8_t b1 = static_cast<uint8_t>(text[i++]);
            uint8_t b2 = static_cast<uint8_t>(text[i++]);
            uint8_t b3 = static_cast<uint8_t>(text[i++]);
            code_point = ((byte & 0x07U) << 18) | ((b1 & 0x3FU) << 12) |
                         ((b2 & 0x3FU) << 6) | (b3 & 0x3FU);
        }
        if (code_point <= 0xFFFFU) {
            emit(static_cast<uint16_t>(code_point));
        } else {
            code_point -= 0x10000U;
            emit(static_cast<uint16_t>(0xD800U + (code_point >> 10)));
            emit(static_cast<uint16_t>(0xDC00U + (code_point & 0x3FFU)));
        }
    }
    destination[out] = 0;
}

uint64_t sdk_dispatch_impl(int opcode, uint64_t a, uint64_t b, uint64_t c,
                           uint64_t d) {
    (void)d;
    SdkRuntimeState& state = sdk_runtime_state();
    switch (opcode) {
        case TAJIMARI_SDK_OP_IS_PROTECTED: {
            std::lock_guard<std::mutex> lock(state.mutex);
            return state.active ? 1U : 0U;
        }
        case TAJIMARI_SDK_OP_IS_DEBUGGER:
            return platform::debugger_present() ? 1U : 0U;
        case TAJIMARI_SDK_OP_IS_VM:
            return platform::virtual_machine_present() ? 1U : 0U;
        case TAJIMARI_SDK_OP_IS_VALID_CRC:
            return 1U;
        case TAJIMARI_SDK_OP_MARKER:
            return 0U;
        case TAJIMARI_SDK_OP_DECRYPT_STRING: {
            if (a == 0 || b == 0 || b > (1U << 20)) {
                return 0;
            }
            std::vector<uint8_t> buffer(static_cast<size_t>(b));
            size_t copied = platform::safe_read_memory(
                reinterpret_cast<const void*>(static_cast<uintptr_t>(a)),
                buffer.data(), buffer.size());
            if (copied != buffer.size()) {
                return 0;
            }
            for (size_t i = 0; i < buffer.size(); ++i) {
                uint8_t mask = static_cast<uint8_t>(
                    0x5AU + static_cast<uint8_t>(i * 0x9DU) +
                    static_cast<uint8_t>(buffer.size() * 0x3DU));
                buffer[i] ^= mask;
            }
            uint8_t* plain = new uint8_t[buffer.size() + 2]();
            std::memcpy(plain, buffer.data(), buffer.size());
            std::lock_guard<std::mutex> lock(state.mutex);
            state.decrypted_allocations.emplace(plain, buffer.size() + 2);
            return reinterpret_cast<uint64_t>(plain);
        }
        case TAJIMARI_SDK_OP_FREE_STRING: {
            if (a == 0) {
                return 1;
            }
            std::lock_guard<std::mutex> lock(state.mutex);
            auto it = state.decrypted_allocations.find(
                reinterpret_cast<void*>(static_cast<uintptr_t>(a)));
            if (it == state.decrypted_allocations.end()) {
                return 0;
            }
            volatile uint8_t* bytes =
                reinterpret_cast<volatile uint8_t*>(it->first);
            for (size_t i = 0; i < it->second; ++i) {
                bytes[i] = 0;
            }
            delete[] reinterpret_cast<uint8_t*>(it->first);
            state.decrypted_allocations.erase(it);
            return 1;
        }
        case TAJIMARI_SDK_OP_SET_SERIAL: {
            std::string serial = sdk_read_cstring(a, 4096);
            std::lock_guard<std::mutex> lock(state.mutex);
            license::SerialData data;
            data.state = license::SERIAL_STATE_FLAG_INVALID;
            if (!serial.empty()) {
                auto elapsed = std::chrono::duration_cast<std::chrono::minutes>(
                    std::chrono::steady_clock::now() - state.start_time);
                int elapsed_minutes = static_cast<int>(elapsed.count());
                if (serial.rfind("TJE1.", 0) == 0) {
                    if (state.has_license_public_key) {
                        ed25519::PublicKey public_key{};
                        std::memcpy(public_key.data(),
                                    state.license_public_key.data(),
                                    public_key.size());
                        license::verify_serial_ed25519(
                            serial, public_key, state.hwid, state.build_date,
                            elapsed_minutes, data);
                    }
                } else if (state.has_license_secret) {
                    license::verify_serial(serial, state.license_secret,
                                           state.hwid, state.build_date,
                                           elapsed_minutes, data);
                }
            }
            state.serial_data = std::move(data);
            state.has_serial = true;
            return static_cast<uint64_t>(
                static_cast<uint32_t>(state.serial_data.state));
        }
        case TAJIMARI_SDK_OP_GET_SERIAL_STATE: {
            std::lock_guard<std::mutex> lock(state.mutex);
            if (!state.has_serial) {
                return static_cast<uint64_t>(static_cast<uint32_t>(
                    license::SERIAL_STATE_FLAG_INVALID));
            }
            if (state.serial_data.state == license::SERIAL_STATE_SUCCESS &&
                state.serial_data.running_time > 0) {
                auto elapsed =
                    std::chrono::duration_cast<std::chrono::minutes>(
                        std::chrono::steady_clock::now() - state.start_time);
                if (static_cast<int>(elapsed.count()) >=
                    state.serial_data.running_time) {
                    state.serial_data.state |=
                        license::SERIAL_STATE_FLAG_RUNNING_TIME_OVER;
                }
            }
            return static_cast<uint64_t>(
                static_cast<uint32_t>(state.serial_data.state));
        }
        case TAJIMARI_SDK_OP_GET_SERIAL_DATA: {
            if (a == 0 || b != sizeof(VMProtectSerialNumberData)) {
                return 0;
            }
            VMProtectSerialNumberData data{};
            {
                std::lock_guard<std::mutex> lock(state.mutex);
                const license::SerialData& serial = state.serial_data;
                data.nState = state.has_serial ? serial.state
                                               : license::SERIAL_STATE_FLAG_INVALID;
                if ((data.nState &
                     (license::SERIAL_STATE_FLAG_INVALID |
                      license::SERIAL_STATE_FLAG_BLACKLISTED)) == 0) {
                    sdk_write_wide(data.wUserName, 256, serial.user_name);
                    sdk_write_wide(data.wEMail, 256, serial.email);
                    data.dtExpire.wYear = serial.expire.year;
                    data.dtExpire.bMonth = serial.expire.month;
                    data.dtExpire.bDay = serial.expire.day;
                    data.dtMaxBuild.wYear = serial.max_build.year;
                    data.dtMaxBuild.bMonth = serial.max_build.month;
                    data.dtMaxBuild.bDay = serial.max_build.day;
                    data.bRunningTime = std::min<int>(
                        std::max<int>(serial.running_time, 0), 255);
                    data.nUserDataLength = static_cast<unsigned char>(
                        std::min<size_t>(serial.user_data.size(), 255));
                    if (data.nUserDataLength > 0) {
                        std::memcpy(data.bUserData, serial.user_data.data(),
                                    data.nUserDataLength);
                    }
                }
            }
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(a)),
                        &data, sizeof(data));
            return 1;
        }
        case TAJIMARI_SDK_OP_GET_HWID: {
            std::string hwid;
            {
                std::lock_guard<std::mutex> lock(state.mutex);
                hwid = state.hwid;
            }
            int size = static_cast<int32_t>(static_cast<uint32_t>(b));
            if (a != 0 && size == 0) {
                return 0;
            }
            int length = static_cast<int>(hwid.size());
            if (a != 0) {
                int copy = length;
                if (size > 0 && size - 1 < copy) {
                    copy = size - 1;
                }
                if (copy < 0) {
                    copy = 0;
                }
                char* destination =
                    reinterpret_cast<char*>(static_cast<uintptr_t>(a));
                if (copy > 0) {
                    std::memcpy(destination, hwid.data(),
                                static_cast<size_t>(copy));
                }
                if (size > 0) {
                    destination[copy] = 0;
                }
                return static_cast<uint64_t>(copy + 1);
            }
            return static_cast<uint64_t>(length + 1);
        }
        case TAJIMARI_SDK_OP_ACTIVATE_LICENSE: {
            std::string code = sdk_read_cstring(a, 8192);
            constexpr const char kPrefix[] = "TJACT.";
            if (code.rfind(kPrefix, 0) != 0) {
                return 6;  // ACTIVATION_BAD_CODE
            }
            std::string serial = code.substr(sizeof(kPrefix) - 1);
            int size = static_cast<int32_t>(static_cast<uint32_t>(c));
            if (b == 0 || size <= static_cast<int>(serial.size())) {
                return 1;  // ACTIVATION_SMALL_BUFFER
            }
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(b)),
                        serial.data(), serial.size());
            reinterpret_cast<char*>(static_cast<uintptr_t>(b))[serial.size()] = 0;
            return 0;  // ACTIVATION_OK
        }
        case TAJIMARI_SDK_OP_DEACTIVATE_LICENSE:
            return 0;
        case TAJIMARI_SDK_OP_OFFLINE_ACTIVATION: {
            std::string code = sdk_read_cstring(a, 8192);
            std::string reply = "TJACT." + code;
            int size = static_cast<int32_t>(static_cast<uint32_t>(c));
            if (b == 0 || size <= static_cast<int>(reply.size())) {
                return 1;
            }
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(b)),
                        reply.data(), reply.size());
            reinterpret_cast<char*>(static_cast<uintptr_t>(b))[reply.size()] = 0;
            return 0;
        }
        case TAJIMARI_SDK_OP_OFFLINE_DEACTIVATION: {
            std::string serial = sdk_read_cstring(a, 8192);
            std::string reply = "TJDACT." + serial;
            int size = static_cast<int32_t>(static_cast<uint32_t>(c));
            if (b == 0 || size <= static_cast<int>(reply.size())) {
                return 1;
            }
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(b)),
                        reply.data(), reply.size());
            reinterpret_cast<char*>(static_cast<uintptr_t>(b))[reply.size()] = 0;
            return 0;
        }
        case TAJIMARI_SDK_OP_VFILE_COUNT: {
            std::lock_guard<std::mutex> lock(state.mutex);
            return state.virtual_files.size();
        }
        case TAJIMARI_SDK_OP_VFILE_NAME: {
            std::lock_guard<std::mutex> lock(state.mutex);
            if (static_cast<int32_t>(static_cast<uint32_t>(a)) < 0 ||
                a >= state.virtual_files.size()) {
                return 0;
            }
            return reinterpret_cast<uint64_t>(
                state.virtual_files[static_cast<size_t>(a)].name.c_str());
        }
        case TAJIMARI_SDK_OP_VFILE_GET: {
            std::string name = sdk_read_cstring(a, 4096);
            std::lock_guard<std::mutex> lock(state.mutex);
            for (const runtime::VirtualFile& file : state.virtual_files) {
                if (file.name != name) {
                    continue;
                }
                if (b != 0) {
                    *reinterpret_cast<const void**>(
                        static_cast<uintptr_t>(b)) = file.data.data();
                }
                if (c != 0) {
                    *reinterpret_cast<size_t*>(
                        static_cast<uintptr_t>(c)) = file.data.size();
                }
                return 1;
            }
            return 0;
        }
        default:
            return 0;
    }
}

// State retained for the remainder of the shell process after the virtualized
// target's main() returns. Delayed callbacks (atexit handlers, destructors,
// signalled/background VM entries) must continue to resolve through the same
// bridge, VM program, argument array and mapped target image.
struct RetainedTargetRuntime {
    platform::LoadedImage image;
    targetvm::ParsedBundle bundle;
    std::unordered_map<uint64_t, uint32_t> function_entries;
    std::unique_ptr<HostNativeBridge> bridge;
    std::vector<std::string> arguments;
    std::vector<const char*> argument_pointers;
    std::vector<uint8_t> main_stack;
};

std::vector<std::unique_ptr<RetainedTargetRuntime>>& retained_target_runtimes() {
    // Intentionally never destroyed: C atexit/thread callbacks may run during
    // process termination after static destructors. The OS reclaims this state
    // when the shell process exits.
    static auto* runtimes =
        new std::vector<std::unique_ptr<RetainedTargetRuntime>>();
    return *runtimes;
}

int run_virtualized_target(const binary::BinaryInfo& info,
                           const std::vector<std::string>& arguments,
                           targetvm::ParsedBundle bundle,
                           const std::string& payload_path,
                           std::vector<uint64_t> init_offsets,
                           std::span<const uint8_t> payload_bytes,
                           bool import_protected) {
    auto runtime = std::make_unique<RetainedTargetRuntime>();
    runtime->image = platform::load_image(payload_path, info.image_base);
#if !defined(_WIN32)
    // The executable image is mapped; remove the plaintext payload file from
    // disk while the target VM keeps running.
    {
        std::error_code remove_error;
        std::filesystem::remove(payload_path, remove_error);
    }
#endif
    runtime->bundle = std::move(bundle);

    try {
        const vm::Program& program = runtime->bundle.program;
        std::unordered_map<uint64_t, uint32_t>& function_entries =
            runtime->function_entries;

        // Address map: image-relative offset -> VM instruction index. The
        // every-instruction map covers indirect calls and functions that were
        // not discovered as explicit entries, which matters once the original
        // machine code has been scrubbed from the payload.
        function_entries.reserve(runtime->bundle.entries.size() +
                                 runtime->bundle.instruction_map.size());
        for (const targetvm::BundleEntry& entry : runtime->bundle.entries) {
            function_entries[entry.image_offset] = entry.vm_entry;
        }
        for (const targetvm::BundleEntry& entry : runtime->bundle.instruction_map) {
            function_entries[entry.image_offset] = entry.vm_entry;
        }

        uint32_t entry_instruction = 0;
        if (info.format == binary::Format::MachO ||
            info.main_entry_point != 0) {
            uint64_t target_entry = info.main_entry_point != 0
                ? info.main_entry_point : info.entry_point;
            uint64_t entry_offset = target_entry - info.image_base;
            auto entry_it = function_entries.find(entry_offset);
            if (entry_it == function_entries.end()) {
                throw Error("target VM bundle has no entry for the target entry point");
            }
            entry_instruction = entry_it->second;
        } else {
            // Scrubbed, stripped ELFs erase _start along with .text, so main()
            // cannot be re-derived from the unpacked payload; use the entry
            // instruction recorded in the bundle program during packing.
            bool in_entries = false;
            for (const targetvm::BundleEntry& entry : runtime->bundle.entries) {
                if (entry.vm_entry == program.entry) {
                    in_entries = true;
                    break;
                }
            }
            if (!in_entries || program.entry >= program.instructions.size()) {
                throw Error("target VM bundle has no entry for the target entry point");
            }
            entry_instruction = program.entry;
        }

        // Retain copies of argv strings and the pointer array so deferred
        // callbacks can still read argc/argv after main() returns.
        runtime->arguments = arguments;
        runtime->argument_pointers.reserve(runtime->arguments.size());
        for (const std::string& argument : runtime->arguments) {
            runtime->argument_pointers.push_back(argument.c_str());
        }

        // Virtualized target stack memory. ARM64 SP is initialized to the top
        // of this buffer and decreases as the function creates frames. The
        // buffer stays in the retained runtime so deferred callbacks see the
        // same mapped stack memory.
        runtime->main_stack.assign(1U << 20, 0);
        uint64_t stack_top = reinterpret_cast<uint64_t>(
            runtime->main_stack.data() + runtime->main_stack.size());
        // ARM64 requires SP 16-byte aligned at function entry; x86-64 SysV
        // and Windows x64 expect RSP % 16 == 8 because a call pushed the
        // return address. The VM does not execute the original call
        // instruction, so synthesize the matching entry alignment.
        uint64_t stack_pointer = stack_top & ~uint64_t{15};
        if (info.architecture == binary::Architecture::X86_64) {
            stack_pointer = (stack_top & ~uint64_t{15}) - 8;
        }

        if (info.architecture == binary::Architecture::ARM_64) {
#if !defined(__aarch64__)
            throw Error("ARM64 target VM cannot run on this host architecture");
#else
            if (program.register_count < 37) {
                throw Error("ARM64 target VM program does not declare scratch registers");
            }
#endif
        } else if (info.architecture == binary::Architecture::X86_64) {
#if !defined(__x86_64__) && !defined(_M_X64)
            throw Error("x86-64 target VM cannot run on this host architecture");
#else
            if (program.register_count < 20) {
                throw Error("x86-64 target VM program does not declare scratch registers");
            }
#endif
        } else {
            throw Error("target VM execution supports ARM64 and x86-64 only");
        }

        if (info.format == binary::Format::ELF) {
            targetvm::fixup_loaded_elf_copy_relocations(
                payload_bytes, info, runtime->image.host_base);
        }

        if (import_protected) {
            targetvm::wipe_import_names(info, runtime->image.host_base);
        }

        runtime->bridge = std::make_unique<HostNativeBridge>(
            info.architecture, runtime->image.host_base, &program,
            &function_entries);
        runtime->bridge->redirect_image_data_callbacks(info);

        // The loader was prevented from calling scrubbed initializer code;
        // execute static initializers through the VM before main().
        ActiveVmStackScope stack_scope(runtime->main_stack.data(),
                                       runtime->main_stack.size());
        for (uint64_t init_offset : init_offsets) {
            auto init_it = function_entries.find(init_offset);
            if (init_it == function_entries.end()) {
                continue;
            }
            std::vector<uint64_t> init_registers(program.register_count, 0);
            if (info.architecture == binary::Architecture::ARM_64) {
#if defined(__aarch64__)
                init_registers[0] = runtime->arguments.size();
                init_registers[1] = reinterpret_cast<uint64_t>(
                    runtime->argument_pointers.data());
                init_registers[31] = stack_pointer;
                init_registers[32] = runtime->image.host_base;
                init_registers[33] = 0;
                init_registers[35] = 0;
                init_registers[36] = 8;
#endif
            } else {
#if defined(__x86_64__) || defined(_M_X64)
#ifdef _WIN32
                init_registers[1] = runtime->arguments.size();
                init_registers[2] = reinterpret_cast<uint64_t>(
                    runtime->argument_pointers.data());
#else
                init_registers[7] = runtime->arguments.size();
                init_registers[6] = reinterpret_cast<uint64_t>(
                    runtime->argument_pointers.data());
#endif
                init_registers[4] = stack_pointer;
                init_registers[16] = runtime->image.host_base;
                init_registers[19] = 0;
                if (init_registers.size() > 26) {
                    init_registers[26] = platform::thread_local_base();
                }
#endif
            }
            uint64_t init_steps = 0;
            vm::execute_from(program, init_it->second, init_registers, nullptr,
                             50'000'000, runtime->bridge.get(), nullptr,
                             &init_steps);
        }

        std::vector<uint64_t> registers(program.register_count, 0);
        if (info.architecture == binary::Architecture::ARM_64) {
#if defined(__aarch64__)
            registers[0] = runtime->arguments.size();  // x0 = argc (Mach-O LC_MAIN main)
            registers[1] = reinterpret_cast<uint64_t>(runtime->argument_pointers.data());
            registers[31] = stack_pointer;     // SP
            registers[32] = runtime->image.host_base;  // host image base / ADRP base
            // Translator scratch registers. execute_from starts at a function
            // label, so the setup instructions at VM index 0 are skipped.
            registers[33] = 0;                 // XZR scratch
            registers[35] = 0;                 // discard scratch
            registers[36] = 8;                 // LDP/STP second element offset
#endif
        } else {
#if defined(__x86_64__) || defined(_M_X64)
            // Mapping follows x86 register encoding: 0=RAX,1=RCX,2=RDX,3=RBX,
            // 4=RSP,5=RBP,6=RSI,7=RDI,8..15=R8..R15,16=host base scratch.
#ifdef _WIN32
            registers[1] = runtime->arguments.size();  // RCX = argc (Windows x64)
            registers[2] = reinterpret_cast<uint64_t>(runtime->argument_pointers.data());
#else
            registers[7] = runtime->arguments.size();  // RDI = argc (SysV)
            registers[6] = reinterpret_cast<uint64_t>(runtime->argument_pointers.data());
#endif
            registers[4] = stack_pointer;     // RSP
            registers[16] = runtime->image.host_base;  // host base scratch
            registers[19] = 0;                // zero-offset scratch
            if (registers.size() > 26) {
                registers[26] = platform::thread_local_base();
            }
#endif
        }

        uint64_t result = vm::execute_from(
            program, entry_instruction, registers, nullptr,
            50'000'000, runtime->bridge.get());

        // Keep the runtime, mapped image, bridge and callback trampolines alive
        // for atexit/global-destructor callbacks after main() returns.
        retained_target_runtimes().push_back(std::move(runtime));
        // ARM64 main returns in w0 / x0; the value is an integer exit status.
        uint32_t exit_word = static_cast<uint32_t>(result);
        return static_cast<int>(static_cast<int32_t>(exit_word));
    } catch (...) {
        platform::unload_image(runtime->image);
        throw;
    }
}

}  // namespace

int execute_packed(std::span<const uint8_t> self_image,
                   const std::vector<std::string>& argv) {
    auto footer_opt = pack::parse_footer(self_image);
    if (!footer_opt.has_value()) {
        throw Error("executable does not contain a Tajimari archive footer");
    }
    if ((footer_opt->flags & pack::FLAG_ANTI_DEBUG) != 0 &&
        platform::debugger_present()) {
        std::cerr << "Tajimari: debugger detected\n";
        return 1;
    }
    if ((footer_opt->flags & pack::FLAG_ANTI_VM) != 0 &&
        platform::virtual_machine_present()) {
        std::cerr << "Tajimari: virtual machine detected\n";
        return 1;
    }

    pack::Unpacked unpacked = pack::unpack(self_image);
    runtime::Extracted extracted = runtime::extract_config(unpacked.payload);
    unpacked.payload = std::move(extracted.payload);
    runtime::apply_payload_protection(unpacked.payload, extracted.config);
    binary::BinaryInfo info = binary::parse_binary(unpacked.payload);
    configure_sdk_runtime(extracted.config);

    std::string extension = ".bin";
    if (info.format == binary::Format::PE) {
        extension = ".exe";
    } else if (info.format == binary::Format::ELF) {
        extension = ".elf";
    } else if (info.format == binary::Format::MachO) {
        extension = ".macho";
    }

    std::string temp_directory = platform::make_temp_directory();
    std::string payload_path = temp_directory + "/payload" + extension;

    try {
        platform::write_file(payload_path, unpacked.payload);
        platform::make_executable(payload_path);
        if ((unpacked.footer.flags & pack::FLAG_SCRUBBED) != 0) {
            // Scrubbing the original user code invalidates the Mach-O code
            // signature on Apple Silicon; re-sign the temporary payload
            // ad-hoc so dyld accepts it (no-op on other platforms).
            platform::ad_hoc_sign(payload_path);
        }

        std::vector<std::string> child_arguments;
        child_arguments.reserve(argv.size());
        if (argv.empty()) {
            child_arguments.push_back(payload_path);
        } else {
            child_arguments.push_back(argv.front());  // preserve protected argv[0]
            for (size_t i = 1; i < argv.size(); ++i) {
                child_arguments.push_back(argv[i]);
            }
        }

        int exit_code = 0;
        if (!unpacked.target_vm_blob.empty() &&
            (info.format == binary::Format::MachO ||
             info.format == binary::Format::ELF ||
             info.main_entry_point != 0)) {
            targetvm::ParsedBundle bundle =
                targetvm::parse_bundle(unpacked.target_vm_blob);
            if ((unpacked.footer.flags & pack::FLAG_MEMORY_PROTECTED) != 0) {
                vm::seal_program(bundle.program, random_u64() | 1ULL);
            }
            std::vector<uint64_t> init_offsets =
                targetvm::init_function_offsets(unpacked.payload, info);
            exit_code = run_virtualized_target(
                info, child_arguments, std::move(bundle), payload_path,
                std::move(init_offsets), unpacked.payload,
                (unpacked.footer.flags & pack::FLAG_IMPORT_PROTECTED) != 0);
        } else {
            exit_code = platform::spawn_process(payload_path, child_arguments);
        }

        std::error_code error;
        std::filesystem::remove_all(temp_directory, error);
        return exit_code;
    } catch (...) {
        std::error_code error;
        std::filesystem::remove_all(temp_directory, error);
        throw;
    }
}

}  // namespace tajimari::shell

#if defined(_WIN32)
#define TAJIMARI_SDK_EXPORT extern "C" __declspec(dllexport)
#else
#define TAJIMARI_SDK_EXPORT extern "C" __attribute__((used, visibility("default")))
#endif

namespace tajimari::shell {
TAJIMARI_SDK_EXPORT uint64_t tajimari_sdk_dispatch(int opcode, uint64_t a,
                                                   uint64_t b, uint64_t c,
                                                   uint64_t d) {
    return sdk_dispatch_impl(opcode, a, b, c, d);
}
}  // namespace tajimari::shell
