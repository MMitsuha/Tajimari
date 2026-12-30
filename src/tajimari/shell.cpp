#include "tajimari/shell.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__)) && defined(_MSC_VER)
#include <intrin.h>
#endif

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/license.hpp"
#include "tajimari/mutator.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

#define TAJIMARI_SDK_IMPLEMENTATION
#include "tajimari_sdk.h"

namespace tajimari::shell {

namespace {

constexpr uint64_t kDefaultStepBudget = 50'000'000;
constexpr size_t kMaxRecursionDepth = 512;

// ARM64 native call fallback trampoline when JIT stub allocation is unavailable:
// loads target VM registers x0..x8 (x8 = AAPCS64 indirect result pointer),
// branches to host_address, and returns x0/x1.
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
        : [res0] "=r"(result0), [res1] "=r"(result1)
        : [regs] "r"(vm_registers), [addr] "r"(host_address)
        : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10",
          "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "cc",
          "memory");
    return {result0, result1};
}
#endif

class HostNativeBridge;

// Shared frame layout between generated callback trampolines and the C++
// dispatcher:
//   gp[0..15]  bytes 0..127   (target integer args + x30 in gp[9]; gp[10]
//                              holds host caller stack args pointer)
//   fp[0..15]  bytes 128..255 (low/high qword pairs for v0..v7 / xmm0..xmm7)
struct CallbackSavedState {
    uint64_t gp[16];
    uint64_t fp[16];
};
static_assert(sizeof(CallbackSavedState) == 256, "callback frame size");
static_assert(offsetof(CallbackSavedState, fp) == 128, "callback fp offset");

// Native invocation frame for the generated host-ABI trampoline. The trampoline
// switches SP to `stack_pointer` during the call so stack-passed arguments live
// in the VM's virtual stack directly.
struct NativeCallFrame {
    uint64_t address = 0;
    const uint64_t* gp_args = nullptr;
    const uint64_t* vec_args = nullptr;
    uint64_t* gp_out = nullptr;
    uint64_t* vec_out = nullptr;
    uint64_t stack_pointer = 0;
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    uint64_t stack_base = 0;
    uint64_t stack_limit = 0;
#endif
};
static_assert(offsetof(NativeCallFrame, address) == 0, "frame address offset");
static_assert(offsetof(NativeCallFrame, gp_args) == 8, "frame gp_args offset");
static_assert(offsetof(NativeCallFrame, vec_args) == 16, "frame vec_args offset");
static_assert(offsetof(NativeCallFrame, gp_out) == 24, "frame gp_out offset");
static_assert(offsetof(NativeCallFrame, vec_out) == 32, "frame vec_out offset");
static_assert(offsetof(NativeCallFrame, stack_pointer) == 40, "frame sp offset");
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
static_assert(offsetof(NativeCallFrame, stack_base) == 48, "frame stack_base offset");
static_assert(offsetof(NativeCallFrame, stack_limit) == 56, "frame stack_limit offset");
#endif

constexpr uint16_t kLockedVmIndex = 0xFFFFU;

struct VmTarget {
    uint16_t vm_index = 0;
    uint32_t vm_entry = 0;
};

struct CallbackTarget {
    const HostNativeBridge* bridge = nullptr;
    uint16_t vm_index = 0;
    uint32_t vm_entry = 0;
};

bool sdk_runtime_get_code_key(std::array<uint8_t, 32>* out);
bool verify_runtime_image_crc(bool check_file);
void dispatch_callback(CallbackTarget* target, CallbackSavedState* saved);

#if defined(__aarch64__) || defined(_M_ARM64) || \
    defined(__x86_64__) || defined(_M_X64)

#if defined(__aarch64__) || defined(_M_ARM64)
void arm64_mov_imm(std::vector<uint8_t>& code, uint8_t rd, uint64_t value) {
    append_u32(code, 0xD2800000U | (static_cast<uint32_t>(value & 0xFFFFU) << 5) |
                         rd);
    for (uint32_t hw = 1; hw < 4; ++hw) {
        uint16_t chunk =
            static_cast<uint16_t>((value >> (hw * 16U)) & 0xFFFFULL);
        if (chunk != 0) {
            append_u32(code, 0xF2800000U | (hw << 21) |
                                 (static_cast<uint32_t>(chunk) << 5) | rd);
        }
    }
}

void arm64_add_sub_imm(std::vector<uint8_t>& code, bool sub, uint8_t rd,
                       uint8_t rn, unsigned imm) {
    append_u32(code, (sub ? 0xD1000000U : 0x91000000U) |
                         ((static_cast<uint32_t>(imm) & 0xFFFU) << 10) |
                         (static_cast<uint32_t>(rn) << 5) | rd);
}

void arm64_mem_x(std::vector<uint8_t>& code, bool load, uint8_t rt, uint8_t rn,
                 unsigned offset) {
    append_u32(code, (load ? 0xF9400000U : 0xF9000000U) |
                         ((offset / 8U) << 10) |
                         (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_stp_x(std::vector<uint8_t>& code, uint8_t rt, uint8_t rt2,
                 uint8_t rn, unsigned offset) {
    append_u32(code, 0xA9000000U | (((offset / 8U) & 0x7FU) << 15) |
                         (static_cast<uint32_t>(rt2) << 10) |
                         (static_cast<uint32_t>(rn) << 5) | rt);
}

void arm64_pair_q0_q7(std::vector<uint8_t>& code, bool load, uint8_t rn,
                      unsigned base_offset) {
    const uint32_t op = load ? 0xAD400000U : 0xAD000000U;
    for (uint8_t q = 0; q < 8; q += 2) {
        unsigned off = base_offset + static_cast<unsigned>(q) * 16U;
        append_u32(code, op | (((off / 16U) & 0x7FU) << 15) |
                             (static_cast<uint32_t>(q + 1) << 10) |
                             (static_cast<uint32_t>(rn) << 5) | q);
    }
}

void arm64_blr(std::vector<uint8_t>& code, uint8_t rn) {
    append_u32(code, 0xD63F0000U | (static_cast<uint32_t>(rn) << 5));
}

void build_callback_stub(std::vector<uint8_t>& code,
                         const CallbackTarget* target) {
    const uint64_t dispatch_address = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(&dispatch_callback));
    // 256-byte frame: gp words 0..15 at 0..127, vector q0..q7 at 128..255.
    arm64_add_sub_imm(code, true, 31, 31, 256);
    for (uint8_t r = 0; r <= 8; ++r) {
        arm64_mem_x(code, false, r, 31, static_cast<unsigned>(r) * 8U);
    }
    arm64_mem_x(code, false, 30, 31, 72);
    arm64_pair_q0_q7(code, false, 31, 128);
    // Entry SP points at incoming stack arguments; preserve it in gp[10].
    arm64_add_sub_imm(code, false, 9, 31, 256);
    arm64_mem_x(code, false, 9, 31, 80);
    arm64_mov_imm(
        code, 0, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
    arm64_add_sub_imm(code, false, 1, 31, 0);  // x1 = &CallbackSavedState
    arm64_mov_imm(code, 16, dispatch_address);
    arm64_blr(code, 16);
    for (uint8_t r = 0; r <= 8; ++r) {
        arm64_mem_x(code, true, r, 31, static_cast<unsigned>(r) * 8U);
    }
    arm64_mem_x(code, true, 30, 31, 72);
    arm64_pair_q0_q7(code, true, 31, 128);
    arm64_add_sub_imm(code, false, 31, 31, 256);
    append_u32(code, 0xD65F03C0U);  // ret
}

void build_native_call_stub(std::vector<uint8_t>& code) {
    // void (NativeCallFrame* frame) with frame in x0. Save x19..x24/x30,
    // load target x0..x8 and q0..q7, switch SP to the VM virtual stack so
    // stack-passed arguments are visible to the native callee, then capture
    // x0/x1 and q0..q7 before restoring the host SP.
    arm64_add_sub_imm(code, true, 31, 31, 64);
    for (uint8_t r = 19; r <= 24; ++r) {
        arm64_mem_x(code, false, r, 31, static_cast<unsigned>(r - 19) * 8U);
    }
    arm64_mem_x(code, false, 30, 31, 48);
    for (uint8_t i = 0; i < 5; ++i) {
        arm64_mem_x(code, true, static_cast<uint8_t>(19 + i), 0,
                    static_cast<unsigned>(i) * 8U);
    }
    arm64_mem_x(code, true, 10, 0, 40);  // virtual stack pointer
    for (uint8_t r = 0; r <= 8; ++r) {
        arm64_mem_x(code, true, r, 20, static_cast<unsigned>(r) * 8U);
    }
    arm64_pair_q0_q7(code, true, 21, 0);
    arm64_add_sub_imm(code, false, 24, 31, 0);  // save host SP in x24
    arm64_add_sub_imm(code, false, 31, 10, 0);  // switch SP to virtual stack
    arm64_add_sub_imm(code, false, 9, 19, 0);   // x9 = target address
    arm64_blr(code, 9);
    arm64_add_sub_imm(code, false, 31, 24, 0);  // restore host SP
    arm64_stp_x(code, 0, 1, 22, 0);
    arm64_pair_q0_q7(code, false, 23, 0);
    for (uint8_t r = 19; r <= 24; ++r) {
        arm64_mem_x(code, true, r, 31, static_cast<unsigned>(r - 19) * 8U);
    }
    arm64_mem_x(code, true, 30, 31, 48);
    arm64_add_sub_imm(code, false, 31, 31, 64);
    append_u32(code, 0xD65F03C0U);  // ret
}
#else
void x86_emit_rex(std::vector<uint8_t>& code, bool wide, bool rex_r,
                  bool rex_b) {
    uint8_t rex = static_cast<uint8_t>(
        0x40U | (wide ? 0x08U : 0U) | (rex_r ? 0x04U : 0U) |
        (rex_b ? 0x01U : 0U));
    if (rex != 0x40U) {
        code.push_back(rex);
    }
}

void x86_emit_modrm_rsp(std::vector<uint8_t>& code, uint8_t reg,
                        uint32_t displacement) {
    const uint8_t mod = displacement <= 127U ? 0x44U : 0x84U;
    code.push_back(static_cast<uint8_t>(mod | ((reg & 7U) << 3)));
    code.push_back(0x24);
    if (displacement <= 127U) {
        code.push_back(static_cast<uint8_t>(displacement));
    } else {
        append_u32(code, displacement);
    }
}

void x86_mov_imm64(std::vector<uint8_t>& code, uint8_t reg, uint64_t value) {
    x86_emit_rex(code, true, false, reg >= 8);
    code.push_back(static_cast<uint8_t>(0xB8U + (reg & 7U)));
    append_u64(code, value);
}

#ifndef _WIN32
void x86_mov_imm32(std::vector<uint8_t>& code, uint8_t reg, uint32_t value) {
    x86_emit_rex(code, false, false, reg >= 8);
    code.push_back(static_cast<uint8_t>(0xB8U + (reg & 7U)));
    append_u32(code, value);
}
#endif

void x86_mov_rr(std::vector<uint8_t>& code, uint8_t dst, uint8_t src) {
    x86_emit_rex(code, true, src >= 8, dst >= 8);
    code.push_back(0x89);
    code.push_back(static_cast<uint8_t>(0xC0U | ((src & 7U) << 3) | (dst & 7U)));
}

void x86_mem_disp8(std::vector<uint8_t>& code, uint8_t opcode, uint8_t reg,
                   uint8_t base, uint8_t displacement) {
    x86_emit_rex(code, true, reg >= 8, base >= 8);
    code.push_back(opcode);
    code.push_back(static_cast<uint8_t>(0x40U | ((reg & 7U) << 3) | (base & 7U)));
    code.push_back(displacement);
}

void x86_rsp_op(std::vector<uint8_t>& code, uint8_t opcode, uint8_t reg,
                uint32_t displacement) {
    x86_emit_rex(code, true, reg >= 8, false);
    code.push_back(opcode);
    x86_emit_modrm_rsp(code, reg, displacement);
}

void x86_movdqu_rsp(std::vector<uint8_t>& code, uint8_t opcode, uint8_t xmm,
                    uint32_t displacement) {
    code.push_back(0xF3);
    x86_emit_rex(code, false, xmm >= 8, false);
    code.push_back(0x0F);
    code.push_back(opcode);
    x86_emit_modrm_rsp(code, xmm, displacement);
}

void x86_movdqu_disp8(std::vector<uint8_t>& code, uint8_t opcode, uint8_t xmm,
                      uint8_t base, uint8_t displacement) {
    code.push_back(0xF3);
    x86_emit_rex(code, false, xmm >= 8, base >= 8);
    code.push_back(0x0F);
    code.push_back(opcode);
    code.push_back(static_cast<uint8_t>(0x40U | ((xmm & 7U) << 3) | (base & 7U)));
    code.push_back(displacement);
}

void x86_push_pop(std::vector<uint8_t>& code, uint8_t base_op, uint8_t reg) {
    x86_emit_rex(code, false, false, reg >= 8);
    code.push_back(static_cast<uint8_t>(base_op + (reg & 7U)));
}

void x86_call_reg(std::vector<uint8_t>& code, uint8_t reg) {
    x86_emit_rex(code, false, false, reg >= 8);
    code.push_back(0xFF);
    code.push_back(static_cast<uint8_t>(0xD0U | (reg & 7U)));
}

void x86_rsp_imm32(std::vector<uint8_t>& code, uint8_t modrm, uint32_t amount) {
    code.push_back(0x48);
    code.push_back(0x81);
    code.push_back(modrm);
    append_u32(code, amount);
}

#ifdef _WIN32
void x86_gs_disp32(std::vector<uint8_t>& code, uint8_t opcode, uint8_t reg,
                   uint32_t displacement) {
    // GS:[disp32] in 64-bit mode uses SIB=0x25 (mod=00, rm=4, idx=4, base=5).
    code.push_back(0x65);
    x86_emit_rex(code, true, reg >= 8, false);
    code.push_back(opcode);
    code.push_back(static_cast<uint8_t>(0x04U | ((reg & 7U) << 3)));
    code.push_back(0x25);
    append_u32(code, displacement);
}
#endif

void build_callback_stub(std::vector<uint8_t>& code,
                         const CallbackTarget* target) {
    const uint64_t dispatch_address = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(&dispatch_callback));
#ifdef _WIN32
    constexpr uint32_t kFrameOffset = 32;  // caller shadow space at rsp..rsp+31
    constexpr uint32_t kAllocation = 296;
    constexpr uint32_t kStackArgsDisplacement = kAllocation + 40U;
    constexpr size_t kXmmArgs = 4;
    constexpr uint8_t kSavedGpRegs[] = {0, 1, 2, 8, 9, 10, 11};
#else
    constexpr uint32_t kFrameOffset = 0;
    constexpr uint32_t kAllocation = 264;
    constexpr uint32_t kStackArgsDisplacement = kAllocation + 8U;
    constexpr size_t kXmmArgs = 8;
    constexpr uint8_t kSavedGpRegs[] = {0, 1, 2, 6, 7, 8, 9, 10, 11};
#endif
    x86_rsp_imm32(code, 0xEC, kAllocation);  // sub rsp, kAllocation
    for (uint8_t reg : kSavedGpRegs) {
        x86_rsp_op(code, 0x89, reg, kFrameOffset + static_cast<uint32_t>(reg) * 8U);
    }
    for (size_t i = 0; i < kXmmArgs; ++i) {
        x86_movdqu_rsp(code, 0x7F, static_cast<uint8_t>(i),
                       kFrameOffset + 128U + static_cast<uint32_t>(i) * 16U);
    }
    x86_rsp_op(code, 0x8D, 0, kStackArgsDisplacement);  // lea rax, [rsp + args]
    x86_rsp_op(code, 0x89, 0, kFrameOffset + 96U);      // gp[12] = caller stack args
#ifdef _WIN32
    x86_mov_imm64(
        code, 1, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
    x86_rsp_op(code, 0x8D, 2, kFrameOffset);
#else
    x86_mov_imm64(
        code, 7, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)));
    x86_mov_rr(code, 6, 4);  // mov rsi, rsp
#endif
    x86_mov_imm64(code, 0, dispatch_address);
    x86_call_reg(code, 0);
    for (size_t i = 0; i < kXmmArgs; ++i) {
        x86_movdqu_rsp(code, 0x6F, static_cast<uint8_t>(i),
                       kFrameOffset + 128U + static_cast<uint32_t>(i) * 16U);
    }
    // Restore all saved caller-saved GP registers from `saved->gp[]` so
    // interprocedural register allocation (e.g. GCC -O3 -fipa-ra on static
    // helpers) sees exact post-callee register values instead of C++ clobbers.
    for (uint8_t reg : kSavedGpRegs) {
        x86_rsp_op(code, 0x8B, reg, kFrameOffset + static_cast<uint32_t>(reg) * 8U);
    }
    x86_rsp_imm32(code, 0xC4, kAllocation);         // add rsp, kAllocation
    code.push_back(0xC3);
}

void build_native_call_stub(std::vector<uint8_t>& code) {
    // void (NativeCallFrame* frame). Save callee-saved registers, populate
    // target ABI argument registers, switch RSP (and on Windows x64, NT_TIB
    // StackBase/StackLimit) to the VM virtual stack so stack-passed arguments,
    // shadow space, __chkstk, and SEH/C++ unwinding work cleanly, call, restore
    // host RSP/TIB, then capture integer and vector return registers.
#ifdef _WIN32
    constexpr uint8_t kFrameArgReg = 1;  // RCX
    // Include RAX (reg 0) so MSVC helpers such as __chkstk (size in RAX) and
    // __security_check_cookie (which preserves RAX) observe the VM's RAX.
    constexpr uint8_t kGpArgRegs[] = {1, 2, 8, 9, 0};
    constexpr uint8_t kXmmCount = 4;
    constexpr uint8_t kSavedRegs[] = {3, 12, 13, 14, 15};
#else
    constexpr uint8_t kFrameArgReg = 7;  // RDI
    constexpr uint8_t kGpArgRegs[] = {7, 6, 2, 1, 8, 9};
    constexpr uint8_t kXmmCount = 8;
    constexpr uint8_t kSavedRegs[] = {3, 12, 13};
#endif
    for (uint8_t reg : kSavedRegs) {
        x86_push_pop(code, 0x50, reg);
    }
    x86_mov_rr(code, 13, kFrameArgReg);    // r13 = frame
    x86_mem_disp8(code, 0x8B, 3, 13, 0);   // rbx = frame->address
    x86_mem_disp8(code, 0x8B, 10, 13, 8);  // r10 = frame->gp_args
    for (size_t i = 0; i < std::size(kGpArgRegs); ++i) {
        x86_mem_disp8(code, 0x8B, kGpArgRegs[i], 10,
                      static_cast<uint8_t>(i * 8U));
    }
    x86_mem_disp8(code, 0x8B, 11, 13, 16);  // r11 = frame->vec_args
    for (uint8_t i = 0; i < kXmmCount; ++i) {
        x86_movdqu_disp8(code, 0x6F, i, 11, static_cast<uint8_t>(i * 16U));
    }
#ifndef _WIN32
    x86_mov_imm32(code, 0, 8);              // SysV variadic vector count
#endif
    x86_mov_rr(code, 12, 4);                // r12 = host RSP
#ifdef _WIN32
    x86_gs_disp32(code, 0x8B, 14, 0x08);    // r14 = saved NT_TIB.StackBase
    x86_gs_disp32(code, 0x8B, 15, 0x10);    // r15 = saved NT_TIB.StackLimit
    x86_mem_disp8(code, 0x8B, 10, 13, 48);  // r10 = frame->stack_base
    x86_mem_disp8(code, 0x8B, 11, 13, 56);  // r11 = frame->stack_limit
    x86_gs_disp32(code, 0x89, 10, 0x08);    // NT_TIB.StackBase = virtual end
    x86_gs_disp32(code, 0x89, 11, 0x10);    // NT_TIB.StackLimit = virtual base
#endif
    x86_mem_disp8(code, 0x8B, 10, 13, 40);  // r10 = virtual SP
    x86_mov_rr(code, 4, 10);                // RSP = virtual SP
    x86_call_reg(code, 3);
    x86_mov_rr(code, 4, 12);                // restore host RSP
#ifdef _WIN32
    x86_gs_disp32(code, 0x89, 14, 0x08);    // restore NT_TIB.StackBase
    x86_gs_disp32(code, 0x89, 15, 0x10);    // restore NT_TIB.StackLimit
#endif
    x86_mem_disp8(code, 0x8B, 10, 13, 24);  // r10 = frame->gp_out
    x86_mem_disp8(code, 0x89, 0, 10, 0);    // gp_out[0] = RAX
    x86_mem_disp8(code, 0x89, 2, 10, 8);    // gp_out[1] = RDX
    x86_mem_disp8(code, 0x8B, 11, 13, 32);  // r11 = frame->vec_out
    for (uint8_t i = 0; i < kXmmCount; ++i) {
        x86_movdqu_disp8(code, 0x7F, i, 11, static_cast<uint8_t>(i * 16U));
    }
    for (size_t i = std::size(kSavedRegs); i > 0; --i) {
        x86_push_pop(code, 0x58, kSavedRegs[i - 1]);
    }
    code.push_back(0xC3);
}
#endif

#endif

bool query_readable_span(uint64_t address, bool require_non_exec,
                         bool require_writable, uint64_t* available_out) {
    platform::MemoryRegionInfo region;
    if (!platform::query_memory_region(
            reinterpret_cast<const void*>(static_cast<uintptr_t>(address)),
            &region) ||
        !region.readable || (require_non_exec && region.executable) ||
        (require_writable && !region.writable)) {
        return false;
    }
    const uint64_t region_end = region.base + region.size;
    if (region_end < region.base || address < region.base ||
        address >= region_end) {
        return false;
    }
    *available_out = region_end - address;
    return true;
}

void copy_regs_to_vec(const std::vector<uint64_t>& regs, size_t base,
                      uint64_t* dst, size_t vec_count) {
    for (size_t i = 0; i < vec_count; ++i) {
        const size_t low = base + 2U * i;
        if (low < regs.size()) {
            dst[2U * i] = regs[low];
            dst[2U * i + 1U] = (low + 1U < regs.size()) ? regs[low + 1U] : 0;
        }
    }
}

void copy_vec_to_regs(std::vector<uint64_t>& regs, size_t base,
                      const uint64_t* src, size_t vec_count) {
    for (size_t i = 0; i < vec_count * 2U; ++i) {
        if (base + i < regs.size()) {
            regs[base + i] = src[i];
        }
    }
}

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
        const uint64_t base =
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(data));
        active_vm_stack() = {base, base + static_cast<uint64_t>(size)};
    }
    ~ActiveVmStackScope() { active_vm_stack() = previous_; }
    ActiveVmStackScope(const ActiveVmStackScope&) = delete;
    ActiveVmStackScope& operator=(const ActiveVmStackScope&) = delete;

private:
    ActiveVmStack previous_;
};

class RecursionGuard {
public:
    RecursionGuard(size_t& depth, const char* overflow_message)
        : depth_(depth) {
        if (depth_ >= kMaxRecursionDepth) {
            throw Error(overflow_message);
        }
        ++depth_;
    }
    ~RecursionGuard() { --depth_; }
    RecursionGuard(const RecursionGuard&) = delete;
    RecursionGuard& operator=(const RecursionGuard&) = delete;

private:
    size_t& depth_;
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

    class StructPatchGuard {
    public:
        explicit StructPatchGuard(const HostNativeBridge& bridge)
            : bridge_(bridge) {
            patches.reserve(16);
            write_scopes.reserve(16);
        }
        ~StructPatchGuard() {
            bridge_.restore_struct_callbacks(patches, write_scopes);
        }
        StructPatchGuard(const StructPatchGuard&) = delete;
        StructPatchGuard& operator=(const StructPatchGuard&) = delete;

        std::vector<StructPatch> patches;
        std::vector<platform::MemoryWriteScope> write_scopes;

    private:
        const HostNativeBridge& bridge_;
    };

public:
    HostNativeBridge(
        binary::Architecture architecture, uint64_t host_base,
        const targetvm::ParsedBundle* bundle,
        const std::unordered_map<uint64_t, VmTarget>* function_entries,
        const std::unordered_map<uint64_t, VmTarget>* callback_entries,
        bool memory_protected = false)
        : architecture_(architecture),
          bundle_(bundle),
          function_entries_(function_entries),
          callback_entries_(callback_entries),
          memory_protected_(memory_protected) {
        image_base = host_base;
        callback_stack_arena_ = std::make_unique<uint8_t[]>(
            kCallbackStackSlotCount * kCallbackStackBytes);
    }

    // Resolves a VmTarget (regular VM instance 0..N-1 or kLockedVmIndex) to a
    // live vm::Program and instruction index, lazily decrypting Lock-to-Key
    // sub-bundles once a verified serial unlocks `code_key`.
    void resolve_program_for(VmTarget target, const vm::Program** prog_out,
                             uint32_t* entry_out) const {
        if (bundle_ == nullptr) {
            throw Error("VM bridge has no active target bundle");
        }
        if (target.vm_index != kLockedVmIndex) {
            if (target.vm_index >= bundle_->vm_count()) {
                throw Error("VM target instance index out of range");
            }
            const vm::Program& prog = bundle_->vm_for(target.vm_index);
            if (target.vm_entry >= prog.instructions.size()) {
                throw Error("VM target instruction index out of range");
            }
            *prog_out = &prog;
            *entry_out = target.vm_entry;
            return;
        }
        const uint32_t lock_idx = target.vm_entry;
        if (lock_idx >= bundle_->locked_functions.size()) {
            throw Error("locked function index out of range");
        }
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (auto it = unlocked_bundles_.find(lock_idx);
            it != unlocked_bundles_.end()) {
            *prog_out = &it->second->program;
            *entry_out = it->second->entries[0].vm_entry;
            return;
        }
        std::array<uint8_t, 32> code_key{};
        if (!sdk_runtime_get_code_key(&code_key)) {
            throw Error("locked function requires a valid license serial");
        }
        const targetvm::LockedFunction& lf = bundle_->locked_functions[lock_idx];
        std::vector<uint8_t> plain = lf.encrypted_bundle;
        const std::array<uint8_t, 32> fn_key =
            targetvm::derive_locked_function_key(code_key, lf.image_offset);
        crypto::decrypt_bytes(plain, fn_key, lf.nonce);
        auto parsed = std::make_unique<targetvm::ParsedBundle>(
            targetvm::parse_bundle(plain));
        if (parsed->entries.empty() || parsed->program.instructions.empty()) {
            throw Error("decrypted locked function bundle is empty");
        }
        if (memory_protected_) {
            vm::seal_program(parsed->program, random_u64() | 1ULL);
        }
        const vm::Program* prog_ptr = &parsed->program;
        const uint32_t entry_pc = parsed->entries[0].vm_entry;
        unlocked_bundles_.emplace(lock_idx, std::move(parsed));
        *prog_out = prog_ptr;
        *entry_out = entry_pc;
    }

    void invoke(uint64_t host_address,
                std::vector<uint64_t>& registers) const override {
        if (memory_protected_ &&
            ((crc_check_counter_.fetch_add(1, std::memory_order_relaxed) & 1023U) == 1023U)) {
            if (!verify_runtime_image_crc(/*check_file=*/false)) {
#ifndef TAJIMARI_STUB_BUILD
                std::cerr << "Tajimari runtime error: live memory CRC mismatch\n";
#endif
                std::_Exit(1);
            }
        }
        // If the call target is a virtualized/locked user function (or one of
        // our callback trampolines patched into a vtable/data table), execute
        // its VM entry directly instead of taking a native detour.
        VmTarget vm_target{};
        if (resolve_vm_entry(host_address, &vm_target)) {
            const vm::Program* target_program = nullptr;
            uint32_t entry_pc = 0;
            resolve_program_for(vm_target, &target_program, &entry_pc);
            RecursionGuard guard(thread_recursion_depth(),
                                 "VM native bridge recursion depth exceeded");
            const uint64_t budget = current_step_budget();
            std::vector<uint64_t> callee_registers;
            uint64_t used_steps = 0;
            // x86-64 CALL pushes a return address that the VM does not emulate
            // as a native call. Synthesize the 8-byte return slot so the callee
            // sees RSP % 16 == 8 and stack args at RSP+8, then restore RSP.
            uint64_t caller_rsp = 0;
            if (architecture_ == binary::Architecture::X86_64 &&
                registers.size() > 4 && registers[4] > 8) {
                caller_rsp = registers[4];
                registers[4] = caller_rsp - 8;
            }
            const size_t init_count = std::min<size_t>(
                registers.size(), target_program->register_count);
            const uint64_t result = vm::execute_from(
                *target_program, entry_pc,
                std::span<const uint64_t>(registers.data(), init_count),
                nullptr, budget, this, &callee_registers, &used_steps);
            consume_step_budget(used_steps);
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
            const uint64_t stack_pointer =
                registers.size() > 31 ? registers[31] : 0;
            if (stack_pointer == 0) {
                throw Error("ARM64 native call requires a valid target SP");
            }
            std::array<uint64_t, 9> gp_args{};
            for (size_t i = 0; i < 8; ++i) {
                gp_args[i] = redirect_callback(registers[i]);
            }
            gp_args[8] = registers[8];  // AAPCS64 indirect result pointer

            alignas(16) std::array<uint64_t, 16> vec_args{};
            copy_regs_to_vec(registers, 40, vec_args.data(), 8);
            std::array<uint64_t, 2> gp_out{};
            alignas(16) std::array<uint64_t, 16> vec_out{};
            NativeCallFrame frame{host_address, gp_args.data(), vec_args.data(),
                                  gp_out.data(), vec_out.data(), stack_pointer};

            StructPatchGuard patch_guard(*this);
            patch_struct_callbacks(gp_args.data(), 8, patch_guard.patches,
                                   patch_guard.write_scopes);
            if (void* native_stub = ensure_native_call_stub();
                native_stub != nullptr) {
                reinterpret_cast<void (*)(NativeCallFrame*)>(native_stub)(
                    &frame);
                registers[0] = gp_out[0];
                registers[1] = gp_out[1];
                copy_vec_to_regs(registers, 40, vec_out.data(), 8);
            } else {
#if defined(__aarch64__) && !defined(_WIN32)
                std::vector<uint64_t> call_registers = registers;
                std::copy_n(gp_args.begin(), 8, call_registers.begin());
                auto result =
                    invoke_arm64_native(host_address, call_registers.data());
                registers[0] = result[0];
                registers[1] = result[1];
#else
                using Function =
                    uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t,
                                 uint64_t, uint64_t, uint64_t, uint64_t);
                registers[0] = reinterpret_cast<Function>(host_address)(
                    gp_args[0], gp_args[1], gp_args[2], gp_args[3], gp_args[4],
                    gp_args[5], gp_args[6], gp_args[7]);
#endif
            }
            return;
        }

        if (architecture_ == binary::Architecture::X86_64) {
            if (registers.size() < 10) {
                throw Error("x86-64 native call needs at least 10 VM registers");
            }
            const uint64_t stack_pointer = registers[4];
            if (stack_pointer == 0) {
                throw Error("x86-64 native call requires a valid target SP");
            }
            alignas(16) std::array<uint64_t, 16> vec_args{};
            copy_regs_to_vec(registers, 32, vec_args.data(), 8);
            std::array<uint64_t, 2> gp_out{};
            alignas(16) std::array<uint64_t, 16> vec_out{};

#ifdef _WIN32
            // Windows x64: RCX, RDX, R8, R9 plus raw RAX (for __chkstk and
            // __security_check_cookie); return RAX/XMM0..XMM3 (leave
            // callee-saved XMM6..XMM15 untouched).
            constexpr size_t kGpArgIndices[] = {1, 2, 8, 9, 0};
            constexpr size_t kCallbackArgCount = 4;
            constexpr size_t kXmmCount = 4;
#else
            // SysV x86-64: RDI, RSI, RDX, RCX, R8, R9; return RAX:RDX, XMM0..7.
            constexpr size_t kGpArgIndices[] = {7, 6, 2, 1, 8, 9};
            constexpr size_t kCallbackArgCount = 6;
            constexpr size_t kXmmCount = 8;
#endif
            std::array<uint64_t, std::size(kGpArgIndices)> gp_args{};
            for (size_t i = 0; i < gp_args.size(); ++i) {
                gp_args[i] =
                    i < kCallbackArgCount
                        ? redirect_callback(registers[kGpArgIndices[i]])
                        : registers[kGpArgIndices[i]];
            }
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
            auto read_teb_qword = [](uint32_t offset) -> uint64_t {
#if defined(_MSC_VER)
                return __readgsqword(offset);
#else
                uint64_t value = 0;
                if (offset == 0x08) {
                    __asm__ __volatile__("movq %%gs:0x08, %0" : "=r"(value));
                } else {
                    __asm__ __volatile__("movq %%gs:0x10, %0" : "=r"(value));
                }
                return value;
#endif
            };
            uint64_t tib_stack_base = read_teb_qword(0x08);
            uint64_t tib_stack_limit = read_teb_qword(0x10);
            const ActiveVmStack vm_stack = active_vm_stack();
            if (vm_stack.end > vm_stack.base &&
                stack_pointer >= vm_stack.base &&
                stack_pointer <= vm_stack.end) {
                tib_stack_base = vm_stack.end;
                tib_stack_limit = vm_stack.base;
            } else {
                platform::MemoryRegionInfo sp_region;
                if (platform::query_memory_region(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(stack_pointer)),
                        &sp_region) &&
                    sp_region.writable && sp_region.size > 0) {
                    tib_stack_limit = sp_region.base;
                    tib_stack_base = sp_region.base + sp_region.size;
                }
            }
            NativeCallFrame frame{host_address, gp_args.data(), vec_args.data(),
                                  gp_out.data(), vec_out.data(), stack_pointer,
                                  tib_stack_base, tib_stack_limit};
#else
            NativeCallFrame frame{host_address, gp_args.data(), vec_args.data(),
                                  gp_out.data(), vec_out.data(), stack_pointer};
#endif

            StructPatchGuard patch_guard(*this);
            patch_struct_callbacks(gp_args.data(), kCallbackArgCount,
                                   patch_guard.patches,
                                   patch_guard.write_scopes);
#ifdef _WIN32
            patch_stack_arg_callbacks(stack_pointer + 0x20, 64,
                                      patch_guard.patches,
                                      patch_guard.write_scopes);
#endif
            if (void* native_stub = ensure_native_call_stub();
                native_stub != nullptr) {
                reinterpret_cast<void (*)(NativeCallFrame*)>(native_stub)(
                    &frame);
                registers[0] = gp_out[0];
                if (registers.size() > 2) {
#ifdef _WIN32
                    if (gp_out[1] != gp_args[1]) {
                        registers[2] = gp_out[1];
                    }
#else
                    registers[2] = gp_out[1];
#endif
                }
                copy_vec_to_regs(registers, 32, vec_out.data(), kXmmCount);
            } else {
#ifdef _WIN32
                using Function =
                    uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t);
                registers[0] = reinterpret_cast<Function>(host_address)(
                    gp_args[0], gp_args[1], gp_args[2], gp_args[3]);
#else
                struct NativePair {
                    uint64_t first = 0;
                    uint64_t second = 0;
                };
                using Function = NativePair (*)(uint64_t, uint64_t, uint64_t,
                                                uint64_t, uint64_t, uint64_t);
                NativePair result = reinterpret_cast<Function>(host_address)(
                    gp_args[0], gp_args[1], gp_args[2], gp_args[3], gp_args[4],
                    gp_args[5]);
                registers[0] = result.first;
                registers[2] = result.second;
#endif
            }
            return;
        }

        throw Error("native calls are supported only on ARM64 and x86-64 hosts");
    }

    // Invoked from a generated native callback trampoline when a native
    // library calls a virtualized or locked function pointer.
    void invoke_callback(uint16_t vm_index, uint32_t vm_entry,
                         CallbackSavedState* saved) const {
        if (bundle_ == nullptr || function_entries_ == nullptr ||
            saved == nullptr) {
            throw Error("VM native callback invoked without an active VM program");
        }
        const vm::Program* target_program = nullptr;
        uint32_t entry_pc = 0;
        resolve_program_for(VmTarget{vm_index, vm_entry}, &target_program,
                            &entry_pc);
        RecursionGuard guard(thread_recursion_depth(),
                             "VM native callback recursion depth exceeded");
        if (architecture_ == binary::Architecture::ARM_64) {
            if (target_program->register_count < 37) {
                throw Error(
                    "ARM64 callback VM program does not declare scratch registers");
            }
        } else if (architecture_ == binary::Architecture::X86_64) {
            if (target_program->register_count < 20) {
                throw Error(
                    "x86-64 callback VM program does not declare scratch registers");
            }
        } else {
            throw Error(
                "native callbacks are supported only on ARM64 and x86-64 hosts");
        }

        const uint64_t budget = current_step_budget();
        CallbackStackLease stack(*this);

        // Copy incoming stack-passed arguments from the host caller's stack
        // into a VM stack layout matching the target ABI (ARM64 at SP+0, SysV
        // at SP+8, Windows x64 at SP+40). Read in 4 KiB page-bounded chunks via
        // safe_read_memory so guard pages stop cleanly without SIGSEGV.
        constexpr size_t kCallbackStackArgumentBytes = 64 * 1024;
        const uint64_t host_stack_args =
            architecture_ == binary::Architecture::ARM_64 ? saved->gp[10]
                                                          : saved->gp[12];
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
                have_bounds =
                    query_readable_span(host_stack_args, false, false, &available);
            }
            if (have_bounds) {
                // Stage reads at stack.data[0..max_copy) so temporary bytes
                // cannot overlap the aligned target frame near stack_end.
                size_t max_copy = std::min<size_t>(
                    static_cast<size_t>(
                        std::min<uint64_t>(available, kCallbackStackArgumentBytes)),
                    (stack.size - 128) / 2);
                constexpr size_t kGuardChunkBytes = 4096;
                while (copied_stack_args < max_copy) {
                    const uint64_t cursor = host_stack_args + copied_stack_args;
                    const size_t to_page_end = static_cast<size_t>(
                        kGuardChunkBytes - (cursor & (kGuardChunkBytes - 1U)));
                    const size_t chunk =
                        std::min(max_copy - copied_stack_args, to_page_end);
                    const size_t got = platform::safe_read_memory(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(cursor)),
                        stack.data + copied_stack_args, chunk);
                    copied_stack_args += got;
                    if (got < chunk) break;
                }
            }
        }

        const uint64_t stack_base = reinterpret_cast<uint64_t>(stack.data);
        const uint64_t stack_end = stack_base + stack.size;
        uint64_t stack_pointer = stack_end;
        size_t stack_argument_offset = 0;
        if (architecture_ == binary::Architecture::ARM_64) {
            stack_pointer = (stack_end >= copied_stack_args
                                 ? stack_end - copied_stack_args
                                 : stack_end) &
                            ~uint64_t{15};
        } else {
#ifdef _WIN32
            stack_argument_offset = 40;
#else
            stack_argument_offset = 8;
#endif
            const uint64_t needed = stack_argument_offset + copied_stack_args;
            stack_pointer = stack_end >= needed ? stack_end - needed : stack_end;
            while ((stack_pointer & 0xFU) != 8U &&
                   stack_pointer > stack_base + 16U) {
                --stack_pointer;
            }
        }
        const size_t stack_top_offset =
            static_cast<size_t>(stack_pointer - stack_base);
        std::fill(stack.data + stack_top_offset, stack.data + stack.size, 0);
        if (copied_stack_args > 0 &&
            stack_top_offset + stack_argument_offset + copied_stack_args <=
                stack.size) {
            std::memcpy(stack.data + stack_top_offset + stack_argument_offset,
                        stack.data, copied_stack_args);
        }

        std::vector<uint64_t> registers(target_program->register_count, 0);
        if (architecture_ == binary::Architecture::ARM_64) {
            for (size_t i = 0; i < 9; ++i) {
                registers[i] = saved->gp[i];
            }
            registers[31] = stack_pointer;
            registers[32] = image_base;
            registers[33] = 0;
            registers[35] = 0;
            registers[36] = 8;
            copy_vec_to_regs(registers, 40, saved->fp, 8);
        } else {
#ifdef _WIN32
            constexpr size_t kSavedGpRegs[] = {0, 1, 2, 8, 9, 10, 11};
            constexpr size_t kFpArgCount = 4;
#else
            constexpr size_t kSavedGpRegs[] = {0, 1, 2, 6, 7, 8, 9, 10, 11};
            constexpr size_t kFpArgCount = 8;
#endif
            for (size_t reg : kSavedGpRegs) {
                registers[reg] = saved->gp[reg];
            }
            registers[4] = stack_pointer;
            registers[16] = image_base;
            registers[19] = 0;
            if (registers.size() > 26) {
                registers[26] = platform::thread_local_base();
            }
            copy_vec_to_regs(registers, 32, saved->fp, kFpArgCount);
        }

        std::vector<uint64_t> final_registers;
        uint64_t used_steps = 0;
        uint64_t result = 0;
        {
            ActiveVmStackScope stack_scope(stack.data, stack.size);
            result = vm::execute_from(*target_program, entry_pc, registers,
                                      nullptr, budget, this, &final_registers,
                                      &used_steps);
        }
        consume_step_budget(used_steps);

        saved->gp[0] = !final_registers.empty() ? final_registers[0] : result;
        if (architecture_ == binary::Architecture::ARM_64) {
            for (size_t reg = 1; reg <= 8; ++reg) {
                if (reg < final_registers.size()) {
                    saved->gp[reg] = final_registers[reg];
                }
            }
            copy_regs_to_vec(final_registers, 40, saved->fp, 8);
        } else {
#ifdef _WIN32
            constexpr size_t kSavedGpRegsOut[] = {1, 2, 8, 9, 10, 11};
            constexpr size_t kFpRetCount = 4;
#else
            constexpr size_t kSavedGpRegsOut[] = {1, 2, 6, 7, 8, 9, 10, 11};
            constexpr size_t kFpRetCount = 8;
#endif
            for (size_t reg : kSavedGpRegsOut) {
                if (reg < final_registers.size()) {
                    saved->gp[reg] = final_registers[reg];
                }
            }
            copy_regs_to_vec(final_registers, 32, saved->fp, kFpRetCount);
        }
    }

    // Redirects relocated function pointers in the loaded payload's data
    // sections (C++ vtables and global callback tables) to permanent JIT
    // callback trampolines so native libraries (e.g. std::thread) can invoke
    // virtual methods on scrubbed target code asynchronously across threads.
    void redirect_image_data_callbacks(const binary::BinaryInfo& info) const {
        if (bundle_ == nullptr || function_entries_ == nullptr ||
            function_entries_->empty()) {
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
            const uint64_t relative = section.address - info.image_base;
            if (relative > UINT64_MAX - image_base) {
                continue;
            }
            const uint64_t start = image_base + relative;
            const uint64_t align_pad = (8U - (start & 7U)) & 7U;
            if (align_pad >= section.size) {
                continue;
            }
            uint64_t cursor = start + align_pad;
            uint64_t remaining = (section.size - align_pad) & ~uint64_t{7};
            while (remaining >= sizeof(uint64_t)) {
                const size_t chunk =
                    static_cast<size_t>(std::min<uint64_t>(remaining, kChunkBytes)) &
                    ~size_t{7};
                if (chunk < sizeof(uint64_t)) break;

                uint64_t available = 0;
                if (!query_readable_span(cursor, true, false, &available)) {
                    cursor += chunk;
                    remaining -= chunk;
                    continue;
                }
                const size_t readable =
                    static_cast<size_t>(std::min<uint64_t>(chunk, available)) &
                    ~size_t{7};
                if (readable < sizeof(uint64_t)) {
                    cursor += chunk;
                    remaining -= chunk;
                    continue;
                }
                const size_t copied =
                    platform::safe_read_memory(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(cursor)),
                        buffer.data(), readable) &
                    ~size_t{7};
                auto* base =
                    reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(cursor));
                for (size_t offset = 0; offset + sizeof(uint64_t) <= copied;
                     offset += sizeof(uint64_t)) {
                    uint64_t value = 0;
                    std::memcpy(&value, buffer.data() + offset, sizeof(value));
                    uint64_t stub_address = 0;
                    if (!lookup_stub_for_pointer(value, /*allow_shared_page=*/true,
                                                 &stub_address)) {
                        continue;
                    }
                    uint8_t* slot = base + offset;
                    platform::MemoryWriteScope scope;
                    if (platform::begin_memory_write(slot, sizeof(uint64_t),
                                                     &scope)) {
                        std::memcpy(slot, &stub_address, sizeof(stub_address));
                        platform::end_memory_write(scope);
                    }
                }
                cursor += readable;
                remaining -= readable;
            }
        }
    }

    uint64_t create_entry_trampoline(uint64_t image_offset,
                                     VmTarget target) const {
        void* stub = ensure_callback_stub(image_offset, target,
                                          /*allow_shared_page=*/true);
        return stub != nullptr ? reinterpret_cast<uint64_t>(stub) : 0;
    }

    ~HostNativeBridge() override {
        for (const CallbackPage& page : callback_pages_) {
            platform::free_executable_code(page.code, page.size);
        }
        if (native_call_stub_ != nullptr) {
            platform::free_executable_code(native_call_stub_,
                                           native_call_stub_size_);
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

    class CallbackStackLease {
    public:
        explicit CallbackStackLease(const HostNativeBridge& owner)
            : owner_(&owner) {
            constexpr uint32_t kAllSlots =
                (1U << static_cast<unsigned>(kCallbackStackSlotCount)) - 1U;
            while (true) {
                const uint32_t mask = owner_->callback_stack_slots_.load(
                    std::memory_order_relaxed);
                const uint32_t available = (~mask) & kAllSlots;
                if (available == 0) break;
                const uint32_t bit = available & (~available + 1U);
                if ((owner_->callback_stack_slots_.fetch_or(
                         bit, std::memory_order_acquire) &
                     bit) == 0) {
                    int slot = 0;
                    while ((bit >> (slot + 1)) != 0) ++slot;
                    slot_ = slot;
                    data = owner_->callback_stack_arena_.get() +
                           static_cast<size_t>(slot) * kCallbackStackBytes;
                    size = kCallbackStackBytes;
                    return;
                }
            }
            // Rare fallback for more concurrent callbacks than preallocated slots.
            fallback_.resize(kCallbackStackBytes, 0);
            data = fallback_.data();
            size = fallback_.size();
        }

        ~CallbackStackLease() {
            if (slot_ >= 0) {
                owner_->callback_stack_slots_.fetch_and(
                    ~(1U << static_cast<unsigned>(slot_)),
                    std::memory_order_release);
            }
        }

        CallbackStackLease(const CallbackStackLease&) = delete;
        CallbackStackLease& operator=(const CallbackStackLease&) = delete;

        uint8_t* data = nullptr;
        size_t size = 0;

    private:
        const HostNativeBridge* owner_;
        int slot_ = -1;
        std::vector<uint8_t> fallback_;
    };

    static size_t& thread_recursion_depth() {
        static thread_local size_t depth = 0;
        return depth;
    }

    uint64_t current_step_budget() const {
        const uint64_t budget =
            remaining_steps_.load(std::memory_order_relaxed);
        if (budget == 0) {
            throw Error("VM execution exceeded its step budget");
        }
        return budget;
    }

    void consume_step_budget(uint64_t used_steps) const {
        uint64_t current = remaining_steps_.load(std::memory_order_relaxed);
        while (current != 0) {
            const uint64_t next =
                used_steps >= current ? 0 : current - used_steps;
            if (remaining_steps_.compare_exchange_weak(
                    current, next, std::memory_order_acq_rel,
                    std::memory_order_relaxed)) {
                break;
            }
        }
    }

    void propagate_guest_registers(std::vector<uint64_t>& destination,
                                   const std::vector<uint64_t>& source) const {
        auto copy_range = [&](size_t begin, size_t end) {
            const size_t limit =
                std::min(end, std::min(destination.size(), source.size()));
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

    bool lookup_stub_for_pointer(uint64_t value, bool allow_shared_page,
                                 uint64_t* stub_address_out,
                                 bool entries_only = false) const {
        if (value < image_base) return false;
        const uint64_t image_offset = value - image_base;
        const auto* table =
            (entries_only && callback_entries_ != nullptr && !callback_entries_->empty())
                ? callback_entries_
                : function_entries_;
        auto it = table->find(image_offset);
        if (it == table->end()) return false;
        void* stub =
            ensure_callback_stub(image_offset, it->second, allow_shared_page);
        if (stub == nullptr) return false;
        const uint64_t stub_address = reinterpret_cast<uint64_t>(stub);
        if (stub_address == value) return false;
        *stub_address_out = stub_address;
        return true;
    }

    // Scans bounded non-executable data behind integer pointer arguments for
    // values naming virtualized function entry points and temporarily replaces
    // them with callback trampolines for the duration of the native call.
    void patch_struct_callbacks(
        const uint64_t* candidates, size_t count,
        std::vector<StructPatch>& patches,
        std::vector<platform::MemoryWriteScope>& write_scopes) const {
        if (bundle_ == nullptr || function_entries_ == nullptr ||
            function_entries_->empty()) return;
        constexpr uint64_t kScanBytes = 256;
        std::array<uint8_t, static_cast<size_t>(kScanBytes)> scan_buffer{};
        for (size_t index = 0; index < count; ++index) {
            const uint64_t candidate = candidates[index];
            uint64_t available = 0;
            if (candidate == 0 ||
                !query_readable_span(candidate, true, false, &available)) {
                continue;
            }
            uint64_t scan_length = std::min<uint64_t>(available, kScanBytes);
            const size_t copied = platform::safe_read_memory(
                reinterpret_cast<const void*>(static_cast<uintptr_t>(candidate)),
                scan_buffer.data(), static_cast<size_t>(scan_length));
            scan_length = std::min<uint64_t>(scan_length, copied);
            auto* base =
                reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(candidate));
            for (uint64_t offset = 0; offset + sizeof(uint64_t) <= scan_length;
                 offset += sizeof(uint64_t)) {
                uint64_t value = 0;
                std::memcpy(&value, scan_buffer.data() + offset, sizeof(value));
                uint64_t stub_address = 0;
                if (!lookup_stub_for_pointer(value, false, &stub_address,
                                             /*entries_only=*/true)) {
                    continue;
                }
                uint8_t* slot = base + offset;
                if (std::any_of(patches.begin(), patches.end(),
                                [&](const StructPatch& p) {
                                    return p.slot == slot;
                                })) {
                    continue;
                }
                platform::MemoryWriteScope scope;
                if (!platform::begin_memory_write(slot, sizeof(uint64_t),
                                                  &scope)) {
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

#ifdef _WIN32
    // On Windows x64 ABI, arguments 5+ live on the caller stack starting at
    // [RSP + 0x20] (e.g. `bsearch(key, base, num, size, compare_fn)`).
    // Temporarily redirect any virtualized function pointers in those stack
    // slots to callback trampolines for the duration of the native call.
    void patch_stack_arg_callbacks(
        uint64_t stack_args_addr, size_t max_bytes,
        std::vector<StructPatch>& patches,
        std::vector<platform::MemoryWriteScope>& write_scopes) const {
        if (bundle_ == nullptr || function_entries_ == nullptr ||
            function_entries_->empty() || stack_args_addr == 0) {
            return;
        }
        uint64_t available = 0;
        const ActiveVmStack vm_stack = active_vm_stack();
        if (vm_stack.end > vm_stack.base &&
            stack_args_addr >= vm_stack.base &&
            stack_args_addr < vm_stack.end) {
            available = vm_stack.end - stack_args_addr;
        } else if (!query_readable_span(stack_args_addr, true, true,
                                        &available)) {
            return;
        }
        const size_t scan_len =
            static_cast<size_t>(std::min<uint64_t>(available, max_bytes)) &
            ~size_t{7};
        if (scan_len < sizeof(uint64_t)) return;
        std::array<uint8_t, 64> buf{};
        const size_t copied =
            platform::safe_read_memory(
                reinterpret_cast<const void*>(
                    static_cast<uintptr_t>(stack_args_addr)),
                buf.data(), std::min(scan_len, buf.size())) &
            ~size_t{7};
        auto* base = reinterpret_cast<uint8_t*>(
            static_cast<uintptr_t>(stack_args_addr));
        for (size_t off = 0; off + sizeof(uint64_t) <= copied;
             off += sizeof(uint64_t)) {
            uint64_t value = 0;
            std::memcpy(&value, buf.data() + off, sizeof(value));
            uint64_t stub_address = 0;
            if (!lookup_stub_for_pointer(value, false, &stub_address,
                                         /*entries_only=*/false)) {
                continue;
            }
            uint8_t* slot = base + off;
            if (std::any_of(patches.begin(), patches.end(),
                            [&](const StructPatch& p) {
                                return p.slot == slot;
                            })) {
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
#endif

    void restore_struct_callbacks(
        std::vector<StructPatch>& patches,
        std::vector<platform::MemoryWriteScope>& write_scopes) const {
        for (auto it = patches.rbegin(); it != patches.rend(); ++it) {
            if (it->slot == nullptr) continue;
            const uint64_t address =
                static_cast<uint64_t>(reinterpret_cast<uintptr_t>(it->slot));
            uint64_t available = 0;
            if (!query_readable_span(address, false, true, &available) ||
                available < sizeof(uint64_t)) {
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
        if (native_call_stub_ != nullptr) return native_call_stub_;
        if (native_call_unavailable_) return nullptr;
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
        std::memcpy(memory, code.data(), code.size());
        platform::seal_executable_code(memory, kPageSize);
        native_call_stub_ = memory;
        native_call_stub_size_ = kPageSize;
        return memory;
#endif
    }

    bool resolve_vm_entry(uint64_t host_address, VmTarget* target) const {
        if (bundle_ == nullptr || function_entries_ == nullptr) return false;
        if (host_address >= image_base) {
            auto it = function_entries_->find(host_address - image_base);
            if (it != function_entries_->end()) {
                *target = it->second;
                return true;
            }
        }
        if (has_callback_stubs_.load(std::memory_order_acquire)) {
            std::lock_guard<std::mutex> lock(state_mutex_);
            auto stub_it = callback_stub_entries_.find(host_address);
            if (stub_it != callback_stub_entries_.end()) {
                *target = stub_it->second;
                return true;
            }
        }
        return false;
    }

    uint64_t redirect_callback(uint64_t value) const {
        if (bundle_ == nullptr || function_entries_ == nullptr) return value;
        uint64_t stub_address = 0;
        return lookup_stub_for_pointer(value, false, &stub_address)
                   ? stub_address
                   : value;
    }

    void* ensure_callback_stub(uint64_t image_offset, VmTarget target,
                               bool allow_shared_page = false) const {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (auto found = callback_stubs_.find(image_offset);
            found != callback_stubs_.end()) {
            return found->second;
        }
#if !defined(__aarch64__) && !defined(_M_ARM64) && \
    !defined(__x86_64__) && !defined(_M_X64)
        (void)target;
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
        // Share executable pages only during single-threaded load setup. Lazy
        // runtime stubs always get a dedicated page sealed before publishing so
        // concurrent threads never execute from a page being rewritten.
        callback_targets_.push_back(
            CallbackTarget{this, target.vm_index, target.vm_entry});
        std::vector<uint8_t> code;
        code.reserve(kStubStride);
        build_callback_stub(code, &callback_targets_.back());
        if (code.size() > kStubStride) {
            callback_targets_.pop_back();
            throw Error("native callback stub exceeds slot stride");
        }

        CallbackPage* page = nullptr;
        if (allow_shared_page) {
            for (CallbackPage& candidate : callback_pages_) {
                if (candidate.used + kStubStride <= candidate.size) {
                    page = &candidate;
                    break;
                }
            }
        }
        uint8_t* destination = nullptr;
        if (page == nullptr) {
            const size_t alloc_size =
                allow_shared_page ? kSharedPageSize : kDedicatedPageSize;
            void* memory = platform::allocate_executable_code(alloc_size);
            if (memory == nullptr) {
                callback_targets_.pop_back();
                return nullptr;
            }
            destination = static_cast<uint8_t*>(memory);
            std::memcpy(destination, code.data(), code.size());
            platform::seal_executable_code(memory, alloc_size);
            callback_pages_.push_back(CallbackPage{
                memory, alloc_size, allow_shared_page ? kStubStride : alloc_size});
        } else {
            destination = static_cast<uint8_t*>(page->code) + page->used;
            platform::set_executable_code_writable(page->code, page->size, true);
            std::memcpy(destination, code.data(), code.size());
            platform::set_executable_code_writable(page->code, page->size, false);
            page->used += kStubStride;
        }
        callback_stubs_.emplace(image_offset, destination);
        callback_stub_entries_.emplace(
            reinterpret_cast<uint64_t>(destination), target);
        has_callback_stubs_.store(true, std::memory_order_release);
        return destination;
#endif
    }

    binary::Architecture architecture_;
    const targetvm::ParsedBundle* bundle_;
    const std::unordered_map<uint64_t, VmTarget>* function_entries_;
    const std::unordered_map<uint64_t, VmTarget>* callback_entries_;
    bool memory_protected_ = false;
    mutable std::mutex state_mutex_;
    mutable std::atomic<uint64_t> remaining_steps_{kDefaultStepBudget};
    mutable std::atomic<uint64_t> crc_check_counter_{0};
    mutable std::atomic<bool> has_callback_stubs_{false};
    mutable std::vector<CallbackPage> callback_pages_;
    mutable std::unordered_map<uint64_t, void*> callback_stubs_;
    mutable std::unordered_map<uint64_t, VmTarget> callback_stub_entries_;
    mutable std::deque<CallbackTarget> callback_targets_;
    mutable std::unordered_map<uint32_t, std::unique_ptr<targetvm::ParsedBundle>>
        unlocked_bundles_;
    mutable std::unique_ptr<uint8_t[]> callback_stack_arena_;
    mutable std::atomic<uint32_t> callback_stack_slots_{0};
    mutable void* native_call_stub_ = nullptr;
    mutable size_t native_call_stub_size_ = 0;
    mutable bool native_call_unavailable_ = false;
};

void dispatch_callback(CallbackTarget* target, CallbackSavedState* saved) {
    try {
        target->bridge->invoke_callback(target->vm_index, target->vm_entry,
                                        saved);
    } catch (const std::exception& error) {
#ifndef TAJIMARI_STUB_BUILD
        std::cerr << "Tajimari runtime error: " << error.what() << "\n";
#else
        (void)error;
#endif
        std::_Exit(1);
    } catch (...) {
        std::_Exit(1);
    }
}

// ---------------------------------------------------------------------------
// SDK runtime services (licensing, virtual files, protected string decryption)
// ---------------------------------------------------------------------------
// Target binaries link against sdk/tajimari_sdk.cpp, which resolves the shell's
// exported `tajimari_sdk_dispatch` symbol and forwards SDK API calls here.
// State lives in an intentionally leaked heap allocation so delayed callbacks
// remain valid throughout process shutdown.

struct RuntimeCrcRegion {
    // Stored XOR-masked with `SdkRuntimeState::crc_addr_mask` so neither
    // heap scanners nor callback-pointer scanners see plaintext target code
    // addresses inside the CRC watch table.
    uint64_t address_obf = 0;
    uint64_t size = 0;
    uint64_t fnv64 = 0;
};

struct RuntimeCrcSnapshot {
    uint64_t addr_mask = 0;
    std::vector<RuntimeCrcRegion> regions;
};

struct SdkRuntimeState {
    std::mutex mutex;
    bool active = false;
    bool has_license_secret = false;
    std::array<uint8_t, 32> license_secret{};
    bool has_license_public_key = false;
    ed25519::PublicKey license_public_key{};
    license::Date build_date;
    std::chrono::steady_clock::time_point start_time{};
    bool has_serial = false;
    license::SerialData serial_data;
    bool has_code_key = false;
    std::array<uint8_t, 32> code_key{};
    std::vector<std::array<uint8_t, 32>> revoked_serial_hashes;
    std::string hwid;
    std::vector<runtime::VirtualFile> virtual_files;
    std::unordered_map<void*, size_t> decrypted_allocations;
    // Live memory & on-disk file CRC baseline for TajimariIsValidImageCRC()
    // and periodic --memory-protection integrity checkpoints.
    std::string self_file_path;
    uint64_t self_file_fnv64 = 0;
    bool has_self_file_crc = false;
    std::atomic<const RuntimeCrcSnapshot*> live_crc_snapshot{nullptr};
    std::vector<std::unique_ptr<RuntimeCrcSnapshot>> retired_crc_snapshots;
};

uint64_t hash_live_memory_fnv64(uint64_t address, uint64_t size, bool* ok_out) {
    uint64_t h = 14695981039346656037ULL;
    std::array<uint8_t, 4096> buf{};
    uint64_t remaining = size;
    uint64_t cursor = address;
    while (remaining > 0) {
        const size_t chunk =
            static_cast<size_t>(std::min<uint64_t>(remaining, buf.size()));
        const size_t got = platform::safe_read_memory(
            reinterpret_cast<const void*>(static_cast<uintptr_t>(cursor)),
            buf.data(), chunk);
        if (got != chunk) {
            if (ok_out != nullptr) *ok_out = false;
            return 0;
        }
        for (size_t i = 0; i < got; ++i) {
            h ^= buf[i];
            h *= 1099511628211ULL;
        }
        cursor += got;
        remaining -= got;
    }
    if (ok_out != nullptr) *ok_out = true;
    return h;
}

SdkRuntimeState& sdk_runtime_state() {
    static auto* state = new SdkRuntimeState();
    return *state;
}

bool verify_runtime_image_crc(bool check_file) {
    SdkRuntimeState& state = sdk_runtime_state();
    // Read the immutable memory CRC snapshot lock-free so periodic checks
    // from HostNativeBridge::invoke() never acquire a mutex or copy STL
    // containers while target code holds runtime/CRT locks.
    const RuntimeCrcSnapshot* snap =
        state.live_crc_snapshot.load(std::memory_order_acquire);
    if (snap != nullptr) {
        for (const RuntimeCrcRegion& r : snap->regions) {
            if (r.size == 0) continue;
            bool ok = false;
            const uint64_t addr = r.address_obf ^ snap->addr_mask;
            const uint64_t live = hash_live_memory_fnv64(addr, r.size, &ok);
            if (!ok || live != r.fnv64) {
                return false;
            }
        }
    }
    if (check_file) {
        std::string file_path;
        uint64_t expected_file_fnv = 0;
        bool has_file_crc = false;
        {
            std::lock_guard<std::mutex> lock(state.mutex);
            file_path = state.self_file_path;
            expected_file_fnv = state.self_file_fnv64;
            has_file_crc = state.has_self_file_crc;
        }
        if (has_file_crc && !file_path.empty()) {
            try {
                const std::vector<uint8_t> disk_bytes =
                    platform::read_file(file_path);
                if (fnv1a64(disk_bytes) != expected_file_fnv) {
                    return false;
                }
            } catch (...) {
                // If file was unlinked or moved after exec, rely on live memory CRC.
            }
        }
    }
    return true;
}

void snapshot_runtime_crc(
    const binary::BinaryInfo& info, uint64_t host_base,
    void* mutated_buf, size_t mutated_size,
    const std::vector<std::pair<void*, size_t>>& import_pages) {
    const uint64_t mask = random_u64() | 0xA500000000000001ULL;
    std::vector<RuntimeCrcRegion> regions;
    for (const binary::Section& sec : info.sections) {
        if (!sec.executable || sec.size == 0 || sec.address < info.image_base) {
            continue;
        }
        const uint64_t rel = sec.address - info.image_base;
        if (rel > UINT64_MAX - host_base) continue;
        const uint64_t addr = host_base + rel;
        bool ok = false;
        const uint64_t digest = hash_live_memory_fnv64(addr, sec.size, &ok);
        if (ok) {
            regions.push_back(RuntimeCrcRegion{addr ^ mask, sec.size, digest});
        }
    }
    if (mutated_buf != nullptr && mutated_size > 0) {
        const uint64_t addr = reinterpret_cast<uint64_t>(mutated_buf);
        bool ok = false;
        const uint64_t digest = hash_live_memory_fnv64(addr, mutated_size, &ok);
        if (ok) {
            regions.push_back(RuntimeCrcRegion{addr ^ mask, mutated_size, digest});
        }
    }
    for (const auto& [ptr, sz] : import_pages) {
        if (ptr == nullptr || sz == 0) continue;
        const uint64_t addr = reinterpret_cast<uint64_t>(ptr);
        bool ok = false;
        const uint64_t digest = hash_live_memory_fnv64(addr, sz, &ok);
        if (ok) {
            regions.push_back(RuntimeCrcRegion{addr ^ mask, sz, digest});
        }
    }
    auto snapshot = std::make_unique<RuntimeCrcSnapshot>();
    snapshot->addr_mask = mask;
    snapshot->regions = std::move(regions);
    const RuntimeCrcSnapshot* raw_snap = snapshot.get();
    SdkRuntimeState& state = sdk_runtime_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.retired_crc_snapshots.push_back(std::move(snapshot));
    state.live_crc_snapshot.store(raw_snap, std::memory_order_release);
}

bool sdk_runtime_get_code_key(std::array<uint8_t, 32>* out) {
    SdkRuntimeState& state = sdk_runtime_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    if (!state.has_code_key) return false;
    *out = state.code_key;
    return true;
}

void zero_and_free(void* pointer, size_t size) {
    volatile uint8_t* bytes = reinterpret_cast<volatile uint8_t*>(pointer);
    for (size_t i = 0; i < size; ++i) {
        bytes[i] = 0;
    }
    delete[] reinterpret_cast<uint8_t*>(pointer);
}

int sdk_elapsed_minutes(const SdkRuntimeState& state) {
    auto elapsed = std::chrono::duration_cast<std::chrono::minutes>(
        std::chrono::steady_clock::now() - state.start_time);
    return static_cast<int>(elapsed.count());
}

void configure_sdk_runtime(const runtime::Config& config,
                           const std::string& self_path = {},
                           std::span<const uint8_t> self_image = {}) {
    SdkRuntimeState& state = sdk_runtime_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.active = true;
    state.has_license_secret = config.has_license_secret;
    state.license_secret = config.license_secret;
    state.has_license_public_key = config.has_license_public_key;
    state.license_public_key = config.license_public_key;
    state.build_date = config.build_date;
    state.revoked_serial_hashes = config.revoked_serial_hashes;
    state.virtual_files = config.virtual_files;
    state.start_time = std::chrono::steady_clock::now();
    state.hwid = license::current_hwid();
    state.has_serial = false;
    state.serial_data = license::SerialData{};
    state.serial_data.state = license::kSerialInvalid;
    state.has_code_key = false;
    state.code_key.fill(0);
    state.self_file_path = self_path;
    state.has_self_file_crc = !self_image.empty();
    state.self_file_fnv64 = self_image.empty() ? 0 : fnv1a64(self_image);
    state.live_crc_snapshot.store(nullptr, std::memory_order_release);
    for (const auto& [ptr, size] : state.decrypted_allocations) {
        zero_and_free(ptr, size);
    }
    state.decrypted_allocations.clear();
}

std::string sdk_read_cstring(uint64_t address, size_t max_length = 4096) {
    std::string result;
    if (address == 0) return result;
    uint64_t cursor = address;
    while (result.size() < max_length) {
        uint64_t available = 0;
        if (!query_readable_span(cursor, false, false, &available)) break;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(
            max_length - result.size(), std::min<uint64_t>(available, 256)));
        if (chunk == 0) break;
        uint8_t buffer[256];
        const size_t copied = platform::safe_read_memory(
            reinterpret_cast<const void*>(static_cast<uintptr_t>(cursor)),
            buffer, chunk);
        if (copied == 0) break;
        for (size_t i = 0; i < copied; ++i) {
            if (buffer[i] == 0) return result;
            result.push_back(static_cast<char>(buffer[i]));
        }
        cursor += copied;
        if (copied < chunk) break;
    }
    return result;
}

void sdk_write_wide(TAJIMARI_SDK_WCHAR* destination, size_t capacity,
                    const std::string& text) {
    if (destination == nullptr || capacity == 0) return;
    size_t out = 0;
    auto emit = [&](uint16_t unit) {
        if (out + 1 < capacity) {
            destination[out++] = static_cast<TAJIMARI_SDK_WCHAR>(unit);
        }
    };
    size_t i = 0;
    while (i < text.size() && out + 1 < capacity) {
        const uint8_t byte = static_cast<uint8_t>(text[i++]);
        uint32_t code_point = 0xFFFD;
        if (byte < 0x80) {
            code_point = byte;
        } else if ((byte & 0xE0) == 0xC0 && i < text.size()) {
            const uint8_t b1 = static_cast<uint8_t>(text[i++]);
            code_point = ((byte & 0x1FU) << 6) | (b1 & 0x3FU);
        } else if ((byte & 0xF0) == 0xE0 && i + 1 < text.size()) {
            const uint8_t b1 = static_cast<uint8_t>(text[i++]);
            const uint8_t b2 = static_cast<uint8_t>(text[i++]);
            code_point = ((byte & 0x0FU) << 12) | ((b1 & 0x3FU) << 6) |
                         (b2 & 0x3FU);
        } else if ((byte & 0xF8) == 0xF0 && i + 2 < text.size()) {
            const uint8_t b1 = static_cast<uint8_t>(text[i++]);
            const uint8_t b2 = static_cast<uint8_t>(text[i++]);
            const uint8_t b3 = static_cast<uint8_t>(text[i++]);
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

uint64_t sdk_write_activation_buffer(uint64_t dst, uint64_t dst_size,
                                     std::string_view text) {
    const int size = static_cast<int32_t>(static_cast<uint32_t>(dst_size));
    if (dst == 0 || size <= static_cast<int>(text.size())) {
        return TAJIMARI_ACTIVATION_SMALL_BUFFER;
    }
    auto* out = reinterpret_cast<char*>(static_cast<uintptr_t>(dst));
    std::memcpy(out, text.data(), text.size());
    out[text.size()] = 0;
    return TAJIMARI_ACTIVATION_OK;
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
            return verify_runtime_image_crc(/*check_file=*/true) ? 1U : 0U;
        case TAJIMARI_SDK_OP_MARKER:
            return 0U;
        case TAJIMARI_SDK_OP_DECRYPT_STRING: {
            if (a == 0 || b == 0 || b > (1U << 20)) return 0;
            std::vector<uint8_t> buffer(static_cast<size_t>(b));
            if (platform::safe_read_memory(
                    reinterpret_cast<const void*>(static_cast<uintptr_t>(a)),
                    buffer.data(), buffer.size()) != buffer.size()) {
                return 0;
            }
            for (size_t i = 0; i < buffer.size(); ++i) {
                buffer[i] ^= static_cast<uint8_t>(
                    0x5AU + static_cast<uint8_t>(i * 0x9DU) +
                    static_cast<uint8_t>(buffer.size() * 0x3DU));
            }
            uint8_t* plain = new uint8_t[buffer.size() + 2]();
            std::memcpy(plain, buffer.data(), buffer.size());
            std::lock_guard<std::mutex> lock(state.mutex);
            state.decrypted_allocations.emplace(plain, buffer.size() + 2);
            return reinterpret_cast<uint64_t>(plain);
        }
        case TAJIMARI_SDK_OP_FREE_STRING: {
            if (a == 0) return 1;
            std::lock_guard<std::mutex> lock(state.mutex);
            auto it = state.decrypted_allocations.find(
                reinterpret_cast<void*>(static_cast<uintptr_t>(a)));
            if (it == state.decrypted_allocations.end()) return 0;
            zero_and_free(it->first, it->second);
            state.decrypted_allocations.erase(it);
            return 1;
        }
        case TAJIMARI_SDK_OP_SET_SERIAL: {
            const std::string serial = sdk_read_cstring(a, 4096);
            std::lock_guard<std::mutex> lock(state.mutex);
            license::SerialData data;
            data.state = license::kSerialInvalid;
            bool ok = false;
            if (!serial.empty()) {
                const int elapsed = sdk_elapsed_minutes(state);
                if (serial.starts_with(TAJIMARI_OBFSTR("TJE1."))) {
                    if (state.has_license_public_key) {
                        ok = license::verify_serial_ed25519(
                            serial, state.license_public_key, state.hwid,
                            state.build_date, elapsed, data,
                            state.revoked_serial_hashes);
                    }
                } else if (state.has_license_secret) {
                    ok = license::verify_serial(
                        serial, state.license_secret, state.hwid,
                        state.build_date, elapsed, data,
                        state.revoked_serial_hashes);
                }
            }
            if (ok && data.state == license::kSerialOk && data.has_code_key) {
                state.has_code_key = true;
                state.code_key = data.code_key;
            } else {
                state.has_code_key = false;
                state.code_key.fill(0);
            }
            state.serial_data = std::move(data);
            state.has_serial = true;
            return static_cast<uint64_t>(
                static_cast<uint32_t>(state.serial_data.state));
        }
        case TAJIMARI_SDK_OP_GET_SERIAL_STATE: {
            std::lock_guard<std::mutex> lock(state.mutex);
            if (!state.has_serial) {
                return static_cast<uint64_t>(
                    static_cast<uint32_t>(license::kSerialInvalid));
            }
            if (state.serial_data.state == license::kSerialOk &&
                state.serial_data.running_time > 0 &&
                sdk_elapsed_minutes(state) >= state.serial_data.running_time) {
                state.serial_data.state |= license::kSerialTimeLimitExceeded;
            }
            return static_cast<uint64_t>(
                static_cast<uint32_t>(state.serial_data.state));
        }
        case TAJIMARI_SDK_OP_GET_SERIAL_DATA: {
            if (a == 0 || b != sizeof(TajimariSerialNumberData)) return 0;
            TajimariSerialNumberData data{};
            {
                std::lock_guard<std::mutex> lock(state.mutex);
                const license::SerialData& serial = state.serial_data;
                data.state = state.has_serial ? serial.state
                                              : license::kSerialInvalid;
                if ((data.state &
                     (license::kSerialInvalid | license::kSerialRevoked)) ==
                    0) {
                    sdk_write_wide(data.user_name, 256, serial.user_name);
                    sdk_write_wide(data.email, 256, serial.email);
                    data.expire = {serial.expire.year, serial.expire.month,
                                   serial.expire.day};
                    data.max_build = {serial.max_build.year,
                                      serial.max_build.month,
                                      serial.max_build.day};
                    data.running_time =
                        std::clamp(serial.running_time, 0, 255);
                    data.user_data_length = static_cast<unsigned char>(
                        std::min<size_t>(serial.user_data.size(), 255));
                    if (data.user_data_length > 0) {
                        std::memcpy(data.user_data, serial.user_data.data(),
                                    data.user_data_length);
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
            const int size = static_cast<int32_t>(static_cast<uint32_t>(b));
            if (a != 0 && size == 0) return 0;
            const int length = static_cast<int>(hwid.size());
            if (a == 0) return static_cast<uint64_t>(length + 1);
            const int copy = size > 0 ? std::min(length, size - 1) : length;
            auto* destination =
                reinterpret_cast<char*>(static_cast<uintptr_t>(a));
            if (copy > 0) {
                std::memcpy(destination, hwid.data(),
                            static_cast<size_t>(copy));
            }
            if (size > 0) destination[copy] = 0;
            return static_cast<uint64_t>(copy + 1);
        }
        case TAJIMARI_SDK_OP_ACTIVATE_LICENSE: {
            const std::string code = sdk_read_cstring(a, 8192);
            const std::string prefix = TAJIMARI_OBFSTR("TJACT.");
            if (!code.starts_with(prefix)) {
                return TAJIMARI_ACTIVATION_BAD_CODE;
            }
            return sdk_write_activation_buffer(
                b, c, std::string_view(code).substr(prefix.size()));
        }
        case TAJIMARI_SDK_OP_DEACTIVATE_LICENSE:
            return TAJIMARI_ACTIVATION_OK;
        case TAJIMARI_SDK_OP_OFFLINE_ACTIVATION:
            return sdk_write_activation_buffer(
                b, c, TAJIMARI_OBFSTR("TJACT.") + sdk_read_cstring(a, 8192));
        case TAJIMARI_SDK_OP_OFFLINE_DEACTIVATION:
            return sdk_write_activation_buffer(
                b, c, TAJIMARI_OBFSTR("TJDACT.") + sdk_read_cstring(a, 8192));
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
            const std::string name = sdk_read_cstring(a, 4096);
            std::lock_guard<std::mutex> lock(state.mutex);
            for (const runtime::VirtualFile& file : state.virtual_files) {
                if (file.name != name) continue;
                if (b != 0) {
                    *reinterpret_cast<const void**>(
                        static_cast<uintptr_t>(b)) = file.data.data();
                }
                if (c != 0) {
                    *reinterpret_cast<size_t*>(static_cast<uintptr_t>(c)) =
                        file.data.size();
                }
                return 1;
            }
            return 0;
        }
        default:
            return 0;
    }
}

// ---------------------------------------------------------------------------
// Virtualized target loader & retained process state
// ---------------------------------------------------------------------------
// Retained after the target's main() returns so delayed callbacks (atexit
// handlers, global destructors, background threads) keep resolving through the
// same bridge, VM program, argument array, and mapped target image.
struct RetainedTargetRuntime {
    platform::LoadedImage image;
    targetvm::ParsedBundle bundle;
    std::unordered_map<uint64_t, VmTarget> function_entries;
    std::unordered_map<uint64_t, VmTarget> callback_entries;
    std::unique_ptr<HostNativeBridge> bridge;
    void* mutated_code_buf = nullptr;
    size_t mutated_code_size = 0;
    std::vector<std::pair<void*, size_t>> import_trampoline_pages;
    std::vector<std::string> arguments;
    std::vector<const char*> argument_pointers;
    std::vector<uint8_t> main_stack;
};

// Replaces executable imported function pointers in the loaded target's
// GOT/IAT sections with randomized XOR-obfuscated JIT indirect jump stubs so
// memory dumpers cannot recover direct libc/system API addresses from GOT/IAT.
void obfuscate_import_pointers(
    const binary::BinaryInfo& info, uint64_t host_base,
    std::vector<std::pair<void*, size_t>>& allocated_pages) {
#if !defined(__aarch64__) && !defined(_M_ARM64) && \
    !defined(__x86_64__) && !defined(_M_X64)
    (void)info;
    (void)host_base;
    (void)allocated_pages;
    return;
#else
    auto is_import_ptr_section = [&](const binary::Section& sec) -> bool {
        if (sec.executable || sec.size < sizeof(uint64_t)) return false;
        if (info.format == binary::Format::MachO) {
            return sec.name == "__got" || sec.name == "__la_symbol_ptr" ||
                   sec.name == "__nl_symbol_ptr";
        }
        if (info.format == binary::Format::ELF) {
            return sec.name == ".got" || sec.name == ".got.plt";
        }
        return false;
    };

    uint64_t image_span = 0;
    for (const binary::Section& sec : info.sections) {
        if (sec.address >= info.image_base) {
            const uint64_t end = (sec.address - info.image_base) + sec.size;
            if (end > image_span) image_span = end;
        }
    }

    struct ImportSlot {
        uint8_t* slot_addr = nullptr;
        uint64_t target_fn = 0;
    };
    std::vector<ImportSlot> slots;
    if (info.format == binary::Format::PE) {
        // Parse PE64 DataDirectory[1] (IMAGE_DIRECTORY_ENTRY_IMPORT) directly
        // from the mapped image so only genuine FirstThunk (IAT) function slots
        // are obfuscated, avoiding RTTI/EH/CFG/data pointers in .rdata.
        if (info.is_64) {
            uint8_t dos[0x40] = {};
            if (platform::safe_read_memory(
                    reinterpret_cast<const void*>(
                        static_cast<uintptr_t>(host_base)),
                    dos, sizeof(dos)) == sizeof(dos) &&
                dos[0] == 'M' && dos[1] == 'Z') {
                const uint32_t nt_off =
                    read_u32(std::span<const uint8_t>(dos), 0x3C);
                uint8_t nt_hdr[24 + 128] = {};
                if (nt_off >= 0x40 && nt_off <= 0x10000 &&
                    nt_off <= UINT64_MAX - host_base &&
                    platform::safe_read_memory(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(host_base + nt_off)),
                        nt_hdr, sizeof(nt_hdr)) == sizeof(nt_hdr) &&
                    read_u32(std::span<const uint8_t>(nt_hdr), 0) ==
                        0x00004550U &&
                    read_u16(std::span<const uint8_t>(nt_hdr), 24) == 0x20BU) {
                    const uint32_t size_of_image =
                        read_u32(std::span<const uint8_t>(nt_hdr), 24 + 56);
                    const uint32_t num_dirs =
                        read_u32(std::span<const uint8_t>(nt_hdr), 24 + 108);
                    if (size_of_image > image_span) {
                        image_span = size_of_image;
                    }
                    if (num_dirs > 1 && size_of_image > 0) {
                        const uint32_t imp_rva = read_u32(
                            std::span<const uint8_t>(nt_hdr), 24 + 120);
                        const uint32_t imp_size = read_u32(
                            std::span<const uint8_t>(nt_hdr), 24 + 124);
                        if (imp_rva != 0 && imp_rva < size_of_image) {
                            const uint64_t desc_limit =
                                imp_size >= 20
                                    ? std::min<uint64_t>(
                                          static_cast<uint64_t>(imp_rva) +
                                              imp_size,
                                          size_of_image)
                                    : size_of_image;
                            std::unordered_set<uint8_t*> seen_slots;
                            for (uint64_t desc_rva = imp_rva, desc_count = 0;
                                 desc_rva + 20 <= desc_limit &&
                                 desc_count < 4096;
                                 desc_rva += 20, ++desc_count) {
                                uint8_t desc[20] = {};
                                if (platform::safe_read_memory(
                                        reinterpret_cast<const void*>(
                                            static_cast<uintptr_t>(
                                                host_base + desc_rva)),
                                        desc, sizeof(desc)) != sizeof(desc)) {
                                    break;
                                }
                                const std::span<const uint8_t> dview(desc);
                                const uint32_t orig_ft = read_u32(dview, 0);
                                const uint32_t name_rva = read_u32(dview, 12);
                                const uint32_t first_thunk = read_u32(dview, 16);
                                if (orig_ft == 0 && name_rva == 0 &&
                                    first_thunk == 0) {
                                    break;
                                }
                                if (first_thunk == 0 ||
                                    first_thunk >= size_of_image) {
                                    continue;
                                }
                                for (uint64_t iat_rva = first_thunk,
                                              thunk_idx = 0;
                                     iat_rva + sizeof(uint64_t) <=
                                         size_of_image &&
                                     thunk_idx < 65536;
                                     iat_rva += sizeof(uint64_t), ++thunk_idx) {
                                    uint64_t ptr = 0;
                                    if (platform::safe_read_memory(
                                            reinterpret_cast<const void*>(
                                                static_cast<uintptr_t>(
                                                    host_base + iat_rva)),
                                            &ptr, sizeof(ptr)) != sizeof(ptr)) {
                                        break;
                                    }
                                    if (ptr == 0) break;
                                    if ((ptr >> 48) != 0) continue;
                                    if (ptr >= host_base &&
                                        ptr < host_base + image_span) {
                                        continue;
                                    }
                                    platform::MemoryRegionInfo reg;
                                    if (!platform::query_memory_region(
                                            reinterpret_cast<const void*>(
                                                static_cast<uintptr_t>(ptr)),
                                            &reg) ||
                                        !reg.executable) {
                                        continue;
                                    }
                                    auto* slot = reinterpret_cast<uint8_t*>(
                                        static_cast<uintptr_t>(host_base +
                                                               iat_rva));
                                    if (seen_slots.insert(slot).second) {
                                        slots.push_back(ImportSlot{slot, ptr});
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        for (const binary::Section& sec : info.sections) {
            if (!is_import_ptr_section(sec) || sec.address < info.image_base) {
                continue;
            }
            const uint64_t rel = sec.address - info.image_base;
            if (rel > UINT64_MAX - host_base) continue;
            const uint64_t sec_start = host_base + rel;
            const uint64_t count = sec.size / sizeof(uint64_t);
            std::vector<uint64_t> words(static_cast<size_t>(count), 0);
            const size_t got = platform::safe_read_memory(
                reinterpret_cast<const void*>(
                    static_cast<uintptr_t>(sec_start)),
                words.data(), words.size() * sizeof(uint64_t));
            const size_t nwords = got / sizeof(uint64_t);
            for (size_t i = 0; i < nwords; ++i) {
                const uint64_t ptr = words[i];
                if (ptr == 0 || (ptr >> 48) != 0) continue;
                // Skip pointers inside the target image itself.
                if (ptr >= host_base && ptr < host_base + image_span) continue;
                platform::MemoryRegionInfo reg;
                if (!platform::query_memory_region(
                        reinterpret_cast<const void*>(
                            static_cast<uintptr_t>(ptr)),
                        &reg) ||
                    !reg.executable) {
                    continue;
                }
                auto* slot = reinterpret_cast<uint8_t*>(
                    static_cast<uintptr_t>(sec_start + i * sizeof(uint64_t)));
                slots.push_back(ImportSlot{slot, ptr});
            }
        }
    }
    if (slots.empty()) return;

#if defined(__aarch64__) || defined(_M_ARM64)
    constexpr size_t kTrampStride = 48;
#else
    constexpr size_t kTrampStride = 32;
#endif
#if defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    constexpr size_t kPageAlign = 16U * 1024U;
#else
    constexpr size_t kPageAlign = 4096U;
#endif
    const size_t raw_bytes = slots.size() * kTrampStride;
    const size_t alloc_size =
        ((raw_bytes + kPageAlign - 1U) / kPageAlign) * kPageAlign;
    void* mem = platform::allocate_executable_code(alloc_size);
    if (mem == nullptr) return;

    uint64_t rng = random_u64() | 1ULL;
    auto* base = static_cast<uint8_t*>(mem);
    std::vector<uint8_t> stub;
    stub.reserve(kTrampStride);

    std::vector<uint64_t> stub_addrs(slots.size(), 0);
    for (size_t i = 0; i < slots.size(); ++i) {
        const uint64_t mask = splitmix64(rng);
        const uint64_t masked = slots[i].target_fn ^ mask;
        stub.clear();
#if defined(__aarch64__) || defined(_M_ARM64)
        auto emit_mov64 = [&](uint8_t rd, uint64_t v) {
            append_u32(stub, 0xD2800000U |
                                 (static_cast<uint32_t>(v & 0xFFFFU) << 5) | rd);
            for (uint32_t hw = 1; hw < 4; ++hw) {
                const uint32_t chunk =
                    static_cast<uint32_t>((v >> (hw * 16U)) & 0xFFFFULL);
                append_u32(stub, 0xF2800000U | (hw << 21) | (chunk << 5) | rd);
            }
        };
        emit_mov64(16, masked);
        emit_mov64(17, mask);
        append_u32(stub, 0xCA110210U);  // EOR X16, X16, X17
        append_u32(stub, 0xD61F0200U);  // BR  X16
#else
        // 49 BB <imm64>: movabs r11, masked
        stub.push_back(0x49); stub.push_back(0xBB);
        append_u64(stub, masked);
        // 49 BA <imm64>: movabs r10, mask
        stub.push_back(0x49); stub.push_back(0xBA);
        append_u64(stub, mask);
        // 4D 31 D3: xor r11, r10
        stub.push_back(0x4D); stub.push_back(0x31); stub.push_back(0xD3);
        // 41 FF E3: jmp r11
        stub.push_back(0x41); stub.push_back(0xFF); stub.push_back(0xE3);
#endif
        uint8_t* dst = base + i * kTrampStride;
        std::memcpy(dst, stub.data(), stub.size());
        stub_addrs[i] = reinterpret_cast<uint64_t>(dst);
    }
    platform::seal_executable_code(mem, alloc_size);
    allocated_pages.emplace_back(mem, alloc_size);

    for (size_t i = 0; i < slots.size(); ++i) {
        platform::MemoryWriteScope scope;
        if (platform::begin_memory_write(slots[i].slot_addr, sizeof(uint64_t),
                                         &scope)) {
            std::memcpy(slots[i].slot_addr, &stub_addrs[i], sizeof(uint64_t));
            platform::end_memory_write(scope);
        }
    }
#endif
}

std::vector<std::unique_ptr<RetainedTargetRuntime>>& retained_target_runtimes() {
    // Intentionally never destroyed: atexit/thread callbacks may execute after
    // static destructors; the OS reclaims process memory on exit.
    static auto* runtimes =
        new std::vector<std::unique_ptr<RetainedTargetRuntime>>();
    return *runtimes;
}

std::vector<uint64_t> init_entry_registers(binary::Architecture architecture,
                                           uint32_t register_count,
                                           uint64_t argc, uint64_t argv_ptr,
                                           uint64_t stack_pointer,
                                           uint64_t host_base) {
    std::vector<uint64_t> registers(register_count, 0);
    if (architecture == binary::Architecture::ARM_64) {
#if defined(__aarch64__)
        registers[0] = argc;
        registers[1] = argv_ptr;
        registers[31] = stack_pointer;  // SP
        registers[32] = host_base;      // ADRP / host image base
        registers[33] = 0;              // XZR scratch
        registers[35] = 0;              // discard scratch
        registers[36] = 8;              // LDP/STP second element offset
#else
        (void)argc;
        (void)argv_ptr;
        (void)stack_pointer;
        (void)host_base;
#endif
    } else {
#if defined(__x86_64__) || defined(_M_X64)
#ifdef _WIN32
        registers[1] = argc;      // RCX
        registers[2] = argv_ptr;  // RDX
#else
        registers[7] = argc;      // RDI
        registers[6] = argv_ptr;  // RSI
#endif
        registers[4] = stack_pointer;  // RSP
        registers[16] = host_base;     // host base scratch
        registers[19] = 0;             // zero-offset scratch
        if (registers.size() > 26) {
            registers[26] = platform::thread_local_base();
        }
#else
        (void)argc;
        (void)argv_ptr;
        (void)stack_pointer;
        (void)host_base;
#endif
    }
    return registers;
}

VmTarget resolve_entry_instruction(
    const binary::BinaryInfo& info, const targetvm::ParsedBundle& bundle,
    const std::unordered_map<uint64_t, VmTarget>& function_entries) {
    if (info.format == binary::Format::PE) {
        // On PE64 full Target VM mode, start at the PE AddressOfEntryPoint
        // (mainCRTStartup) inside the VM so CRT, __security_cookie, and C++
        // global constructors initialize cleanly before calling main(). Fall
        // back to main_entry_point if a bundle only virtualized main.
        if (info.entry_point >= info.image_base) {
            auto it = function_entries.find(info.entry_point - info.image_base);
            if (it != function_entries.end()) {
                return it->second;
            }
        }
        if (info.main_entry_point >= info.image_base) {
            auto it =
                function_entries.find(info.main_entry_point - info.image_base);
            if (it != function_entries.end()) {
                return it->second;
            }
        }
        throw Error("target VM bundle has no entry for the target entry point");
    }
    if (info.format == binary::Format::MachO || info.main_entry_point != 0) {
        const uint64_t target_entry = info.main_entry_point != 0
                                          ? info.main_entry_point
                                          : info.entry_point;
        auto it = function_entries.find(target_entry - info.image_base);
        if (it == function_entries.end()) {
            throw Error(
                "target VM bundle has no entry for the target entry point");
        }
        return it->second;
    }
    // Scrubbed, stripped ELFs erase _start along with .text; use the entry
    // recorded in the bundle program during packing.
    const uint32_t entry = bundle.program.entry;
    const bool known = std::any_of(
        bundle.entries.begin(), bundle.entries.end(),
        [&](const targetvm::BundleEntry& e) {
            return e.vm_index == 0 && e.vm_entry == entry;
        });
    if (!known || entry >= bundle.program.instructions.size()) {
        throw Error("target VM bundle has no entry for the target entry point");
    }
    return VmTarget{0, entry};
}

void validate_target_architecture(binary::Architecture architecture,
                                  uint32_t register_count) {
    if (architecture == binary::Architecture::ARM_64) {
#if !defined(__aarch64__)
        (void)register_count;
        throw Error("ARM64 target VM cannot run on this host architecture");
#else
        if (register_count < 37) {
            throw Error(
                "ARM64 target VM program does not declare scratch registers");
        }
#endif
    } else if (architecture == binary::Architecture::X86_64) {
#if !defined(__x86_64__) && !defined(_M_X64)
        (void)register_count;
        throw Error("x86-64 target VM cannot run on this host architecture");
#else
        if (register_count < 20) {
            throw Error(
                "x86-64 target VM program does not declare scratch registers");
        }
#endif
    } else {
        throw Error("target VM execution supports ARM64 and x86-64 only");
    }
}

void write_le_u32(std::vector<uint8_t>& buf, size_t off, uint32_t value) {
    buf[off + 0] = static_cast<uint8_t>(value & 0xFFU);
    buf[off + 1] = static_cast<uint8_t>((value >> 8) & 0xFFU);
    buf[off + 2] = static_cast<uint8_t>((value >> 16) & 0xFFU);
    buf[off + 3] = static_cast<uint8_t>((value >> 24) & 0xFFU);
}

void write_le_u64(std::vector<uint8_t>& buf, size_t off, uint64_t value) {
    for (size_t i = 0; i < 8; ++i) {
        buf[off + i] = static_cast<uint8_t>((value >> (i * 8U)) & 0xFFU);
    }
}

bool patch_single_entry_trampoline(std::vector<uint8_t>& payload,
                                   const binary::BinaryInfo& info,
                                   uint64_t slice_offset,
                                   uint64_t va,
                                   uint32_t byte_size,
                                   uint64_t dest_addr) {
    if (dest_addr == 0) return false;
    auto locate_file_offset = [&](size_t needed) -> std::optional<size_t> {
        for (const binary::Section& sec : info.sections) {
            if (!sec.executable || sec.file_size == 0 || va < sec.address) {
                continue;
            }
            const uint64_t delta = va - sec.address;
            if (delta >= sec.file_size || needed > sec.file_size - delta) {
                continue;
            }
            const uint64_t file_off = slice_offset + sec.file_offset + delta;
            if (file_off > payload.size() || needed > payload.size() - file_off) {
                continue;
            }
            return static_cast<size_t>(file_off);
        }
        return std::nullopt;
    };

    if (info.architecture == binary::Architecture::ARM_64) {
        if (byte_size < 16U) return false;
        const auto file_off = locate_file_offset(16);
        if (!file_off.has_value()) return false;
        // LDR X16, #8  (0x58000050)
        // BR  X16      (0xD61F0200)
        // .quad dest_addr
        write_le_u32(payload, *file_off + 0, 0x58000050U);
        write_le_u32(payload, *file_off + 4, 0xD61F0200U);
        write_le_u64(payload, *file_off + 8, dest_addr);
        return true;
    }
    if (info.architecture == binary::Architecture::X86_64) {
        if (byte_size < 13U) return false;
        const bool use_rip_jmp = byte_size >= 14U;
        const size_t needed = use_rip_jmp ? 14 : 13;
        const auto file_off = locate_file_offset(needed);
        if (!file_off.has_value()) return false;
        if (use_rip_jmp) {
            // FF 25 00 00 00 00 : jmp qword ptr [rip + 0]
            // .quad dest_addr
            payload[*file_off + 0] = 0xFF;
            payload[*file_off + 1] = 0x25;
            payload[*file_off + 2] = 0x00;
            payload[*file_off + 3] = 0x00;
            payload[*file_off + 4] = 0x00;
            payload[*file_off + 5] = 0x00;
            write_le_u64(payload, *file_off + 6, dest_addr);
        } else {
            // 49 BB <imm64> : movabs r11, dest_addr
            // 41 FF E3      : jmp r11
            payload[*file_off + 0] = 0x49;
            payload[*file_off + 1] = 0xBB;
            write_le_u64(payload, *file_off + 2, dest_addr);
            payload[*file_off + 10] = 0x41;
            payload[*file_off + 11] = 0xFF;
            payload[*file_off + 12] = 0xE3;
        }
        return true;
    }
    return false;
}

uint64_t detect_macho_slice_offset(const binary::BinaryInfo& info,
                                   std::span<const uint8_t> payload) {
    if (info.format == binary::Format::MachO && payload.size() >= 24 &&
        payload[0] == 0xCA && payload[1] == 0xFE &&
        payload[2] == 0xBA && payload[3] == 0xBE) {
        return read_be32(payload, 16, "fat Mach-O slice offset");
    }
    return 0;
}

// Patches tiny native->VM / native->Locked entry trampolines directly into the
// unpacked payload bytes before writing/signing/loading the image.
void patch_selective_entry_trampolines(std::vector<uint8_t>& payload,
                                       const binary::BinaryInfo& info,
                                       const targetvm::ParsedBundle& bundle,
                                       const HostNativeBridge& bridge) {
    const uint64_t slice_offset = detect_macho_slice_offset(info, payload);
    if (bundle.selective) {
        for (const targetvm::BundleEntry& entry : bundle.entries) {
            const uint64_t va = info.image_base + entry.image_offset;
            const uint64_t stub_addr = bridge.create_entry_trampoline(
                entry.image_offset, VmTarget{entry.vm_index, entry.vm_entry});
            patch_single_entry_trampoline(payload, info, slice_offset, va,
                                          entry.byte_size, stub_addr);
        }
    }
    for (uint32_t i = 0; i < bundle.locked_functions.size(); ++i) {
        const targetvm::LockedFunction& lf = bundle.locked_functions[i];
        const uint64_t va = info.image_base + lf.image_offset;
        const uint64_t stub_addr = bridge.create_entry_trampoline(
            lf.image_offset, VmTarget{kLockedVmIndex, i});
        patch_single_entry_trampoline(payload, info, slice_offset, va,
                                      lf.original_size, stub_addr);
    }
}

std::filesystem::path utf8_path(std::string_view text) {
    return std::filesystem::path(std::u8string_view(
        reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

struct TempDirGuard {
    std::string path;
    ~TempDirGuard() {
        if (path.empty()) return;
        std::error_code error;
        std::filesystem::remove_all(utf8_path(path), error);
    }
};

int run_virtualized_target(const binary::BinaryInfo& info,
                           const std::vector<std::string>& arguments,
                           targetvm::ParsedBundle bundle,
                           std::string_view payload_extension,
                           std::vector<uint64_t> init_offsets,
                           std::vector<uint8_t> payload_bytes,
                           bool scrubbed,
                           bool import_protected,
                           bool memory_protected) {
    auto runtime = std::make_unique<RetainedTargetRuntime>();
    runtime->bundle = std::move(bundle);

    const size_t vm_total = runtime->bundle.vm_count();
    for (size_t v = 0; v < vm_total; ++v) {
        validate_target_architecture(
            info.architecture,
            runtime->bundle.vm_for(static_cast<uint16_t>(v)).register_count);
    }

    auto& function_entries = runtime->function_entries;
    auto& callback_entries = runtime->callback_entries;
    function_entries.reserve(runtime->bundle.entries.size() +
                             runtime->bundle.instruction_map.size() +
                             runtime->bundle.locked_functions.size());
    callback_entries.reserve(runtime->bundle.entries.size() +
                             runtime->bundle.locked_functions.size());
    for (const targetvm::BundleEntry& entry : runtime->bundle.entries) {
        const VmTarget target{entry.vm_index, entry.vm_entry};
        function_entries[entry.image_offset] = target;
        callback_entries[entry.image_offset] = target;
    }
    for (const targetvm::BundleEntry& entry : runtime->bundle.instruction_map) {
        function_entries[entry.image_offset] =
            VmTarget{entry.vm_index, entry.vm_entry};
    }
    for (uint32_t i = 0; i < runtime->bundle.locked_functions.size(); ++i) {
        const VmTarget target{kLockedVmIndex, i};
        function_entries[runtime->bundle.locked_functions[i].image_offset] = target;
        callback_entries[runtime->bundle.locked_functions[i].image_offset] = target;
    }

    // Create bridge prior to loading so selective-mode native->VM and locked
    // entry trampolines can bind to live JIT stubs before ad-hoc signing.
    runtime->bridge = std::make_unique<HostNativeBridge>(
        info.architecture, 0, &runtime->bundle, &function_entries,
        &callback_entries, memory_protected);

    // Stage mutated native functions into an executable buffer and pre-sign
    // patch their entry trampolines in payload_bytes before writing/signing.
    std::vector<size_t> mutated_slot_offsets;
    if (!runtime->bundle.mutated_functions.empty()) {
        mutated_slot_offsets.reserve(runtime->bundle.mutated_functions.size());
        size_t total_mutated = 0;
        for (const mutator::MutatedFunction& mf :
             runtime->bundle.mutated_functions) {
            total_mutated = (total_mutated + 15U) & ~size_t{15};
            mutated_slot_offsets.push_back(total_mutated);
            total_mutated += mf.code.size();
        }
#if defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
        constexpr size_t kPageAlign = 16U * 1024U;
#else
        constexpr size_t kPageAlign = 4096U;
#endif
        const size_t alloc_size =
            ((total_mutated + kPageAlign - 1U) / kPageAlign) * kPageAlign;
        runtime->mutated_code_buf =
            platform::allocate_executable_code(alloc_size);
        if (runtime->mutated_code_buf == nullptr) {
            throw Error("failed to allocate executable memory for mutated functions");
        }
        runtime->mutated_code_size = alloc_size;
        const uint64_t slice_offset =
            detect_macho_slice_offset(info, payload_bytes);
        auto* buf_bytes = static_cast<uint8_t*>(runtime->mutated_code_buf);
        const uint64_t buf_base = reinterpret_cast<uint64_t>(buf_bytes);
        for (size_t i = 0; i < runtime->bundle.mutated_functions.size(); ++i) {
            const mutator::MutatedFunction& mf =
                runtime->bundle.mutated_functions[i];
            const size_t off = mutated_slot_offsets[i];
            std::memcpy(buf_bytes + off, mf.code.data(), mf.code.size());
            patch_single_entry_trampoline(
                payload_bytes, info, slice_offset,
                info.image_base + mf.image_offset, mf.original_size,
                buf_base + off);
        }
    }

    if (runtime->bundle.selective || !runtime->bundle.locked_functions.empty()) {
        patch_selective_entry_trampolines(payload_bytes, info, runtime->bundle,
                                          *runtime->bridge);
    }

    const bool payload_modified =
        scrubbed || runtime->bundle.selective ||
        !runtime->bundle.mutated_functions.empty() ||
        !runtime->bundle.locked_functions.empty();

#if defined(__linux__) || defined(_WIN32)
    runtime->image = platform::load_image_from_memory(payload_bytes, info.image_base);
#endif
    TempDirGuard fallback_temp_dir;
    if (runtime->image.handle == nullptr) {
        fallback_temp_dir.path = platform::make_temp_directory();
        const std::string payload_path =
            fallback_temp_dir.path + "/payload" + std::string(payload_extension);
        platform::write_file(payload_path, payload_bytes);
        platform::make_executable(payload_path);
        if (payload_modified) {
            platform::ad_hoc_sign(payload_path);
        }

        runtime->image = platform::load_image(payload_path, info.image_base);
#if !defined(_WIN32)
        {
            std::error_code remove_error;
            std::filesystem::remove(utf8_path(payload_path), remove_error);
        }
#endif
    }
    runtime->bridge->image_base = runtime->image.host_base;

    // Now that host_base is known, apply PC-relative/absolute relocations to
    // all mutated native functions and seal the buffer as RX.
    if (runtime->mutated_code_buf != nullptr) {
        platform::set_executable_code_writable(runtime->mutated_code_buf,
                                               runtime->mutated_code_size,
                                               true);
        auto* buf_bytes = static_cast<uint8_t*>(runtime->mutated_code_buf);
        const uint64_t buf_base = reinterpret_cast<uint64_t>(buf_bytes);
        for (size_t i = 0; i < runtime->bundle.mutated_functions.size(); ++i) {
            const mutator::MutatedFunction& mf =
                runtime->bundle.mutated_functions[i];
            const size_t off = mutated_slot_offsets[i];
            mutator::apply_mutated_relocs(
                std::span<uint8_t>(buf_bytes + off, mf.code.size()),
                mf.relocs, runtime->image.host_base, buf_base + off);
        }
        platform::seal_executable_code(runtime->mutated_code_buf,
                                       runtime->mutated_code_size);
    }

    try {
        // On PE64, always enter through AddressOfEntryPoint (mainCRTStartup) so
        // CRT, __security_cookie, and C++ global constructors initialize before
        // calling main() (via VM in full mode or via patched trampolines in
        // selective mode).
        const uint64_t target_main_va =
            (info.format == binary::Format::PE && info.entry_point != 0)
                ? info.entry_point
                : (info.main_entry_point != 0 ? info.main_entry_point
                                              : info.entry_point);
        const uint64_t main_offset =
            target_main_va >= info.image_base ? (target_main_va - info.image_base) : 0;
        const bool main_virtualized =
            (!runtime->bundle.selective && vm_total > 0) ||
            function_entries.find(main_offset) != function_entries.end();

        VmTarget entry_target{};
        if (main_virtualized) {
            entry_target = resolve_entry_instruction(
                info, runtime->bundle, function_entries);
        }

        runtime->arguments = arguments;
        runtime->argument_pointers.reserve(runtime->arguments.size());
        for (const std::string& argument : runtime->arguments) {
            runtime->argument_pointers.push_back(argument.c_str());
        }

        // Virtualized target stack (1 MiB): ARM64 expects 16-byte SP alignment
        // at entry; x86-64 expects RSP % 16 == 8 (synthesized return slot).
        runtime->main_stack.assign(1U << 20, 0);
        const uint64_t stack_top = reinterpret_cast<uint64_t>(
            runtime->main_stack.data() + runtime->main_stack.size());
        uint64_t stack_pointer = stack_top & ~uint64_t{15};
        if (info.architecture == binary::Architecture::X86_64) {
            stack_pointer -= 8;
        }

        if (info.format == binary::Format::ELF) {
            targetvm::fixup_loaded_elf_copy_relocations(
                payload_bytes, info, runtime->image.host_base);
        }
        if (import_protected) {
            targetvm::wipe_import_names(info, runtime->image.host_base);
            obfuscate_import_pointers(info, runtime->image.host_base,
                                      runtime->import_trampoline_pages);
        }

        runtime->bridge->redirect_image_data_callbacks(info);
        snapshot_runtime_crc(info, runtime->image.host_base,
                             runtime->mutated_code_buf,
                             runtime->mutated_code_size,
                             runtime->import_trampoline_pages);

        const uint64_t argc = runtime->arguments.size();
        const uint64_t argv_ptr =
            reinterpret_cast<uint64_t>(runtime->argument_pointers.data());

        // Execute static initializers in order before main(). Virtualized
        // initializers run through their assigned VM; unselected or mutated
        // initializers run natively (mutated ones jump via their entry hook).
        ActiveVmStackScope stack_scope(runtime->main_stack.data(),
                                       runtime->main_stack.size());
        for (uint64_t init_offset : init_offsets) {
            auto init_it = function_entries.find(init_offset);
            if (init_it != function_entries.end()) {
                const vm::Program* init_prog = nullptr;
                uint32_t init_pc = 0;
                runtime->bridge->resolve_program_for(init_it->second,
                                                     &init_prog, &init_pc);
                auto init_registers = init_entry_registers(
                    info.architecture, init_prog->register_count, argc,
                    argv_ptr, stack_pointer, runtime->image.host_base);
                uint64_t init_steps = 0;
                vm::execute_from(*init_prog, init_pc, init_registers,
                                 nullptr, kDefaultStepBudget,
                                 runtime->bridge.get(), nullptr, &init_steps);
            } else if (runtime->bundle.selective) {
                using InitFn = void (*)(int, char**, char**);
                const uint64_t init_addr = runtime->image.host_base + init_offset;
                reinterpret_cast<InitFn>(static_cast<uintptr_t>(init_addr))(
                    static_cast<int>(argc),
                    const_cast<char**>(runtime->argument_pointers.data()),
                    nullptr);
            }
        }

        int exit_code = 0;
        if (main_virtualized) {
            const vm::Program* entry_prog = nullptr;
            uint32_t entry_pc = 0;
            runtime->bridge->resolve_program_for(entry_target, &entry_prog,
                                                 &entry_pc);
            auto registers = init_entry_registers(
                info.architecture, entry_prog->register_count, argc, argv_ptr,
                stack_pointer, runtime->image.host_base);
            const uint64_t result = vm::execute_from(
                *entry_prog, entry_pc, registers, nullptr,
                kDefaultStepBudget, runtime->bridge.get());
            exit_code = static_cast<int>(
                static_cast<int32_t>(static_cast<uint32_t>(result)));
        } else {
            using MainFn = int (*)(int, char**);
            const uint64_t main_addr = runtime->image.host_base + main_offset;
            exit_code = reinterpret_cast<MainFn>(static_cast<uintptr_t>(main_addr))(
                static_cast<int>(argc),
                const_cast<char**>(runtime->argument_pointers.data()));
        }

        retained_target_runtimes().push_back(std::move(runtime));
        return exit_code;
    } catch (...) {
        if (runtime->mutated_code_buf != nullptr) {
            platform::free_executable_code(runtime->mutated_code_buf,
                                           runtime->mutated_code_size);
        }
        for (const auto& [ptr, sz] : runtime->import_trampoline_pages) {
            platform::free_executable_code(ptr, sz);
        }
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
#ifdef TAJIMARI_STUB_BUILD
        std::cerr << "initialization failed\n";
#else
        std::cerr << "Tajimari: debugger detected\n";
#endif
        return 1;
    }
    if ((footer_opt->flags & pack::FLAG_ANTI_VM) != 0 &&
        platform::virtual_machine_present()) {
#ifdef TAJIMARI_STUB_BUILD
        std::cerr << "unsupported environment\n";
#else
        std::cerr << "Tajimari: virtual machine detected\n";
#endif
        return 1;
    }

    pack::Unpacked unpacked = pack::unpack(self_image);
    runtime::Extracted extracted = runtime::extract_config(unpacked.payload);
    unpacked.payload = std::move(extracted.payload);
    runtime::apply_payload_protection(unpacked.payload, extracted.config);
    const binary::BinaryInfo info = binary::parse_binary(unpacked.payload);
    const std::string self_path =
        platform::executable_path(argv.empty() ? std::string{} : argv[0]);
    configure_sdk_runtime(extracted.config, self_path, self_image);

    const char* extension = ".bin";
    if (info.format == binary::Format::PE) extension = ".exe";
    else if (info.format == binary::Format::ELF) extension = ".elf";
    else if (info.format == binary::Format::MachO) extension = ".macho";

    const bool scrubbed = (unpacked.footer.flags & pack::FLAG_SCRUBBED) != 0;

    if (!unpacked.target_vm_blob.empty() &&
        (info.format == binary::Format::MachO ||
         info.format == binary::Format::ELF ||
         info.format == binary::Format::PE || info.main_entry_point != 0)) {
        const std::vector<std::string> child_arguments =
            argv.empty()
                ? std::vector<std::string>{
                      self_path.empty() ? std::string("payload") + extension
                                        : self_path}
                : argv;
        targetvm::ParsedBundle bundle =
            targetvm::parse_bundle(unpacked.target_vm_blob);
        const bool memory_protected =
            (unpacked.footer.flags & pack::FLAG_MEMORY_PROTECTED) != 0;
        if (memory_protected) {
            if (!bundle.program.instructions.empty()) {
                vm::seal_program(bundle.program, random_u64() | 1ULL);
            }
            for (vm::Program& extra : bundle.extra_programs) {
                if (!extra.instructions.empty()) {
                    vm::seal_program(extra, random_u64() | 1ULL);
                }
            }
        }
        std::vector<uint64_t> init_offsets =
            targetvm::init_function_offsets(unpacked.payload, info);
        return run_virtualized_target(
            info, child_arguments, std::move(bundle), extension,
            std::move(init_offsets), std::move(unpacked.payload), scrubbed,
            (unpacked.footer.flags & pack::FLAG_IMPORT_PROTECTED) != 0,
            memory_protected);
    }

    TempDirGuard temp_dir{platform::make_temp_directory()};
    const std::string payload_path = temp_dir.path + "/payload" + extension;
    const std::vector<std::string> child_arguments =
        argv.empty() ? std::vector<std::string>{payload_path} : argv;

    platform::write_file(payload_path, unpacked.payload);
    platform::make_executable(payload_path);
    if (scrubbed) {
        platform::ad_hoc_sign(payload_path);
    }
    return platform::spawn_process(payload_path, child_arguments);
}

}  // namespace tajimari::shell

#if defined(_WIN32)
#define TAJIMARI_SDK_EXPORT extern "C" __declspec(dllexport)
#else
#define TAJIMARI_SDK_EXPORT extern "C" __attribute__((used, visibility("default")))
#endif

namespace tajimari::shell {
TAJIMARI_SDK_EXPORT uint64_t rt_svc_dispatch(int opcode, uint64_t a,
                                             uint64_t b, uint64_t c,
                                             uint64_t d) {
    return sdk_dispatch_impl(opcode, a, b, c, d);
}
}  // namespace tajimari::shell
