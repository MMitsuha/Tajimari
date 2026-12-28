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
#include <string>
#include <string_view>
#include <unordered_map>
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

void build_callback_stub(std::vector<uint8_t>& code,
                         const CallbackTarget* target) {
    const uint64_t dispatch_address = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(&dispatch_callback));
#ifdef _WIN32
    constexpr uint32_t kFrameOffset = 32;  // caller shadow space at rsp..rsp+31
    constexpr uint32_t kAllocation = 296;
    constexpr uint32_t kStackArgsDisplacement = kAllocation + 40U;
    constexpr size_t kXmmArgs = 4;
    constexpr uint8_t kSavedGpRegs[] = {0, 1, 2, 8, 9};
#else
    constexpr uint32_t kFrameOffset = 0;
    constexpr uint32_t kAllocation = 264;
    constexpr uint32_t kStackArgsDisplacement = kAllocation + 8U;
    constexpr size_t kXmmArgs = 8;
    constexpr uint8_t kSavedGpRegs[] = {0, 1, 2, 6, 7, 8, 9};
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
    x86_rsp_op(code, 0x89, 0, kFrameOffset + 80U);      // gp[10] = caller stack args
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
    x86_rsp_op(code, 0x8B, 2, kFrameOffset + 16U);  // RDX = gp[2]
    x86_rsp_op(code, 0x8B, 0, kFrameOffset);        // RAX = gp[0]
    x86_rsp_imm32(code, 0xC4, kAllocation);         // add rsp, kAllocation
    code.push_back(0xC3);
}

void build_native_call_stub(std::vector<uint8_t>& code) {
    // void (NativeCallFrame* frame). Save callee-saved registers, populate
    // target ABI argument registers, switch RSP to the VM virtual stack so
    // stack-passed arguments and shadow space are in place, call, restore the
    // host RSP, then capture integer and vector return registers.
#ifdef _WIN32
    constexpr uint8_t kFrameArgReg = 1;  // RCX
    constexpr uint8_t kGpArgRegs[] = {1, 2, 8, 9};
    constexpr uint8_t kXmmCount = 4;
#else
    constexpr uint8_t kFrameArgReg = 7;  // RDI
    constexpr uint8_t kGpArgRegs[] = {7, 6, 2, 1, 8, 9};
    constexpr uint8_t kXmmCount = 8;
#endif
    for (uint8_t reg : {uint8_t{3}, uint8_t{12}, uint8_t{13}}) {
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
    x86_mem_disp8(code, 0x8B, 10, 13, 40);  // r10 = virtual SP
    x86_mov_rr(code, 4, 10);                // RSP = virtual SP
    x86_call_reg(code, 3);
    x86_mov_rr(code, 4, 12);                // restore host RSP
    x86_mem_disp8(code, 0x8B, 10, 13, 24);  // r10 = frame->gp_out
    x86_mem_disp8(code, 0x89, 0, 10, 0);    // gp_out[0] = RAX
    x86_mem_disp8(code, 0x89, 2, 10, 8);    // gp_out[1] = RDX
    x86_mem_disp8(code, 0x8B, 11, 13, 32);  // r11 = frame->vec_out
    for (uint8_t i = 0; i < kXmmCount; ++i) {
        x86_movdqu_disp8(code, 0x7F, i, 11, static_cast<uint8_t>(i * 16U));
    }
    for (uint8_t reg : {uint8_t{13}, uint8_t{12}, uint8_t{3}}) {
        x86_push_pop(code, 0x58, reg);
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
            : bridge_(bridge) {}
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
        const vm::Program* program,
        const std::unordered_map<uint64_t, uint32_t>* function_entries)
        : architecture_(architecture),
          program_(program),
          function_entries_(function_entries) {
        image_base = host_base;
        callback_stack_arena_ = std::make_unique<uint8_t[]>(
            kCallbackStackSlotCount * kCallbackStackBytes);
    }

    void invoke(uint64_t host_address,
                std::vector<uint64_t>& registers) const override {
        // If the call target is a virtualized user function (or one of our
        // callback trampolines patched into a vtable/data table), execute its
        // VM entry directly instead of taking a native detour.
        uint32_t vm_target = 0;
        if (resolve_vm_entry(host_address, &vm_target)) {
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
            const uint64_t result = vm::execute_from(
                *program_, vm_target, registers, nullptr, budget, this,
                &callee_registers, &used_steps);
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
            // Windows x64: RCX, RDX, R8, R9; return RAX/XMM0..XMM3 (leave
            // callee-saved XMM6..XMM15 untouched).
            constexpr size_t kGpArgIndices[] = {1, 2, 8, 9};
            constexpr size_t kXmmCount = 4;
#else
            // SysV x86-64: RDI, RSI, RDX, RCX, R8, R9; return RAX:RDX, XMM0..7.
            constexpr size_t kGpArgIndices[] = {7, 6, 2, 1, 8, 9};
            constexpr size_t kXmmCount = 8;
#endif
            std::array<uint64_t, std::size(kGpArgIndices)> gp_args{};
            for (size_t i = 0; i < gp_args.size(); ++i) {
                gp_args[i] = redirect_callback(registers[kGpArgIndices[i]]);
            }
            NativeCallFrame frame{host_address, gp_args.data(), vec_args.data(),
                                  gp_out.data(), vec_out.data(), stack_pointer};

            StructPatchGuard patch_guard(*this);
            patch_struct_callbacks(gp_args.data(), gp_args.size(),
                                   patch_guard.patches,
                                   patch_guard.write_scopes);
            if (void* native_stub = ensure_native_call_stub();
                native_stub != nullptr) {
                reinterpret_cast<void (*)(NativeCallFrame*)>(native_stub)(
                    &frame);
                registers[0] = gp_out[0];
                if (registers.size() > 2) {
                    registers[2] = gp_out[1];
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
    // library calls a virtualized function pointer.
    void invoke_callback(uint32_t vm_entry, CallbackSavedState* saved) const {
        if (program_ == nullptr || function_entries_ == nullptr ||
            saved == nullptr) {
            throw Error("VM native callback invoked without an active VM program");
        }
        if (vm_entry >= program_->instructions.size()) {
            throw Error("VM native callback entry index is out of range");
        }
        RecursionGuard guard(thread_recursion_depth(),
                             "VM native callback recursion depth exceeded");
        if (architecture_ == binary::Architecture::ARM_64) {
            if (program_->register_count < 37) {
                throw Error(
                    "ARM64 callback VM program does not declare scratch registers");
            }
        } else if (architecture_ == binary::Architecture::X86_64) {
            if (program_->register_count < 20) {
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
            copy_vec_to_regs(registers, 40, saved->fp, 8);
        } else {
#ifdef _WIN32
            constexpr size_t kSavedGpRegs[] = {0, 1, 2, 8, 9};
            constexpr size_t kFpArgCount = 4;
#else
            constexpr size_t kSavedGpRegs[] = {0, 1, 2, 6, 7, 8, 9};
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
            result = vm::execute_from(*program_, vm_entry, registers, nullptr,
                                      budget, this, &final_registers,
                                      &used_steps);
        }
        consume_step_budget(used_steps);

        saved->gp[0] = !final_registers.empty() ? final_registers[0] : result;
        if (architecture_ == binary::Architecture::ARM_64) {
            saved->gp[1] = final_registers.size() > 1 ? final_registers[1] : 0;
            copy_regs_to_vec(final_registers, 40, saved->fp, 8);
        } else {
            saved->gp[2] = final_registers.size() > 2 ? final_registers[2] : 0;
#ifdef _WIN32
            constexpr size_t kFpRetCount = 4;
#else
            constexpr size_t kFpRetCount = 8;
#endif
            copy_regs_to_vec(final_registers, 32, saved->fp, kFpRetCount);
        }
    }

    // Redirects relocated function pointers in the loaded payload's data
    // sections (C++ vtables and global callback tables) to permanent JIT
    // callback trampolines so native libraries (e.g. std::thread) can invoke
    // virtual methods on scrubbed target code asynchronously across threads.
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
                                 uint64_t* stub_address_out) const {
        if (value < image_base) return false;
        const uint64_t image_offset = value - image_base;
        auto it = function_entries_->find(image_offset);
        if (it == function_entries_->end()) return false;
        void* stub =
            ensure_callback_stub(image_offset, it->second, allow_shared_page);
        if (stub == nullptr) return false;
        const uint64_t stub_address = reinterpret_cast<uint64_t>(stub);
        if (stub_address == value) return false;
        *stub_address_out = stub_address;
        return true;
    }

    // Scans bounded non-executable data behind integer pointer arguments for
    // values naming translated instructions and temporarily replaces them with
    // callback trampolines for the duration of the native call.
    void patch_struct_callbacks(
        const uint64_t* candidates, size_t count,
        std::vector<StructPatch>& patches,
        std::vector<platform::MemoryWriteScope>& write_scopes) const {
        if (program_ == nullptr || function_entries_ == nullptr) return;
        constexpr uint64_t kScanBytes = 4096;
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
                if (!lookup_stub_for_pointer(value, false, &stub_address)) {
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

    bool resolve_vm_entry(uint64_t host_address, uint32_t* vm_entry) const {
        if (program_ == nullptr || function_entries_ == nullptr) return false;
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
        if (program_ == nullptr || function_entries_ == nullptr) return value;
        uint64_t stub_address = 0;
        return lookup_stub_for_pointer(value, false, &stub_address)
                   ? stub_address
                   : value;
    }

    void* ensure_callback_stub(uint64_t image_offset, uint32_t vm_entry,
                               bool allow_shared_page = false) const {
        std::lock_guard<std::mutex> lock(state_mutex_);
        if (auto found = callback_stubs_.find(image_offset);
            found != callback_stubs_.end()) {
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
        // Share executable pages only during single-threaded load setup. Lazy
        // runtime stubs always get a dedicated page sealed before publishing so
        // concurrent threads never execute from a page being rewritten.
        callback_targets_.push_back(CallbackTarget{this, vm_entry});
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
            reinterpret_cast<uint64_t>(destination), vm_entry);
        has_callback_stubs_.store(true, std::memory_order_release);
        return destination;
#endif
    }

    binary::Architecture architecture_;
    const vm::Program* program_;
    const std::unordered_map<uint64_t, uint32_t>* function_entries_;
    mutable std::mutex state_mutex_;
    mutable std::atomic<uint64_t> remaining_steps_{kDefaultStepBudget};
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
// Target binaries link against sdk/tajimari_sdk.cpp, which resolves the shell's
// exported `tajimari_sdk_dispatch` symbol and forwards SDK API calls here.
// State lives in an intentionally leaked heap allocation so delayed callbacks
// remain valid throughout process shutdown.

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
    std::string hwid;
    std::vector<runtime::VirtualFile> virtual_files;
    std::unordered_map<void*, size_t> decrypted_allocations;
};

SdkRuntimeState& sdk_runtime_state() {
    static auto* state = new SdkRuntimeState();
    return *state;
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
    state.serial_data.state = license::kSerialInvalid;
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
            return 1U;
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
            if (!serial.empty()) {
                const int elapsed = sdk_elapsed_minutes(state);
                if (serial.starts_with("TJE1.")) {
                    if (state.has_license_public_key) {
                        license::verify_serial_ed25519(
                            serial, state.license_public_key, state.hwid,
                            state.build_date, elapsed, data);
                    }
                } else if (state.has_license_secret) {
                    license::verify_serial(serial, state.license_secret,
                                           state.hwid, state.build_date,
                                           elapsed, data);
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
            constexpr std::string_view kPrefix = "TJACT.";
            if (!code.starts_with(kPrefix)) {
                return TAJIMARI_ACTIVATION_BAD_CODE;
            }
            return sdk_write_activation_buffer(
                b, c, std::string_view(code).substr(kPrefix.size()));
        }
        case TAJIMARI_SDK_OP_DEACTIVATE_LICENSE:
            return TAJIMARI_ACTIVATION_OK;
        case TAJIMARI_SDK_OP_OFFLINE_ACTIVATION:
            return sdk_write_activation_buffer(
                b, c, "TJACT." + sdk_read_cstring(a, 8192));
        case TAJIMARI_SDK_OP_OFFLINE_DEACTIVATION:
            return sdk_write_activation_buffer(
                b, c, "TJDACT." + sdk_read_cstring(a, 8192));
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
    std::unordered_map<uint64_t, uint32_t> function_entries;
    std::unique_ptr<HostNativeBridge> bridge;
    std::vector<std::string> arguments;
    std::vector<const char*> argument_pointers;
    std::vector<uint8_t> main_stack;
};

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

uint32_t resolve_entry_instruction(
    const binary::BinaryInfo& info, const targetvm::ParsedBundle& bundle,
    const std::unordered_map<uint64_t, uint32_t>& function_entries) {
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
        [&](const targetvm::BundleEntry& e) { return e.vm_entry == entry; });
    if (!known || entry >= bundle.program.instructions.size()) {
        throw Error("target VM bundle has no entry for the target entry point");
    }
    return entry;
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
    {
        std::error_code remove_error;
        std::filesystem::remove(payload_path, remove_error);
    }
#endif
    runtime->bundle = std::move(bundle);

    try {
        const vm::Program& program = runtime->bundle.program;
        validate_target_architecture(info.architecture, program.register_count);

        auto& function_entries = runtime->function_entries;
        function_entries.reserve(runtime->bundle.entries.size() +
                                 runtime->bundle.instruction_map.size());
        for (const targetvm::BundleEntry& entry : runtime->bundle.entries) {
            function_entries[entry.image_offset] = entry.vm_entry;
        }
        for (const targetvm::BundleEntry& entry :
             runtime->bundle.instruction_map) {
            function_entries[entry.image_offset] = entry.vm_entry;
        }

        const uint32_t entry_instruction =
            resolve_entry_instruction(info, runtime->bundle, function_entries);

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
        }

        runtime->bridge = std::make_unique<HostNativeBridge>(
            info.architecture, runtime->image.host_base, &program,
            &function_entries);
        runtime->bridge->redirect_image_data_callbacks(info);

        const uint64_t argc = runtime->arguments.size();
        const uint64_t argv_ptr =
            reinterpret_cast<uint64_t>(runtime->argument_pointers.data());

        // Execute static initializers through the VM before main().
        ActiveVmStackScope stack_scope(runtime->main_stack.data(),
                                       runtime->main_stack.size());
        for (uint64_t init_offset : init_offsets) {
            auto init_it = function_entries.find(init_offset);
            if (init_it == function_entries.end()) continue;
            auto init_registers = init_entry_registers(
                info.architecture, program.register_count, argc, argv_ptr,
                stack_pointer, runtime->image.host_base);
            uint64_t init_steps = 0;
            vm::execute_from(program, init_it->second, init_registers, nullptr,
                             kDefaultStepBudget, runtime->bridge.get(), nullptr,
                             &init_steps);
        }

        auto registers = init_entry_registers(
            info.architecture, program.register_count, argc, argv_ptr,
            stack_pointer, runtime->image.host_base);
        const uint64_t result = vm::execute_from(
            program, entry_instruction, registers, nullptr, kDefaultStepBudget,
            runtime->bridge.get());

        retained_target_runtimes().push_back(std::move(runtime));
        return static_cast<int>(
            static_cast<int32_t>(static_cast<uint32_t>(result)));
    } catch (...) {
        platform::unload_image(runtime->image);
        throw;
    }
}

struct TempDirGuard {
    std::string path;
    ~TempDirGuard() {
        std::error_code error;
        std::filesystem::remove_all(path, error);
    }
};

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
    const binary::BinaryInfo info = binary::parse_binary(unpacked.payload);
    configure_sdk_runtime(extracted.config);

    const char* extension = ".bin";
    if (info.format == binary::Format::PE) extension = ".exe";
    else if (info.format == binary::Format::ELF) extension = ".elf";
    else if (info.format == binary::Format::MachO) extension = ".macho";

    TempDirGuard temp_dir{platform::make_temp_directory()};
    const std::string payload_path = temp_dir.path + "/payload" + extension;

    platform::write_file(payload_path, unpacked.payload);
    platform::make_executable(payload_path);
    if ((unpacked.footer.flags & pack::FLAG_SCRUBBED) != 0) {
        // Re-sign ad-hoc on Apple Silicon after scrubbing original user code.
        platform::ad_hoc_sign(payload_path);
    }

    const std::vector<std::string> child_arguments =
        argv.empty() ? std::vector<std::string>{payload_path} : argv;

    if (!unpacked.target_vm_blob.empty() &&
        (info.format == binary::Format::MachO ||
         info.format == binary::Format::ELF || info.main_entry_point != 0)) {
        targetvm::ParsedBundle bundle =
            targetvm::parse_bundle(unpacked.target_vm_blob);
        if ((unpacked.footer.flags & pack::FLAG_MEMORY_PROTECTED) != 0) {
            vm::seal_program(bundle.program, random_u64() | 1ULL);
        }
        std::vector<uint64_t> init_offsets =
            targetvm::init_function_offsets(unpacked.payload, info);
        return run_virtualized_target(
            info, child_arguments, std::move(bundle), payload_path,
            std::move(init_offsets), unpacked.payload,
            (unpacked.footer.flags & pack::FLAG_IMPORT_PROTECTED) != 0);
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
TAJIMARI_SDK_EXPORT uint64_t tajimari_sdk_dispatch(int opcode, uint64_t a,
                                                   uint64_t b, uint64_t c,
                                                   uint64_t d) {
    return sdk_dispatch_impl(opcode, a, b, c, d);
}
}  // namespace tajimari::shell
