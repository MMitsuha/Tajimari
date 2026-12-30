#include "tajimari/platform.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

#include "tajimari/base.hpp"

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#else
#include <link.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#endif
#endif

namespace tajimari::platform {

namespace {

#ifdef _WIN32
std::wstring to_wide(const std::string& text) {
    if (text.empty()) {
        return {};
    }
    const int length = static_cast<int>(text.size());
    const int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), length, nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), length, wide.data(), needed);
    return wide;
}

std::string from_wide(const std::wstring& wide) {
    if (wide.empty()) {
        return {};
    }
    const int length = static_cast<int>(wide.size());
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, nullptr, 0,
                                           nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string narrow(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, narrow.data(), needed,
                        nullptr, nullptr);
    return narrow;
}

// Parses a Windows UTF-16 command line following standard MSVC CRT /
// CommandLineToArgvW quoting rules without pulling in shell32.dll.
std::vector<std::string> parse_windows_command_line(const wchar_t* cmd) {
    std::vector<std::string> result;
    if (cmd == nullptr || *cmd == L'\0') {
        return result;
    }
    const wchar_t* p = cmd;
    while (*p == L' ' || *p == L'\t') {
        ++p;
    }
    if (*p == L'\0') {
        return result;
    }

    // argv[0]: backslashes are literal; quotes only delimit.
    std::wstring program;
    if (*p == L'"') {
        ++p;
        while (*p != L'\0' && *p != L'"') {
            program.push_back(*p++);
        }
        if (*p == L'"') {
            ++p;
        }
    } else {
        while (*p != L'\0' && *p != L' ' && *p != L'\t') {
            program.push_back(*p++);
        }
    }
    result.push_back(from_wide(program));

    // Remaining arguments follow standard backslash-before-quote escaping.
    for (;;) {
        while (*p == L' ' || *p == L'\t') {
            ++p;
        }
        if (*p == L'\0') {
            break;
        }
        std::wstring arg;
        bool in_quotes = false;
        while (*p != L'\0') {
            size_t backslashes = 0;
            while (*p == L'\\') {
                ++backslashes;
                ++p;
            }
            if (*p == L'"') {
                arg.append(backslashes / 2, L'\\');
                if ((backslashes & 1U) != 0) {
                    arg.push_back(L'"');
                } else if (in_quotes && p[1] == L'"') {
                    arg.push_back(L'"');
                    ++p;
                } else {
                    in_quotes = !in_quotes;
                }
                ++p;
                continue;
            }
            if (backslashes > 0) {
                arg.append(backslashes, L'\\');
                continue;
            }
            if (!in_quotes && (*p == L' ' || *p == L'\t')) {
                break;
            }
            arg.push_back(*p++);
        }
        result.push_back(from_wide(arg));
    }
    return result;
}

bool valid_cstr_rva(const uint8_t* image, size_t image_size, size_t rva) {
    if (rva >= image_size) {
        return false;
    }
    for (size_t i = rva; i < image_size; ++i) {
        if (image[i] == 0) {
            return true;
        }
    }
    return false;
}

#if defined(_M_X64) || defined(__x86_64__)
uint64_t read_gs_qword(uint32_t offset) {
#if defined(_M_X64)
    return static_cast<uint64_t>(__readgsqword(offset));
#else
    uint64_t value = 0;
    __asm__ __volatile__("movq %%gs:(%1), %0" : "=r"(value) : "r"(static_cast<uint64_t>(offset)));
    return value;
#endif
}

void write_gs_qword(uint32_t offset, uint64_t value) {
#if defined(_M_X64)
    __writegsqword(offset, value);
#else
    __asm__ __volatile__("movq %0, %%gs:(%1)" : : "r"(value), "r"(static_cast<uint64_t>(offset)));
#endif
}

constexpr size_t kReservedHostTlsSlots = 128;
constexpr size_t kCustomTlsTotalSlots = 512;
std::atomic<size_t> g_mapped_pe_tls_active{0};

struct ThreadTlsState {
    void* original_tls = nullptr;
    void** custom_tls = nullptr;
    size_t active_slots = 0;
    std::vector<void*> owned_blocks;
};

struct MappedPeRecord {
    uint64_t base = 0;
    uint64_t size = 0;
    PRUNTIME_FUNCTION function_table = nullptr;
    std::vector<HMODULE> imported_modules;
    void* tls_block = nullptr;
    std::vector<uint8_t> tls_template;
    size_t tls_total_size = 0;
    uint32_t tls_slot = 0;
    DWORD tls_owner_tid = 0;
    bool has_tls_slot = false;
};

struct MappedPeState {
    SRWLOCK lock = SRWLOCK_INIT;
    std::unordered_map<void*, MappedPeRecord> records;
    std::atomic<size_t> range_count{0};
    PVOID veh_handle = nullptr;
    DWORD fls_index = FLS_OUT_OF_INDEXES;
};

MappedPeState& mapped_pe_state() {
    // Heap-allocated so VEH / FLS callbacks during shutdown remain valid.
    static auto* state = new MappedPeState();
    return *state;
}

void NTAPI fls_tls_cleanup_callback(PVOID fls_data) {
    auto* tls_state = static_cast<ThreadTlsState*>(fls_data);
    if (tls_state == nullptr) {
        return;
    }
    if (tls_state->custom_tls != nullptr) {
        if (reinterpret_cast<void*>(read_gs_qword(0x58)) == tls_state->custom_tls) {
            write_gs_qword(0x58, reinterpret_cast<uint64_t>(tls_state->original_tls));
        }
        VirtualFree(tls_state->custom_tls, 0, MEM_RELEASE);
    }
    for (void* blk : tls_state->owned_blocks) {
        if (blk != nullptr) {
            VirtualFree(blk, 0, MEM_RELEASE);
        }
    }
    delete tls_state;
}

// MSVC's _CxxThrowException sets ExceptionInformation[3] (pThrowImageBase) via
// RtlPcToFileHeader(pThrowInfo), which returns NULL for manually mapped PE64
// images and downgrades ExceptionInformation[0] to EH_PURE_MAGIC_NUMBER1
// (0x01994000). This VEH restores the mapped image base and native C++ EH magic
// before frame-based SEH dispatch runs __CxxFrameHandler3/__CxxFrameHandler4.
LONG CALLBACK mapped_pe_cxx_eh_veh(PEXCEPTION_POINTERS info) {
    constexpr DWORD kMsvcCxxExceptionCode = 0xE06D7363UL;
    constexpr ULONG_PTR kEhNativeMagic = 0x19930520UL;
    constexpr ULONG_PTR kEhPureMagic = 0x01994000UL;

    MappedPeState& state = mapped_pe_state();
    if (state.range_count.load(std::memory_order_acquire) == 0 ||
        info == nullptr || info->ExceptionRecord == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    EXCEPTION_RECORD* er = info->ExceptionRecord;
    if (er->ExceptionCode != kMsvcCxxExceptionCode ||
        er->NumberParameters < 4 || er->ExceptionInformation[3] != 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const uint64_t throw_info = static_cast<uint64_t>(er->ExceptionInformation[2]);
    if (throw_info == 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    uint64_t matched_base = 0;
    AcquireSRWLockShared(&state.lock);
    for (const auto& [handle, rec] : state.records) {
        (void)handle;
        if (throw_info >= rec.base && throw_info - rec.base < rec.size) {
            matched_base = rec.base;
            break;
        }
    }
    ReleaseSRWLockShared(&state.lock);
    if (matched_base != 0) {
        if (er->ExceptionInformation[0] == kEhPureMagic) {
            er->ExceptionInformation[0] = kEhNativeMagic;
        }
        er->ExceptionInformation[3] = static_cast<ULONG_PTR>(matched_base);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

DWORD ensure_tls_fls_index() {
    MappedPeState& state = mapped_pe_state();
    AcquireSRWLockExclusive(&state.lock);
    if (state.fls_index == FLS_OUT_OF_INDEXES) {
        state.fls_index = FlsAlloc(fls_tls_cleanup_callback);
    }
    const DWORD idx = state.fls_index;
    ReleaseSRWLockExclusive(&state.lock);
    return idx;
}

void ensure_cxx_eh_veh_installed() {
    MappedPeState& state = mapped_pe_state();
    AcquireSRWLockExclusive(&state.lock);
    if (state.veh_handle == nullptr) {
        state.veh_handle = AddVectoredExceptionHandler(1, mapped_pe_cxx_eh_veh);
    }
    ReleaseSRWLockExclusive(&state.lock);
}

bool allocate_manual_tls_slot(void* tls_block, uint32_t* slot_out) {
    if (tls_block == nullptr || slot_out == nullptr) {
        return false;
    }
    const DWORD fls_idx = ensure_tls_fls_index();
    if (fls_idx == FLS_OUT_OF_INDEXES) {
        return false;
    }
    auto* tls_state = static_cast<ThreadTlsState*>(FlsGetValue(fls_idx));
    if (tls_state == nullptr) {
        void** custom_tls = static_cast<void**>(VirtualAlloc(
            nullptr, kCustomTlsTotalSlots * sizeof(void*),
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (custom_tls == nullptr) {
            return false;
        }
        void* orig_tls = reinterpret_cast<void*>(read_gs_qword(0x58));
        if (orig_tls != nullptr) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(orig_tls, &mbi, sizeof(mbi)) != 0 &&
                mbi.State == MEM_COMMIT) {
                const uint64_t orig_addr = reinterpret_cast<uint64_t>(orig_tls);
                const uint64_t region_end =
                    reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (region_end > orig_addr) {
                    const size_t copy_bytes = std::min<size_t>(
                        kReservedHostTlsSlots * sizeof(void*),
                        static_cast<size_t>(region_end - orig_addr));
                    std::memcpy(custom_tls, orig_tls, copy_bytes);
                }
            }
        }
        tls_state = new ThreadTlsState();
        tls_state->original_tls = orig_tls;
        tls_state->custom_tls = custom_tls;
        if (!FlsSetValue(fls_idx, tls_state)) {
            VirtualFree(custom_tls, 0, MEM_RELEASE);
            delete tls_state;
            return false;
        }
        write_gs_qword(0x58, reinterpret_cast<uint64_t>(custom_tls));
    }

    // Reuse a freed slot if available, otherwise allocate the next slot.
    uint32_t chosen = 0;
    for (uint32_t s = static_cast<uint32_t>(kReservedHostTlsSlots);
         s < static_cast<uint32_t>(kCustomTlsTotalSlots); ++s) {
        if (tls_state->custom_tls[s] == nullptr) {
            chosen = s;
            break;
        }
    }
    if (chosen == 0) {
        return false;
    }
    tls_state->custom_tls[chosen] = tls_block;
    ++tls_state->active_slots;
    *slot_out = chosen;
    return true;
}

void ensure_mapped_pe_tls_for_current_thread() {
    if (g_mapped_pe_tls_active.load(std::memory_order_acquire) == 0) {
        return;
    }
    MappedPeState& state = mapped_pe_state();
    if (state.range_count.load(std::memory_order_acquire) == 0) {
        return;
    }
    struct TlsSlotDesc {
        uint32_t slot = 0;
        std::vector<uint8_t> template_bytes;
        size_t total_size = 0;
    };
    std::vector<TlsSlotDesc> active;
    DWORD fls_idx = FLS_OUT_OF_INDEXES;
    AcquireSRWLockShared(&state.lock);
    fls_idx = state.fls_index;
    for (const auto& [handle, rec] : state.records) {
        (void)handle;
        if (rec.has_tls_slot && rec.tls_total_size > 0 &&
            rec.tls_slot >= kReservedHostTlsSlots &&
            rec.tls_slot < kCustomTlsTotalSlots) {
            active.push_back(TlsSlotDesc{rec.tls_slot, rec.tls_template,
                                         rec.tls_total_size});
        }
    }
    ReleaseSRWLockShared(&state.lock);
    if (active.empty() || fls_idx == FLS_OUT_OF_INDEXES) {
        return;
    }
    auto* tls_state = static_cast<ThreadTlsState*>(FlsGetValue(fls_idx));
    if (tls_state != nullptr && tls_state->custom_tls != nullptr) {
        bool all_ready = true;
        for (const TlsSlotDesc& d : active) {
            if (tls_state->custom_tls[d.slot] == nullptr) {
                all_ready = false;
                break;
            }
        }
        if (all_ready) {
            return;
        }
    } else {
        void** custom_tls = static_cast<void**>(VirtualAlloc(
            nullptr, kCustomTlsTotalSlots * sizeof(void*),
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (custom_tls == nullptr) {
            return;
        }
        void* orig_tls = reinterpret_cast<void*>(read_gs_qword(0x58));
        if (orig_tls != nullptr) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQuery(orig_tls, &mbi, sizeof(mbi)) != 0 &&
                mbi.State == MEM_COMMIT) {
                const uint64_t orig_addr = reinterpret_cast<uint64_t>(orig_tls);
                const uint64_t region_end =
                    reinterpret_cast<uint64_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (region_end > orig_addr) {
                    const size_t copy_bytes = std::min<size_t>(
                        kReservedHostTlsSlots * sizeof(void*),
                        static_cast<size_t>(region_end - orig_addr));
                    std::memcpy(custom_tls, orig_tls, copy_bytes);
                }
            }
        }
        tls_state = new ThreadTlsState();
        tls_state->original_tls = orig_tls;
        tls_state->custom_tls = custom_tls;
        if (!FlsSetValue(fls_idx, tls_state)) {
            VirtualFree(custom_tls, 0, MEM_RELEASE);
            delete tls_state;
            return;
        }
        write_gs_qword(0x58, reinterpret_cast<uint64_t>(custom_tls));
    }
    for (const TlsSlotDesc& d : active) {
        if (tls_state->custom_tls[d.slot] != nullptr) {
            continue;
        }
        void* blk = VirtualAlloc(nullptr, d.total_size,
                                 MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (blk == nullptr) {
            continue;
        }
        if (!d.template_bytes.empty()) {
            const size_t copy_n = std::min(d.template_bytes.size(), d.total_size);
            std::memcpy(blk, d.template_bytes.data(), copy_n);
        }
        tls_state->custom_tls[d.slot] = blk;
        tls_state->owned_blocks.push_back(blk);
        ++tls_state->active_slots;
    }
}

void release_manual_tls_slot(uint32_t slot, DWORD owner_tid) {
    if (GetCurrentThreadId() != owner_tid) {
        return;
    }
    MappedPeState& state = mapped_pe_state();
    AcquireSRWLockShared(&state.lock);
    const DWORD fls_idx = state.fls_index;
    ReleaseSRWLockShared(&state.lock);
    if (fls_idx == FLS_OUT_OF_INDEXES) {
        return;
    }
    auto* tls_state = static_cast<ThreadTlsState*>(FlsGetValue(fls_idx));
    if (tls_state == nullptr || tls_state->custom_tls == nullptr ||
        slot < kReservedHostTlsSlots || slot >= kCustomTlsTotalSlots) {
        return;
    }
    if (tls_state->custom_tls[slot] != nullptr) {
        tls_state->custom_tls[slot] = nullptr;
        if (tls_state->active_slots > 0) {
            --tls_state->active_slots;
        }
    }
    if (tls_state->active_slots == 0) {
        if (reinterpret_cast<void*>(read_gs_qword(0x58)) == tls_state->custom_tls) {
            write_gs_qword(0x58, reinterpret_cast<uint64_t>(tls_state->original_tls));
        }
        FlsSetValue(fls_idx, nullptr);
        VirtualFree(tls_state->custom_tls, 0, MEM_RELEASE);
        delete tls_state;
    }
}

void cleanup_mapped_pe64(void* handle) {
    MappedPeState& state = mapped_pe_state();
    MappedPeRecord rec{};
    bool found = false;
    AcquireSRWLockExclusive(&state.lock);
    if (auto it = state.records.find(handle); it != state.records.end()) {
        rec = std::move(it->second);
        state.records.erase(it);
        state.range_count.store(state.records.size(), std::memory_order_release);
        if (rec.has_tls_slot) {
            g_mapped_pe_tls_active.fetch_sub(1, std::memory_order_release);
        }
        found = true;
    }
    ReleaseSRWLockExclusive(&state.lock);
    if (!found) {
        return;
    }
    if (rec.function_table != nullptr) {
        RtlDeleteFunctionTable(rec.function_table);
    }
    if (rec.has_tls_slot) {
        release_manual_tls_slot(rec.tls_slot, rec.tls_owner_tid);
    }
    if (rec.tls_block != nullptr) {
        VirtualFree(rec.tls_block, 0, MEM_RELEASE);
    }
    for (HMODULE mod : rec.imported_modules) {
        if (mod != nullptr) {
            FreeLibrary(mod);
        }
    }
}
#else
void cleanup_mapped_pe64(void*) {}
#endif

// Manual PE64 mapper for Windows Target VM executables: maps headers and
// sections into VirtualAlloc memory, applies base relocations (DIR64/HIGHLOW/
// LOW/HIGH), resolves static and delay imports, initializes static TLS without
// clobbering host thread_local slots, applies per-section page protections,
// and registers .pdata via RtlAddFunctionTable (plus VEH for C++ exceptions)
// without executing scrubbed CRT entrypoints.
LoadedImage map_pe64_from_memory(std::span<const uint8_t> raw) {
#if !defined(_M_X64) && !defined(__x86_64__)
    (void)raw;
    return {};
#else
    try {
        if (raw.size() < 0x100 || raw[0] != 'M' || raw[1] != 'Z') {
            return {};
        }
        const uint32_t nt_off = read_u32(raw, 0x3C, "PE e_lfanew");
        if (nt_off > raw.size() || 0x108U > raw.size() - nt_off) {
            return {};
        }
        if (read_u32(raw, nt_off, "PE sig") != 0x00004550U ||
            read_u16(raw, nt_off + 24, "PE opt magic") != 0x20BU) {
            return {};
        }
        const uint16_t chars = read_u16(raw, nt_off + 22, "PE chars");
        const bool is_dll = (chars & 0x2000U) != 0;
        if (is_dll) {
            return {};
        }
        const uint16_t num_secs = read_u16(raw, nt_off + 6, "PE secs");
        const uint16_t opt_sz = read_u16(raw, nt_off + 20, "PE opt sz");
        if (opt_sz < 112U ||
            static_cast<size_t>(nt_off) + 24U + opt_sz > raw.size()) {
            return {};
        }
        const uint64_t img_base = read_u64(raw, nt_off + 24 + 24, "PE base");
        const uint32_t img_size = read_u32(raw, nt_off + 24 + 56, "PE img sz");
        const uint32_t hdr_size = read_u32(raw, nt_off + 24 + 60, "PE hdr sz");
        const uint32_t num_dirs = read_u32(raw, nt_off + 24 + 108, "PE dirs");
        if (img_size == 0) {
            return {};
        }

        auto data_dir = [&](uint32_t idx, uint32_t& rva, uint32_t& size) -> bool {
            const size_t dir_off = 112U + static_cast<size_t>(idx) * 8U;
            if (idx >= num_dirs || dir_off + 8U > opt_sz ||
                static_cast<size_t>(nt_off) + 24U + dir_off + 8U > raw.size()) {
                rva = 0;
                size = 0;
                return false;
            }
            rva = read_u32(raw, nt_off + 24U + dir_off, "PE dir rva");
            size = read_u32(raw, nt_off + 24U + dir_off + 4U, "PE dir sz");
            return rva != 0;
        };

        void* base = VirtualAlloc(nullptr, img_size,
                                  MEM_RESERVE | MEM_COMMIT,
                                  PAGE_READWRITE);
        if (base == nullptr) {
            return {};
        }

        auto* dst = static_cast<uint8_t*>(base);
        const uint64_t host_base = reinterpret_cast<uint64_t>(base);
        const std::span<const uint8_t> mapped_view(dst, img_size);
        std::vector<HMODULE> imported_modules;
        void* tls_block = nullptr;
        std::vector<uint8_t> tls_template;
        size_t tls_total_size = 0;
        uint32_t tls_slot = 0;
        DWORD tls_owner_tid = 0;
        bool has_tls_slot = false;
        PRUNTIME_FUNCTION registered_ft = nullptr;

        auto rollback = [&]() {
            if (registered_ft != nullptr) {
                RtlDeleteFunctionTable(registered_ft);
                registered_ft = nullptr;
            }
            if (has_tls_slot) {
                release_manual_tls_slot(tls_slot, tls_owner_tid);
                has_tls_slot = false;
            }
            if (tls_block != nullptr) {
                VirtualFree(tls_block, 0, MEM_RELEASE);
                tls_block = nullptr;
            }
            for (HMODULE mod : imported_modules) {
                if (mod != nullptr) {
                    FreeLibrary(mod);
                }
            }
            VirtualFree(base, 0, MEM_RELEASE);
        };

        try {
            const size_t copy_hdr =
                std::min<size_t>({hdr_size, raw.size(), static_cast<size_t>(img_size)});
            std::memcpy(dst, raw.data(), copy_hdr);

            const size_t sec_table = static_cast<size_t>(nt_off) + 24U + opt_sz;
            for (uint16_t s = 0; s < num_secs; ++s) {
                const size_t sh = sec_table + static_cast<size_t>(s) * 40U;
                if (sh + 40U > raw.size()) break;
                const uint32_t vsz = read_u32(raw, sh + 8, "sec vsz");
                const uint32_t va = read_u32(raw, sh + 12, "sec va");
                const uint32_t raw_sz = read_u32(raw, sh + 16, "sec rsz");
                const uint32_t raw_off = read_u32(raw, sh + 20, "sec roff");
                if (raw_sz == 0 || raw_off >= raw.size() || va >= img_size) {
                    continue;
                }
                const size_t limit = vsz > 0 ? static_cast<size_t>(vsz)
                                             : static_cast<size_t>(raw_sz);
                const size_t copy_sz = std::min<size_t>({
                    static_cast<size_t>(raw_sz),
                    raw.size() - raw_off,
                    static_cast<size_t>(img_size) - va,
                    limit,
                });
                std::memcpy(dst + va, raw.data() + raw_off, copy_sz);
            }

            // Apply base relocations (DataDirectory[5]): DIR64, HIGHLOW, LOW, HIGH.
            uint32_t rel_rva = 0, rel_sz = 0;
            const uint64_t udelta = host_base - img_base;
            if (data_dir(5, rel_rva, rel_sz) && rel_sz != 0 && udelta != 0 &&
                rel_rva <= img_size && rel_sz <= img_size - rel_rva) {
                size_t cur = rel_rva;
                const size_t rel_end = static_cast<size_t>(rel_rva) + rel_sz;
                while (cur + 8U <= rel_end) {
                    const uint32_t page = read_u32(mapped_view, cur);
                    const uint32_t bsz = read_u32(mapped_view, cur + 4U);
                    if (bsz < 8U || bsz > rel_end - cur) break;
                    const size_t count = (bsz - 8U) / 2U;
                    for (size_t i = 0; i < count; ++i) {
                        const uint16_t e = read_u16(mapped_view, cur + 8U + i * 2U);
                        const uint16_t ty = e >> 12;
                        const uint32_t off = page + (e & 0xFFFU);
                        if (ty == IMAGE_REL_BASED_ABSOLUTE) {
                            continue;
                        }
                        if (ty == IMAGE_REL_BASED_DIR64 &&
                            off <= img_size && 8U <= img_size - off) {
                            uint64_t v = 0;
                            std::memcpy(&v, dst + off, 8);
                            v += udelta;
                            std::memcpy(dst + off, &v, 8);
                        } else if (ty == IMAGE_REL_BASED_HIGHLOW &&
                                   off <= img_size && 4U <= img_size - off) {
                            uint32_t v = 0;
                            std::memcpy(&v, dst + off, 4);
                            v = static_cast<uint32_t>(v + static_cast<uint32_t>(udelta));
                            std::memcpy(dst + off, &v, 4);
                        } else if (ty == IMAGE_REL_BASED_LOW &&
                                   off <= img_size && 2U <= img_size - off) {
                            uint16_t v = 0;
                            std::memcpy(&v, dst + off, 2);
                            v = static_cast<uint16_t>(v + static_cast<uint16_t>(udelta));
                            std::memcpy(dst + off, &v, 2);
                        } else if (ty == IMAGE_REL_BASED_HIGH &&
                                   off <= img_size && 2U <= img_size - off) {
                            uint16_t v = 0;
                            std::memcpy(&v, dst + off, 2);
                            v = static_cast<uint16_t>(
                                v + static_cast<uint16_t>(udelta >> 16));
                            std::memcpy(dst + off, &v, 2);
                        }
                    }
                    cur += bsz;
                }
            }

            // Bind static PE imports (DataDirectory[1]).
            uint32_t imp_rva = 0, imp_sz = 0;
            if (data_dir(1, imp_rva, imp_sz) && imp_rva < img_size) {
                for (size_t d = imp_rva; d + 20U <= img_size; d += 20U) {
                    const uint32_t orig_ft = read_u32(mapped_view, d);
                    const uint32_t name_rva = read_u32(mapped_view, d + 12U);
                    const uint32_t ft = read_u32(mapped_view, d + 16U);
                    if (name_rva == 0 || ft == 0) break;
                    if (!valid_cstr_rva(dst, img_size, name_rva)) continue;
                    HMODULE dll =
                        LoadLibraryA(reinterpret_cast<const char*>(dst + name_rva));
                    if (dll == nullptr) continue;
                    imported_modules.push_back(dll);
                    size_t src_t = (orig_ft != 0 ? orig_ft : ft);
                    size_t dst_t = ft;
                    while (src_t <= img_size && 8U <= img_size - src_t &&
                           dst_t <= img_size && 8U <= img_size - dst_t) {
                        uint64_t thunk = 0;
                        std::memcpy(&thunk, dst + src_t, 8);
                        if (thunk == 0) break;
                        FARPROC proc = nullptr;
                        if ((thunk & (1ULL << 63)) != 0) {
                            proc = GetProcAddress(
                                dll, MAKEINTRESOURCEA(thunk & 0xFFFFU));
                        } else if (thunk < img_size && 2U < img_size - thunk &&
                                   valid_cstr_rva(dst, img_size,
                                                  static_cast<size_t>(thunk + 2U))) {
                            proc = GetProcAddress(
                                dll,
                                reinterpret_cast<const char*>(dst + thunk + 2U));
                        }
                        const uint64_t fn_addr = reinterpret_cast<uint64_t>(proc);
                        std::memcpy(dst + dst_t, &fn_addr, 8);
                        src_t += 8U;
                        dst_t += 8U;
                    }
                }
            }

            // Pre-resolve delay-load imports (DataDirectory[13]) when the
            // target DLL is available; leave helper thunks intact otherwise.
            uint32_t delay_rva = 0, delay_sz = 0;
            if (data_dir(13, delay_rva, delay_sz) && delay_rva < img_size) {
                const size_t delay_end =
                    (delay_sz > 0 && delay_sz <= img_size - delay_rva)
                        ? static_cast<size_t>(delay_rva) + delay_sz
                        : static_cast<size_t>(img_size);
                for (size_t d = delay_rva; d + 32U <= delay_end; d += 32U) {
                    const uint32_t attrs = read_u32(mapped_view, d);
                    const uint32_t name_rva = read_u32(mapped_view, d + 4U);
                    const uint32_t hmod_rva = read_u32(mapped_view, d + 8U);
                    const uint32_t iat_rva = read_u32(mapped_view, d + 12U);
                    const uint32_t int_rva = read_u32(mapped_view, d + 16U);
                    if (name_rva == 0 && iat_rva == 0 && int_rva == 0) break;
                    if ((attrs & 1U) == 0 || name_rva == 0 || iat_rva == 0 ||
                        int_rva == 0) {
                        continue;
                    }
                    if (!valid_cstr_rva(dst, img_size, name_rva)) continue;
                    HMODULE dll =
                        LoadLibraryA(reinterpret_cast<const char*>(dst + name_rva));
                    if (dll == nullptr) continue;
                    imported_modules.push_back(dll);
                    if (hmod_rva != 0 && hmod_rva <= img_size &&
                        8U <= img_size - hmod_rva) {
                        const uint64_t hmod_val = reinterpret_cast<uint64_t>(dll);
                        std::memcpy(dst + hmod_rva, &hmod_val, 8);
                    }
                    size_t src_t = int_rva;
                    size_t dst_t = iat_rva;
                    while (src_t <= img_size && 8U <= img_size - src_t &&
                           dst_t <= img_size && 8U <= img_size - dst_t) {
                        uint64_t thunk = 0;
                        std::memcpy(&thunk, dst + src_t, 8);
                        if (thunk == 0) break;
                        FARPROC proc = nullptr;
                        if ((thunk & (1ULL << 63)) != 0) {
                            proc = GetProcAddress(
                                dll, MAKEINTRESOURCEA(thunk & 0xFFFFU));
                        } else if (thunk < img_size && 2U < img_size - thunk &&
                                   valid_cstr_rva(dst, img_size,
                                                  static_cast<size_t>(thunk + 2U))) {
                            proc = GetProcAddress(
                                dll,
                                reinterpret_cast<const char*>(dst + thunk + 2U));
                        }
                        if (proc != nullptr) {
                            const uint64_t fn_addr =
                                reinterpret_cast<uint64_t>(proc);
                            std::memcpy(dst + dst_t, &fn_addr, 8);
                        }
                        src_t += 8U;
                        dst_t += 8U;
                    }
                }
            }

            // Initialize static TLS (DataDirectory[9]) into a dedicated slot
            // outside the host process's own ThreadLocalStoragePointer slots.
            uint32_t tls_rva = 0, tls_sz = 0;
            if (data_dir(9, tls_rva, tls_sz) && tls_sz >= 40U &&
                tls_rva <= img_size && 40U <= img_size - tls_rva) {
                const uint64_t start_va = read_u64(mapped_view, tls_rva);
                const uint64_t end_va = read_u64(mapped_view, tls_rva + 8U);
                const uint64_t index_va = read_u64(mapped_view, tls_rva + 16U);
                const uint32_t zero_fill = read_u32(mapped_view, tls_rva + 32U);
                const uint64_t img_end = host_base + img_size;
                if (index_va >= host_base && index_va <= img_end - 4U) {
                    size_t raw_tls_sz = 0;
                    if (end_va > start_va && start_va >= host_base &&
                        end_va <= img_end) {
                        raw_tls_sz = static_cast<size_t>(end_va - start_va);
                    }
                    const size_t total_tls_sz =
                        std::max<size_t>(raw_tls_sz + zero_fill, 64U);
                    tls_block = VirtualAlloc(nullptr, total_tls_sz,
                                             MEM_RESERVE | MEM_COMMIT,
                                             PAGE_READWRITE);
                    if (tls_block != nullptr) {
                        if (raw_tls_sz > 0) {
                            std::memcpy(
                                tls_block,
                                reinterpret_cast<const void*>(
                                    static_cast<uintptr_t>(start_va)),
                                raw_tls_sz);
                        }
                        if (allocate_manual_tls_slot(tls_block, &tls_slot)) {
                            has_tls_slot = true;
                            tls_owner_tid = GetCurrentThreadId();
                            if (raw_tls_sz > 0) {
                                const auto* src = reinterpret_cast<const uint8_t*>(
                                    static_cast<uintptr_t>(start_va));
                                tls_template.assign(src, src + raw_tls_sz);
                            }
                            tls_total_size = total_tls_sz;
                            std::memcpy(reinterpret_cast<void*>(
                                            static_cast<uintptr_t>(index_va)),
                                        &tls_slot, sizeof(tls_slot));
                        } else {
                            VirtualFree(tls_block, 0, MEM_RELEASE);
                            tls_block = nullptr;
                        }
                    }
                }
            }

            // Apply final page protections (read-only headers + per-section).
            if (copy_hdr > 0) {
                DWORD prev = 0;
                VirtualProtect(dst, copy_hdr, PAGE_READONLY, &prev);
            }
            for (uint16_t s = 0; s < num_secs; ++s) {
                const size_t sh = sec_table + static_cast<size_t>(s) * 40U;
                if (sh + 40U > raw.size()) break;
                const uint32_t vsz = read_u32(raw, sh + 8, "sec vsz");
                const uint32_t va = read_u32(raw, sh + 12, "sec va");
                const uint32_t raw_sz = read_u32(raw, sh + 16, "sec rsz");
                const uint32_t sf = read_u32(raw, sh + 36, "sec flags");
                const uint32_t prot_sz = vsz != 0 ? vsz : raw_sz;
                if (prot_sz == 0 || va >= img_size) continue;
                const size_t clamped_sz = std::min<size_t>(
                    prot_sz, static_cast<size_t>(img_size) - va);
                const bool x = (sf & 0x20000000U) != 0;
                const bool r = (sf & 0x40000000U) != 0;
                const bool w = (sf & 0x80000000U) != 0;
                DWORD prot = PAGE_READONLY;
                if (x && w) prot = PAGE_EXECUTE_READWRITE;
                else if (x && r) prot = PAGE_EXECUTE_READ;
                else if (x) prot = PAGE_EXECUTE;
                else if (w) prot = PAGE_READWRITE;
                else if (!r) prot = PAGE_NOACCESS;
                DWORD prev = 0;
                VirtualProtect(dst + va, clamped_sz, prot, &prev);
            }
            FlushInstructionCache(GetCurrentProcess(), base, img_size);

            // Register .pdata exception table (DataDirectory[3]) so SEH and
            // C++ exceptions unwind cleanly across manually mapped code.
            uint32_t exc_rva = 0, exc_sz = 0;
            if (data_dir(3, exc_rva, exc_sz) &&
                exc_sz >= sizeof(RUNTIME_FUNCTION) &&
                exc_rva <= img_size && exc_sz <= img_size - exc_rva) {
                auto* ft = reinterpret_cast<PRUNTIME_FUNCTION>(dst + exc_rva);
                const DWORD count =
                    static_cast<DWORD>(exc_sz / sizeof(RUNTIME_FUNCTION));
                if (RtlAddFunctionTable(ft, count,
                                        static_cast<DWORD64>(host_base))) {
                    registered_ft = ft;
                }
            }

            ensure_cxx_eh_veh_installed();
            MappedPeState& state = mapped_pe_state();
            MappedPeRecord rec{};
            rec.base = host_base;
            rec.size = img_size;
            rec.function_table = registered_ft;
            rec.imported_modules = std::move(imported_modules);
            rec.tls_block = tls_block;
            rec.tls_template = std::move(tls_template);
            rec.tls_total_size = tls_total_size;
            rec.tls_slot = tls_slot;
            rec.tls_owner_tid = tls_owner_tid;
            rec.has_tls_slot = has_tls_slot;
            AcquireSRWLockExclusive(&state.lock);
            state.records[base] = std::move(rec);
            state.range_count.store(state.records.size(), std::memory_order_release);
            if (has_tls_slot) {
                g_mapped_pe_tls_active.fetch_add(1, std::memory_order_release);
            }
            ReleaseSRWLockExclusive(&state.lock);
            return LoadedImage{base, host_base, true};
        } catch (...) {
            rollback();
            return {};
        }
    } catch (...) {
        return {};
    }
#endif
}

std::string ascii_lower(std::string_view input) {
    std::string out(input);
    for (char& ch : out) {
        if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
    }
    return out;
}

bool matches_vm_firmware_string(std::string_view raw) {
    if (raw.empty()) {
        return false;
    }
    const std::string lower = ascii_lower(raw);
    static const char* const substrings[] = {
        "virtual machine",
        "vmware",
        "virtualbox",
        "vbox",
        "innotek",
        "qemu",
        "bochs",
        "seabios",
        "parallels",
        "bhyve",
        "hyper-v",
        "hvm domu",
    };
    for (const char* needle : substrings) {
        if (lower.find(needle) != std::string::npos) {
            return true;
        }
    }
    if (lower == "xen" || lower.rfind("xen ", 0) == 0 ||
        lower.find(" xen") != std::string::npos) {
        return true;
    }
    if (lower == "kvm" || lower.rfind("kvm ", 0) == 0 ||
        lower.find(" kvm") != std::string::npos) {
        return true;
    }
    return false;
}

bool windows_smbios_indicates_vm(bool* queried_ok) {
    if (queried_ok != nullptr) {
        *queried_ok = false;
    }
    constexpr DWORD kRsmbSignature = 0x52534D42U;  // 'RSMB'
    const UINT size = GetSystemFirmwareTable(kRsmbSignature, 0, nullptr, 0);
    if (size <= 8) {
        return false;
    }
    std::vector<uint8_t> buf(size);
    if (GetSystemFirmwareTable(kRsmbSignature, 0, buf.data(), size) != size) {
        return false;
    }
    if (queried_ok != nullptr) {
        *queried_ok = true;
    }
    const uint32_t table_len =
        static_cast<uint32_t>(buf[4]) | (static_cast<uint32_t>(buf[5]) << 8) |
        (static_cast<uint32_t>(buf[6]) << 16) |
        (static_cast<uint32_t>(buf[7]) << 24);
    const size_t table_end =
        std::min<size_t>(buf.size(), size_t{8} + static_cast<size_t>(table_len));

    size_t pos = 8;
    while (pos + 4 <= table_end) {
        const uint8_t type = buf[pos];
        const uint8_t len = buf[pos + 1];
        if (len < 4 || pos + len > table_end) {
            break;
        }
        size_t sp = pos + len;
        std::vector<std::string_view> strings;
        if (sp + 1 < table_end && buf[sp] == 0 && buf[sp + 1] == 0) {
            sp += 2;
        } else {
            while (sp < table_end && buf[sp] != 0) {
                const size_t start = sp;
                while (sp < table_end && buf[sp] != 0) {
                    ++sp;
                }
                strings.emplace_back(
                    reinterpret_cast<const char*>(buf.data() + start),
                    sp - start);
                if (sp < table_end) {
                    ++sp;  // skip string NUL
                }
            }
            if (sp < table_end && buf[sp] == 0) {
                ++sp;  // skip trailing terminator NUL
            }
        }

        auto check_str_index = [&](size_t field_off) -> bool {
            if (field_off >= len) {
                return false;
            }
            const uint8_t idx = buf[pos + field_off];
            if (idx == 0 || idx > strings.size()) {
                return false;
            }
            return matches_vm_firmware_string(strings[idx - 1]);
        };

        // Type 0: BIOS Vendor (+4)
        // Type 1: System Manufacturer (+4), Product Name (+5)
        // Type 2: Baseboard Manufacturer (+4), Product (+5)
        if (type == 0) {
            if (check_str_index(4)) return true;
        } else if (type == 1 || type == 2) {
            if (check_str_index(4) || check_str_index(5)) return true;
        } else if (type == 127) {
            break;
        }
        pos = sp;
    }
    return false;
}

bool windows_registry_bios_indicates_vm() {
    using RegOpenKeyExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
    using RegQueryValueExWFn =
        LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    using RegCloseKeyFn = LSTATUS(WINAPI*)(HKEY);

    HMODULE advapi = LoadLibraryA("advapi32.dll");
    if (advapi == nullptr) {
        return false;
    }
    auto* open_key = reinterpret_cast<RegOpenKeyExWFn>(
        GetProcAddress(advapi, "RegOpenKeyExW"));
    auto* query_val = reinterpret_cast<RegQueryValueExWFn>(
        GetProcAddress(advapi, "RegQueryValueExW"));
    auto* close_key = reinterpret_cast<RegCloseKeyFn>(
        GetProcAddress(advapi, "RegCloseKey"));
    bool detected = false;
    if (open_key != nullptr && query_val != nullptr && close_key != nullptr) {
        HKEY key = nullptr;
        if (open_key(HKEY_LOCAL_MACHINE,
                     L"HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ,
                     &key) == ERROR_SUCCESS &&
            key != nullptr) {
            static const wchar_t* const values[] = {
                L"SystemManufacturer",
                L"SystemProductName",
                L"BIOSVendor",
            };
            for (const wchar_t* name : values) {
                wchar_t data[256] = {};
                DWORD type = 0;
                DWORD bytes = sizeof(data) - sizeof(wchar_t);
                if (query_val(key, name, nullptr, &type,
                              reinterpret_cast<LPBYTE>(data), &bytes) ==
                        ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ) && bytes > 0) {
                    const size_t chars = bytes / sizeof(wchar_t);
                    std::wstring wide(data, chars);
                    while (!wide.empty() && wide.back() == L'\0') {
                        wide.pop_back();
                    }
                    if (matches_vm_firmware_string(from_wide(wide))) {
                        detected = true;
                        break;
                    }
                }
            }
            close_key(key);
        }
    }
    FreeLibrary(advapi);
    return detected;
}

std::wstring quote_windows_argument(const std::wstring& argument) {
    std::wstring result;
    result.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : argument) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
        } else {
            result.append(backslashes, L'\\');
            result.push_back(ch);
            backslashes = 0;
        }
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}
#else
std::string canonical_path(const std::string& path, bool weakly = false) {
    std::error_code error;
    const auto resolved = weakly ? std::filesystem::weakly_canonical(path, error)
                                 : std::filesystem::canonical(path, error);
    return error ? path : resolved.string();
}

int fork_exec_wait(const char* path, char* const argv[],
                   bool silence_output, const char* context) {
    (void)context;
    const pid_t pid = ::fork();
    if (pid < 0) {
        throw Error(TAJIMARI_MSG(std::string("fork failed") + context));
    }
    if (pid == 0) {
        if (silence_output) {
            const int null_fd = ::open("/dev/null", O_WRONLY);
            if (null_fd >= 0) {
                ::dup2(null_fd, STDOUT_FILENO);
                ::dup2(null_fd, STDERR_FILENO);
                ::close(null_fd);
            }
        }
        ::execv(path, argv);
        _exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            throw Error(TAJIMARI_MSG(std::string("waitpid failed") + context));
        }
    }
    return status;
}
#endif

#if defined(__linux__)
// glibc rejects dlopen() on PIE executables because of DF_1_PIE. The target
// payload is already a temporary copy, so clear that flag to allow loading it
// as a native module for target-VM execution.
void clear_elf_pie_flag(const std::string& path) {
    try {
        std::vector<uint8_t> data = read_file(path);
        if (data.size() < 64 || data[4] != 2 || data[5] != 1) {
            return;
        }
        const std::span<const uint8_t> view(data);
        const uint64_t phoff = read_u64(view, 32, "ELF phoff");
        const uint16_t phentsize = read_u16(view, 54, "ELF phentsize");
        const uint16_t phnum = read_u16(view, 56, "ELF phnum");
        if (phentsize < 56 || phoff > data.size()) {
            return;
        }
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint64_t ph = phoff + static_cast<uint64_t>(i) * phentsize;
            if (ph > data.size() || 56 > data.size() - ph) {
                return;
            }
            if (read_u32(view, static_cast<size_t>(ph), "ELF p_type") != 2) {  // PT_DYNAMIC
                continue;
            }
            const uint64_t offset = read_u64(view, static_cast<size_t>(ph + 8), "ELF p_offset");
            const uint64_t filesz = read_u64(view, static_cast<size_t>(ph + 32), "ELF p_filesz");
            if (offset > data.size()) {
                return;
            }
            const uint64_t end = filesz > data.size() - offset ? data.size() : offset + filesz;
            for (uint64_t entry = offset; entry + 16 <= end; entry += 16) {
                const int64_t tag = read_i64(view, static_cast<size_t>(entry), "ELF d_tag");
                if (tag == 0) {
                    return;
                }
                if (tag == 0x6ffffffb) {  // DT_FLAGS_1
                    const uint64_t value = read_u64(view, static_cast<size_t>(entry + 8), "ELF d_val");
                    const uint64_t cleared = value & ~0x08000000ULL;  // DF_1_PIE
                    if (cleared != value) {
                        for (int b = 0; b < 8; ++b) {
                            data[static_cast<size_t>(entry + 8 + b)] =
                                static_cast<uint8_t>((cleared >> (b * 8)) & 0xFF);
                        }
                        write_file(path, data);
                    }
                    return;
                }
            }
            return;
        }
    } catch (...) {
    }
}
#endif

#if defined(__APPLE__)
std::string sysctl_string(const char* name) {
    char buffer[128] = {0};
    size_t size = sizeof(buffer) - 1;
    if (::sysctlbyname(name, buffer, &size, nullptr, 0) != 0 || size == 0) {
        return {};
    }
    buffer[std::min(size, sizeof(buffer) - 1)] = '\0';
    return std::string(buffer);
}
#endif

#if !defined(_WIN32) && !defined(__APPLE__)
std::string read_first_line(const char* path) {
    std::ifstream file(path);
    std::string line;
    if (!file || !std::getline(file, line)) {
        return {};
    }
    while (!line.empty() &&
           (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
        line.pop_back();
    }
    return line;
}
#endif

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
bool cpuid_hypervisor_bit() {
#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86))
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 1);
    return (regs[2] & (1 << 31)) != 0;
#elif !defined(_WIN32) && (defined(__x86_64__) || defined(__i386__))
    unsigned int eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid"
                         : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         :
                         : "memory");
    return (ecx & (1U << 31)) != 0;
#else
    return false;
#endif
}
#endif

struct PageWriteLease {
    size_t refcount = 0;
    uint64_t previous_protection = 0;
};

struct MemoryWriteState {
    std::mutex mutex;
    uint64_t next_scope_id = 1;
    std::unordered_map<uint64_t, PageWriteLease> pages;
    std::unordered_map<uint64_t, std::vector<uint64_t>> scopes;
};

MemoryWriteState& memory_write_state() {
    // Heap-allocated so delayed atexit/destructor callbacks can still safely
    // acquire or release write scopes during process shutdown.
    static auto* state = new MemoryWriteState();
    return *state;
}

uint64_t host_page_size() {
#ifdef _WIN32
    SYSTEM_INFO sys_info{};
    GetSystemInfo(&sys_info);
    return sys_info.dwPageSize > 0 ? static_cast<uint64_t>(sys_info.dwPageSize) : 4096ULL;
#else
    const long value = ::sysconf(_SC_PAGESIZE);
    return value > 0 ? static_cast<uint64_t>(value) : 4096ULL;
#endif
}

bool set_page_protection(uint64_t page_address, uint64_t page_size,
                         uint64_t protection, uint64_t* previous_out) {
    auto* ptr = reinterpret_cast<void*>(static_cast<uintptr_t>(page_address));
#ifdef _WIN32
    DWORD previous = 0;
    if (!VirtualProtect(ptr, static_cast<SIZE_T>(page_size),
                        static_cast<DWORD>(protection), &previous)) {
        return false;
    }
    if (previous_out != nullptr) {
        *previous_out = static_cast<uint64_t>(previous);
    }
    return true;
#else
    (void)previous_out;
    return ::mprotect(ptr, static_cast<size_t>(page_size), static_cast<int>(protection)) == 0;
#endif
}

void release_leased_pages_locked(MemoryWriteState& state,
                                 const std::vector<uint64_t>& pages,
                                 uint64_t page_size) {
    for (auto it = pages.rbegin(); it != pages.rend(); ++it) {
        auto pit = state.pages.find(*it);
        if (pit == state.pages.end()) {
            continue;
        }
        if (pit->second.refcount > 1) {
            --pit->second.refcount;
            continue;
        }
        const uint64_t previous = pit->second.previous_protection;
        state.pages.erase(pit);
        (void)set_page_protection(*it, page_size, previous, nullptr);
    }
}

}  // namespace

std::vector<std::string> command_line_arguments(int argc, char** argv) {
#ifdef _WIN32
    std::vector<std::string> parsed = parse_windows_command_line(GetCommandLineW());
    if (!parsed.empty()) {
        return parsed;
    }
#endif
    std::vector<std::string> arguments;
    arguments.reserve(argc > 0 ? static_cast<size_t>(argc) : 0);
    for (int i = 0; i < argc; ++i) {
        arguments.emplace_back(argv[i] ? argv[i] : "");
    }
    return arguments;
}

std::string executable_path(const std::string& fallback) {
#ifdef _WIN32
    std::vector<wchar_t> buffer(1024);
    for (int attempt = 0; attempt < 16; ++attempt) {
        const DWORD length = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            break;
        }
        if (length < buffer.size()) {
            return from_wide(std::wstring(buffer.data(), length));
        }
        buffer.resize(buffer.size() * 2);
    }
    return fallback;
#elif defined(__APPLE__)
    std::vector<char> buffer(1024);
    uint32_t size = static_cast<uint32_t>(buffer.size());
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        buffer.resize(size + 1);
        size = static_cast<uint32_t>(buffer.size());
        if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
            return fallback;
        }
    }
    return canonical_path(std::string(buffer.data()));
#else
    std::vector<char> buffer(8192);
    for (;;) {
        const ssize_t length = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (length < 0) {
            return fallback;
        }
        if (static_cast<size_t>(length) < buffer.size()) {
            return canonical_path(std::string(buffer.data(), static_cast<size_t>(length)));
        }
        buffer.resize(buffer.size() * 2);
    }
#endif
}

std::vector<uint8_t> read_file(const std::string& path) {
#ifdef _WIN32
    std::ifstream input(std::filesystem::path(to_wide(path)), std::ios::binary);
#else
    std::ifstream input(path, std::ios::binary);
#endif
    if (!input) {
        throw Error(TAJIMARI_MSG("cannot open file: " + path));
    }
    input.seekg(0, std::ios::end);
    const std::streamoff length = input.tellg();
    if (length < 0) {
        throw Error(TAJIMARI_MSG("cannot determine file size: " + path));
    }
    input.seekg(0, std::ios::beg);

    std::vector<uint8_t> bytes(static_cast<size_t>(length));
    if (length > 0) {
        input.read(reinterpret_cast<char*>(bytes.data()), length);
        if (!input) {
            throw Error(TAJIMARI_MSG("failed to read file: " + path));
        }
    }
    return bytes;
}

void write_file(const std::string& path, std::span<const uint8_t> bytes) {
#ifdef _WIN32
    std::ofstream output(std::filesystem::path(to_wide(path)),
                         std::ios::binary | std::ios::trunc);
#else
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
#endif
    if (!output) {
        throw Error(TAJIMARI_MSG("cannot create file: " + path));
    }
    if (!bytes.empty()) {
        output.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    }
    if (!output) {
        throw Error(TAJIMARI_MSG("failed to write file: " + path));
    }
}

void make_executable(const std::string& path) {
#ifdef _WIN32
    (void)path;
#else
    if (::chmod(path.c_str(), 0755) != 0) {
        throw Error(TAJIMARI_MSG("cannot mark executable: " + path));
    }
#endif
}

std::string make_temp_directory() {
    const std::filesystem::path base = std::filesystem::temp_directory_path();
    for (int attempt = 0; attempt < 32; ++attempt) {
        const std::filesystem::path candidate =
            base / ("rt-" + hex_u64(random_u64()) + "-" + hex_u64(random_u64()));
        std::error_code error;
        if (std::filesystem::create_directory(candidate, error)) {
#ifdef _WIN32
            return from_wide(candidate.wstring());
#else
            return candidate.string();
#endif
        }
    }
    throw Error("failed to create a unique temporary directory");
}

LoadedImage load_image(const std::string& path, uint64_t target_image_base) {
#ifdef _WIN32
    try {
        const std::vector<uint8_t> raw = read_file(path);
        if (LoadedImage mapped = map_pe64_from_memory(raw);
            mapped.handle != nullptr) {
            return mapped;
        }
    } catch (...) {
    }
    (void)target_image_base;
    HMODULE module = LoadLibraryW(to_wide(path).c_str());
    if (module == nullptr) {
        throw Error(TAJIMARI_MSG("failed to load target image (Windows error " +
                    std::to_string(GetLastError()) + ")"));
    }
    return LoadedImage{reinterpret_cast<void*>(module),
                       reinterpret_cast<uint64_t>(module), false};
#else
    const std::string wanted = canonical_path(path);
#if defined(__linux__)
    clear_elf_pie_flag(path);
#endif
    void* handle = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
#ifdef TAJIMARI_STUB_BUILD
        throw Error("");
#else
        const char* message = ::dlerror();
        throw Error(std::string("failed to load target image: ") +
                    (message ? message : "dlopen error"));
#endif
    }

    uint64_t host_base = 0;
#if defined(__APPLE__)
    if (void* header_symbol = ::dlsym(handle, "__mh_execute_header")) {
        host_base = reinterpret_cast<uint64_t>(header_symbol);
    } else {
        // Fallback: identify the loaded Mach-O image by name.
        for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
            const char* image_name = _dyld_get_image_name(i);
            if (image_name == nullptr) {
                continue;
            }
            if (canonical_path(image_name, true) == wanted ||
                std::string(image_name) == path) {
                if (const struct mach_header* header = _dyld_get_image_header(i)) {
                    host_base = reinterpret_cast<uint64_t>(header);
                }
                break;
            }
        }
    }
    if (host_base == 0) {
        host_base = target_image_base;
    }
#else
    struct link_map* lm = nullptr;
    if (::dlinfo(handle, RTLD_DI_LINKMAP, &lm) == 0 && lm != nullptr) {
        host_base = target_image_base + static_cast<uint64_t>(lm->l_addr);
    } else {
        struct SearchContext {
            const std::string& wanted;
            uint64_t bias = 0;
            bool found = false;
        };
        SearchContext context{wanted, 0, false};
        ::dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* search = static_cast<SearchContext*>(data);
            if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') {
                return 0;
            }
            if (canonical_path(info->dlpi_name, true) == search->wanted) {
                search->bias = static_cast<uint64_t>(info->dlpi_addr);
                search->found = true;
                return 1;
            }
            return 0;
        }, &context);
        host_base = context.found ? target_image_base + context.bias : target_image_base;
    }
#endif
    return LoadedImage{handle, host_base};
#endif
}

LoadedImage load_image_from_memory(std::span<const uint8_t> image_bytes,
                                   uint64_t target_image_base) {
#if defined(_WIN32)
    (void)target_image_base;
    if (image_bytes.empty()) {
        return {};
    }
    return map_pe64_from_memory(image_bytes);
#elif defined(__linux__)
    if (image_bytes.empty()) return {};
#if defined(SYS_memfd_create)
    const int fd = static_cast<int>(::syscall(SYS_memfd_create, "", 1U /*MFD_CLOEXEC*/));
    if (fd < 0) return {};
    std::vector<uint8_t> mutable_bytes(image_bytes.begin(), image_bytes.end());
    // Clear DF_1_PIE in memory before writing to memfd so glibc dlopen accepts PIE.
    if (mutable_bytes.size() >= 64 && mutable_bytes[0] == 0x7F &&
        mutable_bytes[1] == 'E' && mutable_bytes[2] == 'L' &&
        mutable_bytes[3] == 'F' && mutable_bytes[4] == 2 &&
        mutable_bytes[5] == 1) {
        const uint64_t phoff = read_u64(mutable_bytes, 32, "e_phoff");
        const uint16_t phentsize = read_u16(mutable_bytes, 54, "e_phentsize");
        const uint16_t phnum = read_u16(mutable_bytes, 56, "e_phnum");
        if (phentsize >= 56 &&
            phoff + static_cast<uint64_t>(phentsize) * phnum <= mutable_bytes.size()) {
            for (uint16_t i = 0; i < phnum; ++i) {
                const size_t at = static_cast<size_t>(phoff + i * phentsize);
                if (read_u32(mutable_bytes, at, "p_type") == 2U /*PT_DYNAMIC*/) {
                    const uint64_t doff = read_u64(mutable_bytes, at + 8, "p_offset");
                    const uint64_t dsz = read_u64(mutable_bytes, at + 32, "p_filesz");
                    if (doff + dsz <= mutable_bytes.size()) {
                        for (uint64_t p = 0; p + 16 <= dsz; p += 16) {
                            const uint64_t tag = read_u64(mutable_bytes, static_cast<size_t>(doff + p), "d_tag");
                            if (tag == 0) break;
                            if (tag == 0x6ffffffbULL /*DT_FLAGS_1*/) {
                                uint64_t val = read_u64(mutable_bytes, static_cast<size_t>(doff + p + 8), "d_val");
                                val &= ~0x08000000ULL;  // clear DF_1_PIE
                                std::memcpy(mutable_bytes.data() + doff + p + 8, &val, 8);
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    size_t written = 0;
    while (written < mutable_bytes.size()) {
        const ssize_t n = ::write(fd, mutable_bytes.data() + written,
                                  mutable_bytes.size() - written);
        if (n <= 0) {
            ::close(fd);
            return {};
        }
        written += static_cast<size_t>(n);
    }
    const std::string fd_path = "/proc/self/fd/" + std::to_string(fd);
    LoadedImage loaded{};
    try {
        loaded = load_image(fd_path, target_image_base);
    } catch (...) {
        loaded = {};
    }
    ::close(fd);
    return loaded;
#else
    (void)image_bytes;
    (void)target_image_base;
    return {};
#endif
#else
    (void)image_bytes;
    (void)target_image_base;
    return {};
#endif
}

void unload_image(LoadedImage& image) {
    if (image.handle == nullptr) {
        return;
    }
#ifdef _WIN32
    if (image.manually_mapped) {
        cleanup_mapped_pe64(image.handle);
        VirtualFree(image.handle, 0, MEM_RELEASE);
    } else {
        FreeLibrary(reinterpret_cast<HMODULE>(image.handle));
    }
#else
    ::dlclose(image.handle);
#endif
    image.handle = nullptr;
    image.host_base = 0;
    image.manually_mapped = false;
}

int spawn_process(const std::string& executable_path,
                  const std::vector<std::string>& arguments) {
#ifdef _WIN32
    const std::wstring application = to_wide(executable_path);
    std::wstring command_line;
    for (const std::string& argument : arguments) {
        if (!command_line.empty()) {
            command_line.push_back(L' ');
        }
        command_line += quote_windows_argument(to_wide(argument));
    }
    if (command_line.empty()) {
        command_line = quote_windows_argument(application);
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};

    // Preserve the caller's standard streams (to files, pipes, or console)
    // for the child payload process.
    HANDLE std_input = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE std_output = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE std_error = GetStdHandle(STD_ERROR_HANDLE);
    BOOL inherit_handles = FALSE;
    if (std_input != nullptr && std_input != INVALID_HANDLE_VALUE &&
        std_output != nullptr && std_output != INVALID_HANDLE_VALUE &&
        std_error != nullptr && std_error != INVALID_HANDLE_VALUE) {
        if (SetHandleInformation(std_input, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
            SetHandleInformation(std_output, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
            SetHandleInformation(std_error, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdInput = std_input;
            startup.hStdOutput = std_output;
            startup.hStdError = std_error;
            inherit_handles = TRUE;
        }
    }

    if (!CreateProcessW(application.c_str(), command_line.data(),
                        nullptr, nullptr, inherit_handles, 0, nullptr, nullptr,
                        &startup, &process)) {
        throw Error(TAJIMARI_MSG("failed to start payload executable (Windows error " +
                    std::to_string(GetLastError()) + ")"));
    }

    const DWORD wait_result = WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exit_code = 0;
    if (wait_result == WAIT_OBJECT_0) {
        GetExitCodeProcess(process.hProcess, &exit_code);
    }
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    if (wait_result != WAIT_OBJECT_0) {
        throw Error("failed waiting for payload executable");
    }
    return static_cast<int>(exit_code);
#else
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const std::string& argument : arguments) {
        argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);

    const int status = fork_exec_wait(executable_path.c_str(), argv.data(), false, "");
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    if (WIFSTOPPED(status)) {
        return 128 + WSTOPSIG(status);
    }
    return 1;
#endif
}

void ad_hoc_sign(const std::string& path, const std::string& identifier) {
#if defined(__APPLE__)
    std::vector<char*> args = {
        const_cast<char*>("/usr/bin/codesign"),
        const_cast<char*>("--force"),
        const_cast<char*>("--sign"),
        const_cast<char*>("-"),
    };
    if (!identifier.empty()) {
        args.push_back(const_cast<char*>("--identifier"));
        args.push_back(const_cast<char*>(identifier.c_str()));
    }
    args.push_back(const_cast<char*>(path.c_str()));
    args.push_back(nullptr);
    const int status = fork_exec_wait(args[0], args.data(), true,
                                      TAJIMARI_MSG(" while signing payload"));
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw Error("failed to ad-hoc sign temporary payload");
    }
#else
    (void)path;
    (void)identifier;
#endif
}

void* allocate_executable_code(size_t size) {
#ifdef _WIN32
    return VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
    if (pointer == MAP_FAILED) {
        return nullptr;
    }
    pthread_jit_write_protect_np(0);
    return pointer;
#else
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return pointer == MAP_FAILED ? nullptr : pointer;
#endif
}

void seal_executable_code(void* address, size_t size) {
    set_executable_code_writable(address, size, false);
}

void set_executable_code_writable(void* address, size_t size, bool writable) {
    if (address == nullptr) {
        return;
    }
#ifdef _WIN32
    DWORD previous = 0;
    VirtualProtect(address, size,
                   writable ? PAGE_READWRITE : PAGE_EXECUTE_READ, &previous);
    if (!writable) {
        FlushInstructionCache(GetCurrentProcess(), address, size);
    }
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    pthread_jit_write_protect_np(writable ? 0 : 1);
    if (!writable) {
        sys_icache_invalidate(address, size);
    }
#else
    ::mprotect(address, size,
               writable ? (PROT_READ | PROT_WRITE) : (PROT_READ | PROT_EXEC));
    if (!writable) {
#if defined(__arm__) || defined(__aarch64__)
        __builtin___clear_cache(static_cast<char*>(address),
                                static_cast<char*>(address) + size);
#endif
    }
#endif
}

void free_executable_code(void* address, size_t size) {
    if (address == nullptr) {
        return;
    }
#ifdef _WIN32
    (void)size;
    VirtualFree(address, 0, MEM_RELEASE);
#else
    ::munmap(address, size);
#endif
}

bool query_memory_region(const void* address, MemoryRegionInfo* region) {
    if (region == nullptr) {
        return false;
    }
    *region = MemoryRegionInfo{};
#ifdef _WIN32
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) == 0 || info.State != MEM_COMMIT) {
        return false;
    }
    const DWORD protect = info.Protect & 0xFFU;
    if ((info.Protect & PAGE_GUARD) != 0 || protect == PAGE_NOACCESS) {
        return false;
    }
    region->base = reinterpret_cast<uint64_t>(info.BaseAddress);
    region->size = static_cast<uint64_t>(info.RegionSize);
    region->readable =
        protect == PAGE_READONLY || protect == PAGE_READWRITE ||
        protect == PAGE_WRITECOPY || protect == PAGE_EXECUTE_READ ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    region->writable =
        protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    region->executable =
        protect == PAGE_EXECUTE || protect == PAGE_EXECUTE_READ ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    return true;
#elif defined(__APPLE__)
    const uint64_t wanted = reinterpret_cast<uint64_t>(address);
    if (wanted == 0) {
        return false;
    }
    mach_vm_address_t region_address = static_cast<mach_vm_address_t>(wanted);
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    const kern_return_t result = mach_vm_region(
        mach_task_self(), &region_address, &region_size,
        VM_REGION_BASIC_INFO_64,
        reinterpret_cast<vm_region_info_t>(&info), &count, &object_name);
    if (object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), object_name);
    }
    if (result != KERN_SUCCESS || region_size == 0) {
        return false;
    }
    const uint64_t base = static_cast<uint64_t>(region_address);
    const uint64_t size = static_cast<uint64_t>(region_size);
    if (wanted < base || wanted - base >= size) {
        return false;
    }
    region->base = base;
    region->size = size;
    region->readable = (info.protection & VM_PROT_READ) != 0;
    region->writable = (info.protection & VM_PROT_WRITE) != 0;
    region->executable = (info.protection & VM_PROT_EXECUTE) != 0;
    return true;
#elif defined(__linux__)
    const uint64_t wanted = reinterpret_cast<uint64_t>(address);
    if (wanted == 0) {
        return false;
    }
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %4s", &start, &end, perms) != 3) {
            continue;
        }
        if (wanted < static_cast<uint64_t>(start) || wanted >= static_cast<uint64_t>(end)) {
            continue;
        }
        region->base = static_cast<uint64_t>(start);
        region->size = static_cast<uint64_t>(end - start);
        region->readable = perms[0] == 'r';
        region->writable = perms[1] == 'w';
        region->executable = perms[2] == 'x';
        return true;
    }
    return false;
#else
    (void)address;
    return false;
#endif
}

uint64_t thread_local_base() {
#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
    ensure_mapped_pe_tls_for_current_thread();
    return read_gs_qword(0x30);
#elif defined(__linux__) && defined(__x86_64__)
    uint64_t base = 0;
    __asm__ __volatile__("movq %%fs:0, %0" : "=r"(base));
    return base;
#else
    return 0;
#endif
}

size_t safe_read_memory(const void* source, void* destination, size_t size) {
    if (source == nullptr || destination == nullptr || size == 0) {
        return 0;
    }
#ifdef _WIN32
    SIZE_T copied = 0;
    (void)ReadProcessMemory(GetCurrentProcess(), source, destination, size, &copied);
    return static_cast<size_t>(copied);
#elif defined(__APPLE__)
    mach_vm_size_t copied = 0;
    const kern_return_t result = mach_vm_read_overwrite(
        mach_task_self(),
        static_cast<mach_vm_address_t>(reinterpret_cast<uintptr_t>(source)),
        static_cast<mach_vm_size_t>(size),
        static_cast<mach_vm_address_t>(reinterpret_cast<uintptr_t>(destination)),
        &copied);
    return result == KERN_SUCCESS ? static_cast<size_t>(copied) : 0;
#elif defined(__linux__)
    struct iovec local{destination, size};
    struct iovec remote{const_cast<void*>(source), size};
    const ssize_t copied = ::process_vm_readv(::getpid(), &local, 1, &remote, 1, 0);
    return copied > 0 ? static_cast<size_t>(copied) : 0;
#else
    std::memcpy(destination, source, size);
    return size;
#endif
}

bool begin_memory_write(void* address, size_t size, MemoryWriteScope* scope) {
    if (address == nullptr || size == 0 || scope == nullptr) {
        return false;
    }
    *scope = MemoryWriteScope{};
    const uint64_t page_size = host_page_size();
    const uint64_t start = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(address));
    if (size > UINT64_MAX - start) {
        return false;
    }
    const uint64_t end = start + size;
    const uint64_t aligned_start = start & ~(page_size - 1U);
    if (end > UINT64_MAX - (page_size - 1U)) {
        return false;
    }
    const uint64_t aligned_end = (end + page_size - 1U) & ~(page_size - 1U);
    if (aligned_end <= aligned_start) {
        return false;
    }

    MemoryWriteState& state = memory_write_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    std::vector<uint64_t> leased_pages;

    for (uint64_t page = aligned_start; page < aligned_end; page += page_size) {
        if (auto existing = state.pages.find(page); existing != state.pages.end()) {
            ++existing->second.refcount;
            leased_pages.push_back(page);
            continue;
        }
        MemoryRegionInfo region;
        if (!query_memory_region(reinterpret_cast<const void*>(static_cast<uintptr_t>(page)), &region) ||
            !region.readable) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
        if (region.writable) {
            continue;
        }
        uint64_t previous = 0;
#ifdef _WIN32
        const uint64_t desired = region.executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        if (!set_page_protection(page, page_size, desired, &previous)) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
#else
        previous = static_cast<uint64_t>((region.readable ? PROT_READ : 0) |
                                         (region.executable ? PROT_EXEC : 0));
        const uint64_t desired = static_cast<uint64_t>(
            PROT_READ | PROT_WRITE | (region.executable ? PROT_EXEC : 0));
        if (!set_page_protection(page, page_size, desired, nullptr)) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
#endif
        state.pages.emplace(page, PageWriteLease{1, previous});
        leased_pages.push_back(page);
    }

    if (!leased_pages.empty()) {
        uint64_t scope_id = state.next_scope_id++;
        if (scope_id == 0) {
            scope_id = state.next_scope_id++;
        }
        state.scopes.emplace(scope_id, std::move(leased_pages));
        scope->address = reinterpret_cast<void*>(static_cast<uintptr_t>(aligned_start));
        scope->size = static_cast<size_t>(aligned_end - aligned_start);
        scope->previous_protection = scope_id;
    }
    return true;
}

void end_memory_write(const MemoryWriteScope& scope) {
    if (scope.address == nullptr || scope.size == 0 || scope.previous_protection == 0) {
        return;
    }
    const uint64_t page_size = host_page_size();
    MemoryWriteState& state = memory_write_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    auto it = state.scopes.find(scope.previous_protection);
    if (it == state.scopes.end()) {
        return;
    }
    std::vector<uint64_t> pages = std::move(it->second);
    state.scopes.erase(it);
    release_leased_pages_locked(state, pages, page_size);
}

std::string hardware_identifier() {
    std::string raw;
#ifdef _WIN32
    char computer[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD computer_size = sizeof(computer);
    if (GetComputerNameA(computer, &computer_size)) {
        raw += computer;
    }
    DWORD volume_serial = 0;
    if (GetVolumeInformationA("C:\\", nullptr, 0, &volume_serial, nullptr,
                              nullptr, nullptr, 0)) {
        char buffer[32] = {0};
        std::snprintf(buffer, sizeof(buffer), "-%08X", volume_serial);
        raw += buffer;
    }
#elif defined(__APPLE__)
    raw = sysctl_string("kern.uuid");
    if (raw.empty()) {
        raw = sysctl_string("hw.model");
    }
#else
    for (const char* path : {"/etc/machine-id", "/var/lib/dbus/machine-id",
                             "/sys/class/dmi/id/product_uuid"}) {
        raw = read_first_line(path);
        if (!raw.empty()) {
            break;
        }
    }
#endif
#if !defined(_WIN32)
    if (raw.empty()) {
        char hostname[256] = {0};
        if (::gethostname(hostname, sizeof(hostname) - 1) == 0) {
            raw = hostname;
        }
    }
#endif
    return raw.empty() ? std::string("unknown-host") : raw;
}

bool virtual_machine_present() {
#if defined(_WIN32)
#if defined(_M_X64) || defined(_M_IX86)
    if (cpuid_hypervisor_bit()) {
        int hv[4] = {0, 0, 0, 0};
        __cpuid(hv, 0x40000000);
        const uint32_t max_leaf = static_cast<uint32_t>(hv[0]);
        char vendor[13] = {0};
        std::memcpy(vendor + 0, &hv[1], 4);
        std::memcpy(vendor + 4, &hv[2], 4);
        std::memcpy(vendor + 8, &hv[3], 4);
        const std::string_view vendor_view(vendor, 12);

        if (vendor_view == "Microsoft Hv") {
            // Bare-metal Windows 10/11 with VBS/Core Isolation/Hyper-V/WSL2
            // runs in the Hyper-V root partition, which holds CreatePartitions
            // (EBX bit 0) / CpuManagement (EBX bit 12) in CPUID leaf 0x40000003.
            // Hyper-V guest VMs (and KVM with Hyper-V enlightenments) lack both.
            if (max_leaf < 0x40000003U) {
                return true;
            }
            int feat[4] = {0, 0, 0, 0};
            __cpuid(feat, 0x40000003);
            const uint32_t root_mask = (1U << 0) | (1U << 12);
            if ((static_cast<uint32_t>(feat[1]) & root_mask) == 0) {
                return true;
            }
            // Fall through to firmware check to catch nested Hyper-V guests.
        } else {
            static const char* const guest_vendors[] = {
                "VMwareVMware",
                "VBoxVBoxVBox",
                "TCGTCGTCGTCG",
                "XenVMMXenVMM",
                "bhyve bhyve ",
                "prl hyperv  ",
                " lrpepyh  vr",
                "ACRNACRNACRN",
            };
            for (const char* known : guest_vendors) {
                if (vendor_view == std::string_view(known, 12)) {
                    return true;
                }
            }
            if (std::memcmp(vendor, "KVMKVMKVM", 9) == 0 ||
                std::memcmp(vendor, "QNXQVMBSQG", 10) == 0 ||
                vendor_view.find("lrpepyh") != std::string_view::npos) {
                return true;
            }
            // Any other non-Microsoft hypervisor vendor with the HV bit set.
            bool any_non_zero = false;
            for (size_t i = 0; i < 12; ++i) {
                if (vendor[i] != '\0') {
                    any_non_zero = true;
                    break;
                }
            }
            if (any_non_zero) {
                return true;
            }
        }
    }
#endif
    bool smbios_queried = false;
    if (windows_smbios_indicates_vm(&smbios_queried)) {
        return true;
    }
    if (!smbios_queried && windows_registry_bios_indicates_vm()) {
        return true;
    }
    return false;
#elif defined(__APPLE__)
    int present = 0;
    size_t present_size = sizeof(present);
    if (::sysctlbyname("kern.hv_vmm_present", &present, &present_size, nullptr, 0) == 0) {
        return present != 0;
    }
    return cpuid_hypervisor_bit();
#elif defined(__linux__)
    if (cpuid_hypervisor_bit()) {
        return true;
    }
    if (std::ifstream("/sys/hypervisor/type").good()) {
        return true;
    }
    std::string name = read_first_line("/sys/class/dmi/id/product_name");
    if (!name.empty()) {
        for (char& ch : name) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        static const char* const markers[] = {
            "qemu", "kvm", "vmware", "virtualbox", "xen", "hyper-v",
            "virtual machine", "bochs", "bhyve"};
        for (const char* marker : markers) {
            if (name.find(marker) != std::string::npos) {
                return true;
            }
        }
    }
    std::ifstream cpuinfo("/proc/cpuinfo");
    std::string line;
    while (std::getline(cpuinfo, line)) {
        if (line.find("hypervisor") != std::string::npos) {
            return true;
        }
    }
    return false;
#else
    return false;
#endif
}

bool debugger_present() {
#ifdef _WIN32
    if (IsDebuggerPresent()) {
        return true;
    }
    BOOL remote = FALSE;
    return CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote;
#elif defined(__APPLE__)
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, ::getpid()};
    struct kinfo_proc info{};
    size_t size = sizeof(info);
    return ::sysctl(mib, 4, &info, &size, nullptr, 0) == 0 &&
           (info.kp_proc.p_flag & P_TRACED) != 0;
#elif defined(__linux__)
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("TracerPid:", 0) != 0) {
            continue;
        }
        try {
            return std::stoi(line.substr(10)) != 0;
        } catch (...) {
            return false;
        }
    }
    return false;
#else
    return false;
#endif
}

}  // namespace tajimari::platform

#if defined(_WIN32) && (defined(_M_X64) || defined(__x86_64__))
// Native PE TLS callback so even non-virtualized worker threads (e.g. native
// std::thread lambdas in Selective-VM mode) receive initialized per-thread
// static TLS slots for manually mapped PE64 images before running user code.
extern "C" void NTAPI rt_pe_tls_callback(PVOID, DWORD reason, PVOID) {
    if (reason == DLL_THREAD_ATTACH) {
        tajimari::platform::ensure_mapped_pe_tls_for_current_thread();
    }
}
#if defined(_MSC_VER)
#pragma section(".CRT$XLB", long, read)
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:rt_pe_tls_cb")
extern "C" __declspec(allocate(".CRT$XLB")) const PIMAGE_TLS_CALLBACK
    rt_pe_tls_cb = rt_pe_tls_callback;
#else
__attribute__((section(".CRT$XLB"), used))
static const PIMAGE_TLS_CALLBACK rt_pe_tls_cb = rt_pe_tls_callback;
#endif
#endif
