// Windows-specific E2E target exercising:
//  - Static TLS (initialized non-zero template + zero-filled BSS) across main,
//    std::thread, and Win32 CreateThread workers
//  - Large >16 KiB stack frames (__chkstk probe) + /GS security cookies
//  - Real Win32 OS callbacks (InitOnceExecuteOnce, FlsAlloc destructor, CreateThread)
//  - Delay-load imports (/DELAYLOAD:version.dll -> DataDirectory[13])
//  - CPUID and RDTSC instructions under Target VM
//  - Embedded PE .rsrc RCDATA resource (optional --check-rsrc mode)
//  - UTF-16 GetCommandLineW() echo (optional --echo-cmdline mode)
//  - Internal static function (S_LPROC32 in PDB module stream) and global
//    function (visible in MSVC /MAP) for external symbol E2E verification

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <intrin.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#define TAJIMARI_NOINLINE __declspec(noinline)

// Static TLS variables with both non-zero initialized template (.tls) and
// zero-initialized BSS tail.
static thread_local uint64_t g_tls_init = 0x1122334455667788ULL;
static thread_local uint64_t g_tls_bss = 0;

// Internal (static, file-scope) functions: absent from PE exports, discoverable
// via per-module PDB DBI S_LPROC32 stream by exact name.
static TAJIMARI_NOINLINE uint64_t win_internal_secret_fn(uint64_t x, uint64_t y) {
    uint64_t acc = (x ^ 0xA5A55A5AULL) + y * 13ULL;
    for (int i = 0; i < 16; ++i) {
        acc = ((acc << 5) | (acc >> 59)) ^ (0x9E3779B97F4A7C15ULL + static_cast<uint64_t>(i));
    }
    return acc & 0xFFFFFFFFULL;
}

// Large stack frame (>20 KiB) forces MSVC to emit `mov eax, 0x50xx; call __chkstk`
// plus /GS stack cookie verification in the epilogue.
static TAJIMARI_NOINLINE uint64_t win_chkstk_probe(uint64_t seed) {
    volatile uint8_t big_buf[20480];
    for (size_t i = 0; i < sizeof(big_buf); i += 64) {
        big_buf[i] = static_cast<uint8_t>((seed + i * 7U) & 0xFFU);
    }
    big_buf[sizeof(big_buf) - 1] = static_cast<uint8_t>(seed & 0xFFU);

    uint64_t sum = 0;
    for (size_t i = 0; i < sizeof(big_buf); i += 64) {
        sum = sum * 31ULL + big_buf[i];
    }
    sum ^= big_buf[sizeof(big_buf) - 1];
    return sum & 0xFFFFFFFFULL;
}

static TAJIMARI_NOINLINE uint64_t win_tls_worker_helper(uint64_t tid_tag) {
    // Verify initial TLS template values before mutating.
    const uint64_t initial_ok =
        (g_tls_init == 0x1122334455667788ULL && g_tls_bss == 0ULL) ? 1ULL : 0ULL;
    g_tls_init ^= (tid_tag * 0x0101010101010101ULL);
    g_tls_bss += tid_tag * 17ULL + 3ULL;
    return (initial_ok << 32) | ((g_tls_init ^ g_tls_bss) & 0xFFFFFFFFULL);
}

namespace {

struct Win32ThreadArg {
    uint64_t tag;
    SRWLOCK* lock;
    uint64_t* shared_sum;
    uint64_t result;
};

static DWORD WINAPI win32_tls_thread(LPVOID param) {
    auto* arg = static_cast<Win32ThreadArg*>(param);
    arg->result = win_tls_worker_helper(arg->tag);
    AcquireSRWLockExclusive(arg->lock);
    *arg->shared_sum += (arg->tag * 100ULL);
    ReleaseSRWLockExclusive(arg->lock);
    return 0;
}

// Win32 InitOnceExecuteOnce callback invoked by kernel32.dll!
static BOOL CALLBACK win32_init_once_cb(PINIT_ONCE, PVOID param, PVOID* context) {
    auto* counter = static_cast<int*>(param);
    *counter += 41;
    if (context != nullptr) {
        // InitOnce requires low INIT_ONCE_CTX_RESERVED_BITS (2 bits) to be 0.
        *context = reinterpret_cast<PVOID>(static_cast<uintptr_t>(0xBEE0));
    }
    return TRUE;
}

static std::atomic<int> g_fls_cb_sum{0};

// Win32 FlsAlloc destructor callback invoked by kernel32/ntdll during FlsFree!
static VOID NTAPI win32_fls_dtor_cb(PVOID lpFlsData) {
    const int val = static_cast<int>(reinterpret_cast<uintptr_t>(lpFlsData));
    g_fls_cb_sum.fetch_add(val, std::memory_order_acq_rel);
}

TAJIMARI_NOINLINE int test_win32_callbacks_and_mem() {
    // 1. InitOnceExecuteOnce (called twice; callback must run exactly once).
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    int init_count = 1;
    PVOID out_ctx = nullptr;
    BOOL ok1 = InitOnceExecuteOnce(&once, win32_init_once_cb, &init_count, &out_ctx);
    BOOL ok2 = InitOnceExecuteOnce(&once, win32_init_once_cb, &init_count, &out_ctx);
    if (!ok1 || !ok2 || init_count != 42 ||
        reinterpret_cast<uintptr_t>(out_ctx) != 0xBEE0) {
        return -1;
    }

    // 2. TlsAlloc / TlsSetValue / TlsGetValue / TlsFree
    DWORD tls_idx = TlsAlloc();
    if (tls_idx == TLS_OUT_OF_INDEXES) return -2;
    TlsSetValue(tls_idx, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(0x1357)));
    uintptr_t tls_val = reinterpret_cast<uintptr_t>(TlsGetValue(tls_idx));
    TlsFree(tls_idx);
    if (tls_val != 0x1357) return -3;

    // 3. FlsAlloc (with virtualized callback) / FlsSetValue / FlsGetValue / FlsFree
    g_fls_cb_sum.store(0, std::memory_order_release);
    DWORD fls_idx = FlsAlloc(win32_fls_dtor_cb);
    if (fls_idx == FLS_OUT_OF_INDEXES) return -4;
    FlsSetValue(fls_idx, reinterpret_cast<PVOID>(static_cast<uintptr_t>(77)));
    uintptr_t fls_val = reinterpret_cast<uintptr_t>(FlsGetValue(fls_idx));
    FlsFree(fls_idx);
    if (fls_val != 77 || g_fls_cb_sum.load(std::memory_order_acquire) != 77) {
        return -5;
    }

    // 4. VirtualAlloc / VirtualProtect / VirtualFree
    auto* page = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (page == nullptr) return -6;
    page[0] = 0x42;
    page[4095] = 0x99;
    DWORD old_prot = 0;
    if (!VirtualProtect(page, 4096, PAGE_READONLY, &old_prot)) {
        VirtualFree(page, 0, MEM_RELEASE);
        return -7;
    }
    const int page_ok = (page[0] == 0x42 && page[4095] == 0x99) ? 1 : 0;
    VirtualFree(page, 0, MEM_RELEASE);
    if (!page_ok) return -8;

    return init_count + static_cast<int>(fls_val);  // 42 + 77 = 119
}

TAJIMARI_NOINLINE int test_delay_load_version() {
    // Calls GetFileVersionInfoSizeW from version.dll linked via /DELAYLOAD:version.dll.
    DWORD handle = 0;
    DWORD sz = GetFileVersionInfoSizeW(L"kernel32.dll", &handle);
    return sz > 0 ? 1 : 0;
}

TAJIMARI_NOINLINE int test_cpuid_and_rdtsc() {
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 0);
    const uint64_t t1 = __rdtsc();
    volatile int spin = 0;
    for (int i = 0; i < 64; ++i) spin += i;
    const uint64_t t2 = __rdtsc();
    return (regs[0] >= 1 && t1 != 0 && t2 >= t1) ? 1 : 0;
}

void print_wide_utf8_hex(const wchar_t* s) {
    if (s == nullptr) return;
    int len = lstrlenW(s);
    for (int i = 0; i < len; ++i) {
        unsigned int ch = static_cast<unsigned int>(s[i]);
        if (ch >= 0x20 && ch <= 0x7E) {
            std::putchar(static_cast<int>(ch));
        } else {
            std::printf("\\u%04x", ch & 0xFFFFU);
        }
    }
}

}  // namespace

// Global non-static function visible in MSVC /MAP symbol tables (not exported).
extern "C" TAJIMARI_NOINLINE uint64_t win_map_visible_fn(uint64_t a, uint64_t b) {
    uint64_t v = a * 37ULL + b * 19ULL + 11ULL;
    for (int i = 0; i < 8; ++i) {
        v ^= (v << 3) + static_cast<uint64_t>(i * 5);
    }
    return v & 0xFFFFFFFFULL;
}

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    // Optional mode: check embedded PE .rsrc RCDATA resource (101, RT_RCDATA=10).
    if (argc >= 2 && std::strcmp(argv[1], "--check-rsrc") == 0) {
        HMODULE self = GetModuleHandleW(nullptr);
        HRSRC hres = FindResourceW(self, MAKEINTRESOURCEW(101), MAKEINTRESOURCEW(10));
        if (hres == nullptr) {
            std::printf("rsrc=missing\n");
            return 3;
        }
        DWORD rsize = SizeofResource(self, hres);
        HGLOBAL hglob = LoadResource(self, hres);
        const char* data = hglob != nullptr
                               ? static_cast<const char*>(LockResource(hglob))
                               : nullptr;
        if (data == nullptr || rsize == 0) {
            std::printf("rsrc=empty\n");
            return 4;
        }
        // Strip trailing NUL if present in rc string literal block.
        size_t len = rsize;
        while (len > 0 && data[len - 1] == '\0') --len;
        std::printf("rsrc=%.*s\n", static_cast<int>(len), data);
        return 0;
    }

    // Optional mode: echo GetCommandLineW() arguments safely across any ACP.
    if (argc >= 2 && std::strcmp(argv[1], "--echo-cmdline") == 0) {
        // Print both standard argv[] (starting at argv[2]) and UTF-16 GetCommandLineW().
        std::printf("argc=%d", argc - 2);
        for (int i = 2; i < argc; ++i) {
            std::printf(" [%d]=<%s>", i - 2, argv[i]);
        }
        std::printf("\nwcmd=");
        const wchar_t* raw_cmd = GetCommandLineW();
        const wchar_t* marker = wcsstr(raw_cmd, L"--echo-cmdline");
        print_wide_utf8_hex(marker != nullptr ? marker : raw_cmd);
        std::printf("\n");
        return 0;
    }

    // 1. Static TLS on main thread + 4 std::thread + 2 CreateThread workers.
    const uint64_t main_tls = win_tls_worker_helper(1);
    const bool main_tls_persisted =
        (g_tls_init == (0x1122334455667788ULL ^ 0x0101010101010101ULL) &&
         g_tls_bss == 20ULL);

    constexpr int kStdThreads = 4;
    std::vector<uint64_t> std_results(kStdThreads, 0);
    std::vector<std::thread> threads;
    threads.reserve(kStdThreads);
    for (int i = 0; i < kStdThreads; ++i) {
        threads.emplace_back([&, i]() {
            std_results[static_cast<size_t>(i)] =
                win_tls_worker_helper(static_cast<uint64_t>(i + 2));
        });
    }
    for (std::thread& t : threads) {
        t.join();
    }

    SRWLOCK srw = SRWLOCK_INIT;
    uint64_t srw_sum = 0;
    Win32ThreadArg wargs[2] = {
        {6, &srw, &srw_sum, 0},
        {7, &srw, &srw_sum, 0},
    };
    HANDLE whandles[2] = {
        CreateThread(nullptr, 0, win32_tls_thread, &wargs[0], 0, nullptr),
        CreateThread(nullptr, 0, win32_tls_thread, &wargs[1], 0, nullptr),
    };
    WaitForMultipleObjects(2, whandles, TRUE, INFINITE);
    CloseHandle(whandles[0]);
    CloseHandle(whandles[1]);

    // Ensure main thread's own TLS was not clobbered by any worker thread!
    const bool main_tls_intact =
        main_tls_persisted &&
        (g_tls_init == (0x1122334455667788ULL ^ 0x0101010101010101ULL) &&
         g_tls_bss == 20ULL);

    uint64_t tls_ok_count = (main_tls >> 32) & 1ULL;
    uint64_t tls_xor = main_tls & 0xFFFFFFFFULL;
    for (uint64_t r : std_results) {
        tls_ok_count += (r >> 32) & 1ULL;
        tls_xor ^= (r & 0xFFFFFFFFULL);
    }
    for (const auto& wa : wargs) {
        tls_ok_count += (wa.result >> 32) & 1ULL;
        tls_xor ^= (wa.result & 0xFFFFFFFFULL);
    }

    // 2. Large stack frame (__chkstk) + /GS cookie.
    const uint64_t chkstk_res = win_chkstk_probe(0x5AU);

    // 3. Win32 callbacks (InitOnce, FLS destructor, TLS, VirtualAlloc/Protect).
    const int cb_res = test_win32_callbacks_and_mem();

    // 4. Delay-load version.dll + CPUID/RDTSC + internal PDB & MAP targets.
    const int delay_ok = test_delay_load_version();
    const int cpu_ok = test_cpuid_and_rdtsc();
    const uint64_t pdb_val = win_internal_secret_fn(12345ULL, 6789ULL);
    const uint64_t map_val = win_map_visible_fn(42ULL, 99ULL);

    std::printf(
        "win_features tls=%llu:%d:%llu srw=%llu chkstk=%llu cb=%d "
        "delay=%d cpu=%d pdb=%llu map=%llu\n",
        static_cast<unsigned long long>(tls_ok_count),
        main_tls_intact ? 1 : 0,
        static_cast<unsigned long long>(tls_xor),
        static_cast<unsigned long long>(srw_sum),
        static_cast<unsigned long long>(chkstk_res),
        cb_res,
        delay_ok,
        cpu_ok,
        static_cast<unsigned long long>(pdb_val),
        static_cast<unsigned long long>(map_val));
    return 0;
}
