// Windows E2E target exercising:
//  - C++ exception throwing, catching (polymorphic + std::runtime_error),
//    nested rethrow, and RAII destructor stack unwinding (FH4/FH3 + VEH)
//  - Windows SEH (__try / __except / __finally, RaiseException, and
//    EXCEPTION_ACCESS_VIOLATION recovery)
//  - Non-EH arithmetic helper (callable from inside try/catch blocks and
//    selectively virtualizable while EH/SEH frames run in mapped PE64)
//  - Optional --dll <path> mode to dynamically load and invoke
//    tajimari_win_eh_dll.dll (including multi-threaded DLL EH + SEH + TLS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#define TAJIMARI_NOINLINE __declspec(noinline)
#define TAJIMARI_EXPORT extern "C" __declspec(dllexport) __declspec(noinline)

namespace {

struct ExBase {
    int code;
    explicit ExBase(int c) : code(c) {}
    virtual ~ExBase() = default;
    virtual int score() const { return code; }
};

struct ExDerived : ExBase {
    int bonus;
    ExDerived(int c, int b) : ExBase(c), bonus(b) {}
    int score() const override { return code * 10 + bonus; }
};

struct UnwindGuard {
    int* log;
    int delta;
    UnwindGuard(int* l, int d) : log(l), delta(d) {}
    ~UnwindGuard() { *log += delta; }
};

TAJIMARI_NOINLINE void throw_leaf(int kind, int* unwind_log) {
    UnwindGuard leaf_guard(unwind_log, 5);
    if (kind == 1) {
        throw ExDerived(7, 3);  // score = 73
    }
    if (kind == 2) {
        throw std::runtime_error("win-cxx-eh-payload");  // len = 18
    }
    if (kind == 3) {
        throw 999;
    }
}

TAJIMARI_NOINLINE int seh_inner_helper(int mode, int* fin_log) {
    int result = 0;
    __try {
        __try {
            if (mode == 1) {
                RaiseException(0xE000CAFEU, 0, 0, nullptr);
            } else if (mode == 2) {
                volatile int* null_ptr = nullptr;
                result = *null_ptr;  // EXCEPTION_ACCESS_VIOLATION
            } else {
                result = 44;
            }
        } __finally {
            *fin_log += AbnormalTermination() ? 19 : 7;
        }
    } __except (GetExceptionCode() == 0xE000CAFEU ||
                GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
        result = (GetExceptionCode() == 0xE000CAFEU) ? 301 : 302;
    }
    return result;
}

}  // namespace

// Pure computation helper with no EH/SEH so it can be selectively virtualized
// or ultra-protected while C++ EH & SEH frames unwind in mapped PE64 memory.
TAJIMARI_EXPORT int win_eh_compute_helper(int x, int y) {
    int acc = x * 13 + y * 7;
    for (int i = 0; i < 10; ++i) {
        acc = (acc ^ (i * 31)) + 5;
    }
    return acc;
}

// Exported C++ EH test entry (also targetable by --mutate-function).
TAJIMARI_EXPORT int win_run_cxx_eh_suite() {
    int total = 0;
    for (int kind = 1; kind <= 3; ++kind) {
        int unwind_log = 0;
        int caught_val = 0;
        try {
            UnwindGuard outer_guard(&unwind_log, 11);
            int pre = win_eh_compute_helper(kind, 4);
            try {
                UnwindGuard inner_guard(&unwind_log, 13);
                throw_leaf(kind, &unwind_log);
            } catch (const ExDerived&) {
                unwind_log += 2;
                throw;  // rethrow across catch funclet
            }
            caught_val = pre;
        } catch (const ExBase& ex) {
            caught_val = ex.score() + win_eh_compute_helper(kind, 1);
        } catch (const std::runtime_error& ex) {
            caught_val = static_cast<int>(std::string(ex.what()).size()) * 10 +
                         win_eh_compute_helper(kind, 2);
        } catch (int code) {
            caught_val = code + win_eh_compute_helper(kind, 3);
        }
        total += caught_val * 100 + unwind_log;
    }
    return total;
}

// Exported Windows SEH test entry (also targetable by --mutate-function).
TAJIMARI_EXPORT int win_run_seh_suite() {
    int total = 0;
    for (int mode = 0; mode <= 2; ++mode) {
        int fin_log = 0;
        int r = seh_inner_helper(mode, &fin_log);
        total += r * 100 + fin_log;
    }
    return total;
}

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    const int cxx_res = win_run_cxx_eh_suite();
    const int seh_res = win_run_seh_suite();

    if (argc >= 3 && std::strcmp(argv[1], "--dll") == 0) {
        // Extract the exact UTF-16 DLL path from GetCommandLineW() so non-ASCII
        // (e.g. Chinese) paths work identically regardless of system ACP.
        std::wstring wpath;
        if (const wchar_t* cmd = GetCommandLineW(); cmd != nullptr) {
            std::vector<std::wstring> wargs;
            const wchar_t* p = cmd;
            while (*p == L' ' || *p == L'\t') ++p;
            if (*p != L'\0') {
                // Skip argv[0]
                if (*p == L'"') {
                    ++p;
                    while (*p != L'\0' && *p != L'"') ++p;
                    if (*p == L'"') ++p;
                } else {
                    while (*p != L'\0' && *p != L' ' && *p != L'\t') ++p;
                }
                while (*p != L'\0') {
                    while (*p == L' ' || *p == L'\t') ++p;
                    if (*p == L'\0') break;
                    std::wstring arg;
                    bool in_q = false;
                    while (*p != L'\0') {
                        size_t bs = 0;
                        while (*p == L'\\') { ++bs; ++p; }
                        if (*p == L'"') {
                            arg.append(bs / 2, L'\\');
                            if ((bs & 1U) != 0) arg.push_back(L'"');
                            else if (in_q && p[1] == L'"') { arg.push_back(L'"'); ++p; }
                            else in_q = !in_q;
                            ++p;
                            continue;
                        }
                        if (bs > 0) { arg.append(bs, L'\\'); continue; }
                        if (!in_q && (*p == L' ' || *p == L'\t')) break;
                        arg.push_back(*p++);
                    }
                    wargs.push_back(std::move(arg));
                }
            }
            for (size_t i = 0; i + 1 < wargs.size(); ++i) {
                if (wargs[i] == L"--dll") {
                    wpath = wargs[i + 1];
                    break;
                }
            }
        }
        if (wpath.empty()) {
            int wlen = MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, nullptr, 0);
            wpath.assign(static_cast<size_t>(wlen), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, wpath.data(), wlen);
        }
        HMODULE dll = LoadLibraryW(wpath.c_str());
        if (dll == nullptr) {
            std::fprintf(stderr, "win_exceptions: LoadLibraryW failed (%lu)\n",
                         static_cast<unsigned long>(GetLastError()));
            return 2;
        }
        using IntFn = int (*)(int);
        auto fn_cxx = reinterpret_cast<IntFn>(GetProcAddress(dll, "win_dll_cxx_eh"));
        auto fn_seh = reinterpret_cast<IntFn>(GetProcAddress(dll, "win_dll_seh"));
        auto fn_tls = reinterpret_cast<IntFn>(GetProcAddress(dll, "win_dll_tls_step"));
        if (!fn_cxx || !fn_seh || !fn_tls) {
            std::fprintf(stderr, "win_exceptions: missing DLL export\n");
            FreeLibrary(dll);
            return 3;
        }

        const int dll_cxx = fn_cxx(1) + fn_cxx(2) + fn_cxx(0);
        const int dll_seh = fn_seh(0) + fn_seh(1) + fn_seh(2);
        const int main_tls = fn_tls(5);  // 105

        // Verify multi-threaded EH + SEH + DLL static TLS concurrently!
        constexpr int kThreads = 4;
        std::vector<int> t_res(kThreads, 0);
        std::vector<std::thread> workers;
        for (int i = 0; i < kThreads; ++i) {
            workers.emplace_back([&, i]() {
                int a = fn_cxx((i % 2) + 1);
                int b = fn_seh((i % 2) + 1);
                int c = fn_tls(i + 1);  // each new thread starts at 100 -> 100+i+1
                t_res[static_cast<size_t>(i)] = a + b + c;
            });
        }
        for (std::thread& w : workers) w.join();
        int mt_sum = 0;
        for (int v : t_res) mt_sum += v;
        const int main_tls_after = fn_tls(2);  // 107

        std::printf("win_eh cxx=%d seh=%d dll=%d:%d:%d:%d:%d\n",
                    cxx_res, seh_res, dll_cxx, dll_seh, main_tls, main_tls_after, mt_sum);
        FreeLibrary(dll);
        return 0;
    }

    std::printf("win_eh cxx=%d seh=%d\n", cxx_res, seh_res);
    return 0;
}
