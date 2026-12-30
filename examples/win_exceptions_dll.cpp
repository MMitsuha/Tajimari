// Windows DLL E2E target exercising C++ exceptions (FH4/FH3), Windows SEH
// (__try/__except/__finally), and DLL static TLS under --in-place PE64
// .tjm injection (rebuilt .pdata, catch funclet retargeting, SEH SCOPE_TABLE).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <stdexcept>
#include <string>

#define DLL_EXPORT extern "C" __declspec(dllexport) __declspec(noinline)
#define NOINLINE __declspec(noinline)

namespace {

thread_local int g_dll_tls_counter = 100;

struct BaseErr {
    int code;
    explicit BaseErr(int c) : code(c) {}
    virtual ~BaseErr() = default;
    virtual int weight() const { return code; }
};

struct DerivedErr : BaseErr {
    int extra;
    DerivedErr(int c, int e) : BaseErr(c), extra(e) {}
    int weight() const override { return code * 10 + extra; }
};

struct ScopeAdder {
    int* target;
    int delta;
    ScopeAdder(int* t, int d) : target(t), delta(d) {}
    ~ScopeAdder() { *target += delta; }
};

NOINLINE void dll_throw_deep(int mode, int* unwind_acc) {
    ScopeAdder g1(unwind_acc, 7);
    if (mode == 1) {
        throw DerivedErr(12, 5);
    }
    if (mode == 2) {
        throw std::runtime_error("dll-runtime-boom");
    }
    *unwind_acc += 100;
}

NOINLINE int dll_seh_raise_helper(int mode, int* fin_acc) {
    int caught = 0;
    __try {
        __try {
            if (mode == 1) {
                RaiseException(0xE0001234U, 0, 0, nullptr);
            } else if (mode == 2) {
                volatile int* p = nullptr;
                caught = *p;  // triggers EXCEPTION_ACCESS_VIOLATION
            } else {
                caught = 55;
            }
        } __finally {
            *fin_acc += AbnormalTermination() ? 13 : 3;
        }
    } __except (GetExceptionCode() == 0xE0001234U ||
                GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION
                    ? EXCEPTION_EXECUTE_HANDLER
                    : EXCEPTION_CONTINUE_SEARCH) {
        caught = (GetExceptionCode() == 0xE0001234U) ? 201 : 202;
    }
    return caught;
}

}  // namespace

DLL_EXPORT int win_dll_cxx_eh(int mode) {
    int unwind_acc = 0;
    int result = 0;
    try {
        try {
            ScopeAdder outer(&unwind_acc, 11);
            dll_throw_deep(mode, &unwind_acc);
            result = 1;
        } catch (const DerivedErr&) {
            unwind_acc += 3;
            throw;  // rethrow to outer base catch
        }
    } catch (const BaseErr& e) {
        result = e.weight();  // 12 * 10 + 5 = 125
    } catch (const std::runtime_error& e) {
        result = static_cast<int>(std::string(e.what()).size()) * 10;  // 160
    }
    return result * 1000 + unwind_acc;
}

DLL_EXPORT int win_dll_seh(int mode) {
    int fin_acc = 0;
    int caught = dll_seh_raise_helper(mode, &fin_acc);
    return caught * 100 + fin_acc;
}

DLL_EXPORT int win_dll_tls_step(int delta) {
    g_dll_tls_counter += delta;
    return g_dll_tls_counter;
}
