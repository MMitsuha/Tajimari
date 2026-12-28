#include <csignal>
#include <cstdlib>
#include <iostream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <pthread.h>
#endif

#if defined(_MSC_VER)
#define TAJIMARI_NOINLINE __declspec(noinline)
#else
#define TAJIMARI_NOINLINE __attribute__((noinline))
#endif

using DoubleBinaryCallback = double (*)(double, double);
using FloatBinaryCallback = float (*)(float, float);

struct NativeCallbackBundle {
    DoubleBinaryCallback double_callback;
    FloatBinaryCallback float_callback;
    double bias;
};

using ManyIntCallback = long long (*)(long long, long long, long long,
                                      long long, long long, long long,
                                      long long, long long, long long, long long);
using ManyDoubleCallback = double (*)(double, double, double, double, double,
                                      double, double, double, double, double);
#define TAJIMARI_ULL_PARAM10(b)                                         \
    unsigned long long p##b##_0, unsigned long long p##b##_1,           \
    unsigned long long p##b##_2, unsigned long long p##b##_3,           \
    unsigned long long p##b##_4, unsigned long long p##b##_5,           \
    unsigned long long p##b##_6, unsigned long long p##b##_7,           \
    unsigned long long p##b##_8, unsigned long long p##b##_9
#define TAJIMARI_ULL_PARAM80                                            \
    TAJIMARI_ULL_PARAM10(0), TAJIMARI_ULL_PARAM10(1),                   \
    TAJIMARI_ULL_PARAM10(2), TAJIMARI_ULL_PARAM10(3),                   \
    TAJIMARI_ULL_PARAM10(4), TAJIMARI_ULL_PARAM10(5),                   \
    TAJIMARI_ULL_PARAM10(6), TAJIMARI_ULL_PARAM10(7)
#define TAJIMARI_SUM10(b)                                               \
    (p##b##_0 + p##b##_1 + p##b##_2 + p##b##_3 + p##b##_4 +             \
     p##b##_5 + p##b##_6 + p##b##_7 + p##b##_8 + p##b##_9)

using EightyIntCallback = unsigned long long (*)(TAJIMARI_ULL_PARAM80);

struct ThreadContext {
    int value;
    int result;
};

using CallDoubleFn = double (*)(DoubleBinaryCallback, double, double);
using CallFloatFn = float (*)(FloatBinaryCallback, float, float);
using CallStructDoubleFn = double (*)(const NativeCallbackBundle*, double, double);
using CallStructFloatFn = float (*)(const NativeCallbackBundle*, float, float);
using SumManyFn = long long (*)(long long, long long, long long, long long,
                                long long, long long, long long, long long,
                                long long, long long);
using CallManyIntsFn = long long (*)(ManyIntCallback, long long);
using CallManyDoublesFn = double (*)(ManyDoubleCallback, int);
using CallEightyIntsFn = unsigned long long (*)(EightyIntCallback, unsigned long long);

// Virtualized callbacks passed to a native shared library. The first two cross
// the host ABI directly in v0/v1 (ARM64) or XMM0/XMM1 (x86-64); the second two
// are stored inside a native-visible struct and reached through a memory scan.
TAJIMARI_NOINLINE static double add_doubles(double a, double b) {
    return a + b;
}

// Ordinary virtualized-to-virtualized call returning a double: the recursive
// native bridge must propagate v0/XMM0 back to the caller.
TAJIMARI_NOINLINE static double add_one_more(double a, double b) {
    double sum = add_doubles(a, b);
    return sum + static_cast<double>(1);
}

TAJIMARI_NOINLINE static float subtract_floats(float a, float b) {
    return a - b;
}

TAJIMARI_NOINLINE static int truncate_double(double value) {
    return static_cast<int>(value);
}

TAJIMARI_NOINLINE static int truncate_float(float value) {
    return static_cast<int>(value);
}

// Registered through native atexit and invoked after main() returns; the shell
// must retain the mapped image, VM program and callback bridge until exit.
TAJIMARI_NOINLINE static void deferred_callback() {
    std::cout << "deferred callback\n";
}

// Read-only (const) callback table: exercises the temporary page-protection
// path of the native bridge's structure scanner.
static const NativeCallbackBundle kConstBundle = {
    add_doubles, subtract_floats, 25000.0};

TAJIMARI_NOINLINE static int add_for_thread(int value) {
    return value + 41;
}

#ifndef _WIN32
static volatile int g_signal_result = 0;

TAJIMARI_NOINLINE static void signal_handler(int) {
    g_signal_result = add_for_thread(1);
}
#endif

TAJIMARI_NOINLINE static long long sum_many_ints(
    long long a0, long long a1, long long a2, long long a3, long long a4,
    long long a5, long long a6, long long a7, long long a8, long long a9) {
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9;
}

TAJIMARI_NOINLINE static double sum_many_doubles(
    double a0, double a1, double a2, double a3, double a4, double a5,
    double a6, double a7, double a8, double a9) {
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9;
}

// 80 arguments exceed the 8 ABI integer registers by 72 words (576 bytes),
// exercising the callback stack-argument capture beyond the old 512-byte cap.
TAJIMARI_NOINLINE static unsigned long long sum_eighty_ints(
    TAJIMARI_ULL_PARAM80) {
    return TAJIMARI_SUM10(0) + TAJIMARI_SUM10(1) + TAJIMARI_SUM10(2) +
           TAJIMARI_SUM10(3) + TAJIMARI_SUM10(4) + TAJIMARI_SUM10(5) +
           TAJIMARI_SUM10(6) + TAJIMARI_SUM10(7);
}

#ifdef _WIN32
static unsigned long __stdcall thread_worker(void* argument) {
    ThreadContext* context = static_cast<ThreadContext*>(argument);
    context->result = add_for_thread(context->value);
    return 0;
}
#else
static void* thread_worker(void* argument) {
    ThreadContext* context = static_cast<ThreadContext*>(argument);
    context->result = add_for_thread(context->value);
    return nullptr;
}
#endif

static void* open_library(const char* path) {
#ifdef _WIN32
    return static_cast<void*>(LoadLibraryA(path));
#else
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
}

template <typename Fn>
static Fn load_sym(void* handle, const char* name) {
#ifdef _WIN32
    return reinterpret_cast<Fn>(
        GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return reinterpret_cast<Fn>(dlsym(handle, name));
#endif
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "usage: callback_fp <native-library>\n";
        return 2;
    }
    void* handle = open_library(argv[1]);
    if (handle == nullptr) {
        std::cout << "callback_fp: failed to load native library\n";
        return 2;
    }
    auto call_double = load_sym<CallDoubleFn>(handle, "tajimari_call_double");
    auto call_float = load_sym<CallFloatFn>(handle, "tajimari_call_float");
    auto call_struct_double =
        load_sym<CallStructDoubleFn>(handle, "tajimari_call_struct_double");
    auto call_struct_float =
        load_sym<CallStructFloatFn>(handle, "tajimari_call_struct_float");
    auto sum_many = load_sym<SumManyFn>(handle, "tajimari_sum_many");
    auto call_many_ints =
        load_sym<CallManyIntsFn>(handle, "tajimari_call_many_ints");
    auto call_many_doubles =
        load_sym<CallManyDoublesFn>(handle, "tajimari_call_many_doubles");
    auto call_eighty_ints =
        load_sym<CallEightyIntsFn>(handle, "tajimari_call_eighty_ints");
    if (!call_double || !call_float || !call_struct_double ||
        !call_struct_float || !sum_many || !call_many_ints ||
        !call_many_doubles || !call_eighty_ints) {
        std::cout << "callback_fp: missing native callback symbol\n";
        return 2;
    }

    NativeCallbackBundle bundle{add_doubles, subtract_floats, 25000.0};

    // Convert each floating-point result to an integer before the next native
    // call so optimized builds do not keep doubles live in callee-saved
    // vector registers across calls.
    int direct_double = truncate_double(call_double(
        add_doubles, static_cast<double>(120000), static_cast<double>(345678)));
    int direct_float = truncate_float(call_float(
        subtract_floats, static_cast<float>(90000), static_cast<float>(12345)));
    int struct_double = truncate_double(call_struct_double(
        &kConstBundle, static_cast<double>(20000), static_cast<double>(30000)));
    int struct_float = truncate_float(call_struct_float(
        &bundle, static_cast<float>(75000), static_cast<float>(25000)));
    int bridge_double = truncate_double(add_one_more(
        static_cast<double>(1000), static_cast<double>(2000)));

    std::cout << direct_double << ' '
              << direct_float << ' '
              << struct_double << ' '
              << struct_float << ' '
              << bridge_double << '\n';

    long long direct_many = sum_many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    long long callback_many_ints = call_many_ints(sum_many_ints, 0);
    int callback_many_doubles = truncate_double(
        call_many_doubles(sum_many_doubles, 0));
    std::cout << "stack " << direct_many << ' ' << callback_many_ints << ' '
              << callback_many_doubles << '\n';
    unsigned long long wide_stack =
        call_eighty_ints(sum_eighty_ints, 0);
    std::cout << "wide " << wide_stack << '\n';

    ThreadContext thread_context{1, 0};
    int thread_result = 0;
#ifdef _WIN32
    HANDLE thread = CreateThread(nullptr, 0, thread_worker, &thread_context,
                                 0, nullptr);
    if (thread != nullptr) {
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
        thread_result = thread_context.result;
    }
#else
    pthread_t thread;
    if (pthread_create(&thread, nullptr, thread_worker, &thread_context) == 0) {
        pthread_join(thread, nullptr);
        thread_result = thread_context.result;
    }
#endif
    std::cout << "thread " << thread_result << '\n';

#ifndef _WIN32
    std::signal(SIGUSR1, signal_handler);
    std::raise(SIGUSR1);
    std::cout << "signal " << g_signal_result << '\n';
#endif

    std::atexit(deferred_callback);
    return 0;
}
