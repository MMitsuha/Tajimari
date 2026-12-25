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
using EightyIntCallback = unsigned long long (*)(unsigned long long p0, unsigned long long p1, unsigned long long p2, unsigned long long p3, unsigned long long p4, unsigned long long p5, unsigned long long p6, unsigned long long p7, unsigned long long p8, unsigned long long p9, unsigned long long p10, unsigned long long p11, unsigned long long p12, unsigned long long p13, unsigned long long p14, unsigned long long p15, unsigned long long p16, unsigned long long p17, unsigned long long p18, unsigned long long p19, unsigned long long p20, unsigned long long p21, unsigned long long p22, unsigned long long p23, unsigned long long p24, unsigned long long p25, unsigned long long p26, unsigned long long p27, unsigned long long p28, unsigned long long p29, unsigned long long p30, unsigned long long p31, unsigned long long p32, unsigned long long p33, unsigned long long p34, unsigned long long p35, unsigned long long p36, unsigned long long p37, unsigned long long p38, unsigned long long p39, unsigned long long p40, unsigned long long p41, unsigned long long p42, unsigned long long p43, unsigned long long p44, unsigned long long p45, unsigned long long p46, unsigned long long p47, unsigned long long p48, unsigned long long p49, unsigned long long p50, unsigned long long p51, unsigned long long p52, unsigned long long p53, unsigned long long p54, unsigned long long p55, unsigned long long p56, unsigned long long p57, unsigned long long p58, unsigned long long p59, unsigned long long p60, unsigned long long p61, unsigned long long p62, unsigned long long p63, unsigned long long p64, unsigned long long p65, unsigned long long p66, unsigned long long p67, unsigned long long p68, unsigned long long p69, unsigned long long p70, unsigned long long p71, unsigned long long p72, unsigned long long p73, unsigned long long p74, unsigned long long p75, unsigned long long p76, unsigned long long p77, unsigned long long p78, unsigned long long p79);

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
    unsigned long long p0, unsigned long long p1, unsigned long long p2, unsigned long long p3, unsigned long long p4, unsigned long long p5, unsigned long long p6, unsigned long long p7, unsigned long long p8, unsigned long long p9, unsigned long long p10, unsigned long long p11, unsigned long long p12, unsigned long long p13, unsigned long long p14, unsigned long long p15, unsigned long long p16, unsigned long long p17, unsigned long long p18, unsigned long long p19, unsigned long long p20, unsigned long long p21, unsigned long long p22, unsigned long long p23, unsigned long long p24, unsigned long long p25, unsigned long long p26, unsigned long long p27, unsigned long long p28, unsigned long long p29, unsigned long long p30, unsigned long long p31, unsigned long long p32, unsigned long long p33, unsigned long long p34, unsigned long long p35, unsigned long long p36, unsigned long long p37, unsigned long long p38, unsigned long long p39, unsigned long long p40, unsigned long long p41, unsigned long long p42, unsigned long long p43, unsigned long long p44, unsigned long long p45, unsigned long long p46, unsigned long long p47, unsigned long long p48, unsigned long long p49, unsigned long long p50, unsigned long long p51, unsigned long long p52, unsigned long long p53, unsigned long long p54, unsigned long long p55, unsigned long long p56, unsigned long long p57, unsigned long long p58, unsigned long long p59, unsigned long long p60, unsigned long long p61, unsigned long long p62, unsigned long long p63, unsigned long long p64, unsigned long long p65, unsigned long long p66, unsigned long long p67, unsigned long long p68, unsigned long long p69, unsigned long long p70, unsigned long long p71, unsigned long long p72, unsigned long long p73, unsigned long long p74, unsigned long long p75, unsigned long long p76, unsigned long long p77, unsigned long long p78, unsigned long long p79) {
    return p0 + p1 + p2 + p3 + p4 + p5 + p6 + p7 + p8 + p9 + p10 + p11 + p12 + p13 + p14 + p15 + p16 + p17 + p18 + p19 + p20 + p21 + p22 + p23 + p24 + p25 + p26 + p27 + p28 + p29 + p30 + p31 + p32 + p33 + p34 + p35 + p36 + p37 + p38 + p39 + p40 + p41 + p42 + p43 + p44 + p45 + p46 + p47 + p48 + p49 + p50 + p51 + p52 + p53 + p54 + p55 + p56 + p57 + p58 + p59 + p60 + p61 + p62 + p63 + p64 + p65 + p66 + p67 + p68 + p69 + p70 + p71 + p72 + p73 + p74 + p75 + p76 + p77 + p78 + p79;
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

static void* load_symbol(void* handle, const char* name) {
#ifdef _WIN32
    return reinterpret_cast<void*>(
        GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return dlsym(handle, name);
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
    auto call_double = reinterpret_cast<CallDoubleFn>(
        load_symbol(handle, "tajimari_call_double"));
    auto call_float = reinterpret_cast<CallFloatFn>(
        load_symbol(handle, "tajimari_call_float"));
    auto call_struct_double = reinterpret_cast<CallStructDoubleFn>(
        load_symbol(handle, "tajimari_call_struct_double"));
    auto call_struct_float = reinterpret_cast<CallStructFloatFn>(
        load_symbol(handle, "tajimari_call_struct_float"));
    auto sum_many = reinterpret_cast<SumManyFn>(
        load_symbol(handle, "tajimari_sum_many"));
    auto call_many_ints = reinterpret_cast<CallManyIntsFn>(
        load_symbol(handle, "tajimari_call_many_ints"));
    auto call_many_doubles = reinterpret_cast<CallManyDoublesFn>(
        load_symbol(handle, "tajimari_call_many_doubles"));
    auto call_eighty_ints = reinterpret_cast<CallEightyIntsFn>(
        load_symbol(handle, "tajimari_call_eighty_ints"));
    if (call_double == nullptr || call_float == nullptr ||
        call_struct_double == nullptr || call_struct_float == nullptr ||
        sum_many == nullptr || call_many_ints == nullptr ||
        call_many_doubles == nullptr || call_eighty_ints == nullptr) {
        std::cout << "callback_fp: missing native callback symbol\n";
        return 2;
    }

    NativeCallbackBundle bundle;
    bundle.double_callback = add_doubles;
    bundle.float_callback = subtract_floats;
    bundle.bias = static_cast<double>(25000);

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

    ThreadContext thread_context;
    thread_context.value = 1;
    thread_context.result = 0;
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
