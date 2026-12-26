#ifdef _WIN32
#define TAJIMARI_NATIVE_EXPORT extern "C" __declspec(dllexport)
#else
#define TAJIMARI_NATIVE_EXPORT extern "C" __attribute__((visibility("default")))
#endif

using DoubleBinaryCallback = double (*)(double, double);
using FloatBinaryCallback = float (*)(float, float);
using ManyIntCallback = long long (*)(long long, long long, long long,
                                      long long, long long, long long,
                                      long long, long long, long long, long long);
using ManyDoubleCallback = double (*)(double, double, double, double, double,
                                      double, double, double, double, double);

struct NativeCallbackBundle {
    DoubleBinaryCallback double_callback;
    FloatBinaryCallback float_callback;
    double bias;
};

TAJIMARI_NATIVE_EXPORT double tajimari_call_double(
    DoubleBinaryCallback callback, double a, double b) {
    return callback(a, b);
}

TAJIMARI_NATIVE_EXPORT float tajimari_call_float(
    FloatBinaryCallback callback, float a, float b) {
    return callback(a, b);
}

TAJIMARI_NATIVE_EXPORT double tajimari_call_struct_double(
    const NativeCallbackBundle* bundle, double a, double b) {
    return bundle->double_callback(a, b) + bundle->bias;
}

TAJIMARI_NATIVE_EXPORT float tajimari_call_struct_float(
    const NativeCallbackBundle* bundle, float a, float b) {
    return bundle->float_callback(a, b);
}

TAJIMARI_NATIVE_EXPORT long long tajimari_sum_many(
    long long a0, long long a1, long long a2, long long a3, long long a4,
    long long a5, long long a6, long long a7, long long a8, long long a9) {
    return a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9;
}

TAJIMARI_NATIVE_EXPORT long long tajimari_call_many_ints(
    ManyIntCallback callback, long long base) {
    return callback(base + 1, base + 2, base + 3, base + 4, base + 5,
                    base + 6, base + 7, base + 8, base + 9, base + 10);
}

TAJIMARI_NATIVE_EXPORT double tajimari_call_many_doubles(
    ManyDoubleCallback callback, int base) {
    return callback(
        static_cast<double>(base + 1), static_cast<double>(base + 2),
        static_cast<double>(base + 3), static_cast<double>(base + 4),
        static_cast<double>(base + 5), static_cast<double>(base + 6),
        static_cast<double>(base + 7), static_cast<double>(base + 8),
        static_cast<double>(base + 9), static_cast<double>(base + 10));
}


using EightyIntCallback = unsigned long long (*)(unsigned long long p0, unsigned long long p1, unsigned long long p2, unsigned long long p3, unsigned long long p4, unsigned long long p5, unsigned long long p6, unsigned long long p7, unsigned long long p8, unsigned long long p9, unsigned long long p10, unsigned long long p11, unsigned long long p12, unsigned long long p13, unsigned long long p14, unsigned long long p15, unsigned long long p16, unsigned long long p17, unsigned long long p18, unsigned long long p19, unsigned long long p20, unsigned long long p21, unsigned long long p22, unsigned long long p23, unsigned long long p24, unsigned long long p25, unsigned long long p26, unsigned long long p27, unsigned long long p28, unsigned long long p29, unsigned long long p30, unsigned long long p31, unsigned long long p32, unsigned long long p33, unsigned long long p34, unsigned long long p35, unsigned long long p36, unsigned long long p37, unsigned long long p38, unsigned long long p39, unsigned long long p40, unsigned long long p41, unsigned long long p42, unsigned long long p43, unsigned long long p44, unsigned long long p45, unsigned long long p46, unsigned long long p47, unsigned long long p48, unsigned long long p49, unsigned long long p50, unsigned long long p51, unsigned long long p52, unsigned long long p53, unsigned long long p54, unsigned long long p55, unsigned long long p56, unsigned long long p57, unsigned long long p58, unsigned long long p59, unsigned long long p60, unsigned long long p61, unsigned long long p62, unsigned long long p63, unsigned long long p64, unsigned long long p65, unsigned long long p66, unsigned long long p67, unsigned long long p68, unsigned long long p69, unsigned long long p70, unsigned long long p71, unsigned long long p72, unsigned long long p73, unsigned long long p74, unsigned long long p75, unsigned long long p76, unsigned long long p77, unsigned long long p78, unsigned long long p79);

TAJIMARI_NATIVE_EXPORT unsigned long long tajimari_call_eighty_ints(
    EightyIntCallback callback, unsigned long long base) {
    return callback(base + 1U, base + 2U, base + 3U, base + 4U, base + 5U, base + 6U, base + 7U, base + 8U, base + 9U, base + 10U, base + 11U, base + 12U, base + 13U, base + 14U, base + 15U, base + 16U, base + 17U, base + 18U, base + 19U, base + 20U, base + 21U, base + 22U, base + 23U, base + 24U, base + 25U, base + 26U, base + 27U, base + 28U, base + 29U, base + 30U, base + 31U, base + 32U, base + 33U, base + 34U, base + 35U, base + 36U, base + 37U, base + 38U, base + 39U, base + 40U, base + 41U, base + 42U, base + 43U, base + 44U, base + 45U, base + 46U, base + 47U, base + 48U, base + 49U, base + 50U, base + 51U, base + 52U, base + 53U, base + 54U, base + 55U, base + 56U, base + 57U, base + 58U, base + 59U, base + 60U, base + 61U, base + 62U, base + 63U, base + 64U, base + 65U, base + 66U, base + 67U, base + 68U, base + 69U, base + 70U, base + 71U, base + 72U, base + 73U, base + 74U, base + 75U, base + 76U, base + 77U, base + 78U, base + 79U, base + 80U);
}

using NestedIntCallback = long long (*)(int depth, long long value, void* ctx);
using NestedDoubleCallback = double (*)(int depth, double value, void* ctx);

TAJIMARI_NATIVE_EXPORT long long tajimari_call_nested_int(
    NestedIntCallback callback, int depth, long long value, void* ctx) {
    return callback(depth, value + 3, ctx) + 5;
}

TAJIMARI_NATIVE_EXPORT double tajimari_call_nested_double(
    NestedDoubleCallback callback, int depth, double value, void* ctx) {
    return callback(depth, value + 1.5, ctx) + 2.25;
}
