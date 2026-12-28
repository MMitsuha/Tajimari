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
#define TAJIMARI_BASE_ADD10(b)                                          \
    base + ((b) + 1U), base + ((b) + 2U), base + ((b) + 3U),            \
    base + ((b) + 4U), base + ((b) + 5U), base + ((b) + 6U),            \
    base + ((b) + 7U), base + ((b) + 8U), base + ((b) + 9U),            \
    base + ((b) + 10U)

using EightyIntCallback = unsigned long long (*)(TAJIMARI_ULL_PARAM80);

TAJIMARI_NATIVE_EXPORT unsigned long long tajimari_call_eighty_ints(
    EightyIntCallback callback, unsigned long long base) {
    return callback(TAJIMARI_BASE_ADD10(0U), TAJIMARI_BASE_ADD10(10U),
                    TAJIMARI_BASE_ADD10(20U), TAJIMARI_BASE_ADD10(30U),
                    TAJIMARI_BASE_ADD10(40U), TAJIMARI_BASE_ADD10(50U),
                    TAJIMARI_BASE_ADD10(60U), TAJIMARI_BASE_ADD10(70U));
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
