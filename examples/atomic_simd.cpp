#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

namespace {

// Prevent cross-function constant folding so the compiler emits real loops,
// SIMD vectorization, atomics, bit ops, and jump tables.
#if defined(__GNUC__) || defined(__clang__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE __declspec(noinline)
#endif

NOINLINE uint64_t test_atomics_multithreaded() {
    std::atomic<uint8_t> a8{0};
    std::atomic<uint16_t> a16{0};
    std::atomic<uint32_t> a32{0};
    std::atomic<uint64_t> a64{0};
    std::atomic<uint32_t> mask32{0};
    std::atomic<uint64_t> cas_sum{0};
    std::atomic<uint64_t> xchg_sum{0};
    std::atomic_flag spin = ATOMIC_FLAG_INIT;
    uint64_t spin_protected = 0;

    std::mutex mtx;
    uint64_t mutex_protected = 0;

    constexpr int kThreads = 4;
    constexpr int kIters = 250;

    auto worker = [&](int tid) {
        for (int i = 0; i < kIters; ++i) {
            a8.fetch_add(1, std::memory_order_acq_rel);
            a16.fetch_add(3, std::memory_order_seq_cst);
            a32.fetch_add(5, std::memory_order_relaxed);
            a64.fetch_add(static_cast<uint64_t>(tid + 1),
                          std::memory_order_acq_rel);
            mask32.fetch_or(1U << ((tid * 7 + i) & 31),
                            std::memory_order_acq_rel);

            // CAS loop.
            uint64_t expected = cas_sum.load(std::memory_order_acquire);
            while (!cas_sum.compare_exchange_weak(
                expected, expected + 7ULL, std::memory_order_acq_rel,
                std::memory_order_relaxed)) {
            }

            // Exchange.
            uint64_t prev = xchg_sum.exchange(static_cast<uint64_t>(i + tid),
                                              std::memory_order_acq_rel);
            (void)prev;

            // Spinlock via atomic_flag.
            while (spin.test_and_set(std::memory_order_acquire)) {
            }
            spin_protected += 2;
            spin.clear(std::memory_order_release);
        }
        std::atomic_thread_fence(std::memory_order_seq_cst);

        std::lock_guard<std::mutex> lock(mtx);
        mutex_protected += static_cast<uint64_t>((tid + 1) * 100);
    };

    std::vector<std::thread> threads;
    threads.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back(worker, t);
    }
    for (std::thread& th : threads) {
        th.join();
    }

    // Also test bitwise fetch_and / fetch_xor / fetch_sub.
    uint32_t bits = mask32.fetch_and(0x0F0F0F0FU, std::memory_order_seq_cst);
    bits ^= mask32.fetch_xor(0x00FF00FFU, std::memory_order_seq_cst);
    uint32_t final_mask = mask32.load(std::memory_order_acquire);
    a32.fetch_sub(100, std::memory_order_seq_cst);

    uint64_t total = static_cast<uint64_t>(a8.load()) +
                     static_cast<uint64_t>(a16.load()) +
                     static_cast<uint64_t>(a32.load()) +
                     a64.load() +
                     cas_sum.load() +
                     spin_protected +
                     mutex_protected +
                     static_cast<uint64_t>(final_mask) +
                     static_cast<uint64_t>(bits & 0xFFFFU);
    return total;
}

NOINLINE uint64_t test_atomic_128() {
#if defined(__SIZEOF_INT128__) && \
    (defined(__GCC_HAVE_SYNC_COMPARE_AND_SWAP_16) || defined(__aarch64__))
    alignas(16) __uint128_t cell =
        (static_cast<__uint128_t>(0x1122334455667788ULL) << 64) |
        0x99AABBCCDDEEFF01ULL;
    __uint128_t expected = cell;
    __uint128_t desired =
        (static_cast<__uint128_t>(0xCAFEBABE12345678ULL) << 64) |
        0x0123456789ABCDEFULL;
    bool ok1 = __sync_bool_compare_and_swap(&cell, expected, desired);
    bool ok2 = __sync_bool_compare_and_swap(&cell, expected, 0);
    uint64_t lo = static_cast<uint64_t>(cell);
    uint64_t hi = static_cast<uint64_t>(cell >> 64);
    return (lo ^ hi) + (ok1 ? 10ULL : 0ULL) + (ok2 ? 100ULL : 0ULL);
#elif defined(_MSC_VER) && defined(_M_X64)
    alignas(16) long long cell[2] = {
        static_cast<long long>(0x99AABBCCDDEEFF01ULL),
        static_cast<long long>(0x1122334455667788ULL)};
    long long expected[2] = {cell[0], cell[1]};
    long long desired_lo = static_cast<long long>(0x0123456789ABCDEFULL);
    long long desired_hi = static_cast<long long>(0xCAFEBABE12345678ULL);
    bool ok1 = _InterlockedCompareExchange128(
                   cell, desired_hi, desired_lo, expected) != 0;
    expected[0] = static_cast<long long>(0x99AABBCCDDEEFF01ULL);
    expected[1] = static_cast<long long>(0x1122334455667788ULL);
    bool ok2 = _InterlockedCompareExchange128(cell, 0, 0, expected) != 0;
    uint64_t lo = static_cast<uint64_t>(cell[0]);
    uint64_t hi = static_cast<uint64_t>(cell[1]);
    return (lo ^ hi) + (ok1 ? 10ULL : 0ULL) + (ok2 ? 100ULL : 0ULL);
#else
    return 0;
#endif
}

NOINLINE void simd_int_kernel(const int32_t* a, const int32_t* b,
                              int32_t* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        int32_t diff = a[i] - b[i];
        int32_t abs_d = diff < 0 ? -diff : diff;
        int32_t sum = a[i] + b[i];
        out[i] = (a[i] > b[i]) ? (sum ^ abs_d) : (sum + abs_d);
    }
}

NOINLINE int64_t simd_reduce_i32(const int32_t* data, size_t n) {
    int64_t acc = 0;
    for (size_t i = 0; i < n; ++i) {
        acc += data[i];
    }
    return acc;
}

NOINLINE void simd_fp_kernel(const double* a, const double* b,
                             double* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        double v = a[i] * b[i] + 0.5;
        double root = std::sqrt(std::fabs(v) + 1.0);
        double rounded = std::floor(root * 4.0) + std::ceil(a[i] * 0.5);
        out[i] = (a[i] > b[i]) ? rounded : (rounded - 1.25);
    }
}

NOINLINE void simd_f32_kernel(const float* a, const float* b,
                              float* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        float m = std::fma(a[i], b[i], 0.25f);
        out[i] = std::fmax(m, -m) + std::trunc(a[i]);
    }
}

NOINLINE uint64_t test_bitops_and_128() {
    uint64_t acc = 0;
    for (uint32_t i = 1; i <= 32; ++i) {
        uint32_t x = i * 0x9E3779B1U;
        uint64_t y = static_cast<uint64_t>(x) * 0xBF58476D1CE4E5B9ULL;
        acc += static_cast<uint64_t>(std::popcount(x)) +
               static_cast<uint64_t>(std::popcount(y)) +
               static_cast<uint64_t>(std::countl_zero(x)) +
               static_cast<uint64_t>(std::countr_zero(y | 1ULL)) +
               static_cast<uint64_t>(std::rotl(x, static_cast<int>(i & 15U))) +
               std::rotr(y, static_cast<int>(i & 31U));
        uint32_t sw32 =
            ((x & 0xFFU) << 24) | ((x & 0xFF00U) << 8) |
            ((x >> 8) & 0xFF00U) | ((x >> 24) & 0xFFU);
        uint64_t sw64 =
            ((y & 0x00000000000000FFULL) << 56) |
            ((y & 0x000000000000FF00ULL) << 40) |
            ((y & 0x0000000000FF0000ULL) << 24) |
            ((y & 0x00000000FF000000ULL) << 8) |
            ((y & 0x000000FF00000000ULL) >> 8) |
            ((y & 0x0000FF0000000000ULL) >> 24) |
            ((y & 0x00FF000000000000ULL) >> 40) |
            ((y & 0xFF00000000000000ULL) >> 56);
        acc ^= static_cast<uint64_t>(sw32) + sw64;
#if defined(__SIZEOF_INT128__)
        __uint128_t wide = (static_cast<__uint128_t>(y) << 64) | x;
        wide = (wide << (i & 31U)) ^ (wide >> ((i + 7U) & 31U));
        wide += static_cast<__uint128_t>(acc) * static_cast<__uint128_t>(i);
        acc ^= static_cast<uint64_t>(wide) ^ static_cast<uint64_t>(wide >> 64);
#else
        uint64_t w_lo = static_cast<uint64_t>(x);
        uint64_t w_hi = y;
        unsigned shl = i & 31U;
        unsigned shr = (i + 7U) & 31U;
        uint64_t l_lo = shl == 0 ? w_lo : (w_lo << shl);
        uint64_t l_hi = shl == 0 ? w_hi : ((w_hi << shl) | (w_lo >> (64U - shl)));
        uint64_t r_lo = shr == 0 ? w_lo : ((w_lo >> shr) | (w_hi << (64U - shr)));
        uint64_t r_hi = shr == 0 ? w_hi : (w_hi >> shr);
        w_lo = l_lo ^ r_lo;
        w_hi = l_hi ^ r_hi;
        uint64_t a0 = acc & 0xFFFFFFFFULL;
        uint64_t a1 = acc >> 32;
        uint64_t p0 = a0 * static_cast<uint64_t>(i);
        uint64_t p1 = a1 * static_cast<uint64_t>(i) + (p0 >> 32);
        uint64_t mul_lo = (p1 << 32) | (p0 & 0xFFFFFFFFULL);
        uint64_t mul_hi = p1 >> 32;
        uint64_t sum_lo = w_lo + mul_lo;
        uint64_t carry = sum_lo < w_lo ? 1ULL : 0ULL;
        uint64_t sum_hi = w_hi + mul_hi + carry;
        acc ^= sum_lo ^ sum_hi;
#endif
    }
    return acc;
}

NOINLINE int test_switch_table(int x) {
    switch (x & 15) {
        case 0: return x * 3 + 1;
        case 1: return x * 5 - 2;
        case 2: return x * 7 + 3;
        case 3: return x * 11 - 4;
        case 4: return x * 13 + 5;
        case 5: return x * 17 - 6;
        case 6: return x * 19 + 7;
        case 7: return x * 23 - 8;
        case 8: return x * 29 + 9;
        case 9: return x * 31 - 10;
        case 10: return x * 37 + 11;
        case 11: return x * 41 - 12;
        case 12: return x * 43 + 13;
        case 13: return x * 47 - 14;
        case 14: return x * 53 + 15;
        default: return x * 59 - 16;
    }
}

}  // namespace

int main() {
    uint64_t atomics = test_atomics_multithreaded();
    uint64_t atomic128 = test_atomic_128();

    constexpr size_t N = 64;
    std::array<int32_t, N> ia{}, ib{}, iout{};
    std::array<double, N> da{}, db{}, dout{};
    std::array<float, N> fa{}, fb{}, fout{};
    for (size_t i = 0; i < N; ++i) {
        ia[i] = static_cast<int32_t>((i * 19) % 41) - 20;
        ib[i] = static_cast<int32_t>((i * 13) % 37) - 18;
        da[i] = static_cast<double>(ia[i]) * 0.35 + 1.1;
        db[i] = static_cast<double>(ib[i]) * 0.25 - 0.7;
        fa[i] = static_cast<float>(da[i]);
        fb[i] = static_cast<float>(db[i]);
    }

    simd_int_kernel(ia.data(), ib.data(), iout.data(), N);
    int64_t isum = simd_reduce_i32(iout.data(), N);

    simd_fp_kernel(da.data(), db.data(), dout.data(), N);
    double dsum = 0.0;
    for (double v : dout) dsum += v;

    simd_f32_kernel(fa.data(), fb.data(), fout.data(), N);
    float fsum = 0.0f;
    for (float v : fout) fsum += v;

    uint64_t bits = test_bitops_and_128();
    int64_t sw = 0;
    for (int i = 0; i < 64; ++i) sw += test_switch_table(i);

    std::printf("atomic_simd %llu %llu %lld %.4f %.4f %llu %lld\n",
                static_cast<unsigned long long>(atomics),
                static_cast<unsigned long long>(atomic128),
                static_cast<long long>(isum), dsum,
                static_cast<double>(fsum),
                static_cast<unsigned long long>(bits),
                static_cast<long long>(sw));
    return 0;
}
