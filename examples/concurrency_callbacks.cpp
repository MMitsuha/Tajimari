#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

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
#endif

namespace {

#if defined(_MSC_VER)
#define TAJIMARI_NOINLINE __declspec(noinline)
#else
#define TAJIMARI_NOINLINE __attribute__((noinline))
#endif

using DoubleBinaryCallback = double (*)(double, double);
using NestedIntCallback = long long (*)(int depth, long long value, void* ctx);
using NestedDoubleCallback = double (*)(int depth, double value, void* ctx);

using CallDoubleFn = double (*)(DoubleBinaryCallback, double, double);
using CallNestedIntFn = long long (*)(NestedIntCallback, int, long long, void*);
using CallNestedDoubleFn = double (*)(NestedDoubleCallback, int, double, void*);

struct NestedContext {
    CallNestedIntFn call_nested_int;
    CallNestedDoubleFn call_nested_double;
};

TAJIMARI_NOINLINE long long nested_int_cb(int depth, long long value, void* ctx) {
    if (depth <= 0) {
        return value * 2;
    }
    auto* nested = static_cast<NestedContext*>(ctx);
    return nested->call_nested_int(nested_int_cb, depth - 1, value + depth, ctx);
}

TAJIMARI_NOINLINE double nested_double_cb(int depth, double value, void* ctx) {
    if (depth <= 0) {
        return value * 2.0;
    }
    auto* nested = static_cast<NestedContext*>(ctx);
    return nested->call_nested_double(nested_double_cb, depth - 1,
                                      value + static_cast<double>(depth), ctx);
}

// 12 concurrent threads exceed HostNativeBridge::kCallbackStackSlotCount (8),
// forcing simultaneous use of all 8 lock-free callback stack slots AND the
// dynamic fallback stack allocation path.
constexpr int kConcurrentThreads = 12;
std::mutex g_barrier_mutex;
std::condition_variable g_barrier_cv;
int g_barrier_arrived = 0;
std::atomic<int> g_peak_active{0};
std::atomic<int> g_current_active{0};

TAJIMARI_NOINLINE double barrier_callback(double a, double b) {
    int now = g_current_active.fetch_add(1, std::memory_order_acq_rel) + 1;
    int prev_peak = g_peak_active.load(std::memory_order_relaxed);
    while (now > prev_peak &&
           !g_peak_active.compare_exchange_weak(
               prev_peak, now, std::memory_order_acq_rel,
               std::memory_order_relaxed)) {
    }
    {
        std::unique_lock<std::mutex> lock(g_barrier_mutex);
        ++g_barrier_arrived;
        if (g_barrier_arrived == kConcurrentThreads) {
            g_barrier_cv.notify_all();
        } else {
            g_barrier_cv.wait(lock, [] {
                return g_barrier_arrived >= kConcurrentThreads;
            });
        }
    }
    g_current_active.fetch_sub(1, std::memory_order_acq_rel);
    return a * 3.0 + b;
}

TAJIMARI_NOINLINE long long test_producer_consumer() {
    constexpr int kProducers = 4;
    constexpr int kConsumers = 4;
    constexpr int kPerProducer = 25;

    std::mutex mtx;
    std::condition_variable cv_not_empty;
    std::deque<int> queue;
    int producers_done = 0;
    std::atomic<long long> consumed_sum{0};
    std::atomic<int> consumed_count{0};

    std::vector<std::thread> threads;
    threads.reserve(kProducers + kConsumers);

    for (int p = 0; p < kProducers; ++p) {
        threads.emplace_back([&, p]() {
            for (int i = 1; i <= kPerProducer; ++i) {
                int item = p * 100 + i;
                {
                    std::lock_guard<std::mutex> lock(mtx);
                    queue.push_back(item);
                }
                cv_not_empty.notify_one();
            }
            {
                std::lock_guard<std::mutex> lock(mtx);
                ++producers_done;
            }
            cv_not_empty.notify_all();
        });
    }

    for (int c = 0; c < kConsumers; ++c) {
        threads.emplace_back([&]() {
            long long local_sum = 0;
            int local_count = 0;
            while (true) {
                int item = 0;
                {
                    std::unique_lock<std::mutex> lock(mtx);
                    cv_not_empty.wait(lock, [&] {
                        return !queue.empty() || producers_done == kProducers;
                    });
                    if (queue.empty()) {
                        break;
                    }
                    item = queue.front();
                    queue.pop_front();
                }
                local_sum += item;
                ++local_count;
            }
            consumed_sum.fetch_add(local_sum, std::memory_order_acq_rel);
            consumed_count.fetch_add(local_count, std::memory_order_acq_rel);
        });
    }

    for (std::thread& t : threads) {
        t.join();
    }
    return consumed_sum.load() * 1000LL + consumed_count.load();
}

TAJIMARI_NOINLINE void atexit_first() {
    std::printf("atexit first\n");
    std::fflush(stdout);
}

TAJIMARI_NOINLINE void atexit_second() {
    std::printf("atexit second\n");
    std::fflush(stdout);
}

void* open_library(const char* path) {
#ifdef _WIN32
    return static_cast<void*>(LoadLibraryA(path));
#else
    return dlopen(path, RTLD_NOW | RTLD_LOCAL);
#endif
}

void* load_symbol(void* handle, const char* name) {
#ifdef _WIN32
    return reinterpret_cast<void*>(
        GetProcAddress(static_cast<HMODULE>(handle), name));
#else
    return dlsym(handle, name);
#endif
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: concurrency_callbacks <native-library>\n");
        return 2;
    }
    void* handle = open_library(argv[1]);
    if (handle == nullptr) {
        std::fprintf(stderr, "concurrency_callbacks: failed to load library\n");
        return 2;
    }
    auto call_double = reinterpret_cast<CallDoubleFn>(
        load_symbol(handle, "tajimari_call_double"));
    auto call_nested_int = reinterpret_cast<CallNestedIntFn>(
        load_symbol(handle, "tajimari_call_nested_int"));
    auto call_nested_double = reinterpret_cast<CallNestedDoubleFn>(
        load_symbol(handle, "tajimari_call_nested_double"));
    if (call_double == nullptr || call_nested_int == nullptr ||
        call_nested_double == nullptr) {
        std::fprintf(stderr, "concurrency_callbacks: missing native symbol\n");
        return 2;
    }

    // 1. Nested VM -> native -> VM -> native -> VM re-entrant callbacks.
    NestedContext nested{call_nested_int, call_nested_double};
    long long nested_i = call_nested_int(nested_int_cb, 4, 10, &nested);
    double nested_d = call_nested_double(nested_double_cb, 3, 2.0, &nested);
    std::printf("nested %lld %.2f\n", nested_i, nested_d);
    std::fflush(stdout);

    // 2. 12 threads simultaneously holding native->VM callback stacks.
    std::vector<double> results(kConcurrentThreads, 0.0);
    std::vector<std::thread> workers;
    workers.reserve(kConcurrentThreads);
    for (int t = 0; t < kConcurrentThreads; ++t) {
        workers.emplace_back([&, t]() {
            results[static_cast<size_t>(t)] = call_double(
                barrier_callback, static_cast<double>(t + 1),
                static_cast<double>((t + 1) * 10));
        });
    }
    for (std::thread& w : workers) {
        w.join();
    }
    long long cb_total = 0;
    for (double v : results) {
        cb_total += static_cast<long long>(v);
    }
    std::printf("concurrent %d %lld\n", g_peak_active.load(), cb_total);
    std::fflush(stdout);

    // 3. Producer-consumer queue with mutex + condition_variable.
    long long queue_digest = test_producer_consumer();
    std::printf("queue %lld\n", queue_digest);
    std::fflush(stdout);

    // LIFO atexit order: second must run before first.
    std::atexit(atexit_first);
    std::atexit(atexit_second);
    return 0;
}
