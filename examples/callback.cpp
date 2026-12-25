#include <cstdlib>
#include <iostream>

#if defined(_MSC_VER)
#define TAJIMARI_NOINLINE __declspec(noinline)
#else
#define TAJIMARI_NOINLINE __attribute__((noinline))
#endif

// Passed to the native qsort library routine through a function pointer. The
// payload's original machine code is scrubbed after translation, so calls from
// qsort must land on the shell's native callback trampoline and re-enter VM.
static int compare_values(int a, int b) {
    return (a > b) - (a < b);
}

static int compare_ints(const void* lhs, const void* rhs) {
    int a = *static_cast<const int*>(lhs);
    int b = *static_cast<const int*>(rhs);
    return compare_values(a, b);
}

// Keep the initial values out of constant pools / vectorised copies so the
// sample stays inside the translator's scalar instruction subset.
TAJIMARI_NOINLINE static int initial_value(int index) {
    volatile int salt = 9;
    volatile int shifted = index << 3;
    volatile int base = salt + 13;
    return (shifted + base) & 63;
}

int main() {
    int values[8];
    for (int i = 0; i < 8; ++i) {
        values[i] = initial_value(i);
    }
    std::size_t count = sizeof(values) / sizeof(values[0]);
    std::qsort(values, count, sizeof(values[0]), compare_ints);
    for (std::size_t i = 0; i < count; ++i) {
        std::cout << values[i] << (i + 1 == count ? '\n' : ' ');
    }
    return 0;
}
