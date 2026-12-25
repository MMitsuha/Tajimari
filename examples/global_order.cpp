#include <iostream>

#if defined(_MSC_VER)
#define TAJIMARI_NOINLINE __declspec(noinline)
#else
#define TAJIMARI_NOINLINE __attribute__((noinline))
#endif

static int state = 0;

TAJIMARI_NOINLINE static int compute_value(int value) {
    return value * 6;
}

struct GlobalProbe {
    GlobalProbe() {
        state = 7;
        std::cout << "init " << compute_value(state) << '\n';
    }
    ~GlobalProbe() {
        std::cout << "fini " << state << '\n';
    }
};

static GlobalProbe global_probe;

int main() {
    std::cout << "main " << state << '\n';
    return 0;
}
